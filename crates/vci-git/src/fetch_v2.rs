//! Coalesced protocol v2 cold fetch for `git-meta`.
//!
//! A cold partial-clone fetch previously spawned three sequential `git fetch`
//! subprocesses:
//!   1. `git fetch --filter=tree:0` (commit chain without trees)
//!   2. `git fetch --filter=blob:none <tip^{tree}>` (tip tree + subtrees)
//!   3. `git fetch --filter=blob:none <tombstone blobs...>` (deletion records)
//!
//! On a single protocol v2 session (one `git upload-pack` process for local /
//! `file://` remotes, or one persistent HTTP/2 connection for `https://`),
//! this module executes `ls-refs`, `deepen 1 + filter blob:none` (tip commit +
//! tip tree + subtrees, without writing `.git/shallow` and without downloading
//! old commit trees or value blobs), `filter tree:0` (only when the tip has
//! parents; multiplexed concurrently over HTTP/2), and optionally missing
//! tombstone blobs in one session.
//!
//! Any unsupported transport, server capability, proxy/TLS/auth setting,
//! SHA-256 repository, or protocol error returns `None` so `meta.rs` falls
//! back cleanly to `git fetch`.

use std::collections::BTreeSet;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use camino::Utf8Path;

use crate::GitError;
use crate::gix_read;

const AGENT: &str = "git/2.43.0";
const TOMBSTONE_CHUNK: usize = 4096;
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);

const SCRUBBED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_QUARANTINE_PATH",
];

/// Result of a coalesced cold fetch when protocol v2 handled the round trip.
pub(crate) enum ColdFetchOutcome {
    /// The remote definitively reported that `remote_ref` does not exist.
    MissingRef,
    /// `remote_ref` was fetched at `tip`, its pack(s) indexed, and
    /// `tracking_ref` updated.
    Fetched { tip: String },
}

#[derive(Debug, Default)]
struct Capabilities {
    version_2: bool,
    ls_refs: bool,
    fetch: bool,
    filter: bool,
    shallow: bool,
    object_format_sha1: bool,
    unsupported_object_format: bool,
}

impl Capabilities {
    fn parse_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut caps = Self::default();
        for raw in lines {
            let line = raw.trim_end_matches(['\r', '\n']);
            if line == "version 2" {
                caps.version_2 = true;
            } else if line == "ls-refs" || line.starts_with("ls-refs=") {
                caps.ls_refs = true;
            } else if line == "fetch" {
                caps.fetch = true;
            } else if let Some(rest) = line.strip_prefix("fetch=") {
                caps.fetch = true;
                for tok in rest.split_whitespace() {
                    if tok == "filter" {
                        caps.filter = true;
                    } else if tok == "shallow" {
                        caps.shallow = true;
                    }
                }
            } else if let Some(fmt) = line.strip_prefix("object-format=") {
                if fmt == "sha1" {
                    caps.object_format_sha1 = true;
                } else {
                    caps.unsupported_object_format = true;
                }
            }
        }
        caps
    }

    fn usable(&self) -> bool {
        self.version_2 && self.ls_refs && self.fetch && !self.unsupported_object_format
    }
}

/// Try to perform a cold metadata fetch in a single protocol v2 session.
///
/// Returns `None` when the transport, configuration, or remote server is not
/// eligible (or fails unexpectedly), signalling the caller to fall back to the
/// standard `git fetch` path.
type PackIndexer<'a> = &'a mut dyn FnMut(&[u8], bool) -> Result<(), GitError>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_cold_fetch(
    root: &Utf8Path,
    remote_name: &str,
    remote_url: &str,
    remote_ref: &str,
    fetch_tombstones: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<ColdFetchOutcome> {
    if std::env::var("VCI_COALESCE_FETCH").ok().as_deref() == Some("0") {
        return None;
    }
    if gix_read::has_scrubbed_git_env() {
        return None;
    }
    // Only handle SHA-1 repositories in-process; SHA-256 falls back to git.
    gix_read::sha1_object_format(root)?;

    // Respect custom `remote.<name>.uploadpack` by falling back to `git fetch`.
    let up_key = format!("remote.{remote_name}.uploadpack");
    if gix_read::config_get(root, &up_key)?.is_some() {
        return None;
    }

    if let Some(local_path) = resolve_local_remote(root, remote_url) {
        return local_cold_fetch(
            root,
            &local_path,
            remote_ref,
            fetch_tombstones,
            ensure_promisor,
            index_pack,
        );
    }

    if remote_url.starts_with("https://") {
        if has_proxy_env() || gix_read::has_custom_http_config(root)? {
            return None;
        }
        let effective_url = gix_read::rewrite_url_instead_of(root, remote_url)?;
        let target = HttpsTarget::parse(&effective_url)?;
        return https_cold_fetch(
            root,
            &target,
            remote_ref,
            fetch_tombstones,
            ensure_promisor,
            index_pack,
        );
    }

    None
}

fn has_proxy_env() -> bool {
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

fn is_scp_like(url: &str) -> bool {
    // `user@host:path` or `host:path` where `:` precedes any `/`.
    match (url.find(':'), url.find('/')) {
        (Some(c), Some(s)) => c < s,
        (Some(_), None) => true,
        _ => false,
    }
}

fn resolve_local_remote(root: &Utf8Path, url: &str) -> Option<PathBuf> {
    if gix_read::has_url_instead_of(root, url)? {
        return None;
    }
    let candidate = if let Some(rest) = url.strip_prefix("file://") {
        let raw_path = if let Some(stripped) = rest.strip_prefix("localhost/") {
            format!("/{stripped}")
        } else if rest.starts_with('/') {
            rest.to_owned()
        } else {
            return None;
        };
        PathBuf::from(percent_decode(&raw_path))
    } else if !url.contains("://") && !is_scp_like(url) {
        let p = Path::new(url);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.as_std_path().join(p)
        }
    } else {
        return None;
    };
    candidate.is_dir().then_some(candidate)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pkt(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn ls_refs_request(caps: &Capabilities, remote_ref: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=ls-refs\n"));
    out.extend(pkt(format!("agent={AGENT}\n").as_bytes()));
    if caps.object_format_sha1 {
        out.extend(pkt(b"object-format=sha1\n"));
    }
    out.extend_from_slice(b"0001");
    out.extend(pkt(format!("ref-prefix {remote_ref}\n").as_bytes()));
    out.extend_from_slice(b"0000");
    out
}

fn fetch_request(
    caps: &Capabilities,
    wants: &[&str],
    deepen: Option<u32>,
    filter: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=fetch\n"));
    out.extend(pkt(format!("agent={AGENT}\n").as_bytes()));
    if caps.object_format_sha1 {
        out.extend(pkt(b"object-format=sha1\n"));
    }
    out.extend_from_slice(b"0001");
    out.extend(pkt(b"thin-pack\n"));
    out.extend(pkt(b"ofs-delta\n"));
    for oid in wants {
        out.extend(pkt(format!("want {oid}\n").as_bytes()));
    }
    if let Some(d) = deepen {
        out.extend(pkt(format!("deepen {d}\n").as_bytes()));
    }
    if let Some(f) = filter {
        out.extend(pkt(format!("filter {f}\n").as_bytes()));
    }
    out.extend(pkt(b"done\n"));
    out.extend_from_slice(b"0000");
    out
}

fn is_hex_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_ls_refs_tip(lines: &[Vec<u8>], remote_ref: &str) -> Option<String> {
    for raw in lines {
        let line = String::from_utf8_lossy(raw);
        let line = line.trim_end_matches(['\r', '\n']);
        let mut parts = line.split_whitespace();
        let (Some(oid), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name == remote_ref && is_hex_oid(oid) {
            return Some(oid.to_owned());
        }
    }
    None
}

fn pack_object_count(pack: &[u8]) -> Option<u32> {
    if pack.len() < 12 || &pack[..4] != b"PACK" {
        return None;
    }
    Some(u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]))
}

fn index_non_empty_pack(pack: &[u8], promisor: bool, index_pack: PackIndexer<'_>) -> Option<()> {
    let count = pack_object_count(pack)?;
    if count == 0 {
        return Some(());
    }
    index_pack(pack, promisor).ok()
}

fn missing_tombstone_oids(root: &Utf8Path, tip: &str) -> Option<Vec<String>> {
    let info = gix_read::commit_info(root, tip)??;
    let tombstones = gix_read::tombstone_blobs_in_tree(root, &info.tree)?;
    if tombstones.is_empty() {
        return Some(Vec::new());
    }
    let present = gix_read::present_objects(root, tombstones.iter().map(String::as_str))?;
    let missing: Vec<String> = tombstones.difference(&present).cloned().collect();
    Some(missing)
}

// ---- Local / file:// transport (single `git upload-pack` session) --------

enum PktLine {
    Flush,
    Delim,
    ResponseEnd,
    Data(Vec<u8>),
}

fn read_pkt_line(reader: &mut impl Read) -> Option<PktLine> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).ok()?;
    let hdr_str = std::str::from_utf8(&hdr).ok()?;
    let n = usize::from_str_radix(hdr_str, 16).ok()?;
    match n {
        0 => Some(PktLine::Flush),
        1 => Some(PktLine::Delim),
        2 => Some(PktLine::ResponseEnd),
        3 => None,
        n => {
            let mut buf = vec![0u8; n - 4];
            reader.read_exact(&mut buf).ok()?;
            Some(PktLine::Data(buf))
        }
    }
}

fn read_until_flush(reader: &mut impl Read) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        match read_pkt_line(reader)? {
            PktLine::Flush => return Some(out),
            PktLine::Delim | PktLine::ResponseEnd => {}
            PktLine::Data(d) => out.push(d),
        }
    }
}

fn read_fetch_pack_stream(reader: &mut impl Read) -> Option<Vec<u8>> {
    let mut pack = Vec::new();
    let mut saw_pack = false;
    loop {
        match read_pkt_line(reader)? {
            PktLine::Flush => break,
            PktLine::Delim | PktLine::ResponseEnd => {}
            PktLine::Data(payload) => {
                if !saw_pack {
                    if payload.starts_with(b"packfile") {
                        saw_pack = true;
                    } else if payload.starts_with(b"ERR ") {
                        return None;
                    }
                    continue;
                }
                if payload.is_empty() {
                    continue;
                }
                match payload[0] {
                    1 => pack.extend_from_slice(&payload[1..]),
                    2 => {}
                    3 => return None,
                    _ => return None,
                }
            }
        }
    }
    (saw_pack && pack_object_count(&pack).is_some()).then_some(pack)
}

fn local_cold_fetch(
    root: &Utf8Path,
    remote_path: &Path,
    remote_ref: &str,
    fetch_tombstones: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<ColdFetchOutcome> {
    let _span = vci_core::span!(info, "vci.git.spawn", subcommand = "upload-pack");
    let mut cmd = Command::new("git");
    for k in SCRUBBED_GIT_ENV {
        cmd.env_remove(k);
    }
    cmd.env("GIT_PROTOCOL", "version=2")
        .arg("upload-pack")
        .arg("--strict")
        .arg(remote_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;
    let mut reader = BufReader::new(stdout);

    let result = (|| -> Option<ColdFetchOutcome> {
        let adv_raw = read_until_flush(&mut reader)?;
        let adv_lines: Vec<String> = adv_raw
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
        if !caps.usable() {
            return None;
        }

        // 1. ls-refs for `remote_ref`
        stdin.write_all(&ls_refs_request(&caps, remote_ref)).ok()?;
        stdin.flush().ok()?;
        let refs_raw = read_until_flush(&mut reader)?;
        if refs_raw.iter().any(|l| l.starts_with(b"ERR ")) {
            return None;
        }
        let Some(tip) = parse_ls_refs_tip(&refs_raw, remote_ref) else {
            return Some(ColdFetchOutcome::MissingRef);
        };

        if caps.filter && caps.shallow {
            // 2. Fetch tip commit + tip^{tree} + subtrees (no old trees, no blobs, no .git/shallow).
            stdin
                .write_all(&fetch_request(
                    &caps,
                    &[tip.as_str()],
                    Some(1),
                    Some("blob:none"),
                ))
                .ok()?;
            stdin.flush().ok()?;
            let tip_pack = read_fetch_pack_stream(&mut reader)?;

            // 3. Receive the ancestor commit chain (tree:0) BEFORE touching
            // config or indexing `tip_pack`: if the server refuses tree filters
            // (e.g. `uploadpackfilter.tree.allow = false`), returning `None`
            // leaves the repo untouched so the fallback `git fetch` fetches the
            // full commit chain cleanly.
            stdin
                .write_all(&fetch_request(&caps, &[tip.as_str()], None, Some("tree:0")))
                .ok()?;
            stdin.flush().ok()?;
            let commits_pack = read_fetch_pack_stream(&mut reader)?;

            ensure_promisor().ok()?;
            index_non_empty_pack(&tip_pack, true, index_pack)?;
            let info = gix_read::commit_info(root, &tip)??;
            if !info.parents.is_empty() {
                index_non_empty_pack(&commits_pack, true, index_pack)?;
            }

            // 4. For standalone `vci fetch`, also download missing tombstone blobs on
            // the same upload-pack session so `materialize_lazy` needs zero fetches.
            if fetch_tombstones
                && let Some(missing) = missing_tombstone_oids(root, &tip)
                && !missing.is_empty()
            {
                let mut ok = true;
                for chunk in missing.chunks(TOMBSTONE_CHUNK) {
                    let wants: Vec<&str> = chunk.iter().map(String::as_str).collect();
                    if stdin
                        .write_all(&fetch_request(&caps, &wants, None, Some("blob:none")))
                        .is_err()
                        || stdin.flush().is_err()
                    {
                        ok = false;
                        break;
                    }
                    let Some(tomb_pack) = read_fetch_pack_stream(&mut reader) else {
                        ok = false;
                        break;
                    };
                    if index_non_empty_pack(&tomb_pack, true, index_pack).is_none() {
                        ok = false;
                        break;
                    }
                }
                let _ = ok;
            }
        } else {
            // Non-partial server (e.g. `uploadpack.allowFilter = false`): fetch the
            // full pack on the already-open session in one command.
            ensure_promisor().ok()?;
            stdin
                .write_all(&fetch_request(&caps, &[tip.as_str()], None, None))
                .ok()?;
            stdin.flush().ok()?;
            let full_pack = read_fetch_pack_stream(&mut reader)?;
            index_non_empty_pack(&full_pack, false, index_pack)?;
        }

        Some(ColdFetchOutcome::Fetched { tip })
    })();

    // Signal clean EOF to `git upload-pack` and reap child.
    let _ = stdin.write_all(b"0000");
    let _ = stdin.flush();
    drop(stdin);
    drop(reader);
    if result.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    result
}

// ---- HTTPS transport (single persistent HTTP/2 `h2` connection) ----------

struct HttpsTarget {
    host: String,
    port: u16,
    path: String,
    authorization: Option<String>,
}

impl HttpsTarget {
    fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (authority, path) = rest.split_once('/')?;
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, authority),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
                (host.to_owned(), port.parse().ok()?)
            }
            _ => (hostport.to_owned(), 443),
        };
        if host.is_empty() || path.is_empty() {
            return None;
        }
        let authorization = userinfo.map(|info| {
            let decoded = percent_decode(info);
            let token = base64::engine::general_purpose::STANDARD.encode(decoded.as_bytes());
            format!("Basic {token}")
        });
        Some(Self {
            host,
            port,
            path: format!("/{}", path.trim_end_matches('/')),
            authorization,
        })
    }
}

struct H2Session {
    client: h2::client::SendRequest<Bytes>,
    _connection: tokio::task::JoinHandle<()>,
}

impl H2Session {
    async fn connect(target: &HttpsTarget) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::time::timeout(
            HTTP_TIMEOUT,
            tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| "connect timed out".to_owned())?
        .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| e.to_string())?;
        let tls = tokio::time::timeout(HTTP_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| "tls timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        let (client, connection) = h2::client::handshake(tls)
            .await
            .map_err(|e| e.to_string())?;
        let handle = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            client,
            _connection: handle,
        })
    }

    async fn exchange(
        &self,
        target: &HttpsTarget,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<Vec<u8>, String> {
        let uri = if target.port == 443 {
            format!("https://{}{}", target.host, path)
        } else {
            format!("https://{}:{}{}", target.host, target.port, path)
        };
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("user-agent", AGENT)
            .header("git-protocol", "version=2")
            .header("accept", "application/x-git-upload-pack-result");
        if let Some(auth) = &target.authorization {
            builder = builder.header("authorization", auth);
        }
        if let Some(kind) = content_type {
            builder = builder.header("content-type", kind);
        }
        let request = builder.body(()).map_err(|e| e.to_string())?;
        let end = body.is_empty();
        let mut client = self
            .client
            .clone()
            .ready()
            .await
            .map_err(|e| e.to_string())?;
        let (response, mut send) = client
            .send_request(request, end)
            .map_err(|e| e.to_string())?;
        if !body.is_empty() {
            send.send_data(body, true).map_err(|e| e.to_string())?;
        }
        let response = tokio::time::timeout(HTTP_TIMEOUT, response)
            .await
            .map_err(|_| "http response timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        if response.status() != http::StatusCode::OK {
            return Err(format!("git HTTP {}", response.status()));
        }
        let mut stream = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = tokio::time::timeout(HTTP_TIMEOUT, stream.data())
            .await
            .map_err(|_| "http body timed out".to_owned())?
        {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let _ = stream.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

fn parse_pkt_lines_buf(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i + 4 <= buf.len() {
        let hdr = std::str::from_utf8(&buf[i..i + 4]).ok()?;
        let n = usize::from_str_radix(hdr, 16).ok()?;
        if n == 0 || n == 1 || n == 2 {
            i += 4;
            continue;
        }
        if n < 4 || i + n > buf.len() {
            return None;
        }
        out.push(buf[i + 4..i + n].to_vec());
        i += n;
    }
    Some(out)
}

fn https_cold_fetch(
    root: &Utf8Path,
    target: &HttpsTarget,
    remote_ref: &str,
    fetch_tombstones: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<ColdFetchOutcome> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;

    let info_path = format!("{}/info/refs?service=git-upload-pack", target.path);
    let upload_path = format!("{}/git-upload-pack", target.path);

    // Phase 1: connect, advertise capabilities, ls-refs, and fetch tip+commits concurrently.
    enum Phase1 {
        MissingRef,
        Partial {
            session: H2Session,
            caps: Capabilities,
            tip: String,
            tip_pack: Vec<u8>,
            commits_pack: Option<Vec<u8>>,
        },
        Full {
            tip: String,
            full_pack: Vec<u8>,
        },
    }

    let phase1 = rt.block_on(async {
        let session = H2Session::connect(target).await.ok()?;
        let adv_body = session
            .exchange(target, "GET", &info_path, None, Bytes::new())
            .await
            .ok()?;
        let adv_pkts = parse_pkt_lines_buf(&adv_body)?;
        let adv_lines: Vec<String> = adv_pkts
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
        if !caps.usable() {
            return None;
        }

        let ls_body = session
            .exchange(
                target,
                "POST",
                &upload_path,
                Some("application/x-git-upload-pack-request"),
                Bytes::from(ls_refs_request(&caps, remote_ref)),
            )
            .await
            .ok()?;
        let ls_pkts = parse_pkt_lines_buf(&ls_body)?;
        if ls_pkts.iter().any(|l| l.starts_with(b"ERR ")) {
            return None;
        }
        let Some(tip) = parse_ls_refs_tip(&ls_pkts, remote_ref) else {
            return Some(Phase1::MissingRef);
        };

        if caps.filter && caps.shallow {
            // Multiplex tip+tree (deepen 1, blob:none) and commit chain (tree:0)
            // concurrently on the same HTTP/2 connection (1 RTT for both).
            let req_tip = Bytes::from(fetch_request(
                &caps,
                &[tip.as_str()],
                Some(1),
                Some("blob:none"),
            ));
            let req_commits =
                Bytes::from(fetch_request(&caps, &[tip.as_str()], None, Some("tree:0")));
            let (res_tip, res_commits) = tokio::join!(
                session.exchange(
                    target,
                    "POST",
                    &upload_path,
                    Some("application/x-git-upload-pack-request"),
                    req_tip,
                ),
                session.exchange(
                    target,
                    "POST",
                    &upload_path,
                    Some("application/x-git-upload-pack-request"),
                    req_commits,
                ),
            );
            let tip_body = res_tip.ok()?;
            let tip_pack = crate::fetch_blob::pack_from_fetch_response(&tip_body).ok()?;
            let commits_pack = res_commits
                .ok()
                .and_then(|b| crate::fetch_blob::pack_from_fetch_response(&b).ok());
            Some(Phase1::Partial {
                session,
                caps,
                tip,
                tip_pack,
                commits_pack,
            })
        } else {
            let body = session
                .exchange(
                    target,
                    "POST",
                    &upload_path,
                    Some("application/x-git-upload-pack-request"),
                    Bytes::from(fetch_request(&caps, &[tip.as_str()], None, None)),
                )
                .await
                .ok()?;
            let full_pack = crate::fetch_blob::pack_from_fetch_response(&body).ok()?;
            Some(Phase1::Full { tip, full_pack })
        }
    })?;

    match phase1 {
        Phase1::MissingRef => Some(ColdFetchOutcome::MissingRef),
        Phase1::Full { tip, full_pack } => {
            ensure_promisor().ok()?;
            index_non_empty_pack(&full_pack, false, index_pack)?;
            Some(ColdFetchOutcome::Fetched { tip })
        }
        Phase1::Partial {
            session,
            caps,
            tip,
            tip_pack,
            commits_pack,
        } => {
            // Require the tree:0 pack before touching the ODB: if the server
            // refused tree filters, returning `None` leaves the ODB untouched
            // so the fallback `git fetch` fetches the full commit chain.
            let cpack = commits_pack?;
            ensure_promisor().ok()?;
            index_non_empty_pack(&tip_pack, true, index_pack)?;
            let info = gix_read::commit_info(root, &tip)??;
            if !info.parents.is_empty() {
                index_non_empty_pack(&cpack, true, index_pack)?;
            }

            if fetch_tombstones
                && let Some(missing) = missing_tombstone_oids(root, &tip)
                && !missing.is_empty()
            {
                let mut fetched_packs: Vec<Vec<u8>> = Vec::new();
                rt.block_on(async {
                    for chunk in missing.chunks(TOMBSTONE_CHUNK) {
                        let wants: Vec<&str> = chunk.iter().map(String::as_str).collect();
                        let req =
                            Bytes::from(fetch_request(&caps, &wants, None, Some("blob:none")));
                        let Ok(body) = session
                            .exchange(
                                target,
                                "POST",
                                &upload_path,
                                Some("application/x-git-upload-pack-request"),
                                req,
                            )
                            .await
                        else {
                            break;
                        };
                        let Ok(pack) = crate::fetch_blob::pack_from_fetch_response(&body) else {
                            break;
                        };
                        fetched_packs.push(pack);
                    }
                });
                for pack in &fetched_packs {
                    if index_non_empty_pack(pack, true, index_pack).is_none() {
                        break;
                    }
                }
            }

            let _ = BTreeSet::<String>::new();
            Some(ColdFetchOutcome::Fetched { tip })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_protocol_v2_capabilities() {
        let caps = Capabilities::parse_lines([
            "version 2\n",
            "agent=git/2.43.0\n",
            "ls-refs=unborn\n",
            "fetch=shallow wait-for-done filter\n",
            "object-format=sha1\n",
        ]);
        assert!(caps.usable());
        assert!(caps.filter);
        assert!(caps.shallow);
        assert!(caps.object_format_sha1);
    }

    #[test]
    fn rejects_sha256_capabilities() {
        let caps = Capabilities::parse_lines([
            "version 2\n",
            "ls-refs\n",
            "fetch=shallow filter\n",
            "object-format=sha256\n",
        ]);
        assert!(!caps.usable());
    }

    #[test]
    fn parses_ls_refs_tip_exact_match() {
        let oid = "0123456789abcdef0123456789abcdef01234567";
        let lines = vec![
            format!("{oid} refs/meta/main\n").into_bytes(),
            format!("{oid} refs/meta/main2\n").into_bytes(),
        ];
        assert_eq!(
            parse_ls_refs_tip(&lines, "refs/meta/main").as_deref(),
            Some(oid)
        );
        assert_eq!(parse_ls_refs_tip(&lines, "refs/meta/other"), None);
    }
}
