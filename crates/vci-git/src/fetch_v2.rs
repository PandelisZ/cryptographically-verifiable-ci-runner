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
use std::io::{BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::gix_read::{FxHashMap as HashMap, fx_map, fx_map_cap};

use base64::Engine as _;
use bytes::Bytes;
use camino::Utf8Path;
use gix::bstr::ByteSlice as _;

use crate::GitError;
use crate::gix_read;

const AGENT: &str = "git/2.43.0";
const TOMBSTONE_CHUNK: usize = 4096;
const BLOB_FETCH_CHUNK: usize = 4000;
const MAX_IN_MEMORY_PACK_OBJ_BYTES: u64 = 64 * 1024 * 1024;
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
    /// `tracking_ref` updated. `tree_listing` carries `(tree_oid, ls_tree_z)`
    /// when `tip`'s complete tree was already verified in memory from the pack.
    /// `tombstone_blobs` carries any `Kind::Blob` payloads decoded during
    /// single-pass pack indexing so `materialize_lazy` can parse them directly
    /// without re-reading or re-decompressing the packfile from disk.
    Fetched {
        tip: String,
        tree_listing: Option<(String, Vec<u8>)>,
        tombstone_blobs: HashMap<String, Vec<u8>>,
    },
}

#[derive(Debug, Default, Clone)]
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

/// Returns `true` when `remote_url` resolves to a local filesystem repository
/// path (bare path or `file://` URL) rather than a network transport.
pub(crate) fn is_local_remote_url(root: &Utf8Path, remote_url: &str) -> bool {
    resolve_local_remote(root, remote_url).is_some()
}

/// Outcome of a direct local `git receive-pack` push bypassing `git push`,
/// `/bin/sh -c`, and `git pack-objects`.
pub(crate) enum DirectPushOutcome {
    Pushed,
    UpToDate,
    Rejected(String),
}

/// Push `pushed` to `remote_ref` on a local filesystem remote by talking
/// directly to `git -c receive.autogc=false receive-pack <remote_path>` with an
/// in-memory packfile built from `root`'s local ODB.
///
/// Any unsupported config, large pack, missing object, or unexpected protocol
/// response returns `None` so the caller falls back cleanly to `git push`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_local_push(
    root: &Utf8Path,
    remote_name: &str,
    remote_url: &str,
    pushed: &str,
    remote_ref: &str,
    expected_old: Option<&str>,
    force_with_lease: bool,
    sync: bool,
) -> Option<DirectPushOutcome> {
    const ZERO_OID: &str = "0000000000000000000000000000000000000000";
    const MAX_PUSH_OBJECTS: usize = 16_384;
    const MAX_PUSH_BYTES: usize = 16 * 1024 * 1024;

    if std::env::var("VCI_COALESCE_FETCH").ok().as_deref() == Some("0")
        || std::env::var("VCI_DIRECT_LOCAL_PUSH").ok().as_deref() == Some("0")
    {
        return None;
    }
    if gix_read::has_scrubbed_git_env() {
        return None;
    }
    gix_read::sha1_object_format(root)?;
    if !matches!(
        gix_read::config_get(root, &format!("remote.{remote_name}.receivepack")),
        Some(None)
    ) || !matches!(
        gix_read::config_get(root, &format!("remote.{remote_name}.pushurl")),
        Some(None)
    ) {
        return None;
    }
    let remote_path = resolve_local_remote(root, remote_url)?;

    if let Some(outcome) = gix_read::direct_local_push_pack(
        root,
        &remote_path,
        pushed,
        remote_ref,
        expected_old,
        force_with_lease,
        sync,
    ) {
        return Some(match outcome {
            gix_read::DirectLocalPush::Pushed => DirectPushOutcome::Pushed,
            gix_read::DirectLocalPush::UpToDate => DirectPushOutcome::UpToDate,
            gix_read::DirectLocalPush::Rejected(msg) => DirectPushOutcome::Rejected(msg),
        });
    }

    let _span = vci_core::span!(info, "vci.git.spawn", subcommand = "receive-pack");
    let mut cmd = Command::new("git");
    for k in SCRUBBED_GIT_ENV {
        cmd.env_remove(k);
    }
    cmd.args(["-c", "receive.autogc=false", "receive-pack"])
        .arg(&remote_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = cmd.spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;
    let mut reader = BufReader::new(stdout);

    // Overlap local pack construction with `git receive-pack` process boot:
    // when `expected_old` matches the remote's advertised ref and no other
    // advertised ref intersects the packed commit chain, the pack is
    // bit-for-bit identical and ready to stream immediately after the ref
    // advertisement arrives.
    let prebuilt_pack: Option<(&str, Vec<u8>, Vec<String>)> = expected_old
        .filter(|exp| !exp.is_empty() && *exp != ZERO_OID && *exp != pushed)
        .and_then(|exp| {
            gix_read::build_push_pack_with_commits(
                root,
                pushed,
                &[exp],
                MAX_PUSH_OBJECTS,
                MAX_PUSH_BYTES,
            )
            .map(|(pack, commits)| (exp, pack, commits))
        });

    let abort_child = |mut stdin: std::process::ChildStdin, mut child: std::process::Child| {
        let _ = stdin.write_all(b"0000");
        let _ = stdin.flush();
        drop(stdin);
        let _ = child.wait();
    };

    let Some(adv_raw) = read_until_flush(&mut reader) else {
        abort_child(stdin, child);
        return None;
    };

    let mut advertised: HashMap<String, String> = fx_map_cap(adv_raw.len());
    let mut caps_str = String::new();
    for (idx, line) in adv_raw.iter().enumerate() {
        let (head, tail) = match line.iter().position(|&b| b == 0) {
            Some(pos) => (&line[..pos], Some(&line[pos + 1..])),
            None => (line.as_slice(), None),
        };
        if idx == 0
            && let Some(t) = tail
        {
            caps_str = String::from_utf8_lossy(t).trim().to_owned();
        }
        let head_str = String::from_utf8_lossy(head);
        let trimmed = head_str.trim_end_matches(['\r', '\n']);
        if let Some((oid, rname)) = trimmed.split_once(' ')
            && oid.len() == 40
            && oid.bytes().all(|b| b.is_ascii_hexdigit())
            && rname != "capabilities^{}"
        {
            advertised.insert(rname.to_owned(), oid.to_owned());
        }
    }

    let caps: BTreeSet<&str> = caps_str.split_whitespace().collect();
    if !caps.contains("report-status") {
        abort_child(stdin, child);
        return None;
    }

    let advertised_old = advertised
        .get(remote_ref)
        .map(String::as_str)
        .unwrap_or(ZERO_OID);

    if advertised_old == pushed {
        abort_child(stdin, child);
        return Some(DirectPushOutcome::UpToDate);
    }

    if force_with_lease {
        let want_old = expected_old.filter(|s| !s.is_empty()).unwrap_or(ZERO_OID);
        if advertised_old != want_old {
            abort_child(stdin, child);
            return Some(DirectPushOutcome::Rejected(format!(
                "!\t{pushed}:{remote_ref}\t[rejected] (stale info)"
            )));
        }
    } else if advertised_old != ZERO_OID {
        match gix_read::is_commit_ancestor(root, advertised_old, pushed, 256) {
            Some(true) => {}
            Some(false) => {
                abort_child(stdin, child);
                return Some(DirectPushOutcome::Rejected(format!(
                    "!\t{pushed}:{remote_ref}\t[rejected] (non-fast-forward)"
                )));
            }
            None => {
                abort_child(stdin, child);
                return None;
            }
        }
    }

    // Reuse the overlapped pack when `advertised_old == exp` and no other
    // advertised ref matches a commit inside the pack; otherwise build against
    // the full advertised ref set.
    let reused_pack = prebuilt_pack.and_then(|(exp, pack, commits)| {
        let ok = advertised_old == exp
            && !advertised
                .values()
                .any(|oid| oid != advertised_old && commits.iter().any(|c| c == oid));
        ok.then_some(pack)
    });
    let pack = match reused_pack {
        Some(pack) => pack,
        None => {
            let mut exclude_refs: Vec<&str> = Vec::with_capacity(advertised.len() + 1);
            if advertised_old != ZERO_OID {
                exclude_refs.push(advertised_old);
            }
            for oid in advertised.values() {
                if oid != ZERO_OID && oid != advertised_old {
                    exclude_refs.push(oid.as_str());
                }
            }
            let Some(pack) = gix_read::build_push_pack(
                root,
                pushed,
                &exclude_refs,
                MAX_PUSH_OBJECTS,
                MAX_PUSH_BYTES,
            ) else {
                abort_child(stdin, child);
                return None;
            };
            pack
        }
    };

    let quiet = if caps.contains("quiet") { " quiet" } else { "" };
    let cmd_line = format!("{advertised_old} {pushed} {remote_ref}\0report-status{quiet}\n");
    if stdin.write_all(&pkt(cmd_line.as_bytes())).is_err()
        || stdin.write_all(b"0000").is_err()
        || stdin.write_all(&pack).is_err()
        || stdin.flush().is_err()
    {
        drop(stdin);
        let _ = child.wait();
        return None;
    }
    drop(stdin);

    let report_lines = read_until_flush(&mut reader);
    let status = child.wait().ok()?;
    let report_lines = report_lines?;

    let mut unpack_ok = false;
    let mut ref_ok = false;
    let mut ref_ng: Option<String> = None;
    let ok_prefix = format!("ok {remote_ref}");
    let ng_prefix = format!("ng {remote_ref} ");
    for line in &report_lines {
        let s = String::from_utf8_lossy(line);
        let t = s.trim_end_matches(['\r', '\n']);
        if t == "unpack ok" {
            unpack_ok = true;
        } else if t == ok_prefix {
            ref_ok = true;
        } else if let Some(reason) = t.strip_prefix(&ng_prefix) {
            ref_ng = Some(reason.to_owned());
        }
    }

    if !unpack_ok {
        return None;
    }
    if let Some(reason) = ref_ng {
        return Some(DirectPushOutcome::Rejected(format!(
            "!\t{pushed}:{remote_ref}\t[remote rejected] ({reason})"
        )));
    }
    if ref_ok && status.success() {
        return Some(DirectPushOutcome::Pushed);
    }
    None
}

/// Try to perform a cold metadata fetch in a single protocol v2 session.
///
/// Returns `None` when the transport, configuration, or remote server is not
/// eligible (or fails unexpectedly), signalling the caller to fall back to the
/// standard `git fetch` path.
type PackIndexer<'a> = &'a (dyn Fn(&[u8], bool) -> Result<(), GitError> + Sync);

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_cold_fetch(
    root: &Utf8Path,
    remote_name: &str,
    remote_url: &str,
    remote_ref: &str,
    have_commits: &[&str],
    fetch_tombstones: bool,
    sync: bool,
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
            have_commits,
            fetch_tombstones,
            sync,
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
            have_commits,
            fetch_tombstones,
            sync,
            ensure_promisor,
            index_pack,
        );
    }

    None
}

/// Try to download a batch of blob OIDs in a single protocol v2 session
/// (one `git upload-pack` for local / `file://` remotes, or one persistent
/// HTTP/2 connection for `https://`), bypassing `git fetch` wrapper overhead
/// and overlapping `GET info/refs` with the blob `POST` on HTTPS.
///
/// Returns `None` when the transport, configuration, or remote server is not
/// eligible (or fails), signalling the caller to fall back cleanly to `git fetch`.
pub(crate) fn try_fetch_blobs(
    root: &Utf8Path,
    remote_name: &str,
    remote_url: &str,
    oids: &[&str],
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<()> {
    if oids.is_empty() {
        return Some(());
    }
    if std::env::var("VCI_COALESCE_FETCH").ok().as_deref() == Some("0") {
        return None;
    }
    if gix_read::has_scrubbed_git_env() {
        return None;
    }
    gix_read::sha1_object_format(root)?;

    let up_key = format!("remote.{remote_name}.uploadpack");
    if gix_read::config_get(root, &up_key)?.is_some() {
        return None;
    }

    // Filter out blobs already present in the local ODB (without lazy fetching)
    // and deduplicate so callers never re-download blobs or emit duplicate wants.
    let present = gix_read::present_objects(root, oids.iter().copied())?;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let missing: Vec<&str> = oids
        .iter()
        .copied()
        .filter(|o| !present.contains(*o) && seen.insert(*o))
        .collect();
    if missing.is_empty() {
        return Some(());
    }

    if let Some(local_path) = resolve_local_remote(root, remote_url) {
        return local_fetch_blobs(root, &local_path, &missing, ensure_promisor, index_pack);
    }

    if remote_url.starts_with("https://") {
        if has_proxy_env() || gix_read::has_custom_http_config(root)? {
            return None;
        }
        let effective_url = gix_read::rewrite_url_instead_of(root, remote_url)?;
        let target = HttpsTarget::parse(&effective_url)?;
        return https_fetch_blobs(&target, &missing, ensure_promisor, index_pack);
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
    crate::gix_read::dir_exists_scoped(&candidate).then_some(candidate)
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
    ls_refs_request_raw(caps.object_format_sha1, remote_ref)
}

fn ls_refs_request_speculative(remote_ref: &str) -> Vec<u8> {
    // SHA-1 is the protocol v2 default when `object-format` is omitted; omitting
    // it avoids `ERR unknown capability` on servers that do not advertise
    // `object-format=sha1`, while still matching SHA-1 repositories.
    ls_refs_request_raw(false, remote_ref)
}

fn ls_refs_request_raw(send_object_format_sha1: bool, remote_ref: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=ls-refs\n"));
    out.extend(pkt(format!("agent={AGENT}\n").as_bytes()));
    if send_object_format_sha1 {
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
    fetch_request_raw(caps.object_format_sha1, wants, deepen, filter)
}

/// Request explicitly named blob OIDs with neither `thin-pack` nor `filter
/// blob:none` (no `have`s and no trees to traverse), producing a clean
/// self-contained pack that indexes directly in-process.
fn fetch_request_blobs(caps: &Capabilities, wants: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=fetch\n"));
    out.extend(pkt(format!("agent={AGENT}\n").as_bytes()));
    if caps.object_format_sha1 {
        out.extend(pkt(b"object-format=sha1\n"));
    }
    out.extend_from_slice(b"0001");
    out.extend(pkt(b"ofs-delta\n"));
    out.extend(pkt(b"no-progress\n"));
    for oid in wants {
        out.extend(pkt(format!("want {oid}\n").as_bytes()));
    }
    out.extend(pkt(b"done\n"));
    out.extend_from_slice(b"0000");
    out
}

fn fetch_request_speculative(wants: &[&str], deepen: Option<u32>, filter: Option<&str>) -> Vec<u8> {
    fetch_request_raw(false, wants, deepen, filter)
}

fn fetch_request_raw(
    send_object_format_sha1: bool,
    wants: &[&str],
    deepen: Option<u32>,
    filter: Option<&str>,
) -> Vec<u8> {
    fetch_request_with_haves(send_object_format_sha1, wants, &[], deepen, filter, true)
}

fn fetch_request_negotiate(
    caps: &Capabilities,
    wants: &[&str],
    haves: &[&str],
    filter: Option<&str>,
    done: bool,
) -> Vec<u8> {
    fetch_request_with_haves(caps.object_format_sha1, wants, haves, None, filter, done)
}

fn fetch_request_with_haves(
    send_object_format_sha1: bool,
    wants: &[&str],
    haves: &[&str],
    deepen: Option<u32>,
    filter: Option<&str>,
    done: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=fetch\n"));
    out.extend(pkt(format!("agent={AGENT}\n").as_bytes()));
    if send_object_format_sha1 {
        out.extend(pkt(b"object-format=sha1\n"));
    }
    out.extend_from_slice(b"0001");
    // Omit `thin-pack` on incremental negotiation (`!haves.is_empty()`): the
    // resulting self-contained pack avoids `index-pack --fix-thin`'s extra
    // delta-base append + second `fsync(tmp_pack)` and can be merged in memory
    // with any newly added tombstone blobs before a single `git index-pack`.
    if haves.is_empty() {
        out.extend(pkt(b"thin-pack\n"));
    }
    out.extend(pkt(b"ofs-delta\n"));
    out.extend(pkt(b"no-progress\n"));
    for oid in wants {
        out.extend(pkt(format!("want {oid}\n").as_bytes()));
    }
    for oid in haves {
        out.extend(pkt(format!("have {oid}\n").as_bytes()));
    }
    if let Some(d) = deepen {
        out.extend(pkt(format!("deepen {d}\n").as_bytes()));
    }
    if let Some(f) = filter {
        out.extend(pkt(format!("filter {f}\n").as_bytes()));
    }
    if done {
        out.extend(pkt(b"done\n"));
    }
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

struct PreindexedPack {
    pack: Vec<u8>,
    idx_entries: Vec<(gix::ObjectId, u32, u32)>,
    checksum: gix::ObjectId,
    decoded_blobs: HashMap<String, Vec<u8>>,
}

struct TipPackInfo {
    has_parents: bool,
    has_blobs: bool,
    tree_oid: String,
    listing: Vec<u8>,
    tombstones: BTreeSet<String>,
    oid_to_offset: HashMap<gix::ObjectId, u64>,
    idx_entries: Vec<(gix::ObjectId, u32, u32)>,
    checksum: gix::ObjectId,
    decoded_blobs: HashMap<String, Vec<u8>>,
}

struct IncPackInfo {
    has_blobs: bool,
    tombstones: BTreeSet<String>,
    oid_to_offset: HashMap<gix::ObjectId, u64>,
    idx_entries: Vec<(gix::ObjectId, u32, u32)>,
    checksum: gix::ObjectId,
    decoded_blobs: HashMap<String, Vec<u8>>,
}

fn missing_tombstone_oids_from_set(
    root: &Utf8Path,
    tombstones: &BTreeSet<String>,
) -> Option<Vec<String>> {
    if tombstones.is_empty() {
        return Some(Vec::new());
    }
    let present = gix_read::present_objects(root, tombstones.iter().map(String::as_str))?;
    let missing: Vec<String> = tombstones.difference(&present).cloned().collect();
    Some(missing)
}

#[cfg(test)]
fn tombstone_oids_from_listing(listing: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in listing.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let path = &entry[tab + 1..];
        let is_tomb =
            path.starts_with(b"__tombstones/") || path.windows(14).any(|w| w == b"/__tombstones/");
        if !is_tomb {
            continue;
        }
        let header = &entry[..tab];
        let mut parts = header.split(|&b| b == b' ');
        let (_mode, Some(kind), Some(oid)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if kind == b"blob"
            && let Ok(s) = std::str::from_utf8(oid)
            && is_hex_oid(s)
        {
            out.insert(s.to_owned());
        }
    }
    out
}

#[cfg(test)]
fn extract_tombstones_from_pack(pack: &[u8], tip: &str) -> Option<BTreeSet<String>> {
    inspect_tip_pack(pack, tip).map(|info| info.tombstones)
}

struct DecodedPack {
    by_oid: HashMap<gix::ObjectId, (gix::objs::Kind, Vec<u8>)>,
    oid_to_offset: HashMap<gix::ObjectId, u64>,
    idx_entries: Vec<(gix::ObjectId, u32, u32)>,
    checksum: gix::ObjectId,
    has_blobs: bool,
}

fn decode_self_contained_pack(pack: &[u8]) -> Option<DecodedPack> {
    if pack.len() < 32 || &pack[..4] != b"PACK" {
        return None;
    }
    let version = u32::from_be_bytes([pack[4], pack[5], pack[6], pack[7]]);
    if version != 2 {
        return None;
    }
    let count = u32::from_be_bytes([pack[8], pack[9], pack[10], pack[11]]) as usize;
    let body_end = pack.len().checked_sub(20)?;

    let mut pack_hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
    pack_hasher.update(&pack[..body_end]);
    let checksum = pack_hasher.try_finalize().ok()?;
    if checksum.as_bytes() != &pack[body_end..] {
        return None;
    }

    let mut by_offset: HashMap<u64, gix::ObjectId> = fx_map_cap(count);
    let mut by_oid: HashMap<gix::ObjectId, (gix::objs::Kind, Vec<u8>)> = fx_map_cap(count);
    let mut oid_to_offset: HashMap<gix::ObjectId, u64> = fx_map_cap(count);
    let mut idx_entries: Vec<(gix::ObjectId, u32, u32)> = Vec::with_capacity(count);
    let mut has_blobs = false;
    let mut decompressor = gix::zlib::Decompress::new();
    let mut offset: usize = 12;

    for _ in 0..count {
        if offset >= body_end || offset >= (1usize << 31) {
            return None;
        }
        let pack_offset = offset as u64;
        let mut cursor = Cursor::new(&pack[offset..body_end]);
        let entry = gix::odb::pack::data::Entry::from_read(&mut cursor, pack_offset, 20).ok()?;
        let data_start = offset.checked_add(entry.header_size())?;
        if data_start > body_end {
            return None;
        }
        let expected = usize::try_from(entry.decompressed_size).ok()?;
        if entry.decompressed_size > MAX_IN_MEMORY_PACK_OBJ_BYTES {
            return None;
        }
        let (raw, consumed) =
            decompress_pack_entry(&mut decompressor, &pack[data_start..body_end], expected)?;
        let next_offset = data_start.checked_add(consumed)?;

        use gix::odb::pack::data::entry::Header;
        let (kind, data) = match entry.header {
            Header::Commit => (gix::objs::Kind::Commit, raw),
            Header::Tree => (gix::objs::Kind::Tree, raw),
            Header::Blob => (gix::objs::Kind::Blob, raw),
            Header::Tag => (gix::objs::Kind::Tag, raw),
            Header::OfsDelta { base_distance } => {
                let base_offset = pack_offset.checked_sub(base_distance)?;
                let base_oid = by_offset.get(&base_offset)?;
                let (base_kind, base_data) = by_oid.get(base_oid)?;
                let applied = apply_pack_delta(base_data, &raw)?;
                (*base_kind, applied)
            }
            Header::RefDelta { base_id } => {
                let (base_kind, base_data) = by_oid.get(&base_id)?;
                let applied = apply_pack_delta(base_data, &raw)?;
                (*base_kind, applied)
            }
        };

        if kind == gix::objs::Kind::Blob {
            has_blobs = true;
        }
        let oid = gix::objs::compute_hash(gix::hash::Kind::Sha1, kind, &data).ok()?;
        if by_oid.contains_key(&oid) {
            return None;
        }
        let crc = gix::features::hash::crc32(&pack[offset..next_offset]);
        idx_entries.push((oid, crc, offset as u32));
        by_offset.insert(pack_offset, oid);
        by_oid.insert(oid, (kind, data));
        oid_to_offset.insert(oid, pack_offset);
        offset = next_offset;
    }

    if offset != body_end {
        return None;
    }

    Some(DecodedPack {
        by_oid,
        oid_to_offset,
        idx_entries,
        checksum,
        has_blobs,
    })
}

/// Decode a self-contained packfile (such as the `deepen 1 + blob:none` tip
/// pack) in memory and return `tip`'s parent presence, root tree OID, full
/// `ls-tree -r -z` listing, and every blob OID under any `__tombstones`
/// subtree, without touching `.git/objects/pack` or repo config.
///
/// Returns `None` on any unexpected pack format or external delta base so the
/// caller falls back cleanly to inspecting the indexed ODB.
fn inspect_tip_pack(pack: &[u8], tip: &str) -> Option<TipPackInfo> {
    let tip_id = gix::ObjectId::from_hex(tip.as_bytes()).ok()?;
    let DecodedPack {
        by_oid,
        oid_to_offset,
        idx_entries,
        checksum,
        has_blobs,
    } = decode_self_contained_pack(pack)?;

    let (has_parents, root_tree) = {
        let (commit_kind, commit_data) = by_oid.get(&tip_id)?;
        if *commit_kind != gix::objs::Kind::Commit {
            return None;
        }
        let commit = gix::objs::CommitRef::from_bytes(commit_data, gix::hash::Kind::Sha1).ok()?;
        (commit.parents().next().is_some(), commit.tree())
    };

    let mut tombstones = BTreeSet::new();
    let mut listing = Vec::new();
    let mut prefix = Vec::new();
    walk_in_memory_tree(
        &by_oid,
        root_tree,
        false,
        &mut prefix,
        &mut listing,
        &mut tombstones,
    )?;
    let decoded_blobs = if has_blobs {
        by_oid
            .into_iter()
            .filter_map(|(oid, (kind, data))| {
                (kind == gix::objs::Kind::Blob).then(|| (oid.to_hex().to_string(), data))
            })
            .collect()
    } else {
        fx_map()
    };
    Some(TipPackInfo {
        has_parents,
        has_blobs,
        tree_oid: root_tree.to_hex().to_string(),
        listing,
        tombstones,
        oid_to_offset,
        idx_entries,
        checksum,
        decoded_blobs,
    })
}

/// Decode a self-contained non-thin incremental pack in memory and collect all
/// tombstone blob OIDs referenced by changed subtrees reachable from `tip`.
/// Any new or modified tombstone blob in `tip` is guaranteed to lie under a
/// changed tree in `inc_pack`, so fetching those missing blobs before indexing
/// lets `inc_pack` and `tomb_pack` merge into a single `git index-pack`.
fn inspect_inc_pack(pack: &[u8], tip: &str) -> Option<IncPackInfo> {
    let tip_id = gix::ObjectId::from_hex(tip.as_bytes()).ok()?;
    let DecodedPack {
        by_oid,
        oid_to_offset,
        idx_entries,
        checksum,
        has_blobs,
    } = decode_self_contained_pack(pack)?;

    let root_tree = {
        let (commit_kind, commit_data) = by_oid.get(&tip_id)?;
        if *commit_kind != gix::objs::Kind::Commit {
            return None;
        }
        let commit = gix::objs::CommitRef::from_bytes(commit_data, gix::hash::Kind::Sha1).ok()?;
        commit.tree()
    };

    let mut tombstones = BTreeSet::new();
    walk_in_memory_inc_tombstones(&by_oid, root_tree, false, &mut tombstones)?;
    let decoded_blobs = if has_blobs {
        by_oid
            .into_iter()
            .filter_map(|(oid, (kind, data))| {
                (kind == gix::objs::Kind::Blob).then(|| (oid.to_hex().to_string(), data))
            })
            .collect()
    } else {
        fx_map()
    };
    Some(IncPackInfo {
        has_blobs,
        tombstones,
        oid_to_offset,
        idx_entries,
        checksum,
        decoded_blobs,
    })
}

fn merge_inc_and_tomb_pack_preindexed(
    inc_pack: &[u8],
    info: &IncPackInfo,
    tomb_pack: &[u8],
    collect_blobs: bool,
) -> Option<PreindexedPack> {
    let mut m = ColdPackMerger::from_tip_pack_preindexed(
        inc_pack,
        &info.oid_to_offset,
        &info.idx_entries,
        info.has_blobs,
        &info.decoded_blobs,
        tomb_pack.len(),
    )?;
    if !m.has_blobs {
        m.append_disjoint_and_collect(tomb_pack, collect_blobs)?;
    } else {
        m.append_dedup_inner(tomb_pack, collect_blobs)?;
    }
    m.finalize_preindexed()
}

fn encode_pack_ofs_delta_header(mut size: u64, mut distance: u64, out: &mut Vec<u8>) {
    // Pack entry type 6 = OBJ_OFS_DELTA.
    let mut byte = (6u8 << 4) | ((size & 0x0f) as u8);
    size >>= 4;
    while size > 0 {
        out.push(byte | 0x80);
        byte = (size & 0x7f) as u8;
        size >>= 7;
    }
    out.push(byte);

    let mut buf = [0u8; 10];
    let mut i = buf.len() - 1;
    buf[i] = (distance & 0x7f) as u8;
    while {
        distance >>= 7;
        distance != 0
    } {
        distance -= 1;
        i -= 1;
        buf[i] = 0x80 | ((distance & 0x7f) as u8);
    }
    out.extend_from_slice(&buf[i..]);
}

/// Incrementally merges `tip_pack` with secondary packs (`commits_pack`,
/// `tomb_pack`) into a single valid packfile without re-compressing any zlib
/// payload. Overlapping packs (like `commits_pack`, which shares `tip`) are
/// deduplicated with `OFS_DELTA` header distance rewriting; strictly disjoint
/// blob packs (like `tomb_pack` when `tip_pack` and `commits_pack` contain no
/// blobs) are appended verbatim with zero decompression.
struct ColdPackMerger {
    out: Vec<u8>,
    total_count: u64,
    has_blobs: bool,
    seen: HashMap<gix::ObjectId, u64>,
    idx_entries: Option<Vec<(gix::ObjectId, u32, u32)>>,
    decoded_blobs: HashMap<String, Vec<u8>>,
    decompressor: gix::zlib::Decompress,
}

impl ColdPackMerger {
    fn from_tip_pack(
        tip_pack: &[u8],
        tip_oids: &HashMap<gix::ObjectId, u64>,
        tip_has_blobs: bool,
        extra_capacity: usize,
    ) -> Option<Self> {
        Self::from_tip_pack_inner(
            tip_pack,
            tip_oids,
            None,
            tip_has_blobs,
            None,
            extra_capacity,
        )
    }

    fn from_tip_pack_preindexed(
        tip_pack: &[u8],
        tip_oids: &HashMap<gix::ObjectId, u64>,
        tip_idx_entries: &[(gix::ObjectId, u32, u32)],
        tip_has_blobs: bool,
        tip_blobs: &HashMap<String, Vec<u8>>,
        extra_capacity: usize,
    ) -> Option<Self> {
        Self::from_tip_pack_inner(
            tip_pack,
            tip_oids,
            Some(tip_idx_entries),
            tip_has_blobs,
            Some(tip_blobs),
            extra_capacity,
        )
    }

    fn from_tip_pack_inner(
        tip_pack: &[u8],
        tip_oids: &HashMap<gix::ObjectId, u64>,
        tip_idx_entries: Option<&[(gix::ObjectId, u32, u32)]>,
        tip_has_blobs: bool,
        tip_blobs: Option<&HashMap<String, Vec<u8>>>,
        extra_capacity: usize,
    ) -> Option<Self> {
        if tip_pack.len() < 32 || &tip_pack[..4] != b"PACK" {
            return None;
        }
        if u32::from_be_bytes([tip_pack[4], tip_pack[5], tip_pack[6], tip_pack[7]]) != 2 {
            return None;
        }
        let tip_count = u32::from_be_bytes([tip_pack[8], tip_pack[9], tip_pack[10], tip_pack[11]]);
        let tip_body_end = tip_pack.len().checked_sub(20)?;

        let mut out = Vec::with_capacity(tip_pack.len().saturating_add(extra_capacity));
        out.extend_from_slice(&tip_pack[..tip_body_end]);
        Some(Self {
            out,
            total_count: u64::from(tip_count),
            has_blobs: tip_has_blobs,
            seen: tip_oids.clone(),
            idx_entries: tip_idx_entries.map(|e| e.to_vec()),
            decoded_blobs: tip_blobs.cloned().unwrap_or_default(),
            decompressor: gix::zlib::Decompress::new(),
        })
    }

    fn append_dedup(&mut self, src: &[u8]) -> Option<()> {
        self.append_dedup_inner(src, false)
    }

    fn append_dedup_inner(&mut self, src: &[u8], collect_blobs: bool) -> Option<()> {
        if src.len() < 32 || &src[..4] != b"PACK" {
            return None;
        }
        if u32::from_be_bytes([src[4], src[5], src[6], src[7]]) != 2 {
            return None;
        }
        let src_count = u32::from_be_bytes([src[8], src[9], src[10], src[11]]) as usize;
        if src_count == 0 {
            return Some(());
        }
        let src_body_end = src.len().checked_sub(20)?;
        if self.idx_entries.is_some() {
            let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
            hasher.update(&src[..src_body_end]);
            let checksum = hasher.try_finalize().ok()?;
            if checksum.as_bytes() != &src[src_body_end..] {
                return None;
            }
        }
        let mut src_by_offset: HashMap<u64, (gix::objs::Kind, gix::ObjectId, Vec<u8>)> =
            fx_map_cap(src_count);
        let mut src_oid_to_offset: HashMap<gix::ObjectId, u64> = fx_map_cap(src_count);
        let mut src_to_out_offset: HashMap<u64, u64> = fx_map_cap(src_count);
        let mut offset = 12usize;

        for _ in 0..src_count {
            if offset >= src_body_end {
                return None;
            }
            let src_offset = offset as u64;
            let mut cursor = Cursor::new(&src[offset..src_body_end]);
            let entry = gix::odb::pack::data::Entry::from_read(&mut cursor, src_offset, 20).ok()?;
            let data_start = offset.checked_add(entry.header_size())?;
            if data_start > src_body_end {
                return None;
            }
            let expected = usize::try_from(entry.decompressed_size).ok()?;
            if entry.decompressed_size > MAX_IN_MEMORY_PACK_OBJ_BYTES {
                return None;
            }
            let (raw, consumed) = decompress_pack_entry(
                &mut self.decompressor,
                &src[data_start..src_body_end],
                expected,
            )?;
            let next_offset = data_start.checked_add(consumed)?;

            use gix::odb::pack::data::entry::Header;
            let (kind, data) = match entry.header {
                Header::Commit => (gix::objs::Kind::Commit, raw),
                Header::Tree => (gix::objs::Kind::Tree, raw),
                Header::Blob => (gix::objs::Kind::Blob, raw),
                Header::Tag => (gix::objs::Kind::Tag, raw),
                Header::OfsDelta { base_distance } => {
                    let base_offset = src_offset.checked_sub(base_distance)?;
                    let (base_kind, _, base_data) = src_by_offset.get(&base_offset)?;
                    let applied = apply_pack_delta(base_data, &raw)?;
                    (*base_kind, applied)
                }
                Header::RefDelta { base_id } => {
                    let base_offset = src_oid_to_offset.get(&base_id)?;
                    let (base_kind, _, base_data) = src_by_offset.get(base_offset)?;
                    let applied = apply_pack_delta(base_data, &raw)?;
                    (*base_kind, applied)
                }
            };

            if kind == gix::objs::Kind::Blob {
                self.has_blobs = true;
            }
            let oid = gix::objs::compute_hash(gix::hash::Kind::Sha1, kind, &data).ok()?;
            src_by_offset.insert(src_offset, (kind, oid, data));
            src_oid_to_offset.insert(oid, src_offset);

            if let Some(&existing_out_offset) = self.seen.get(&oid) {
                src_to_out_offset.insert(src_offset, existing_out_offset);
            } else {
                let new_out_offset = self.out.len() as u64;
                if self.idx_entries.is_some() && new_out_offset >= (1u64 << 31) {
                    return None;
                }
                src_to_out_offset.insert(src_offset, new_out_offset);
                self.seen.insert(oid, new_out_offset);
                self.total_count = self.total_count.checked_add(1)?;
                match entry.header {
                    Header::OfsDelta { base_distance } => {
                        let base_src = src_offset.checked_sub(base_distance)?;
                        let &base_out = src_to_out_offset.get(&base_src)?;
                        let new_dist = new_out_offset.checked_sub(base_out)?;
                        if new_dist == 0 {
                            return None;
                        }
                        encode_pack_ofs_delta_header(
                            entry.decompressed_size,
                            new_dist,
                            &mut self.out,
                        );
                        self.out.extend_from_slice(&src[data_start..next_offset]);
                    }
                    Header::Commit
                    | Header::Tree
                    | Header::Blob
                    | Header::Tag
                    | Header::RefDelta { .. } => {
                        self.out.extend_from_slice(&src[offset..next_offset]);
                    }
                }
                if let Some(entries) = &mut self.idx_entries {
                    let crc = gix::features::hash::crc32(&self.out[new_out_offset as usize..]);
                    entries.push((oid, crc, new_out_offset as u32));
                }
            }
            offset = next_offset;
        }
        if offset != src_body_end {
            return None;
        }
        if collect_blobs {
            for (_, (kind, oid, data)) in src_by_offset {
                if kind == gix::objs::Kind::Blob {
                    self.decoded_blobs
                        .entry(oid.to_hex().to_string())
                        .or_insert(data);
                }
            }
        }
        Some(())
    }

    /// Append a self-contained disjoint pack (such as `tomb_pack` when
    /// `!self.has_blobs`), verifying every object's SHA-1 and CRC32 once in
    /// memory while shifting offsets into `self.idx_entries` and optionally
    /// moving decoded `Kind::Blob` payloads into `self.decoded_blobs` so
    /// neither `.idx` generation nor `materialize_lazy` ever decompresses
    /// `src` again.
    fn append_disjoint_and_collect(&mut self, src: &[u8], collect_blobs: bool) -> Option<()> {
        if src.len() < 32 || &src[..4] != b"PACK" {
            return None;
        }
        if u32::from_be_bytes([src[4], src[5], src[6], src[7]]) != 2 {
            return None;
        }
        let src_count = u32::from_be_bytes([src[8], src[9], src[10], src[11]]) as usize;
        if src_count == 0 {
            return Some(());
        }
        let src_body_end = src.len().checked_sub(20)?;
        let base_out = self.out.len();
        let final_out = base_out.checked_add(src_body_end - 12)?;
        if final_out >= (1usize << 31) {
            return None;
        }
        let DecodedPack {
            by_oid,
            idx_entries,
            has_blobs,
            ..
        } = decode_self_contained_pack(src)?;
        let shift = u32::try_from(base_out.checked_sub(12)?).ok()?;
        for &(oid, _, src_off) in &idx_entries {
            let new_off = u64::from(src_off.checked_add(shift)?);
            if self.seen.insert(oid, new_off).is_some() {
                return None;
            }
        }
        if let Some(entries) = &mut self.idx_entries {
            entries.reserve(idx_entries.len());
            for (oid, crc, src_off) in idx_entries {
                entries.push((oid, crc, src_off + shift));
            }
        }
        if collect_blobs && has_blobs {
            self.decoded_blobs.reserve(by_oid.len());
            for (oid, (kind, data)) in by_oid {
                if kind == gix::objs::Kind::Blob {
                    self.decoded_blobs.insert(oid.to_hex().to_string(), data);
                }
            }
        }
        self.out.extend_from_slice(&src[12..src_body_end]);
        self.total_count = self.total_count.checked_add(src_count as u64)?;
        self.has_blobs |= has_blobs;
        Some(())
    }

    /// Append a self-contained pack whose objects are guaranteed disjoint from
    /// everything already in `self` (e.g. a blob-only tombstone pack when
    /// `!self.has_blobs`) without decompressing any entry: shifting every entry
    /// by a constant byte offset leaves all internal `OFS_DELTA` distances
    /// unchanged.
    #[cfg_attr(not(test), allow(dead_code))]
    fn append_disjoint_verbatim(&mut self, src: &[u8]) -> Option<()> {
        if src.len() < 32 || &src[..4] != b"PACK" {
            return None;
        }
        if u32::from_be_bytes([src[4], src[5], src[6], src[7]]) != 2 {
            return None;
        }
        let src_count = u32::from_be_bytes([src[8], src[9], src[10], src[11]]);
        if src_count == 0 {
            return Some(());
        }
        let src_body_end = src.len().checked_sub(20)?;
        self.idx_entries = None;
        self.out.extend_from_slice(&src[12..src_body_end]);
        self.total_count = self.total_count.checked_add(u64::from(src_count))?;
        self.has_blobs = true;
        Some(())
    }

    fn finalize_preindexed(mut self) -> Option<PreindexedPack> {
        let idx_entries = self.idx_entries.take()?;
        let count_u32 = u32::try_from(self.total_count).ok()?;
        if idx_entries.len() != count_u32 as usize {
            return None;
        }
        self.out[8..12].copy_from_slice(&count_u32.to_be_bytes());
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&self.out);
        let checksum = hasher.try_finalize().ok()?;
        self.out.extend_from_slice(checksum.as_bytes());
        Some(PreindexedPack {
            pack: self.out,
            idx_entries,
            checksum,
            decoded_blobs: self.decoded_blobs,
        })
    }

    fn finalize(mut self) -> Option<Vec<u8>> {
        let count_u32 = u32::try_from(self.total_count).ok()?;
        self.out[8..12].copy_from_slice(&count_u32.to_be_bytes());
        let mut hasher = gix::hash::hasher(gix::hash::Kind::Sha1);
        hasher.update(&self.out);
        let checksum = hasher.try_finalize().ok()?;
        self.out.extend_from_slice(checksum.as_bytes());
        Some(self.out)
    }
}

fn persist_preindexed_or_index(
    root: &Utf8Path,
    mut pre: PreindexedPack,
    promisor: bool,
    sync: bool,
    index_pack: PackIndexer<'_>,
) -> Option<HashMap<String, Vec<u8>>> {
    if pre.idx_entries.is_empty() {
        return Some(pre.decoded_blobs);
    }
    if gix_read::persist_preindexed_pack(
        root,
        &pre.pack,
        &mut pre.idx_entries,
        pre.checksum,
        promisor,
        sync,
    )
    .is_some()
    {
        return Some(pre.decoded_blobs);
    }
    index_non_empty_pack(&pre.pack, promisor, index_pack)?;
    Some(pre.decoded_blobs)
}

fn index_tomb_pack_collecting_blobs(
    root: &Utf8Path,
    pack: &[u8],
    sync: bool,
    index_pack: PackIndexer<'_>,
    out_blobs: &mut HashMap<String, Vec<u8>>,
) -> Option<()> {
    if pack_object_count(pack) == Some(0) {
        return Some(());
    }
    if let Some(blobs) = gix_read::index_self_contained_pack_returning_blobs(root, pack, true, sync)
    {
        out_blobs.extend(blobs);
        return Some(());
    }
    index_non_empty_pack(pack, true, index_pack)
}

/// Merge `tip_pack` with one or more self-contained secondary packs into a
/// single valid packfile without re-compressing any zlib payload.
fn merge_cold_fetch_packs(
    tip_pack: &[u8],
    tip_oids: &HashMap<gix::ObjectId, u64>,
    extra_packs: &[&[u8]],
) -> Option<Vec<u8>> {
    let extra_bytes: usize = extra_packs.iter().map(|p| p.len()).sum();
    let mut merger = ColdPackMerger::from_tip_pack(tip_pack, tip_oids, true, extra_bytes)?;
    for src in extra_packs {
        merger.append_dedup(src)?;
    }
    merger.finalize()
}

pub(crate) fn decompress_pack_entry(
    decompressor: &mut gix::zlib::Decompress,
    input: &[u8],
    expected: usize,
) -> Option<(Vec<u8>, usize)> {
    let mut out = vec![0u8; expected];
    let mut scratch = [0u8; 1];
    decompressor.reset();
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    loop {
        let before_in = decompressor.total_in();
        let before_out = decompressor.total_out();
        let dst: &mut [u8] = if out_pos < expected {
            &mut out[out_pos..]
        } else {
            &mut scratch
        };
        let status = decompressor
            .decompress(input.get(in_pos..)?, dst, gix::zlib::FlushDecompress::None)
            .ok()?;
        let din = usize::try_from(decompressor.total_in() - before_in).ok()?;
        let dout = usize::try_from(decompressor.total_out() - before_out).ok()?;
        if out_pos == expected && dout > 0 {
            return None;
        }
        in_pos = in_pos.checked_add(din)?;
        out_pos = out_pos.checked_add(dout)?;
        match status {
            gix::zlib::Status::StreamEnd => break,
            gix::zlib::Status::Ok if (din > 0 || dout > 0) && in_pos <= input.len() => continue,
            _ => return None,
        }
    }
    if out_pos != expected {
        return None;
    }
    Some((out, in_pos))
}

fn decode_delta_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut size: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        if shift >= 63 {
            return None;
        }
        size |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return usize::try_from(size).ok();
        }
        shift += 7;
    }
}

pub(crate) fn apply_pack_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let base_len = decode_delta_varint(delta, &mut pos)?;
    if base_len != base.len() {
        return None;
    }
    let target_len = decode_delta_varint(delta, &mut pos)?;
    if (target_len as u64) > MAX_IN_MEMORY_PACK_OBJ_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(target_len);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if cmd & 0x80 != 0 {
            let mut ofs: usize = 0;
            let mut size: usize = 0;
            if cmd & 0x01 != 0 {
                ofs |= usize::from(*delta.get(pos)?);
                pos += 1;
            }
            if cmd & 0x02 != 0 {
                ofs |= usize::from(*delta.get(pos)?) << 8;
                pos += 1;
            }
            if cmd & 0x04 != 0 {
                ofs |= usize::from(*delta.get(pos)?) << 16;
                pos += 1;
            }
            if cmd & 0x08 != 0 {
                ofs |= usize::from(*delta.get(pos)?) << 24;
                pos += 1;
            }
            if cmd & 0x10 != 0 {
                size |= usize::from(*delta.get(pos)?);
                pos += 1;
            }
            if cmd & 0x20 != 0 {
                size |= usize::from(*delta.get(pos)?) << 8;
                pos += 1;
            }
            if cmd & 0x40 != 0 {
                size |= usize::from(*delta.get(pos)?) << 16;
                pos += 1;
            }
            if size == 0 {
                size = 0x10000;
            }
            let end = ofs.checked_add(size)?;
            out.extend_from_slice(base.get(ofs..end)?);
        } else if cmd != 0 {
            let n = usize::from(cmd);
            let end = pos.checked_add(n)?;
            out.extend_from_slice(delta.get(pos..end)?);
            pos = end;
        } else {
            return None;
        }
    }
    (out.len() == target_len).then_some(out)
}

fn format_mode(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"040000",
        EntryKind::Blob => b"100644",
        EntryKind::BlobExecutable => b"100755",
        EntryKind::Link => b"120000",
        EntryKind::Commit => b"160000",
    }
}

fn format_kind(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"tree",
        EntryKind::Commit => b"commit",
        EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => b"blob",
    }
}

fn walk_in_memory_tree(
    objects: &HashMap<gix::ObjectId, (gix::objs::Kind, Vec<u8>)>,
    tree_id: gix::ObjectId,
    under_tombstones: bool,
    prefix: &mut Vec<u8>,
    listing: &mut Vec<u8>,
    tombstones: &mut BTreeSet<String>,
) -> Option<()> {
    let (kind, data) = objects.get(&tree_id)?;
    if *kind != gix::objs::Kind::Tree {
        return None;
    }
    let tree = gix::objs::TreeRef::from_bytes(data, gix::hash::Kind::Sha1).ok()?;
    let base_len = prefix.len();
    for entry in tree.entries {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(entry.filename.as_ref());
        if entry.mode.is_tree() {
            let next_tomb = under_tombstones || entry.filename.as_bytes() == b"__tombstones";
            walk_in_memory_tree(
                objects,
                entry.oid.to_owned(),
                next_tomb,
                prefix,
                listing,
                tombstones,
            )?;
        } else {
            let hex = entry.oid.to_hex().to_string();
            listing.extend_from_slice(format_mode(entry.mode));
            listing.push(b' ');
            listing.extend_from_slice(format_kind(entry.mode));
            listing.push(b' ');
            listing.extend_from_slice(hex.as_bytes());
            listing.push(b'\t');
            listing.extend_from_slice(prefix);
            listing.push(0);
            if under_tombstones && !entry.mode.is_commit() {
                tombstones.insert(hex);
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

fn walk_in_memory_inc_tombstones(
    objects: &HashMap<gix::ObjectId, (gix::objs::Kind, Vec<u8>)>,
    tree_id: gix::ObjectId,
    under_tombstones: bool,
    tombstones: &mut BTreeSet<String>,
) -> Option<()> {
    let Some((kind, data)) = objects.get(&tree_id) else {
        // Subtree unchanged from `have_commits` (already present locally).
        return Some(());
    };
    if *kind != gix::objs::Kind::Tree {
        return None;
    }
    let tree = gix::objs::TreeRef::from_bytes(data, gix::hash::Kind::Sha1).ok()?;
    for entry in tree.entries {
        if entry.mode.is_tree() {
            let next_tomb = under_tombstones || entry.filename.as_bytes() == b"__tombstones";
            walk_in_memory_inc_tombstones(objects, entry.oid.to_owned(), next_tomb, tombstones)?;
        } else if under_tombstones && !entry.mode.is_commit() {
            tombstones.insert(entry.oid.to_hex().to_string());
        }
    }
    Some(())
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
    read_fetch_pack_stream_into(reader, &mut pack)?;
    Some(pack)
}

fn read_fetch_pack_stream_into(reader: &mut impl Read, pack: &mut Vec<u8>) -> Option<()> {
    pack.clear();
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
    (saw_pack && pack_object_count(pack).is_some()).then_some(())
}

enum NegotiateResponse {
    /// Server had a common `have` commit and sent the incremental pack immediately.
    Pack(Vec<u8>),
    /// Server acknowledged at least one `have` commit and awaits `done`.
    Acked(Vec<String>),
    /// Server knew none of our `have` commits (e.g. rewritten history or local-only commit).
    Nak,
    /// Protocol error or `ERR` from server.
    Err,
}

fn feed_negotiate_pkt(
    pkt: PktLine,
    saw_pack: &mut bool,
    saw_nak: &mut bool,
    acked: &mut Vec<String>,
    pack: &mut Vec<u8>,
) -> Option<bool> {
    match pkt {
        PktLine::Flush => Some(true),
        PktLine::Delim | PktLine::ResponseEnd => Some(false),
        PktLine::Data(payload) => {
            if !*saw_pack {
                if payload.starts_with(b"packfile") {
                    *saw_pack = true;
                } else if payload.starts_with(b"ERR ") {
                    return None;
                } else if let Ok(s) = std::str::from_utf8(&payload) {
                    let line = s.trim_end_matches(['\r', '\n']);
                    if line == "NAK" {
                        *saw_nak = true;
                    } else if let Some(rest) = line.strip_prefix("ACK ")
                        && let Some(oid) = rest.split_whitespace().next()
                        && is_hex_oid(oid)
                        && !acked.iter().any(|a| a == oid)
                    {
                        acked.push(oid.to_owned());
                    }
                }
                return Some(false);
            }
            if payload.is_empty() {
                return Some(false);
            }
            match payload[0] {
                1 => pack.extend_from_slice(&payload[1..]),
                2 => {}
                _ => return None,
            }
            Some(false)
        }
    }
}

fn finish_negotiate_response(
    saw_pack: bool,
    saw_nak: bool,
    acked: Vec<String>,
    pack: Vec<u8>,
) -> NegotiateResponse {
    if saw_pack {
        if pack_object_count(&pack).is_some() {
            NegotiateResponse::Pack(pack)
        } else {
            NegotiateResponse::Err
        }
    } else if !acked.is_empty() {
        NegotiateResponse::Acked(acked)
    } else if saw_nak {
        NegotiateResponse::Nak
    } else {
        NegotiateResponse::Err
    }
}

fn read_negotiate_response(reader: &mut impl Read) -> NegotiateResponse {
    let mut pack = Vec::new();
    let mut acked = Vec::new();
    let mut saw_pack = false;
    let mut saw_nak = false;
    loop {
        let Some(pkt) = read_pkt_line(reader) else {
            return NegotiateResponse::Err;
        };
        match feed_negotiate_pkt(pkt, &mut saw_pack, &mut saw_nak, &mut acked, &mut pack) {
            Some(true) => break,
            Some(false) => {}
            None => return NegotiateResponse::Err,
        }
    }
    finish_negotiate_response(saw_pack, saw_nak, acked, pack)
}

fn parse_negotiate_response_buf(buf: &[u8]) -> NegotiateResponse {
    let mut cursor = Cursor::new(buf);
    read_negotiate_response(&mut cursor)
}

#[allow(clippy::too_many_arguments)]
fn local_cold_fetch(
    root: &Utf8Path,
    remote_path: &Path,
    remote_ref: &str,
    have_commits: &[&str],
    fetch_tombstones: bool,
    sync: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<ColdFetchOutcome> {
    // In-process local fetch fast path:
    // - For standard local bare/worktree repos (even without
    //   `uploadpack.allowFilter = true`), resolves `MissingRef` and `UpToDate`
    //   (`tip` already in `have_commits`) without spawning `git upload-pack`,
    //   failing closed on reftable/alternates/shallow/invalid-HEAD/symlink/
    //   `hideRefs`/overriding-config/diverged-non-filter remotes.
    // - When `uploadpack.allowFilter = true`, also builds the filtered pack
    //   in-process without spawning `git upload-pack`.
    if std::env::var("VCI_DIRECT_LOCAL_FETCH").ok().as_deref() != Some("0")
        && !gix_read::has_overriding_git_config_env()
        && let Some(direct) = gix_read::direct_local_fetch_pack(
            root,
            remote_path,
            remote_ref,
            have_commits,
            fetch_tombstones,
            sync,
            ensure_promisor,
        )
    {
        return Some(match direct {
            gix_read::DirectLocalFetch::MissingRef => ColdFetchOutcome::MissingRef,
            gix_read::DirectLocalFetch::UpToDate { tip } => ColdFetchOutcome::Fetched {
                tip,
                tree_listing: None,
                tombstone_blobs: fx_map(),
            },
            gix_read::DirectLocalFetch::Fetched {
                tip,
                tree_listing,
                tombstone_blobs,
            } => ColdFetchOutcome::Fetched {
                tip,
                tree_listing,
                tombstone_blobs,
            },
        });
    }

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

        // Fast no-op when the remote tip is already a verified local commit.
        if have_commits.iter().any(|&h| h == tip) {
            return Some(ColdFetchOutcome::Fetched {
                tip,
                tree_listing: None,
                tombstone_blobs: fx_map(),
            });
        }

        // Incremental negotiation when we have local metadata commit(s): ask
        // without `done` first so a recognized `have` returns one tiny
        // incremental pack in one round trip, while a `NAK` (rewritten remote
        // history or unpushed local commit) falls straight through to the
        // 2-pack cold fetch on this same open `upload-pack` session without
        // downloading trees for old commits.
        if !have_commits.is_empty() && caps.filter {
            stdin
                .write_all(&fetch_request_negotiate(
                    &caps,
                    &[tip.as_str()],
                    have_commits,
                    Some("blob:none"),
                    false,
                ))
                .ok()?;
            stdin.flush().ok()?;
            let inc_pack = match read_negotiate_response(&mut reader) {
                NegotiateResponse::Pack(p) => Some(p),
                NegotiateResponse::Acked(acked) => {
                    let ack_refs: Vec<&str> = acked.iter().map(String::as_str).collect();
                    stdin
                        .write_all(&fetch_request_negotiate(
                            &caps,
                            &[tip.as_str()],
                            &ack_refs,
                            Some("blob:none"),
                            true,
                        ))
                        .ok()?;
                    stdin.flush().ok()?;
                    Some(read_fetch_pack_stream(&mut reader)?)
                }
                NegotiateResponse::Nak => None,
                NegotiateResponse::Err => return None,
            };
            if let Some(pack) = inc_pack {
                // Inspect the self-contained incremental pack in memory so any
                // newly added tombstone blobs are fetched on this open
                // `upload-pack` session and merged into a single pre-indexed
                // pack (1 pack fsync, zero re-decompression).
                let inc_info = inspect_inc_pack(&pack, &tip);
                let preindexed_merged = if fetch_tombstones
                    && let Some(info) = &inc_info
                    && let Some(missing) = missing_tombstone_oids_from_set(root, &info.tombstones)
                    && !missing.is_empty()
                    && missing.len() <= TOMBSTONE_CHUNK
                {
                    let wants: Vec<&str> = missing.iter().map(String::as_str).collect();
                    let tomb_req = fetch_request_blobs(&caps, &wants);
                    if stdin.write_all(&tomb_req).is_ok()
                        && stdin.flush().is_ok()
                        && let Some(tomb_pack) = read_fetch_pack_stream(&mut reader)
                    {
                        merge_inc_and_tomb_pack_preindexed(&pack, info, &tomb_pack, true)
                    } else {
                        None
                    }
                } else {
                    None
                };
                ensure_promisor().ok()?;
                let mut tombstone_blobs = if let Some(pre) = preindexed_merged {
                    persist_preindexed_or_index(root, pre, true, sync, index_pack)?
                } else if let Some(info) = inc_info {
                    let pre = PreindexedPack {
                        pack,
                        idx_entries: info.idx_entries,
                        checksum: info.checksum,
                        decoded_blobs: info.decoded_blobs,
                    };
                    persist_preindexed_or_index(root, pre, true, sync, index_pack)?
                } else {
                    index_non_empty_pack(&pack, true, index_pack)?;
                    fx_map()
                };
                let (tree_listing, missing_tomb) =
                    match gix_read::commit_ls_tree_and_missing_tombstones(
                        root,
                        &tip,
                        fetch_tombstones,
                    ) {
                        Some((tree, listing, missing)) => (Some((tree, listing)), Some(missing)),
                        None => (None, None),
                    };
                if fetch_tombstones
                    && let Some(missing) = missing_tomb
                    && !missing.is_empty()
                {
                    for chunk in missing.chunks(TOMBSTONE_CHUNK) {
                        let wants: Vec<&str> = chunk.iter().map(String::as_str).collect();
                        if stdin
                            .write_all(&fetch_request_blobs(&caps, &wants))
                            .is_err()
                            || stdin.flush().is_err()
                        {
                            break;
                        }
                        let Some(tomb_pack) = read_fetch_pack_stream(&mut reader) else {
                            break;
                        };
                        if index_tomb_pack_collecting_blobs(
                            root,
                            &tomb_pack,
                            sync,
                            index_pack,
                            &mut tombstone_blobs,
                        )
                        .is_none()
                        {
                            break;
                        }
                    }
                }
                return Some(ColdFetchOutcome::Fetched {
                    tip,
                    tree_listing,
                    tombstone_blobs,
                });
            }
        }

        if caps.filter && caps.shallow {
            // 2. Fetch tip commit + tip trees (`deepen 1, blob:none`) first,
            // then decode `tip_pack` once in memory to learn whether `tip` has
            // parents, capture the complete `ls-tree -r -z` listing, and learn
            // every missing tombstone blob OID before issuing the second pack
            // command:
            // - Single-commit history (`!info.has_parents`): skip `tree:0`
            //   completely, fetching only missing tombstones (if any).
            // - Multi-commit history with missing tombstones: combine ancestor
            //   commits (`tree:0`) and explicit tombstone blob `want`s into ONE
            //   `pack-objects` pass (`want <tip>` + `want <tomb>...` + `filter
            //   tree:0`), eliminating the third `pack-objects` spawn while
            //   returning the exact same object set.
            // Both responses are read BEFORE touching config or indexing
            // `tip_pack`: if the server refuses tree filters
            // (`uploadpackfilter.tree.allow = false`), returning `None` leaves
            // the repo untouched for the fallback `git fetch`.
            let tip_req = fetch_request(&caps, &[tip.as_str()], Some(1), Some("blob:none"));
            stdin.write_all(&tip_req).ok()?;
            stdin.flush().ok()?;
            let tip_pack = read_fetch_pack_stream(&mut reader)?;

            let tip_info = inspect_tip_pack(&tip_pack, &tip);
            let mut tombstones_already_known = false;
            let mut inline_tomb_wants: Vec<String> = Vec::new();
            if fetch_tombstones && let Some(info) = &tip_info {
                if info.tombstones.is_empty() {
                    tombstones_already_known = true;
                } else if have_commits.is_empty() && info.tombstones.len() <= TOMBSTONE_CHUNK {
                    // Cold fetch with no prior metadata commits: avoid opening
                    // the code repository's pack indexes before issuing the
                    // combined `tree:0` + tombstone request; the small JSON
                    // tombstone blobs are folded into the second pack at zero
                    // extra round trips.
                    inline_tomb_wants = info.tombstones.iter().cloned().collect();
                } else if let Some(missing) =
                    missing_tombstone_oids_from_set(root, &info.tombstones)
                {
                    if missing.is_empty() {
                        tombstones_already_known = true;
                    } else if missing.len() <= TOMBSTONE_CHUNK {
                        inline_tomb_wants = missing;
                    }
                }
            }

            let need_commits = tip_info.as_ref().is_none_or(|i| i.has_parents);
            let mut second_pack: Option<Vec<u8>> = None;
            let mut second_is_commits_or_combined = false;
            let mut tombstones_fetched = false;

            if need_commits {
                let req = if !inline_tomb_wants.is_empty() {
                    let mut wants: Vec<&str> = Vec::with_capacity(1 + inline_tomb_wants.len());
                    wants.push(tip.as_str());
                    wants.extend(inline_tomb_wants.iter().map(String::as_str));
                    tombstones_fetched = true;
                    tombstones_already_known = true;
                    fetch_request_with_haves(
                        caps.object_format_sha1,
                        &wants,
                        &[],
                        None,
                        Some("tree:0"),
                        false,
                    )
                } else {
                    fetch_request(&caps, &[tip.as_str()], None, Some("tree:0"))
                };
                stdin.write_all(&req).ok()?;
                stdin.flush().ok()?;
                second_pack = Some(read_fetch_pack_stream(&mut reader)?);
                second_is_commits_or_combined = true;
            } else if !inline_tomb_wants.is_empty() {
                let wants: Vec<&str> = inline_tomb_wants.iter().map(String::as_str).collect();
                let tomb_req = fetch_request_blobs(&caps, &wants);
                if stdin.write_all(&tomb_req).is_ok()
                    && stdin.flush().is_ok()
                    && let Some(tp) = read_fetch_pack_stream(&mut reader)
                {
                    second_pack = Some(tp);
                    tombstones_fetched = true;
                    tombstones_already_known = true;
                }
            }

            ensure_promisor().ok()?;

            let mut tombstone_blobs: HashMap<String, Vec<u8>> = fx_map();
            let merged_indexed = if let Some(info) = &tip_info {
                if second_pack.is_none() {
                    let pre = PreindexedPack {
                        pack: tip_pack.clone(),
                        idx_entries: info.idx_entries.clone(),
                        checksum: info.checksum,
                        decoded_blobs: info.decoded_blobs.clone(),
                    };
                    match persist_preindexed_or_index(root, pre, true, sync, index_pack) {
                        Some(blobs) => {
                            tombstone_blobs = blobs;
                            Some(true)
                        }
                        None => Some(false),
                    }
                } else {
                    let second = second_pack.as_deref().unwrap_or(&[]);
                    ColdPackMerger::from_tip_pack_preindexed(
                        &tip_pack,
                        &info.oid_to_offset,
                        &info.idx_entries,
                        info.has_blobs,
                        &info.decoded_blobs,
                        second.len(),
                    )
                    .and_then(|mut m| {
                        if !second_is_commits_or_combined && !m.has_blobs {
                            m.append_disjoint_and_collect(second, fetch_tombstones)?;
                        } else {
                            m.append_dedup_inner(second, fetch_tombstones)?;
                        }
                        m.finalize_preindexed()
                    })
                    .map(|pre| {
                        if let Some(blobs) =
                            persist_preindexed_or_index(root, pre, true, sync, index_pack)
                        {
                            tombstone_blobs = blobs;
                            true
                        } else {
                            false
                        }
                    })
                }
            } else {
                None
            };
            let indexed = match merged_indexed {
                Some(ok) => ok,
                None => std::thread::scope(|scope| {
                    let tip_handle =
                        scope.spawn(|| index_non_empty_pack(&tip_pack, true, index_pack));
                    let second_ok = match second_pack.as_deref() {
                        Some(sp) if tombstones_fetched => index_tomb_pack_collecting_blobs(
                            root,
                            sp,
                            sync,
                            index_pack,
                            &mut tombstone_blobs,
                        )
                        .is_some(),
                        Some(sp) if tip_info.as_ref().is_some_and(|i| i.has_parents) => {
                            index_non_empty_pack(sp, true, index_pack).is_some()
                        }
                        _ => true,
                    };
                    let tip_ok = tip_handle.join().ok().flatten().is_some();
                    tip_ok && second_ok
                }),
            };
            if !indexed {
                return None;
            }
            if tip_info.is_none()
                && let Some(commits_pack) = second_pack.as_deref()
            {
                let info = gix_read::commit_info(root, &tip)??;
                if !info.parents.is_empty() {
                    index_non_empty_pack(commits_pack, true, index_pack)?;
                }
            }

            if !tombstones_fetched
                && fetch_tombstones
                && !tombstones_already_known
                && let Some(missing) = missing_tombstone_oids(root, &tip)
                && !missing.is_empty()
            {
                for chunk in missing.chunks(TOMBSTONE_CHUNK) {
                    let wants: Vec<&str> = chunk.iter().map(String::as_str).collect();
                    if stdin
                        .write_all(&fetch_request_blobs(&caps, &wants))
                        .is_err()
                        || stdin.flush().is_err()
                    {
                        break;
                    }
                    let Some(tomb_pack) = read_fetch_pack_stream(&mut reader) else {
                        break;
                    };
                    if index_tomb_pack_collecting_blobs(
                        root,
                        &tomb_pack,
                        sync,
                        index_pack,
                        &mut tombstone_blobs,
                    )
                    .is_none()
                    {
                        break;
                    }
                }
            }
            let tree_listing = tip_info.map(|i| (i.tree_oid, i.listing));
            Some(ColdFetchOutcome::Fetched {
                tip,
                tree_listing,
                tombstone_blobs,
            })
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
            Some(ColdFetchOutcome::Fetched {
                tip,
                tree_listing: None,
                tombstone_blobs: fx_map(),
            })
        }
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

fn local_fetch_blobs(
    root: &Utf8Path,
    remote_path: &Path,
    oids: &[&str],
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<()> {
    if std::env::var_os("VCI_DIRECT_LOCAL_FETCH").as_deref() != Some(std::ffi::OsStr::new("0"))
        && !gix_read::has_overriding_git_config_env()
        && let Some(()) =
            gix_read::direct_local_fetch_blobs(root, remote_path, oids, ensure_promisor, index_pack)
    {
        return Some(());
    }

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

    let result = (|| -> Option<()> {
        let adv_raw = read_until_flush(&mut reader)?;
        let adv_lines: Vec<String> = adv_raw
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
        if !caps.usable() || !caps.filter {
            return None;
        }

        let mut promisor_ready = false;
        let mut pack = Vec::new();
        for chunk in oids.chunks(BLOB_FETCH_CHUNK) {
            stdin
                .write_all(&fetch_request(&caps, chunk, None, Some("blob:none")))
                .ok()?;
            stdin.flush().ok()?;
            read_fetch_pack_stream_into(&mut reader, &mut pack)?;
            if !promisor_ready {
                ensure_promisor().ok()?;
                promisor_ready = true;
            }
            index_non_empty_pack(&pack, true, index_pack)?;
        }
        Some(())
    })();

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

#[derive(Clone)]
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
        let connector = tokio_rustls::TlsConnector::from(crate::fetch_blob::h2_tls_client_config());
        let tcp = tokio::time::timeout(
            HTTP_TIMEOUT,
            tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| "connect timed out".to_owned())?
        .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| e.to_string())?;
        let tls = tokio::time::timeout(HTTP_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| "tls timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        let (client, connection) = h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(tls)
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
        h2_exchange(&self.client, target, method, path, content_type, body).await
    }
}

async fn h2_exchange(
    base_client: &h2::client::SendRequest<Bytes>,
    target: &HttpsTarget,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    mut body: Bytes,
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
    let mut client = base_client
        .clone()
        .ready()
        .await
        .map_err(|e| e.to_string())?;
    let (response, mut send) = client
        .send_request(request, end)
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        while !body.is_empty() {
            send.reserve_capacity(body.len());
            let cap = tokio::time::timeout(
                HTTP_TIMEOUT,
                std::future::poll_fn(|cx| send.poll_capacity(cx)),
            )
            .await
            .map_err(|_| "http send timed out".to_owned())?;
            let Some(cap) = cap else {
                return Err("http send stream closed".to_owned());
            };
            let cap = cap.map_err(|e| e.to_string())?;
            let chunk_len = cap.min(body.len());
            let chunk = body.split_to(chunk_len);
            let is_last = body.is_empty();
            send.send_data(chunk, is_last).map_err(|e| e.to_string())?;
        }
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

fn spawn_chunked_blob_fetches(
    client: &h2::client::SendRequest<Bytes>,
    target: &HttpsTarget,
    upload_path: &str,
    caps: &Capabilities,
    oids: &[String],
    chunk_size: usize,
) -> tokio::task::JoinSet<Option<Vec<u8>>> {
    let mut set = tokio::task::JoinSet::new();
    for chunk in oids.chunks(chunk_size) {
        let wants: Vec<&str> = chunk.iter().map(String::as_str).collect();
        let req = Bytes::from(fetch_request_blobs(caps, &wants));
        let client = client.clone();
        let target = target.clone();
        let upload_path = upload_path.to_owned();
        set.spawn(async move {
            let body = h2_exchange(
                &client,
                &target,
                "POST",
                &upload_path,
                Some("application/x-git-upload-pack-request"),
                req,
            )
            .await
            .ok()?;
            crate::fetch_blob::pack_from_fetch_response(&body).ok()
        });
    }
    set
}

#[allow(clippy::too_many_arguments)]
fn https_cold_fetch(
    root: &Utf8Path,
    target: &HttpsTarget,
    remote_ref: &str,
    have_commits: &[&str],
    fetch_tombstones: bool,
    sync: bool,
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<ColdFetchOutcome> {
    enum NetPhase {
        MissingRef,
        AlreadyHave {
            tip: String,
        },
        Incremental {
            tip: String,
            pack: Vec<u8>,
            preindexed: Option<PreindexedPack>,
        },
        Full {
            tip: String,
            full_pack: Vec<u8>,
        },
        Partial {
            tip: String,
            merged_pack: Option<Vec<u8>>,
            tip_pack: Vec<u8>,
            commits_pack: Vec<u8>,
            /// `Some(has_parents)` when `tip_pack` was decoded in memory.
            tip_has_parents: Option<bool>,
            /// `(tree_oid, ls_tree_z)` captured while decoding `tip_pack`.
            tree_listing: Option<(String, Vec<u8>)>,
            /// `true` when the network thread already determined tombstone
            /// OIDs from `tip_pack` and started any tombstone HTTP/2 streams
            /// (overlapping with `commits_pack` and local `index-pack`).
            tombstones_started: bool,
        },
    }

    let (phase_tx, phase_rx) = mpsc::channel::<Option<NetPhase>>();
    let (fallback_tx, fallback_rx) = mpsc::channel::<Vec<String>>();
    let (tomb_tx, tomb_rx) = mpsc::channel::<Vec<u8>>();

    let root_owned = root.to_owned();
    let target_owned = target.clone();
    let remote_ref_owned = remote_ref.to_owned();
    let have_owned: Vec<String> = have_commits.iter().map(|s| (*s).to_owned()).collect();

    std::thread::scope(|scope| {
        // Drive the HTTP/2 connection on a scoped worker thread so in-flight
        // tombstone streams continue making network progress while the main
        // thread runs `ensure_promisor` and `index-pack` on `tip_pack` and
        // `commits_pack`.
        let net = scope.spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = phase_tx.send(None);
                return;
            };
            rt.block_on(async move {
                let info_path = format!("{}/info/refs?service=git-upload-pack", target_owned.path);
                let upload_path = format!("{}/git-upload-pack", target_owned.path);

                let session = {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "connect");
                    match H2Session::connect(&target_owned).await {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = phase_tx.send(None);
                            return;
                        }
                    }
                };

                // RTT 1: multiplex `GET info/refs` and speculative `POST ls-refs`
                // on the same HTTP/2 connection (1 RTT instead of 2). Always
                // validate `info/refs` capabilities before trusting `ls-refs`,
                // and fall back to a sequential `ls-refs` if the speculative
                // stream fails.
                let spec_ls = Bytes::from(ls_refs_request_speculative(&remote_ref_owned));
                let (res_adv, res_ls_spec) = {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "adv_and_ls_refs");
                    tokio::join!(
                        session.exchange(&target_owned, "GET", &info_path, None, Bytes::new()),
                        session.exchange(
                            &target_owned,
                            "POST",
                            &upload_path,
                            Some("application/x-git-upload-pack-request"),
                            spec_ls,
                        ),
                    )
                };
                let Ok(adv_body) = res_adv else {
                    let _ = phase_tx.send(None);
                    return;
                };
                let Some(adv_pkts) = parse_pkt_lines_buf(&adv_body) else {
                    let _ = phase_tx.send(None);
                    return;
                };
                let adv_lines: Vec<String> = adv_pkts
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect();
                let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
                if !caps.usable() {
                    let _ = phase_tx.send(None);
                    return;
                }

                let ls_pkts = match res_ls_spec
                    .ok()
                    .and_then(|body| parse_pkt_lines_buf(&body))
                    .filter(|pkts| !pkts.iter().any(|l| l.starts_with(b"ERR ")))
                {
                    Some(pkts) => pkts,
                    None => {
                        let Ok(ls_body) = session
                            .exchange(
                                &target_owned,
                                "POST",
                                &upload_path,
                                Some("application/x-git-upload-pack-request"),
                                Bytes::from(ls_refs_request(&caps, &remote_ref_owned)),
                            )
                            .await
                        else {
                            let _ = phase_tx.send(None);
                            return;
                        };
                        let Some(pkts) = parse_pkt_lines_buf(&ls_body) else {
                            let _ = phase_tx.send(None);
                            return;
                        };
                        if pkts.iter().any(|l| l.starts_with(b"ERR ")) {
                            let _ = phase_tx.send(None);
                            return;
                        }
                        pkts
                    }
                };

                let Some(tip) = parse_ls_refs_tip(&ls_pkts, &remote_ref_owned) else {
                    let _ = phase_tx.send(Some(NetPhase::MissingRef));
                    return;
                };

                if have_owned.iter().any(|h| h == &tip) {
                    let _ = phase_tx.send(Some(NetPhase::AlreadyHave { tip }));
                    return;
                }

                if !have_owned.is_empty() && caps.filter {
                    let have_refs: Vec<&str> = have_owned.iter().map(String::as_str).collect();
                    let neg_req = Bytes::from(fetch_request_negotiate(
                        &caps,
                        &[tip.as_str()],
                        &have_refs,
                        Some("blob:none"),
                        false,
                    ));
                    let neg_body = {
                        let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "negotiate");
                        session
                            .exchange(
                                &target_owned,
                                "POST",
                                &upload_path,
                                Some("application/x-git-upload-pack-request"),
                                neg_req,
                            )
                            .await
                    };
                    let inc_pack = match neg_body {
                        Ok(body) => match parse_negotiate_response_buf(&body) {
                            NegotiateResponse::Pack(p) => Some(p),
                            NegotiateResponse::Acked(acked) => {
                                let ack_refs: Vec<&str> =
                                    acked.iter().map(String::as_str).collect();
                                let done_req = Bytes::from(fetch_request_negotiate(
                                    &caps,
                                    &[tip.as_str()],
                                    &ack_refs,
                                    Some("blob:none"),
                                    true,
                                ));
                                match session
                                    .exchange(
                                        &target_owned,
                                        "POST",
                                        &upload_path,
                                        Some("application/x-git-upload-pack-request"),
                                        done_req,
                                    )
                                    .await
                                {
                                    Ok(b) => crate::fetch_blob::pack_from_fetch_response(&b).ok(),
                                    Err(_) => {
                                        let _ = phase_tx.send(None);
                                        return;
                                    }
                                }
                            }
                            NegotiateResponse::Nak => None,
                            NegotiateResponse::Err => {
                                let _ = phase_tx.send(None);
                                return;
                            }
                        },
                        Err(_) => {
                            let _ = phase_tx.send(None);
                            return;
                        }
                    };
                    if let Some(pack) = inc_pack {
                        let inc_info = inspect_inc_pack(&pack, &tip);
                        let preindexed = if fetch_tombstones
                            && let Some(info) = &inc_info
                            && let Some(missing) =
                                missing_tombstone_oids_from_set(&root_owned, &info.tombstones)
                            && !missing.is_empty()
                            && missing.len() <= TOMBSTONE_CHUNK
                        {
                            let wants: Vec<&str> = missing.iter().map(String::as_str).collect();
                            let tomb_req = Bytes::from(fetch_request_blobs(&caps, &wants));
                            match session
                                .exchange(
                                    &target_owned,
                                    "POST",
                                    &upload_path,
                                    Some("application/x-git-upload-pack-request"),
                                    tomb_req,
                                )
                                .await
                            {
                                Ok(body) => crate::fetch_blob::pack_from_fetch_response(&body)
                                    .ok()
                                    .and_then(|tp| {
                                        merge_inc_and_tomb_pack_preindexed(&pack, info, &tp, true)
                                    }),
                                Err(_) => None,
                            }
                        } else {
                            None
                        };
                        let (pack, preindexed) = match (preindexed, inc_info) {
                            (Some(pre), _) => (Vec::new(), Some(pre)),
                            (None, Some(info)) => (
                                Vec::new(),
                                Some(PreindexedPack {
                                    pack,
                                    idx_entries: info.idx_entries,
                                    checksum: info.checksum,
                                    decoded_blobs: info.decoded_blobs,
                                }),
                            ),
                            (None, None) => (pack, None),
                        };
                        if phase_tx
                            .send(Some(NetPhase::Incremental {
                                tip,
                                pack,
                                preindexed,
                            }))
                            .is_err()
                        {
                            return;
                        }
                        if fetch_tombstones
                            && let Ok(missing) = fallback_rx.recv()
                            && !missing.is_empty()
                        {
                            let _s = vci_core::span!(
                                debug,
                                "vci.fetch_v2",
                                phase = "await_tombstones_incremental"
                            );
                            let mut set = spawn_chunked_blob_fetches(
                                &session.client,
                                &target_owned,
                                &upload_path,
                                &caps,
                                &missing,
                                TOMBSTONE_CHUNK,
                            );
                            while let Some(res) = set.join_next().await {
                                let Ok(Some(pack)) = res else {
                                    set.abort_all();
                                    break;
                                };
                                if tomb_tx.send(pack).is_err() {
                                    set.abort_all();
                                    break;
                                }
                            }
                        }
                        drop(tomb_tx);
                        return;
                    }
                }

                if !(caps.filter && caps.shallow) {
                    let Ok(body) = session
                        .exchange(
                            &target_owned,
                            "POST",
                            &upload_path,
                            Some("application/x-git-upload-pack-request"),
                            Bytes::from(fetch_request(&caps, &[tip.as_str()], None, None)),
                        )
                        .await
                    else {
                        let _ = phase_tx.send(None);
                        return;
                    };
                    let Ok(full_pack) = crate::fetch_blob::pack_from_fetch_response(&body) else {
                        let _ = phase_tx.send(None);
                        return;
                    };
                    let _ = phase_tx.send(Some(NetPhase::Full { tip, full_pack }));
                    return;
                }

                // RTT 2: spawn tip+tree (`deepen 1, blob:none`) and ancestor
                // commits (`tree:0`) concurrently on the same HTTP/2 session.
                let req_tip = Bytes::from(fetch_request(
                    &caps,
                    &[tip.as_str()],
                    Some(1),
                    Some("blob:none"),
                ));
                let req_commits =
                    Bytes::from(fetch_request(&caps, &[tip.as_str()], None, Some("tree:0")));

                let tip_task = {
                    let client = session.client.clone();
                    let target = target_owned.clone();
                    let upload_path = upload_path.clone();
                    tokio::spawn(async move {
                        h2_exchange(
                            &client,
                            &target,
                            "POST",
                            &upload_path,
                            Some("application/x-git-upload-pack-request"),
                            req_tip,
                        )
                        .await
                    })
                };
                let commits_task = {
                    let client = session.client.clone();
                    let target = target_owned.clone();
                    let upload_path = upload_path.clone();
                    tokio::spawn(async move {
                        h2_exchange(
                            &client,
                            &target,
                            "POST",
                            &upload_path,
                            Some("application/x-git-upload-pack-request"),
                            req_commits,
                        )
                        .await
                    })
                };

                // Await `tip_task` first so tombstone blob streams can launch
                // immediately while `commits_task` is still in flight, without
                // writing anything to `.git` before `commits_task` succeeds.
                let tip_pack = {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "await_tip");
                    let Ok(Ok(tip_body)) = tip_task.await else {
                        commits_task.abort();
                        let _ = phase_tx.send(None);
                        return;
                    };
                    match crate::fetch_blob::pack_from_fetch_response(&tip_body) {
                        Ok(p) => p,
                        Err(_) => {
                            commits_task.abort();
                            let _ = phase_tx.send(None);
                            return;
                        }
                    }
                };

                let mut tomb_set: Option<tokio::task::JoinSet<Option<Vec<u8>>>> = None;
                let mut tombstones_started = false;
                let tip_info = {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "extract_tombstones");
                    inspect_tip_pack(&tip_pack, &tip)
                };
                if fetch_tombstones
                    && let Some(info) = &tip_info
                    && let Some(missing) =
                        missing_tombstone_oids_from_set(&root_owned, &info.tombstones)
                {
                    tombstones_started = true;
                    if !missing.is_empty() {
                        tomb_set = Some(spawn_chunked_blob_fetches(
                            &session.client,
                            &target_owned,
                            &upload_path,
                            &caps,
                            &missing,
                            TOMBSTONE_CHUNK,
                        ));
                    }
                }
                let (tip_has_parents, tree_listing, tip_oids) = match tip_info {
                    Some(info) => (
                        Some(info.has_parents),
                        Some((info.tree_oid, info.listing)),
                        Some(info.oid_to_offset),
                    ),
                    None => (None, None, None),
                };

                // Require the `tree:0` pack before letting the main thread
                // touch repo config or ODB: if the server refused tree filters,
                // abort any speculative tombstone requests and return `None`.
                let commits_pack = {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "await_commits");
                    match commits_task.await {
                        Ok(Ok(b)) => crate::fetch_blob::pack_from_fetch_response(&b).ok(),
                        _ => None,
                    }
                };
                let Some(commits_pack) = commits_pack else {
                    if let Some(mut set) = tomb_set {
                        set.abort_all();
                    }
                    let _ = phase_tx.send(None);
                    return;
                };

                let (merged_pack, tip_pack, commits_pack) = if tip_has_parents == Some(true)
                    && let Some(oids) = tip_oids.as_ref()
                    && let Some(merged) =
                        merge_cold_fetch_packs(&tip_pack, oids, &[commits_pack.as_slice()])
                {
                    (Some(merged), Vec::new(), Vec::new())
                } else {
                    (None, tip_pack, commits_pack)
                };

                // Release `merged_pack` (or `tip_pack` and `commits_pack`) to
                // the main thread now so `ensure_promisor` + `index-pack`
                // overlap with in-flight tombstone HTTP/2 streams.
                if phase_tx
                    .send(Some(NetPhase::Partial {
                        tip,
                        merged_pack,
                        tip_pack,
                        commits_pack,
                        tip_has_parents,
                        tree_listing,
                        tombstones_started,
                    }))
                    .is_err()
                {
                    if let Some(mut set) = tomb_set {
                        set.abort_all();
                    }
                    return;
                }

                if let Some(mut set) = tomb_set {
                    let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "await_tombstones");
                    while let Some(res) = set.join_next().await {
                        let Ok(Some(pack)) = res else {
                            set.abort_all();
                            break;
                        };
                        if tomb_tx.send(pack).is_err() {
                            set.abort_all();
                            break;
                        }
                    }
                } else if fetch_tombstones && !tombstones_started {
                    // Fallback when in-memory pack decoding could not resolve
                    // tombstones: wait for main thread to index `tip_pack` and
                    // report missing tombstone OIDs, then fetch all chunks
                    // concurrently on this already-open HTTP/2 session.
                    if let Ok(missing) = fallback_rx.recv()
                        && !missing.is_empty()
                    {
                        let _s = vci_core::span!(
                            debug,
                            "vci.fetch_v2",
                            phase = "await_tombstones_fallback"
                        );
                        let mut set = spawn_chunked_blob_fetches(
                            &session.client,
                            &target_owned,
                            &upload_path,
                            &caps,
                            &missing,
                            TOMBSTONE_CHUNK,
                        );
                        while let Some(res) = set.join_next().await {
                            let Ok(Some(pack)) = res else {
                                set.abort_all();
                                break;
                            };
                            if tomb_tx.send(pack).is_err() {
                                set.abort_all();
                                break;
                            }
                        }
                    }
                }
                drop(tomb_tx);
            });
        });

        let outcome = (|| -> Option<ColdFetchOutcome> {
            let phase = phase_rx.recv().ok()??;
            match phase {
                NetPhase::MissingRef => Some(ColdFetchOutcome::MissingRef),
                NetPhase::AlreadyHave { tip } => Some(ColdFetchOutcome::Fetched {
                    tip,
                    tree_listing: None,
                    tombstone_blobs: fx_map(),
                }),
                NetPhase::Incremental {
                    tip,
                    pack,
                    preindexed,
                } => {
                    ensure_promisor().ok()?;
                    let mut tombstone_blobs = if let Some(pre) = preindexed {
                        persist_preindexed_or_index(root, pre, true, sync, index_pack)?
                    } else {
                        index_non_empty_pack(&pack, true, index_pack)?;
                        fx_map()
                    };
                    let (tree_listing, missing_tomb) =
                        match gix_read::commit_ls_tree_and_missing_tombstones(
                            root,
                            &tip,
                            fetch_tombstones,
                        ) {
                            Some((tree, listing, missing)) => {
                                (Some((tree, listing)), Some(missing))
                            }
                            None => (None, None),
                        };
                    if fetch_tombstones {
                        let missing = missing_tomb.unwrap_or_default();
                        let _ = fallback_tx.send(missing);
                        for tomb_pack in tomb_rx.iter() {
                            if index_tomb_pack_collecting_blobs(
                                root,
                                &tomb_pack,
                                sync,
                                index_pack,
                                &mut tombstone_blobs,
                            )
                            .is_none()
                            {
                                break;
                            }
                        }
                    }
                    Some(ColdFetchOutcome::Fetched {
                        tip,
                        tree_listing,
                        tombstone_blobs,
                    })
                }
                NetPhase::Full { tip, full_pack } => {
                    ensure_promisor().ok()?;
                    index_non_empty_pack(&full_pack, false, index_pack)?;
                    Some(ColdFetchOutcome::Fetched {
                        tip,
                        tree_listing: None,
                        tombstone_blobs: fx_map(),
                    })
                }
                NetPhase::Partial {
                    tip,
                    merged_pack,
                    tip_pack,
                    commits_pack,
                    tip_has_parents,
                    tree_listing,
                    tombstones_started,
                } => {
                    ensure_promisor().ok()?;
                    let mut tombstone_blobs: HashMap<String, Vec<u8>> = fx_map();
                    let indexed = std::thread::scope(|idx_scope| {
                        let (tip_handle, commits_handle) = if let Some(merged) = &merged_pack {
                            (
                                idx_scope.spawn(|| index_non_empty_pack(merged, true, index_pack)),
                                None,
                            )
                        } else {
                            let th = idx_scope
                                .spawn(|| index_non_empty_pack(&tip_pack, true, index_pack));
                            let ch = (tip_has_parents == Some(true)).then(|| {
                                idx_scope
                                    .spawn(|| index_non_empty_pack(&commits_pack, true, index_pack))
                            });
                            (th, ch)
                        };
                        if fetch_tombstones && tombstones_started {
                            for pack in &tomb_rx {
                                if index_tomb_pack_collecting_blobs(
                                    root,
                                    &pack,
                                    sync,
                                    index_pack,
                                    &mut tombstone_blobs,
                                )
                                .is_none()
                                {
                                    break;
                                }
                            }
                        }
                        let tip_ok = tip_handle.join().ok().flatten().is_some();
                        let commits_ok = match commits_handle {
                            Some(h) => h.join().ok().flatten().is_some(),
                            None => true,
                        };
                        tip_ok && commits_ok
                    });
                    if !indexed {
                        return None;
                    }
                    if tip_has_parents.is_none() {
                        let info = gix_read::commit_info(root, &tip)??;
                        if !info.parents.is_empty() {
                            index_non_empty_pack(&commits_pack, true, index_pack)?;
                        }
                    }

                    if fetch_tombstones && !tombstones_started {
                        let missing = missing_tombstone_oids(root, &tip).unwrap_or_default();
                        let _ = fallback_tx.send(missing);
                        for pack in tomb_rx {
                            if index_tomb_pack_collecting_blobs(
                                root,
                                &pack,
                                sync,
                                index_pack,
                                &mut tombstone_blobs,
                            )
                            .is_none()
                            {
                                break;
                            }
                        }
                    }
                    Some(ColdFetchOutcome::Fetched {
                        tip,
                        tree_listing,
                        tombstone_blobs,
                    })
                }
            }
        })();

        drop(fallback_tx);
        let _ = net.join();
        outcome
    })
}

fn https_fetch_blobs(
    target: &HttpsTarget,
    oids: &[&str],
    ensure_promisor: &mut dyn FnMut() -> Result<(), GitError>,
    index_pack: PackIndexer<'_>,
) -> Option<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let info_path = format!("{}/info/refs?service=git-upload-pack", target.path);
    let upload_path = format!("{}/git-upload-pack", target.path);

    let packs: Vec<Vec<u8>> = rt.block_on(async {
        let session = {
            let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "blob_connect");
            H2Session::connect(target).await.ok()?
        };
        if oids.len() <= BLOB_FETCH_CHUNK {
            // Single-chunk fast path: multiplex `GET info/refs` and speculative
            // `POST fetch` concurrently on the same HTTP/2 session (1 RTT).
            let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "blob_adv_and_fetch");
            let spec_req = Bytes::from(fetch_request_speculative(oids, None, Some("blob:none")));
            let (res_adv, res_fetch_spec) = tokio::join!(
                session.exchange(target, "GET", &info_path, None, Bytes::new()),
                session.exchange(
                    target,
                    "POST",
                    &upload_path,
                    Some("application/x-git-upload-pack-request"),
                    spec_req,
                ),
            );
            let adv_body = res_adv.ok()?;
            let adv_pkts = parse_pkt_lines_buf(&adv_body)?;
            let adv_lines: Vec<String> = adv_pkts
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect();
            let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
            if !caps.usable() || !caps.filter {
                return None;
            }
            if let Some(pack) = res_fetch_spec
                .ok()
                .and_then(|b| crate::fetch_blob::pack_from_fetch_response(&b).ok())
            {
                return Some(vec![pack]);
            }
            let body = session
                .exchange(
                    target,
                    "POST",
                    &upload_path,
                    Some("application/x-git-upload-pack-request"),
                    Bytes::from(fetch_request(&caps, oids, None, Some("blob:none"))),
                )
                .await
                .ok()?;
            let pack = crate::fetch_blob::pack_from_fetch_response(&body).ok()?;
            return Some(vec![pack]);
        }

        // Multi-chunk path: advertise capabilities, then multiplex all chunks
        // concurrently on the same HTTP/2 session.
        let adv_body = {
            let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "blob_adv");
            session
                .exchange(target, "GET", &info_path, None, Bytes::new())
                .await
                .ok()?
        };
        let adv_pkts = parse_pkt_lines_buf(&adv_body)?;
        let adv_lines: Vec<String> = adv_pkts
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        let caps = Capabilities::parse_lines(adv_lines.iter().map(String::as_str));
        if !caps.usable() || !caps.filter {
            return None;
        }
        let owned: Vec<String> = oids.iter().map(|s| (*s).to_owned()).collect();
        let _s = vci_core::span!(debug, "vci.fetch_v2", phase = "blob_chunks");
        let mut set = spawn_chunked_blob_fetches(
            &session.client,
            target,
            &upload_path,
            &caps,
            &owned,
            BLOB_FETCH_CHUNK,
        );
        let mut packs = Vec::with_capacity(oids.len().div_ceil(BLOB_FETCH_CHUNK));
        while let Some(res) = set.join_next().await {
            let pack = res.ok()??;
            packs.push(pack);
        }
        Some(packs)
    })?;

    ensure_promisor().ok()?;
    for pack in &packs {
        index_non_empty_pack(pack, true, index_pack)?;
    }
    Some(())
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

    #[test]
    fn speculative_requests_omit_object_format_and_frame_cleanly() {
        let ls = ls_refs_request_speculative("refs/meta/main");
        let ls_str = String::from_utf8_lossy(&ls);
        assert!(ls_str.contains("command=ls-refs\n"));
        assert!(ls_str.contains("ref-prefix refs/meta/main\n"));
        assert!(!ls_str.contains("object-format="));
        assert!(ls_str.ends_with("0000"));

        let oid = "0123456789abcdef0123456789abcdef01234567";
        let req = fetch_request_speculative(&[oid], None, Some("blob:none"));
        let req_str = String::from_utf8_lossy(&req);
        assert!(req_str.contains("command=fetch\n"));
        assert!(req_str.contains(&format!("want {oid}\n")));
        assert!(req_str.contains("filter blob:none\n"));
        assert!(req_str.contains("done\n"));
        assert!(!req_str.contains("object-format="));
        assert!(req_str.ends_with("0000"));
    }

    #[test]
    fn apply_pack_delta_handles_copy_insert_and_rejects_truncation() {
        let base = b"hello world from git delta";
        // Source len = 26 (0x1a), target len = 18 (0x12):
        // copy 6 bytes from offset 0 ("hello "), insert 5 bytes ("pack "),
        // copy 7 bytes from offset 19 ("t delta")
        let mut delta = vec![26u8, 18u8];
        // Copy: 0x80 | 0x10 (size byte 0), size=6, offset=0 -> "hello "
        delta.extend_from_slice(&[0x90, 6]);
        // Insert 5 bytes: "pack "
        delta.push(5);
        delta.extend_from_slice(b"pack ");
        // Copy: 0x80 | 0x01 (offset byte 0) | 0x10 (size byte 0), offset=19, size=7 -> "t delta"
        delta.extend_from_slice(&[0x91, 19, 7]);
        let out = apply_pack_delta(base, &delta).expect("valid delta");
        assert_eq!(out, b"hello pack t delta");

        // Truncated delta must return None instead of panicking.
        assert!(apply_pack_delta(base, &delta[..delta.len() - 1]).is_none());
        // Mismatched base size must return None.
        assert!(apply_pack_delta(b"short", &delta).is_none());
    }

    #[test]
    fn extract_tombstones_from_pack_matches_ls_tree_and_handles_invalid_pack() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(tmp.path())
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .args(args)
                .output()
                .expect("git spawn");
            assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        run(&["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(tmp.path().join("project/a/__tombstones/k1")).unwrap();
        std::fs::create_dir_all(tmp.path().join("project/b/__tombstones/k2")).unwrap();
        std::fs::create_dir_all(tmp.path().join("project/a/normal")).unwrap();
        std::fs::write(
            tmp.path().join("project/a/__tombstones/k1/__deleted"),
            b"tomb1",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("project/b/__tombstones/k2/__deleted"),
            b"tomb2",
        )
        .unwrap();
        std::fs::write(tmp.path().join("project/a/normal/__value"), b"val1").unwrap();
        run(&["add", "."]);
        run(&["commit", "-q", "-m", "c1"]);
        let tip = run(&["rev-parse", "HEAD"]);

        // Pack ONLY commit + trees (exact shape of a `blob:none, deepen 1` pack).
        let revs = run(&["rev-list", "--objects", "--filter=blob:none", &tip]);
        let mut pack_child = Command::new("git")
            .current_dir(tmp.path())
            .args(["pack-objects", "--stdout", "-q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        pack_child
            .stdin
            .take()
            .unwrap()
            .write_all(revs.as_bytes())
            .unwrap();
        let pack = pack_child.wait_with_output().unwrap().stdout;

        let extracted: BTreeSet<String> = extract_tombstones_from_pack(&pack, &tip)
            .expect("pack decode")
            .into_iter()
            .collect();

        let ls = run(&["ls-tree", "-r", &tip]);
        let expected: BTreeSet<String> = ls
            .lines()
            .filter(|l| l.contains("/__tombstones/"))
            .map(|l| l.split_whitespace().nth(2).unwrap().to_owned())
            .collect();
        assert_eq!(expected.len(), 2);
        assert_eq!(extracted, expected);

        // Invalid or truncated packs return None cleanly for fallback.
        assert!(extract_tombstones_from_pack(b"not a pack", &tip).is_none());
        assert!(extract_tombstones_from_pack(&pack[..pack.len() / 2], &tip).is_none());

        // inspect_tip_pack must produce ls-tree -r -z --full-tree byte-for-byte
        // parity and accurately report root-commit has_parents == false.
        let info = inspect_tip_pack(&pack, &tip).expect("inspect_tip_pack root");
        assert!(!info.has_parents);
        assert_eq!(
            info.tree_oid,
            run(&["rev-parse", &format!("{tip}^{{tree}}")])
        );
        let git_ls_z = Command::new("git")
            .current_dir(tmp.path())
            .args(["ls-tree", "-r", "-z", "--full-tree", &tip])
            .output()
            .unwrap()
            .stdout;
        assert_eq!(info.listing, git_ls_z);

        // Second commit with parent must report has_parents == true.
        std::fs::write(tmp.path().join("project/a/normal/__value"), b"val2").unwrap();
        run(&["add", "."]);
        run(&["commit", "-q", "-m", "c2"]);
        let tip2 = run(&["rev-parse", "HEAD"]);
        let revs2 = run(&[
            "rev-list",
            "-n",
            "1",
            "--objects",
            "--filter=blob:none",
            &tip2,
        ]);
        let mut pack_child2 = Command::new("git")
            .current_dir(tmp.path())
            .args(["pack-objects", "--stdout", "-q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        pack_child2
            .stdin
            .take()
            .unwrap()
            .write_all(revs2.as_bytes())
            .unwrap();
        let pack2 = pack_child2.wait_with_output().unwrap().stdout;
        let info2 = inspect_tip_pack(&pack2, &tip2).expect("inspect_tip_pack child");
        assert!(info2.has_parents);
        let git_ls_z2 = Command::new("git")
            .current_dir(tmp.path())
            .args(["ls-tree", "-r", "-z", "--full-tree", &tip2])
            .output()
            .unwrap()
            .stdout;
        assert_eq!(info2.listing, git_ls_z2);
    }

    #[test]
    fn ofs_delta_header_roundtrips_with_gix_entry_parser() {
        let sizes = [0u64, 1, 15, 16, 127, 128, 16_384, 1_000_000];
        let distances = [
            1u64, 127, 128, 129, 255, 256, 16_511, 16_512, 16_513, 2_113_663, 2_113_664,
        ];
        for &size in &sizes {
            for &dist in &distances {
                let mut buf = Vec::new();
                encode_pack_ofs_delta_header(size, dist, &mut buf);
                let mut cursor = Cursor::new(buf.as_slice());
                let entry = gix::odb::pack::data::Entry::from_read(&mut cursor, dist + 100, 20)
                    .expect("valid OFS_DELTA header");
                assert_eq!(entry.header_size(), buf.len());
                assert_eq!(entry.decompressed_size, size);
                assert_eq!(
                    entry.header,
                    gix::odb::pack::data::entry::Header::OfsDelta {
                        base_distance: dist
                    }
                );
            }
        }
    }

    #[test]
    fn merge_cold_fetch_packs_dedups_tip_rewrites_ofs_deltas_and_passes_strict_index_pack() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |args: &[&str]| -> String {
            let out = Command::new("git")
                .current_dir(tmp.path())
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let pack_revs = |revs: &str| -> Vec<u8> {
            let mut child = Command::new("git")
                .current_dir(tmp.path())
                .args(["pack-objects", "--stdout", "--delta-base-offset", "-q"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(revs.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            out.stdout
        };

        run(&["init", "-q", "-b", "main"]);
        run(&["config", "user.email", "t@example.com"]);
        run(&["config", "user.name", "T"]);
        std::fs::create_dir_all(tmp.path().join("project/__tombstones/k1")).unwrap();
        std::fs::create_dir_all(tmp.path().join("project/a/normal")).unwrap();

        // Build several commits with shared long messages so `pack-objects --delta-base-offset`
        // emits real OFS_DELTA commit entries referencing both `tip` and earlier commits.
        let shared_msg = "shared commit payload for delta compression ".repeat(20);
        let mut commits = Vec::new();
        for i in 0..8 {
            std::fs::write(
                tmp.path().join("project/a/normal/__value"),
                format!("val-{i}"),
            )
            .unwrap();
            std::fs::write(
                tmp.path().join("project/__tombstones/k1/__value"),
                format!(r#"{{"timestamp":{},"email":"t@example.com"}}"#, 1000 + i),
            )
            .unwrap();
            run(&["add", "."]);
            run(&["commit", "-q", "-m", &format!("{shared_msg} #{i}")]);
            commits.push(run(&["rev-parse", "HEAD"]));
        }
        let tip = commits.last().unwrap().clone();

        let tip_revs = run(&[
            "rev-list",
            "-n",
            "1",
            "--objects",
            "--filter=blob:none",
            &tip,
        ]);
        let tip_pack = pack_revs(&tip_revs);

        let commits_revs = run(&["rev-list", "--objects", "--filter=tree:0", &tip]);
        let commits_pack = pack_revs(&commits_revs);

        let tip_info = inspect_tip_pack(&tip_pack, &tip).expect("inspect_tip_pack");
        assert!(tip_info.has_parents);
        assert_eq!(tip_info.tombstones.len(), 1);
        let tomb_oid = tip_info.tombstones.iter().next().unwrap().clone();
        let tomb_pack = pack_revs(&format!("{tomb_oid}\n"));

        let tip_count = pack_object_count(&tip_pack).unwrap();
        let commits_count = pack_object_count(&commits_pack).unwrap();
        let tomb_count = pack_object_count(&tomb_pack).unwrap();
        let merged = merge_cold_fetch_packs(
            &tip_pack,
            &tip_info.oid_to_offset,
            &[commits_pack.as_slice(), tomb_pack.as_slice()],
        )
        .expect("merge_cold_fetch_packs");

        // `tip` appears in both `tip_pack` and `commits_pack` and must be deduplicated once.
        assert_eq!(
            pack_object_count(&merged).unwrap(),
            tip_count + commits_count + tomb_count - 1
        );

        // Index the merged promisor pack into a fresh bare repo and verify every
        // entry's checksum, delta chain, and object hash with `git verify-pack`.
        let dest = tempfile::tempdir().unwrap();
        let out = Command::new("git")
            .current_dir(dest.path())
            .args(["init", "--bare", "-q"])
            .output()
            .unwrap();
        assert!(out.status.success());

        let mut idx = Command::new("git")
            .current_dir(dest.path())
            .args(["index-pack", "--stdin", "--promisor"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        idx.stdin.take().unwrap().write_all(&merged).unwrap();
        let idx_out = idx.wait_with_output().unwrap();
        assert!(
            idx_out.status.success(),
            "git index-pack --stdin --promisor failed: {}",
            String::from_utf8_lossy(&idx_out.stderr)
        );
        let pack_sha = String::from_utf8_lossy(&idx_out.stdout)
            .trim()
            .strip_prefix("pack\t")
            .expect("pack sha output")
            .to_owned();
        let verify = Command::new("git")
            .current_dir(dest.path())
            .args([
                "verify-pack",
                "-v",
                &format!("objects/pack/pack-{pack_sha}.idx"),
            ])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "git verify-pack failed: {}",
            String::from_utf8_lossy(&verify.stderr)
        );

        // Every commit, tip tree, and tombstone blob must resolve with exact contents.
        for c in &commits {
            let ty = Command::new("git")
                .current_dir(dest.path())
                .args(["cat-file", "-t", c])
                .output()
                .unwrap();
            assert!(ty.status.success());
            assert_eq!(String::from_utf8_lossy(&ty.stdout).trim(), "commit");
        }
        let blob = Command::new("git")
            .current_dir(dest.path())
            .args(["cat-file", "-p", &tomb_oid])
            .output()
            .unwrap();
        assert!(blob.status.success());
        assert_eq!(
            String::from_utf8_lossy(&blob.stdout),
            r#"{"timestamp":1007,"email":"t@example.com"}"#
        );

        // Also verify ColdPackMerger zero-copy disjoint verbatim append matches.
        let mut merger = ColdPackMerger::from_tip_pack(
            &tip_pack,
            &tip_info.oid_to_offset,
            tip_info.has_blobs,
            commits_pack.len() + tomb_pack.len(),
        )
        .expect("from_tip_pack");
        assert!(!merger.has_blobs);
        merger.append_dedup(&commits_pack).expect("append_dedup");
        assert!(!merger.has_blobs);
        merger
            .append_disjoint_verbatim(&tomb_pack)
            .expect("append_disjoint_verbatim");
        let merged_fast = merger.finalize().expect("finalize");
        assert_eq!(merged_fast, merged);

        // Invalid/truncated secondary packs return None cleanly for fallback.
        assert!(merge_cold_fetch_packs(&tip_pack, &tip_info.oid_to_offset, &[b"bad"]).is_none());
        assert!(
            merge_cold_fetch_packs(
                &tip_pack,
                &tip_info.oid_to_offset,
                &[&commits_pack[..commits_pack.len() / 2]],
            )
            .is_none()
        );
    }

    #[test]
    fn parse_negotiate_response_handles_ack_ready_acked_nak_and_err() {
        let oid = "a".repeat(40);
        // Empty valid pack (12-byte header + 20-byte trailer).
        let mut empty_pack = Vec::new();
        empty_pack.extend_from_slice(b"PACK\x00\x00\x00\x02\x00\x00\x00\x00");
        empty_pack.extend_from_slice(&[0u8; 20]);

        // 1. ACK + ready + delim + packfile -> Pack
        let mut buf = Vec::new();
        buf.extend(pkt(b"acknowledgments\n"));
        buf.extend(pkt(format!("ACK {oid}\n").as_bytes()));
        buf.extend(pkt(b"ready\n"));
        buf.extend_from_slice(b"0001");
        buf.extend(pkt(b"packfile\n"));
        let mut sideband = vec![1u8];
        sideband.extend_from_slice(&empty_pack);
        buf.extend(pkt(&sideband));
        buf.extend_from_slice(b"0000");
        match parse_negotiate_response_buf(&buf) {
            NegotiateResponse::Pack(p) => assert_eq!(p, empty_pack),
            _ => panic!("expected Pack"),
        }

        // 2. ACK without ready -> Acked
        let mut buf = Vec::new();
        buf.extend(pkt(b"acknowledgments\n"));
        buf.extend(pkt(format!("ACK {oid} common\n").as_bytes()));
        buf.extend_from_slice(b"0000");
        match parse_negotiate_response_buf(&buf) {
            NegotiateResponse::Acked(v) => assert_eq!(v, vec![oid.clone()]),
            _ => panic!("expected Acked"),
        }

        // 3. NAK -> Nak
        let mut buf = Vec::new();
        buf.extend(pkt(b"acknowledgments\n"));
        buf.extend(pkt(b"NAK\n"));
        buf.extend_from_slice(b"0000");
        assert!(matches!(
            parse_negotiate_response_buf(&buf),
            NegotiateResponse::Nak
        ));

        // 4. ERR -> Err
        let mut buf = Vec::new();
        buf.extend(pkt(b"ERR unknown object\n"));
        buf.extend_from_slice(b"0000");
        assert!(matches!(
            parse_negotiate_response_buf(&buf),
            NegotiateResponse::Err
        ));
    }

    #[test]
    fn tombstone_oids_from_listing_extracts_only_tombstone_blobs() {
        let b1 = "1".repeat(40);
        let b2 = "2".repeat(40);
        let b3 = "3".repeat(40);
        let b4 = "4".repeat(40);
        let mut listing = Vec::new();
        listing.extend_from_slice(format!("100644 blob {b1}\taa/bb/key\0").as_bytes());
        listing.extend_from_slice(
            format!("100644 blob {b2}\taa/bb/__tombstones/key/__deleted\0").as_bytes(),
        );
        listing.extend_from_slice(
            format!("100644 blob {b3}\t__tombstones/key/__deleted\0").as_bytes(),
        );
        listing.extend_from_slice(
            format!("160000 commit {b4}\taa/bb/__tombstones/key/__deleted\0").as_bytes(),
        );
        let oids = tombstone_oids_from_listing(&listing);
        assert_eq!(oids, BTreeSet::from([b2, b3]));
    }
}
