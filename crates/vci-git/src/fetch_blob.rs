//! Prefetch blob download that starts the protocol v2 advertisement early.
//!
//! `git fetch` of the plan's blobs spends one round trip on
//! `GET info/refs` and a second on `POST git-upload-pack`. The
//! advertisement does not need the object ids, so a plan starts it once
//! it knows it will prefetch, while the repository id and the prefetch
//! setup run. The later fetch posts the wants on that same connection
//! and indexes the pack. A remote that is not HTTPS, a failed
//! advertisement, or a pack that does not hold the wanted blobs falls
//! back to `git fetch`.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use camino::Utf8Path;

/// One in-flight advertisement and the connection that will carry the fetch.
pub struct PendingAdvertisement {
    tx: Mutex<Option<Sender<Command>>>,
}

enum Command {
    Fetch {
        oids: Vec<String>,
        reply: Sender<Result<Vec<u8>, String>>,
    },
}

fn slot() -> &'static Mutex<BTreeMap<String, Arc<PendingAdvertisement>>> {
    static SLOT: OnceLock<Mutex<BTreeMap<String, Arc<PendingAdvertisement>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Start the advertisement for `url` unless one is already running for
/// `root`. Does nothing for a remote that is not HTTPS.
pub fn begin(root: &Utf8Path, url: &str) {
    let Some(target) = Target::parse(url) else {
        return;
    };
    let mut guard = slot().lock().unwrap_or_else(|p| p.into_inner());
    if guard.contains_key(root.as_str()) {
        return;
    }
    let (tx, rx) = mpsc::channel();
    let pending = Arc::new(PendingAdvertisement {
        tx: Mutex::new(Some(tx)),
    });
    guard.insert(root.as_str().to_owned(), pending);
    drop(guard);
    std::thread::Builder::new()
        .name("vci-blob-advert".into())
        .spawn(move || worker(target, rx))
        .ok();
}

/// Take the advertisement started for `root`, if [`begin`] started one.
pub fn take(root: &Utf8Path) -> Option<Arc<PendingAdvertisement>> {
    slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(root.as_str())
}

impl PendingAdvertisement {
    /// Post `oids` on the advertised connection and return the pack bytes.
    pub fn fetch_pack(&self, oids: &[String]) -> Result<Vec<u8>, String> {
        let tx = self
            .tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or_else(|| "blob advertisement was already used".to_owned())?;
        let (reply, rx) = mpsc::channel();
        tx.send(Command::Fetch {
            oids: oids.to_vec(),
            reply,
        })
        .map_err(|_| "blob advertisement stopped".to_owned())?;
        rx.recv_timeout(Duration::from_secs(60))
            .map_err(|_| "blob advertisement timed out".to_owned())?
    }
}

impl Drop for PendingAdvertisement {
    fn drop(&mut self) {
        // Dropping the sender unblocks a worker that is still waiting.
        let _ = self.tx.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

struct Target {
    host: String,
    port: u16,
    path: String,
    authorization: Option<String>,
}

impl Target {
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
            path: format!("/{path}"),
            authorization,
        })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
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

fn worker(target: Target, rx: Receiver<Command>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return,
    };
    runtime.block_on(async move {
        let mut session = match Session::connect(&target).await {
            Ok(session) => session,
            Err(_) => return,
        };
        if session.advertise(&target).await.is_err() {
            return;
        }
        let Ok(Command::Fetch { oids, reply }) = rx.recv() else {
            return;
        };
        let result = session.fetch(&target, &oids).await;
        let _ = reply.send(result);
    });
}

struct Session {
    client: h2::client::SendRequest<Bytes>,
    _connection: tokio::task::JoinHandle<()>,
}

impl Session {
    async fn connect(target: &Target) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| e.to_string())?;
        let tls = connector
            .connect(name, tcp)
            .await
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

    async fn advertise(&mut self, target: &Target) -> Result<(), String> {
        let path = format!(
            "{}/info/refs?service=git-upload-pack",
            target.path.trim_end_matches('/')
        );
        let body = self
            .exchange(target, "GET", &path, None, Bytes::new())
            .await?;
        let text = String::from_utf8_lossy(&body);
        if !text.contains("version 2") || !text.contains("fetch=") {
            return Err("remote did not advertise protocol v2 fetch".to_owned());
        }
        Ok(())
    }

    async fn fetch(&mut self, target: &Target, oids: &[String]) -> Result<Vec<u8>, String> {
        let path = format!("{}/git-upload-pack", target.path.trim_end_matches('/'));
        let body = self
            .exchange(
                target,
                "POST",
                &path,
                Some("application/x-git-upload-pack-request"),
                Bytes::from(fetch_request(oids)),
            )
            .await?;
        pack_from_fetch_response(&body)
    }

    async fn exchange(
        &mut self,
        target: &Target,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<Vec<u8>, String> {
        let uri = format!("https://{}{}", target.host, path);
        let mut builder = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("user-agent", "git/2.43.0")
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
        let response = response.await.map_err(|e| e.to_string())?;
        if response.status() != http::StatusCode::OK {
            return Err(format!("git HTTP {}", response.status()));
        }
        let mut stream = response.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let _ = stream.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

fn pkt(payload: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", payload.len() + 4).into_bytes();
    out.extend_from_slice(payload);
    out
}

fn fetch_request(oids: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(pkt(b"command=fetch\n"));
    out.extend(pkt(b"agent=git/2.43.0\n"));
    out.extend(pkt(b"object-format=sha1\n"));
    out.extend_from_slice(b"0001");
    for oid in oids {
        out.extend(pkt(format!("want {oid}\n").as_bytes()));
    }
    out.extend(pkt(b"done\n"));
    out.extend_from_slice(b"0000");
    out
}

/// The pack bytes of a protocol v2 fetch response.
pub fn pack_from_fetch_response(resp: &[u8]) -> Result<Vec<u8>, String> {
    let mut i = 0;
    let mut pack = Vec::new();
    let mut saw_pack = false;
    while i + 4 <= resp.len() {
        let header = std::str::from_utf8(&resp[i..i + 4]).map_err(|e| e.to_string())?;
        let n = usize::from_str_radix(header, 16).map_err(|e| e.to_string())?;
        if n == 0 || n == 1 || n == 2 {
            i += 4;
            continue;
        }
        if n < 4 || i + n > resp.len() {
            return Err("truncated fetch response".to_owned());
        }
        let payload = &resp[i + 4..i + n];
        i += n;
        if !saw_pack {
            if payload.starts_with(b"packfile") {
                saw_pack = true;
            } else if payload.starts_with(b"ERR ") {
                return Err(String::from_utf8_lossy(payload).into_owned());
            }
            continue;
        }
        if payload.is_empty() {
            continue;
        }
        match payload[0] {
            1 => pack.extend_from_slice(&payload[1..]),
            2 => {}
            3 => return Err(String::from_utf8_lossy(&payload[1..]).into_owned()),
            _ => return Err("unexpected fetch sideband".to_owned()),
        }
    }
    if !saw_pack || pack.len() < 4 || &pack[..4] != b"PACK" {
        return Err("fetch response had no pack".to_owned());
    }
    Ok(pack)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sideband_pack() {
        let mut resp = Vec::new();
        resp.extend(pkt(b"packfile\n"));
        let mut band = vec![1];
        band.extend_from_slice(b"PACK");
        band.extend_from_slice(&[0, 0, 0, 2]);
        resp.extend(pkt(&band));
        resp.extend_from_slice(b"0000");
        let pack = pack_from_fetch_response(&resp).unwrap();
        assert_eq!(&pack[..4], b"PACK");
    }

    #[test]
    fn parses_https_remote_without_keeping_userinfo_in_the_host() {
        let target = Target::parse("https://user:secret@github.com/owner/repo.git").unwrap();
        assert_eq!(target.host, "github.com");
        assert_eq!(target.path, "/owner/repo.git");
        assert!(target.authorization.is_some());
        assert!(Target::parse("git@github.com:owner/repo.git").is_none());
    }
}
