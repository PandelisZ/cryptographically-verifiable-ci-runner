//! Signing: in process with an unencrypted OpenSSH private key file, through
//! ssh-agent for a `.pub` whose private half the agent holds, else with
//! `ssh-keygen -Y sign`.

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};

use camino::{Utf8Path, Utf8PathBuf};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};

use crate::{Envelope, NAMESPACE, PAYLOAD_TYPE, Signature, Statement, b64_encode, pae};

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("serialising statement: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("running ssh-keygen: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("ssh-keygen -Y sign failed ({status}): {stderr}")]
    SshKeygen { status: String, stderr: String },
    #[error("ssh-keygen produced an unusable signature: {0}")]
    BadOutput(String),
    #[error("the signature is by {signed_by}, not by {named}, the key the signer is named by")]
    WrongKey { signed_by: String, named: String },
}

/// The SSHSIG hash `ssh-keygen -Y sign` uses for every kind of key
/// (OpenSSH's default `hashalg`, sha512, for ed25519, ECDSA and RSA alike).
pub(crate) const HASH: HashAlg = HashAlg::Sha512;

/// A signing key, read once and used for many signatures ([`SshSigner::load`]).
///
/// An unencrypted OpenSSH private key file of a kind ssh-key signs with
/// (ed25519, ECDSA P-256, P-384 and P-521) signs in process: no process
/// per signature, and the same SSHSIG ssh-keygen makes (byte for byte for
/// ed25519, whose signatures are deterministic). A `.pub` (or any public
/// key file) signs through ssh-agent over one long-lived connection per
/// thread. Everything else, and any signature the agent does not make,
/// goes to `ssh-keygen -Y sign` as before: encrypted keys, RSA keys (the
/// `rsa` crate's private-key operation is not constant-time,
/// RUSTSEC-2023-0071), PEM-format keys, security keys, key files readable
/// by others, key files ssh-keygen's parser would not read (CRLF line
/// ends), and a key whose public half is not the one its `.pub` (or the
/// caller, [`SshSigner::load_for`]) names: ssh-keygen decides about those,
/// and reports what is wrong.
pub struct SshSigner {
    path: Utf8PathBuf,
    how: How,
    /// The public key blob every signature must be made by
    /// ([`SshSigner::load_for`]).
    public: Option<Vec<u8>>,
}

enum How {
    Key(Box<PrivateKey>),
    #[cfg(unix)]
    Agent(Box<crate::agent::Agent>),
    SshKeygen,
}

impl std::fmt::Debug for SshSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let how = match &self.how {
            How::Key(_) => "in process",
            #[cfg(unix)]
            How::Agent(_) => "ssh-agent",
            How::SshKeygen => "ssh-keygen",
        };
        f.debug_struct("SshSigner")
            .field("path", &self.path)
            .field("how", &how)
            .finish()
    }
}

impl SshSigner {
    /// Read the key at `key_path` (a private key, or a `.pub` whose private
    /// half is held by ssh-agent). Never fails: a key that cannot be used in
    /// process or through the agent signs with ssh-keygen, which reports
    /// what is wrong with it.
    pub fn load(key_path: &Utf8Path) -> SshSigner {
        Self::load_inner(key_path, None)
    }

    /// [`SshSigner::load`] for signatures that must be made by the public
    /// key `public` (its SSH wire-format blob, the one the caller names the
    /// signer by). A key file or agent key whose public half is another
    /// signs with ssh-keygen, which refuses a private key that does not
    /// match its `.pub`; no signature is made in process or by the agent
    /// with a key other than `public`.
    pub fn load_for(key_path: &Utf8Path, public: &[u8]) -> SshSigner {
        Self::load_inner(key_path, Some(public))
    }

    fn load_inner(key_path: &Utf8Path, public: Option<&[u8]>) -> SshSigner {
        let how = match read_key_file_with_mode(key_path.as_std_path()) {
            Ok((bytes, mode)) if bytes.starts_with(b"-----BEGIN") => in_process_key(&bytes, mode)
                .filter(|k| signs_as(k.public_key(), key_path, public))
                .map_or(How::SshKeygen, |k| How::Key(Box::new(k))),
            Ok((bytes, _mode)) => agent_for(&bytes, public).unwrap_or(How::SshKeygen),
            Err(_) => How::SshKeygen,
        };
        SshSigner {
            path: key_path.to_owned(),
            how,
            public: public.map(<[u8]>::to_vec),
        }
    }

    /// Whether signatures are made in this process (no ssh-keygen, no agent).
    pub fn in_process(&self) -> bool {
        matches!(self.how, How::Key(_))
    }

    /// Whether signatures are asked of ssh-agent: a public key with an
    /// agent, until the agent fails to sign once (then ssh-keygen signs).
    pub fn uses_agent(&self) -> bool {
        #[cfg(unix)]
        if let How::Agent(a) = &self.how {
            return !a.has_failed();
        }
        false
    }

    /// Serialise `statement` to JSON once, then sign those exact bytes.
    pub fn sign_statement(&self, statement: &Statement) -> Result<Envelope, SignError> {
        let payload = serde_json::to_vec(statement)?;
        self.sign_payload(&payload)
    }

    /// Sign arbitrary in-toto payload bytes (payload type [`PAYLOAD_TYPE`]).
    /// The signature is re-checked in Rust before it is returned, and with
    /// [`SshSigner::load_for`] refused when another key made it.
    pub fn sign_payload(&self, payload: &[u8]) -> Result<Envelope, SignError> {
        let _s = vci_core::span!(debug, "vci.attest.sign_payload", bytes = payload.len());
        let message = pae(PAYLOAD_TYPE, payload);
        let pem = match &self.how {
            How::Key(k) => match k
                .sign(NAMESPACE, HASH, &message)
                .and_then(|s| s.to_pem(LineEnding::LF))
            {
                Ok(pem) => pem,
                Err(_) => ssh_keygen_sign(&message, &self.path)?,
            },
            #[cfg(unix)]
            How::Agent(a) => match a.sign(&message) {
                Some(pem) => pem,
                None => ssh_keygen_sign(&message, &self.path)?,
            },
            How::SshKeygen => ssh_keygen_sign(&message, &self.path)?,
        };
        envelope(payload, &message, pem, self.public.as_deref())
    }
}

/// The private key in `bytes` when it can sign in process: an unencrypted
/// OpenSSH key of a kind ssh-key signs with, in a file only its owner can
/// read (ssh-keygen refuses or warns about others), whose trial signature
/// verifies. A file with a carriage return is left to ssh-keygen: its
/// parser wants the armor's first line to end in a bare newline, and finds
/// no key in a CRLF file, which ssh-key would read.
fn in_process_key(bytes: &[u8], mode: Option<u32>) -> Option<PrivateKey> {
    #[cfg(unix)]
    {
        if mode? & 0o077 != 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    if !bytes.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n") || bytes.contains(&b'\r') {
        return None;
    }
    let key = match PrivateKey::from_openssh(bytes) {
        Ok(key) => key,
        Err(_) => PrivateKey::from_openssh(widened_ecdsa_scalar(bytes)?).ok()?,
    };
    if key.is_encrypted()
        || !matches!(
            key.algorithm(),
            Algorithm::Ed25519 | Algorithm::Ecdsa { .. }
        )
    {
        return None;
    }
    let trial = key.sign(NAMESPACE, HASH, b"vci").ok()?;
    key.public_key().verify(NAMESPACE, b"vci", &trial).ok()?;
    Some(key)
}

/// The unencrypted OpenSSH private key file `bytes` again with its ECDSA
/// private scalar written at the curve's full width, for ssh-key to read.
/// OpenSSH writes the scalar as an mpint, which has no leading zero bytes,
/// and ssh-key 0.6 reads only the full width (or one zero byte more): a
/// P-521 scalar's first byte is zero about half the time, so about half of
/// ssh-keygen's P-521 keys, and one P-256 or P-384 key in 256, signed with
/// ssh-keygen, not in process. `None` for any other file, or one already
/// at full width.
fn widened_ecdsa_scalar(bytes: &[u8]) -> Option<String> {
    const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";
    let text = std::str::from_utf8(bytes).ok()?;
    let body = text.trim().strip_prefix(BEGIN)?.strip_suffix(END)?;
    let blob = crate::b64_decode(&body.split_whitespace().collect::<String>()).ok()?;

    let rest = blob.strip_prefix(b"openssh-key-v1\0")?;
    let (cipher, rest) = take_string(rest)?;
    let (kdf, rest) = take_string(rest)?;
    let (kdf_options, rest) = take_string(rest)?;
    let (count, rest) = rest.split_first_chunk::<4>()?;
    let (public, rest) = take_string(rest)?;
    let (private, rest) = take_string(rest)?;
    if cipher != b"none" || kdf != b"none" || u32::from_be_bytes(*count) != 1 || !rest.is_empty() {
        return None;
    }

    let (checks, p) = private.split_first_chunk::<8>()?;
    let (kind, p) = take_string(p)?;
    let width = match kind {
        b"ecdsa-sha2-nistp256" => 32,
        b"ecdsa-sha2-nistp384" => 48,
        b"ecdsa-sha2-nistp521" => 66,
        _ => return None,
    };
    let (curve, p) = take_string(p)?;
    let (point, p) = take_string(p)?;
    let (scalar, p) = take_string(p)?;
    let (comment, _padding) = take_string(p)?;
    let first = scalar.iter().position(|b| *b != 0)?;
    let digits = &scalar[first..];
    if digits.len() >= width {
        return None;
    }
    let mut wide = vec![0u8; width - digits.len()];
    wide.extend_from_slice(digits);

    let mut inner = checks.to_vec();
    for field in [kind, curve, point, wide.as_slice(), comment] {
        put_string(&mut inner, field);
    }
    // The private section's padding (1, 2, 3, ...) to the cipher's block,
    // 8 bytes for "none".
    let mut pad = 1u8;
    while inner.len() % 8 != 0 {
        inner.push(pad);
        pad += 1;
    }
    let mut out = b"openssh-key-v1\0".to_vec();
    for field in [cipher, kdf, kdf_options] {
        put_string(&mut out, field);
    }
    out.extend_from_slice(count);
    put_string(&mut out, public);
    put_string(&mut out, &inner);

    let encoded = crate::b64_encode(&out);
    let mut pem = format!("{BEGIN}\n");
    for line in encoded.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(line).ok()?);
        pem.push('\n');
    }
    pem.push_str(END);
    pem.push('\n');
    Some(pem)
}

/// An SSH `string` at the start of `b`, and what follows it.
fn take_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = b.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    (rest.len() >= len).then(|| rest.split_at(len))
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Whether the private key whose public half is `key` (read from
/// `path`) signs as ssh-keygen would sign with `path`: `path.pub`, when
/// there is one, holds the same key (ssh-keygen reads the public key from
/// it, and refuses a private key that does not match), and so does
/// `public` when the caller names one. Anything else is left to
/// ssh-keygen.
fn signs_as(key: &PublicKey, path: &Utf8Path, public: Option<&[u8]>) -> bool {
    let Ok(blob) = key.to_bytes() else {
        return false;
    };
    if public.is_some_and(|p| p != blob.as_slice()) {
        return false;
    }
    let pub_path = format!("{path}.pub");
    match read_key_file_with_mode(std::path::Path::new(&pub_path)) {
        Ok((bytes, _)) => public_key_in(&bytes).is_some_and(|k| k.key_data() == key.key_data()),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// The public key on the first line of `bytes` that is neither blank nor a
/// comment (an OpenSSH public key file).
fn public_key_in(bytes: &[u8]) -> Option<PublicKey> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))?;
    PublicKey::from_openssh(line.trim()).ok()
}

/// ssh-agent for the public key in `bytes` (when it is `public`, if the
/// caller names one), when there is an agent.
fn agent_for(bytes: &[u8], public: Option<&[u8]>) -> Option<How> {
    #[cfg(unix)]
    {
        let key = public_key_in(bytes)?;
        if let Some(p) = public
            && key.to_bytes().ok()?.as_slice() != p
        {
            return None;
        }
        crate::agent::Agent::new(key).map(|a| How::Agent(Box::new(a)))
    }
    #[cfg(not(unix))]
    {
        let _ = (bytes, public);
        None
    }
}

/// Serialise `statement` to JSON once, then sign those exact bytes.
pub fn sign_statement(statement: &Statement, key_path: &Utf8Path) -> Result<Envelope, SignError> {
    let payload = serde_json::to_vec(statement)?;
    sign_payload(&payload, key_path)
}

/// Sign arbitrary in-toto payload bytes (payload type [`PAYLOAD_TYPE`]) with
/// the key at `key_path`, read for this one signature ([`SshSigner`] reads it
/// once for many). `key_path` may be a private key, or a `.pub` whose
/// private half is held by ssh-agent. The produced signature is re-checked in
/// Rust before it is returned.
pub fn sign_payload(payload: &[u8], key_path: &Utf8Path) -> Result<Envelope, SignError> {
    SshSigner::load(key_path).sign_payload(payload)
}

/// `ssh-keygen -Y sign -n vci-attest -f <key>` with `message` on stdin: the
/// SSHSIG PEM text.
fn ssh_keygen_sign(message: &[u8], key_path: &Utf8Path) -> Result<String, SignError> {
    let _s = vci_core::span!(info, "vci.attest.ssh_keygen_spawn", bytes = message.len());
    // A private key on disk is used as it is: ssh-keygen consults ssh-agent
    // first whenever SSH_AUTH_SOCK is set, and an agent that asks a person
    // to approve each signature (1Password's does) refuses an unattended
    // run (`agent refused operation`, `communication with agent failed`),
    // although the key file needs nobody. Only a `.pub` needs the agent.
    let private_key_on_disk = read_key_file_with_mode(key_path.as_std_path())
        .map(|(b, _)| b.starts_with(b"-----BEGIN"))
        .unwrap_or(false);
    let mut command = Command::new("ssh-keygen");
    if private_key_on_disk {
        command.env_remove("SSH_AUTH_SOCK");
    }
    let mut child = command
        .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
        .arg(key_path.as_std_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Feed stdin from a thread so a large message can't deadlock against a
    // full stdout/stderr pipe.
    let mut stdin = child.stdin.take().expect("stdin piped");
    let message = message.to_vec();
    let writer = std::thread::spawn(move || {
        let r = stdin.write_all(&message);
        drop(stdin);
        r
    });
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .expect("stdout piped")
        .read_to_end(&mut stdout)?;
    let status = child.wait()?;
    let stderr = stderr_reader.join().unwrap_or_default();
    let write_result = writer
        .join()
        .map_err(|_| SignError::BadOutput("stdin writer panicked".into()))?;

    if !status.success() {
        return Err(SignError::SshKeygen {
            status: status.to_string(),
            stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
        });
    }
    write_result?;
    String::from_utf8(stdout).map_err(|_| SignError::BadOutput("signature is not UTF-8".into()))
}

/// Check the SSHSIG `pem` over `message` (its namespace, the signature
/// against the key it names, and that key against `named` when given),
/// then wrap it with `payload` as an envelope.
fn envelope(
    payload: &[u8],
    message: &[u8],
    pem: String,
    named: Option<&[u8]>,
) -> Result<Envelope, SignError> {
    let _s = vci_core::span!(debug, "vci.attest.check_signature");
    let sshsig = SshSig::from_pem(pem.as_bytes())
        .map_err(|e| SignError::BadOutput(format!("parse SSHSIG: {e}")))?;
    if sshsig.namespace() != NAMESPACE {
        return Err(SignError::BadOutput(format!(
            "unexpected namespace {:?}",
            sshsig.namespace()
        )));
    }
    let public = PublicKey::new(sshsig.public_key().clone(), "");
    public
        .verify(NAMESPACE, message, &sshsig)
        .map_err(|e| SignError::BadOutput(format!("self-check failed: {e}")))?;
    if let Some(named) = named
        && public.to_bytes().ok().as_deref() != Some(named)
    {
        return Err(SignError::WrongKey {
            signed_by: public.fingerprint(HashAlg::Sha256).to_string(),
            named: PublicKey::from_bytes(named).map_or_else(
                |_| "an unreadable public key".to_owned(),
                |k| k.fingerprint(HashAlg::Sha256).to_string(),
            ),
        });
    }

    Ok(Envelope {
        payload_type: PAYLOAD_TYPE.to_string(),
        payload: b64_encode(payload),
        signatures: vec![Signature {
            keyid: sshsig.public_key().fingerprint(HashAlg::Sha256).to_string(),
            sig: b64_encode(pem.as_bytes()),
        }],
    })
}

const MAX_KEY_FILE_BYTES: usize = 1024 * 1024;

/// Read a key file and (on Unix) its `st_mode` from the same opened descriptor.
/// On Linux (`x86_64`/`aarch64`), uses `SYS_openat` + `SYS_fstat` + pre-sized
/// `SYS_pread64` so zero `statx` syscalls are emitted and permission checks
/// inspect the exact fd that was read (no TOCTOU window).
fn read_key_file_with_mode(path: &std::path::Path) -> std::io::Result<(Vec<u8>, Option<u32>)> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_raw::read_regular_file_with_mode(path, MAX_KEY_FILE_BYTES)
            .map(|(bytes, mode)| (bytes, Some(mode)))
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let mut f = std::fs::File::open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            Some(meta.permissions().mode())
        };
        #[cfg(not(unix))]
        let mode = None;
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        f.read_to_end(&mut bytes)?;
        Ok((bytes, mode))
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_raw {
    use std::ffi::{CString, c_long};
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    #[cfg(target_arch = "x86_64")]
    const SYS_FSTAT: c_long = 5;
    #[cfg(target_arch = "aarch64")]
    const SYS_FSTAT: c_long = 80;

    #[cfg(target_arch = "x86_64")]
    const SYS_PREAD64: c_long = 17;
    #[cfg(target_arch = "aarch64")]
    const SYS_PREAD64: c_long = 67;

    #[cfg(target_arch = "x86_64")]
    const SYS_OPENAT: c_long = 257;
    #[cfg(target_arch = "aarch64")]
    const SYS_OPENAT: c_long = 56;

    const AT_FDCWD: RawFd = -100;
    const OPEN_NONBLOCK_CLOEXEC: c_long = 0x0000_0800 | 0x0008_0000;
    const S_IFMT: u32 = 0o170_000;
    const S_IFDIR: u32 = 0o040_000;
    const S_IFREG: u32 = 0o100_000;
    const EISDIR: i32 = 21;

    #[cfg(target_arch = "x86_64")]
    #[repr(C)]
    struct LinuxStat {
        st_dev: u64,
        st_ino: u64,
        st_nlink: u64,
        st_mode: u32,
        st_uid: u32,
        st_gid: u32,
        _pad0: u32,
        st_rdev: u64,
        st_size: i64,
        st_blksize: i64,
        st_blocks: i64,
        st_atime: i64,
        st_atime_nsec: i64,
        st_mtime: i64,
        st_mtime_nsec: i64,
        st_ctime: i64,
        st_ctime_nsec: i64,
        _unused: [i64; 3],
    }

    #[cfg(target_arch = "x86_64")]
    const _: () = assert!(std::mem::size_of::<LinuxStat>() == 144);

    #[cfg(target_arch = "aarch64")]
    #[repr(C)]
    struct LinuxStat {
        st_dev: u64,
        st_ino: u64,
        st_mode: u32,
        st_nlink: u32,
        st_uid: u32,
        st_gid: u32,
        st_rdev: u64,
        _pad1: u64,
        st_size: i64,
        st_blksize: i32,
        _pad2: i32,
        st_blocks: i64,
        st_atime: i64,
        st_atime_nsec: i64,
        st_mtime: i64,
        st_mtime_nsec: i64,
        st_ctime: i64,
        st_ctime_nsec: i64,
        _unused: [u32; 2],
    }

    #[cfg(target_arch = "aarch64")]
    const _: () = assert!(std::mem::size_of::<LinuxStat>() == 128);

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    fn openat_readonly(path: &Path) -> std::io::Result<std::fs::File> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid path for openat",
            ));
        }
        let fd = if bytes.len() < 512 {
            let mut stack = MaybeUninit::<[u8; 512]>::uninit();
            let ptr = stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `bytes.len() < 512`, so copying `bytes` + NUL stays within `stack`.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
                *ptr.add(bytes.len()) = 0;
                syscall(
                    SYS_OPENAT,
                    AT_FDCWD,
                    ptr.cast_const(),
                    OPEN_NONBLOCK_CLOEXEC,
                    0 as c_long,
                )
            }
        } else {
            let cstr = CString::new(bytes).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior NUL in path")
            })?;
            // SAFETY: `cstr` is a valid NUL-terminated path.
            unsafe {
                syscall(
                    SYS_OPENAT,
                    AT_FDCWD,
                    cstr.as_ptr(),
                    OPEN_NONBLOCK_CLOEXEC,
                    0 as c_long,
                )
            }
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let raw = RawFd::try_from(fd)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "fd out of range"))?;
        // SAFETY: `SYS_openat` returned a fresh owned descriptor.
        Ok(unsafe { std::fs::File::from_raw_fd(raw) })
    }

    fn fstat_fd(fd: RawFd) -> std::io::Result<LinuxStat> {
        let mut st = MaybeUninit::<LinuxStat>::uninit();
        // SAFETY: `fd` is open and `st` matches the kernel `struct stat` ABI.
        let rc = unsafe { syscall(SYS_FSTAT, fd, st.as_mut_ptr()) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `SYS_fstat` initialized `st` on success.
        Ok(unsafe { st.assume_init() })
    }

    fn pread64_fd(fd: RawFd, buf: *mut u8, len: usize, offset: i64) -> std::io::Result<usize> {
        loop {
            // SAFETY: `fd` is open and `[buf, buf + len)` is valid writable memory.
            let n = unsafe { syscall(SYS_PREAD64, fd, buf, len, offset) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return usize::try_from(n).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid pread64 count")
            });
        }
    }

    pub(super) fn read_regular_file_with_mode(
        path: &Path,
        max_bytes: usize,
    ) -> std::io::Result<(Vec<u8>, u32)> {
        let file = openat_readonly(path)?;
        let fd = file.as_raw_fd();
        let st = fstat_fd(fd)?;
        let kind = st.st_mode & S_IFMT;
        if kind == S_IFDIR {
            return Err(std::io::Error::from_raw_os_error(EISDIR));
        }
        if kind != S_IFREG {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let expected = usize::try_from(st.st_size).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid file size")
        })?;
        if expected > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "key file exceeds size limit",
            ));
        }

        if expected == 0 {
            let mut probe = [0u8; 64];
            let n = pread64_fd(fd, probe.as_mut_ptr(), probe.len(), 0)?;
            if n == 0 {
                return Ok((Vec::new(), st.st_mode));
            }
            let mut out = Vec::with_capacity(n.saturating_mul(2).min(max_bytes));
            out.extend_from_slice(&probe[..n]);
            let mut offset = n;
            let mut chunk = [0u8; 4096];
            loop {
                let got = pread64_fd(fd, chunk.as_mut_ptr(), chunk.len(), offset as i64)?;
                if got == 0 {
                    break;
                }
                if out.len().saturating_add(got) > max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "key file exceeds size limit",
                    ));
                }
                out.extend_from_slice(&chunk[..got]);
                offset += got;
            }
            return Ok((out, st.st_mode));
        }

        let req = expected.saturating_add(1);
        let mut buf: Vec<u8> = Vec::with_capacity(req);
        let first = pread64_fd(fd, buf.as_mut_ptr(), req, 0)?;
        // SAFETY: `pread64_fd` initialized the first `first` bytes of `buf`.
        unsafe { buf.set_len(first) };
        if first == expected {
            return Ok((buf, st.st_mode));
        }
        if first > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "key file exceeds size limit",
            ));
        }
        let mut offset = first;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let got = pread64_fd(fd, chunk.as_mut_ptr(), chunk.len(), offset as i64)?;
            if got == 0 {
                break;
            }
            if buf.len().saturating_add(got) > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "key file exceeds size limit",
                ));
            }
            buf.extend_from_slice(&chunk[..got]);
            offset += got;
        }
        Ok((buf, st.st_mode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_ed25519_key(dir: &Utf8Path, name: &str, mode: u32) -> (Utf8PathBuf, PrivateKey) {
        let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519).unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, pem.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        (p, key)
    }

    #[cfg(unix)]
    #[test]
    fn key_read_permission_checks_and_symlink_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();

        let (owner_only, key) = write_ed25519_key(&dir, "id_ed25519", 0o600);
        let pub_line = key.public_key().to_openssh().unwrap();
        std::fs::write(format!("{owner_only}.pub"), format!("{pub_line}\n")).unwrap();

        let signer = SshSigner::load(&owner_only);
        assert!(signer.in_process(), "0600 ed25519 key must sign in process");
        let env_direct = signer.sign_payload(b"hello-vci").unwrap();

        // Symlink to a 0600 key signs in process with byte-identical ed25519 output.
        let sym_good = dir.join("sym_good");
        std::os::unix::fs::symlink(&owner_only, &sym_good).unwrap();
        let signer_sym = SshSigner::load(&sym_good);
        assert!(
            signer_sym.in_process(),
            "symlink to 0600 key must sign in process"
        );
        let env_sym = signer_sym.sign_payload(b"hello-vci").unwrap();
        assert_eq!(env_direct, env_sym);

        // Group/other-readable keys (both direct and via symlink) must NOT sign in process.
        for (label, mode) in [("group_r", 0o640), ("other_r", 0o604), ("world_r", 0o644)] {
            let (bad_key, _) = write_ed25519_key(&dir, label, mode);
            assert!(
                !SshSigner::load(&bad_key).in_process(),
                "{label} ({mode:o}) must not sign in process"
            );
            let bad_sym = dir.join(format!("sym_{label}"));
            std::os::unix::fs::symlink(&bad_key, &bad_sym).unwrap();
            assert!(
                !SshSigner::load(&bad_sym).in_process(),
                "symlink to {label} ({mode:o}) must not sign in process"
            );
        }

        // Dangling symlink and directory path must fail closed to ssh-keygen fallback.
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("absent_target"), &dangling).unwrap();
        assert!(!SshSigner::load(&dangling).in_process());
        assert!(!SshSigner::load(&dir).in_process());

        // Mismatched .pub next to symlink must reject in-process signing.
        let (_, other_key) = write_ed25519_key(&dir, "other", 0o600);
        let other_pub = other_key.public_key().to_openssh().unwrap();
        std::fs::write(format!("{sym_good}.pub"), format!("{other_pub}\n")).unwrap();
        assert!(!SshSigner::load(&sym_good).in_process());
    }

    #[test]
    fn read_key_file_with_mode_handles_empty_missing_directory_and_multichunk() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();

        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        let (bytes, mode) = read_key_file_with_mode(empty.as_std_path()).unwrap();
        assert!(bytes.is_empty());
        #[cfg(unix)]
        assert!(mode.is_some());
        #[cfg(not(unix))]
        let _ = mode;

        let large = dir.join("large");
        let expected = vec![b'A'; 80 * 1024];
        std::fs::write(&large, &expected).unwrap();
        let (got, _) = read_key_file_with_mode(large.as_std_path()).unwrap();
        assert_eq!(got, expected);

        let missing = read_key_file_with_mode(dir.join("missing").as_std_path()).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);

        assert!(read_key_file_with_mode(dir.as_std_path()).is_err());
    }
}
