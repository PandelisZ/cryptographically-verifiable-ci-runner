# Crate contracts

These interfaces are fixed so crates can be built in parallel. Extend them if needed, but don't rename or remove what is listed. Read `docs/PLAN.md` for the full design.

General rules: errors via `thiserror` enums in library crates; hashes are lowercase hex strings; all serde types derive `Serialize, Deserialize, Debug, Clone, PartialEq, Eq`; JSON field names are camelCase.

## vci-core (no dependency on other workspace crates)

```rust
pub struct RepoPath(String);              // repo-relative, '/' separators, no '..', no leading '/'
impl RepoPath {
    pub fn new(s: &str) -> Result<Self, PathError>;
    pub fn from_abs(repo_root: &Utf8Path, abs: &Utf8Path) -> Result<Self, PathError>; // Err if outside repo
    pub fn as_str(&self) -> &str;
}

pub enum EntryKind { File, Symlink, Absent, DirListing, Dir, Excluded }   // Dir: a real directory, type only (hash = blake3("dir"), size 0)
                                                                   // Excluded: build output (never an input; left out of its parent's DirListing; hash = blake3("excluded"), size 0, never compared)
pub struct InputEntry { pub path: RepoPath, pub kind: EntryKind, pub exec: bool, pub size: u64, pub hash: String }
pub struct External { pub name: String, pub version: String }
pub struct EnvEntry { pub key: String, pub hash: String }   // blake3 of value; ABSENT_HASH if unset

pub enum Observation { Read, Probe, ReadDir, Stat, Exclude }  // what the collector saw; Stat: type only (file -> File, dir -> Dir); Exclude -> Excluded

pub struct InputManifest { pub entries: Vec<InputEntry>, pub externals: Vec<External>, pub env: Vec<EnvEntry> }
impl InputManifest {
    /// Build from observations by hashing the working tree. Sorts and dedups.
    pub fn capture(repo_root: &Utf8Path, observed: &[(RepoPath, Observation)], externals: Vec<External>, env_keys: &[String]) -> Result<Self, ManifestError>;
    /// Deterministic blake3 root as described in PLAN.md "Data model".
    pub fn root(&self) -> String;
    /// Re-hash the same paths/kinds/env keys from `repo_root` + current env and list differences. Externals are compared by the caller.
    pub fn diff_against_checkout(&self, repo_root: &Utf8Path) -> Result<Vec<Mismatch>, ManifestError>;
    /// Err if two entry paths collide under case folding.
    pub fn check_case_collisions(&self) -> Result<(), ManifestError>;
}
pub struct Mismatch { pub what: String, pub expected: String, pub actual: String }

pub struct Toolchain {                  // adapter-specific; unused fields are empty and omitted from JSON
    pub node: String, pub vitest: String, pub vite: String,              // Vitest
    pub python: String, pub implementation: String, pub pytest: String,  // pytest (python = major.minor.patch)
    pub python_libs: String,          // pytest: "sqlite=<ver>;openssl=<OPENSSL_VERSION>" (not compared under the base policy's libraries = "any")
    pub python_dists: Vec<String>,    // pytest: every installed distribution, sorted "name==version"
    pub go: String,                   // Go: go env GOVERSION
    pub go_env: Vec<String>,          // Go: sorted "KEY=value" of effective CGO_ENABLED, GODEBUG, GOEXPERIMENT, GOFIPS140, GOFLAGS, GOWORK (project-relative)
    pub go_arch_level: String,        // Go: "GOARM64=v8.0" / "GOAMD64=v1" ...; compared only when arch is equal
    pub rust: String,                 // Cargo: rustc -vV "<release> <commit-hash> LLVM <version>"
    pub cargo: String,                // Cargo: cargo -vV "<release> <commit-hash>"
    pub rust_host: String,            // Cargo: host triple; compared only when os and arch are equal
    pub rust_cfg: Vec<String>,        // Cargo: sorted `rustc --print cfg` (with the build's rustflags); compared only when rust_host is equal
    pub ruby: String, pub ruby_engine: String,   // Rails: "3.4.9p82", "ruby 3.4.9"
    pub rails: String, pub bundler: String,      // Rails: Rails and Bundler versions
    pub ruby_test: String,            // Rails: "minitest 6.0.6" (+ "; rspec-core 3.13.6, rspec-expectations ..., rspec-mocks ..., rspec-rails ..., rspec-support ..." when the bundle has RSpec)
    pub ruby_libs: String,            // Rails: "sqlite=<ver>;yaml=<ver>;tz=<tzinfo-data|zoneinfo ver>;encoding=<ext>/<int>;collector=<ver>" (under the base policy's libraries = "any", vci plan drops the sqlite, yaml and tz items before comparing)
    pub ruby_db: String,              // Rails: the test environment's adapter names, sorted, ";"-joined ("sqlite3", "mysql2", "postgresql;sqlite3"); no server version (before 1.4.0 also "<adapter> <server version>")
    pub ruby_gems: Vec<String>,       // Rails: the resolved bundle, sorted "name==version" (no platform)
    pub superuser: bool,              // every adapter: the tests ran as root (effective uid 0); compared exactly unless the base policy sets allow_superuser_mismatch; omitted when false
    pub os: String, pub arch: String,
}
impl Toolchain { pub fn diff(&self, now: &Toolchain) -> Vec<(&'static str, String, String)>; } // node by major, go_arch_level on the same arch, rust_host/rust_cfg on the same platform, rest exact (Rails fields all exact)
pub struct TestResult { pub state: String /* "passed" | "failed" */, pub tests: u32, pub failed: u32, pub skipped: u32, pub duration_ms: u64 }
// is_pass(): state == "passed" && failed == 0 && skipped == 0 (a skipped or xfailed test did not run; since 1.7.1 a
// "passed" result with skips is accepted when the predicate's `waived` holds `result:skipped:<n> of <m>`)
pub struct Predicate {
    pub tool_version: String, pub adapter: String, pub test_id: String, pub argv: Vec<String>,
    pub repo_id: String, pub commit: String, pub tree_dirty: bool,
    pub toolchain: Toolchain, pub global_input_root: String, pub input_root: String,
    pub manifest: Option<InputManifest>,   // inline: attestations made before vci 1.9.0 (omitted when None)
    pub manifest_ref: Option<String>,      // `manifestRef`, since vci 1.9.0: = input_root; exactly one of the two is set
    pub global_manifest: InputManifest,    // always inline
    pub result: TestResult, pub tainted: Vec<String>,
    pub issued_at: String, pub expires_at: String,   // RFC 3339 UTC
}
impl InputManifest {
    // Compact encoding a manifest is stored in on its own (version 2; the root hashes entries, not these bytes):
    // {"v":2,"entries":[[path,kind,size,hash,exec?],...],"externals":[[name,version],...],"env":[[key,hash|null],...]}
    // to_compact writes no whitespace and the fields in this order, strings as serde_json escapes them, size an integer.
    // kind: f file, l symlink, a absent, d dirListing, t dir (type only), x excluded; hash as recorded (lowercase
    // hex); exec present (as 1) only when true; env hash null = unset (ABSENT_HASH); vectors in their order. E.g.
    // {"v":2,"entries":[["a.txt","f",5,"<hex>"],["bin/run.sh","f",10,"<hex>",1],["missing.json","a",0,"<hex>"]],
    //  "externals":[["vitest","5.0.2"]],"env":[["TZ","<hex>"],["HOME",null]]}
    // from_compact rejects any other shape, version, kind or field, and paths that are not canonical RepoPaths.
    pub fn to_compact(&self) -> String;
    pub fn from_compact(bytes: &[u8]) -> Result<Self, ManifestError>;
}
pub const PREDICATE_TYPE: &str = "https://vci.dev/test-attestation/v1";
pub fn test_key(test_id: &str) -> String;   // blake3 hex of test id, used as storage key
```

## vci-attest (no dependency on other workspace crates; predicate is `serde_json::Value`)

```rust
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const NAMESPACE: &str = "vci-attest";

pub struct Subject { pub name: String, pub digest: BTreeMap<String, String> }
pub struct Statement { pub type_: String /* "_type" */, pub subject: Vec<Subject>, pub predicate_type: String /* "predicateType" */, pub predicate: serde_json::Value }
pub struct Signature { pub keyid: String, pub sig: String }   // sig = base64 of the SSHSIG PEM armor
pub struct Envelope { pub payload_type: String, pub payload: String /* base64 */, pub signatures: Vec<Signature> }

pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8>;
/// The signature `ssh-keygen -Y sign -n vci-attest -f <key>` makes (sha512); key may be a private key path or a .pub path whose private half is in ssh-agent.
pub fn sign_statement(statement: &Statement, key_path: &Utf8Path) -> Result<Envelope, SignError>;
/// 2.8: the key read once for many signatures. An unencrypted ed25519 or ECDSA key file (owner-only; an ECDSA scalar
/// ssh-keygen wrote short, as for about half of P-521 keys, is read at full width) signs in process,
/// a .pub through ssh-agent over kept connections, anything else (RSA, encrypted, PEM, security keys, a key whose .pub
/// holds another key, a CRLF key file) with ssh-keygen; a failed in-process or agent signature falls back to
/// ssh-keygen. Every signature is re-checked in Rust. `load_for` names the public key (its blob) every signature must
/// be made by: nothing else signs in process or through the agent, and a signature by another key is `WrongKey`.
pub struct SshSigner { /* key path, how it signs, the public key it signs as */ }
impl SshSigner { pub fn load(key_path: &Utf8Path) -> SshSigner; pub fn load_for(key_path: &Utf8Path, public: &[u8]) -> SshSigner; pub fn sign_statement(&self, statement: &Statement) -> Result<Envelope, SignError>; }

pub struct AllowedSigners { /* entries */ }
impl AllowedSigners { pub fn parse(text: &str) -> Result<Self, AllowedSignersError>; }

pub struct Verified { pub principal: String, pub fingerprint: String /* "SHA256:..." */, pub statement: Statement, pub payload: Vec<u8> }
/// Pure Rust. `now` is unix seconds. Checks payload type, SSHSIG over PAE, namespace, hash alg, signer in allowed list with namespaces/valid-after/valid-before honoured, cert-authority entries rejected.
pub fn verify_envelope(envelope: &Envelope, allowed: &AllowedSigners, now: i64) -> Result<Verified, VerifyError>;
```

`VerifyError` variants must be distinguishable: `Malformed`, `WrongPayloadType`, `BadSignature`, `WrongNamespace`, `UnknownSigner`, `SignerNotValidNow`, `NoSignatures`, and for keyless envelopes `Untrusted` (certificate chain, timestamp, validity) and `UnknownIdentity`.

Keyless signing (`vci_attest::keyless`, since vci 2.0; findings in docs/spike-oidc.md):

```rust
pub const IDENTITIES_FILE: &str = ".vci/identities.toml";          // [[identity]] principal, issuer, repository, workflow, ref, event?, environment?, runner_environment?
pub const TRUSTED_ROOT_FILE: &str = ".vci/sigstore-trusted-root.json"; // `gh attestation trusted-root` output (JSON Lines or one object)
pub struct Identities { pub rules: Vec<IdentityRule> }
impl Identities { pub fn parse(text: &str) -> Result<Self, String>; pub fn matching(&self, id: &CertIdentity) -> Option<&IdentityRule>; pub fn principals(&self, id: &CertIdentity) -> Vec<String>; }
pub struct CertIdentity { issuer, repository /* owner/name */, workflow /* owner/name/<path>, no @ref */, workflow_ref, ref_, event, environment, runner_environment, sha, run }
impl CertIdentity { pub fn from_claims(claims: &serde_json::Value) -> Result<Self, String>; pub fn describe(&self) -> String; pub fn signer_id(&self) -> String /* 16 hex of SHA-256(issuer \n repository \n workflow \n ref \n event \n environment \n runner_environment), lowercased repo/workflow, absent claims empty, refs/pull/<n>/ and a merge queue entry's last segment folded to * */ }
pub struct TrustedRoot { /* certificate and timestamp authorities */ } impl TrustedRoot { pub fn parse(text: &str) -> Result<Self, String>; }
pub struct SigstoreMaterial { pub media_type: String, pub verification_material: VerificationMaterial }  // a Sigstore bundle without dsseEnvelope
pub struct KeylessSigner;  // new(Instance) fetches the job's token (fails early without id-token: write); sign_statement -> (Envelope, SigstoreMaterial)
pub fn to_stored_json(envelope: &Envelope, material: &SigstoreMaterial) -> Vec<u8>;
pub fn material_from_json(stored: &[u8]) -> Result<Option<SigstoreMaterial>, VerifyError>;   // None: an SSH envelope
pub fn to_bundle_json(envelope: &Envelope, material: &SigstoreMaterial) -> serde_json::Value;  // standard v0.3 bundle
pub fn verify_keyless(envelope: &Envelope, material: &SigstoreMaterial, ids: &Identities, root: &TrustedRoot, now: i64) -> Result<KeylessVerified, VerifyError>;
```

Stored form of a keyless attestation: the DSSE envelope JSON (`payloadType`, `payload`, `signatures: [{keyid: "",
sig: <base64 DER ECDSA-P256-SHA256 signature over the PAE>}]`) plus a top-level member `sigstore`:
`{mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json", verificationMaterial: {certificate: {rawBytes}, tlogEntries: [],
timestampVerificationData: {rfc3161Timestamps: [{signedTimestamp}]}}}` (vci's container; adding `dsseEnvelope` from
the envelope's fields gives a standard bundle). `Envelope` itself is unchanged and ignores the member; an SSH envelope
has none and is serialised byte for byte as before. Verification: exactly one signature; the leaf certificate's key
verifies it over the PAE; an RFC 3161 timestamp over the signature bytes verifies with a timestamp authority of the
trust root (messageImprint, signed attributes' messageDigest and contentType, signature, genTime within the TSA
certificate and its `validFor`); genTime is within the leaf's validity, not more than 300 s after `now`; the leaf is
issued (name and signature) by the first certificate of a certificate authority of the trust root, at genTime within
its `validFor` and every chain certificate's validity, and has the code-signing EKU; its Fulcio extensions (`.8`
issuer, `.9` build signer URI, `.12` source repository URI, `.14` ref, `.20` trigger, `.23` environment, `.11` runner
environment) match an `[[identity]]`, whose `principal` is the signer. No transparency log or SCT is checked.

`.vci/identities.toml` (read from the base commit, like `allowed_signers`): an array of `[[identity]]` tables, unknown
keys rejected. `principal` (non-empty, no whitespace; what policy lists name), `issuer` (an https URL, compared
exactly), `repository` (`owner/name`, no glob, ASCII case-insensitive), `workflow` (glob over the workflow file's path
in the repository, or over `owner/name/<path>`) and `ref` (glob) are required; `event`, `environment` and
`runner_environment` are optional globs (an absent key matches anything; a present one needs the claim). Globs: `*`
and `?` do not cross `/`, `**` does. The first entry that matches gives the principal; `vci ci --oidc`'s refusal
uses every matching entry's principal. `.vci/sigstore-trusted-root.json`: `gh attestation trusted-root` output, one
`application/vnd.dev.sigstore.trustedroot+json;version=0.1` object per line (or one object); its
`certificateAuthorities` and `timestampAuthorities` are used, `tlogs` and `ctlogs` ignored.

## vci-git (no dependency on other workspace crates; shells out to `git`)

```rust
pub struct Repo { /* root path */ }
impl Repo {
    pub fn discover(start: &Utf8Path) -> Result<Self, GitError>;
    pub fn root(&self) -> &Utf8Path;
    pub fn repo_id(&self) -> Result<String, GitError>;        // first root commit sha (sorted, first)
    pub fn head_commit(&self) -> Result<String, GitError>;
    pub fn is_dirty(&self) -> Result<bool, GitError>;
    pub fn resolve(&self, rev: &str) -> Result<String, GitError>;
    pub fn merge_base(&self, a: &str, b: &str) -> Result<String, GitError>;
    /// `old` is a strict ancestor of `new` and every branch, remote-tracking branch and tag containing `old` contains
    /// `new` (the current branch's namesakes on the remotes excepted); false when either commit is unknown (shallow).
    pub fn moved_on(&self, old: &str, new: &str) -> Result<bool, GitError>;
    /// `git show <rev>:<path>`; Ok(None) if the path doesn't exist at that rev.
    pub fn show_file(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>, GitError>;
    /// The same result as `show_file` for each path, in order, from one resolve, one ls-tree, and one cat-file --batch.
    pub fn show_files(&self, rev: &str, paths: &[&str]) -> Result<Vec<Result<Option<Vec<u8>>, GitError>>, GitError>;
}

pub struct StoredEnvelope {
    pub target: String,       // git-meta target: "path:<unit path>" or "project"
    pub key: String,          // "vci:attestation:<test_key>:<signer>:<storage_key>"
    pub test_key: String, pub signer: String, pub storage_key: String,
    pub bytes: Vec<u8>,       // the DSSE envelope, exactly as stored (empty when `error` is set)
    pub error: Option<String>,// the value could not be read (missing blob, unfetched value): fails only this candidate
}
impl StoredEnvelope { pub fn not_fetched(&self) -> bool; }   // since 2.0: a promised row, not a broken one
pub struct Hydration { pub resolved: usize, pub unresolved: usize, pub fetched: usize, pub error: Option<String> }
pub struct StoredManifest { pub root: String, pub key: String, pub bytes: Vec<u8>, pub error: Option<String> }
pub struct FetchOutcome { pub remote: String, pub found: bool, pub warnings: Vec<String>, pub notes: Vec<String> }
pub enum PushStatus { Pushed, UpToDate, NothingStored }
pub struct PushOutcome { pub remote: String, pub status: PushStatus, pub warnings: Vec<String>, pub notes: Vec<String>,
                         pub rewritten: bool }   // since 2.10: published as one commit without parents
pub struct AttestStore<'a> { /* &Repo */ }
impl<'a> AttestStore<'a> {
    pub fn new(repo: &'a Repo) -> Self;
    /// `<common git dir>/git-meta.sqlite` (2.7.33): one store per repository, shared by its linked worktrees
    /// (`.git/git-meta.sqlite` in the main worktree, as before).
    pub fn store_path(&self) -> Result<Utf8PathBuf, GitError>;
    /// Sets the git-meta string value in the local store (`store_path`); no serialize, no push,
    /// never touches the index or working tree. Identical bytes: no write.
    pub fn put(&self, test_id: &str, signer: &str, storage_key: &str, bytes: &[u8]) -> Result<StoredEnvelope, GitError>;
    /// 2.8: this thread's writes until `BatchGuard::finish` share one git-meta session and one connection to the store
    /// `store_path` names (the worktrees' shared one), in one `BEGIN IMMEDIATE` transaction begun by the first write
    /// (a savepoint per write; vci writes git-meta's rows with the statements git-meta-lib's `set` and `remove` run).
    /// `finish` commits, then stamps the log: `Ok(warnings)` when only the stamping failed. A batch inside it joins it.
    pub fn batch(&self) -> Result<BatchGuard, GitError>;
    pub fn list(&self, test_id: Option<&str>) -> Result<Vec<StoredEnvelope>, GitError>;
    pub fn reader(&self) -> Result<Reader, GitError>;      // many per-unit lookups; read-only SQLite, no lock, creates nothing
    pub fn remove(&self, e: &StoredEnvelope) -> Result<bool, GitError>;   // git-meta tombstone
    /// Deletes (one session) the envelopes of test_id by signer that `keep` rejects; returns them.
    pub fn remove_for_signer(&self, test_id: &str, signer: &str, keep: impl Fn(&StoredEnvelope) -> bool)
        -> Result<Vec<StoredEnvelope>, GitError>;
    /// Input manifests: target `project`, key `vci:manifest:<root>`, value the compact encoding.
    pub fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, GitError>;  // false: identical bytes stored
    pub fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, GitError>; // Reader::manifest too
    pub fn manifests(&self) -> Result<Vec<String>, GitError>;                       // stored roots, sorted
    pub fn remove_manifest(&self, root: &str) -> Result<bool, GitError>;            // git-meta tombstone
    pub fn count(&self) -> Result<usize, GitError>;   // attestations stored (rows; no value read). Reader::count too,
                                                      // and Reader::promised: rows whose value is not fetched
    /// Since 2.0 (values fetched on demand): fetch, in one `git fetch --filter=blob:none --stdin` of blob ids per
    /// batch, the values not fetched yet that a caller is about to read, and turn their promised rows into blob
    /// references. Nothing is fetched, locked or written when nothing is missing; a failed fetch is reported in
    /// `Hydration::error` and leaves those rows promised (their units run).
    pub fn hydrate_units<'s>(&self, test_ids: impl IntoIterator<Item = &'s str>) -> Result<Hydration, GitError>;
                                                      // the units' attestations, then the manifests they reference
    pub fn hydrate_manifests<'s>(&self, roots: impl IntoIterator<Item = &'s str>) -> Result<Hydration, GitError>;
    pub fn hydrate_attestations(&self) -> Result<Hydration, GitError>;              // every attestation (vci prune)
    /// Before supersession deletes manifests among `roots` nothing references: fetch the attestations not fetched
    /// yet that could reference one (on the `project` target, or on a path target at or above a path the manifest
    /// lists); returns the roots that cannot be decided (keep them).
    pub fn hydrate_manifest_referrers(&self, roots: &BTreeSet<String>) -> Result<BTreeSet<String>, GitError>;
    pub fn ensure_remote(&self, spec: Option<&str>) -> Result<String, GitError>;
    pub fn fetch(&self, remote: Option<&str>) -> Result<FetchOutcome, GitError>; // git-meta pull
    pub fn push(&self, remote: Option<&str>) -> Result<PushOutcome, GitError>;   // git-meta push, retried
    pub fn push_rewriting_history(&self, remote: Option<&str>) -> Result<PushOutcome, GitError>; // one parentless commit
}
pub const NO_LAZY_FETCH_REMOTE: &str = "vci-no-lazy-fetch";   // the repository's promisor remote: no URL
```

Exchange invariants (`fetch`, `push`; both hold one lock per repository, shared by its worktrees, and retry when
another git process wins a ref lock):

- Before serializing, the store is made to cover `refs/<ns>/local/main`: values of that ref the store has no row and
  no deletion record for are copied in, and its deletion records newer than the store's row are applied. (git-meta
  serializes the store alone as a commit on top of that ref; a new, emptied or replaced `.git/git-meta.sqlite` would
  otherwise publish deletions. Since 2.7.33 the store is one per repository, in the common git directory, shared by
  its linked worktrees.)
- A serialization that drops a value the previous local commit held, without a deletion record in the store, is
  undone and is an error (a `meta:filter` rule excluding or routing the key). A push that drops a value of the remote
  tip that this store did not delete is refused.
- Tree entries git-meta cannot read (names that are not UTF-8, targets it cannot serialize such as a path target
  under 3 bytes) are left out: the fetched tip is replaced by a deterministic commit on top of it without them, which
  a later push publishes. Store rows git-meta cannot serialize are deleted.
- `fetch` and `push` report shared settings that affect attestations (`meta:prune:*`, filter rules) and values the
  remote dropped without a deletion record.
- A `.git-meta` URL (from the checkout) must be an https/http/ssh/git/file URL, an scp-like address or a path; remote
  helpers (`fd::`, `ext::`, `<x>::`) are refused.
- Since 2.0 the metadata is fetched blobless: `git fetch --filter=blob:none` (commits and trees); the first fetch of
  the tracking ref `--filter=tree:0` and then the tip's tree by object id (a server refusing tree filters gets
  `blob:none`); the repository is never made shallow. The store is built from the trees' paths: a value whose blob is
  here is a blob reference (`is_git_ref`), any other a git-meta promised row (`is_promised = 1`, its value the blob
  at its key's path in `refs/<ns>/local/main`). Deletion records are fetched and read. Readers never trigger a
  download (`GIT_NO_LAZY_FETCH=1`): a promised row reads as ``value not fetched: run `vci fetch` online (a git-meta
  promised entry; ...)`` in `StoredEnvelope::error` / `StoredManifest::error`.
- Merges are done from paths, with git-meta's results: a fast-forward applies what `git diff-tree` reports; diverged
  local and remote commits use git-meta's three-way (or two-way) rules on blob ids, as a merge commit (since 2.10 a
  remote history rewritten since this clone's last fetch is merged three-way on the tip it last fetched, when its
  local history contains it, rather than two-way); a clone's first fetch takes the tip's entries. Set and list values, side remotes and unexpected paths fetch every value of the trees
  involved and use git-meta's full merge (`VCI_MATERIALIZE=full` forces it, for tests). A merged value this clone
  never fetched that the tip no longer holds takes the tip's state (no push could publish it).
- Serialization puts promised values of a target it rebuilds back at the blob ids the previous commit held; the
  dropped-value check is path-only. Push sends a pack that is not thin (`--no-thin`); values it would send that are
  not here are fetched first, and deleted (with a deletion record, then the round restarts) when the remote answers
  that it no longer has them. `--rewrite-history` fetches every value first.
- The metadata remote is never recorded as a promisor (vci's filtered fetches pass `-c remote.<name>.promisor=true -c
  remote.<name>.partialclonefilter=<f>`); `remote.vci-no-lazy-fetch.promisor = true` (no URL, `skipFetchAll`,
  `skipDefaultUpdate`) is what lets `git gc` and `git fsck` accept the values left out, and makes a missing object
  fail at once instead of being downloaded. `Repo::resolve`, `merge_base` and `moved_on` set `GIT_NO_LAZY_FETCH=1`.

Storage is [git-meta](https://git-meta.com/) (`git-meta-lib` 0.1.13, embedded): target `path:<unit path>` (the test id
up to `#`; `project` when git-meta cannot hold it as a path target: `.` or shorter than 3 bytes), key
`vci:attestation:<blake3(test_id)>:<signer>:<storage_key>`, value the envelope. `signer` is 16 lowercase hex chars and
`storage_key` lowercase hex, both validated. Since vci 1.9.0 input manifests are stored on their own: target
`project`, key `vci:manifest:<input root>`, value `InputManifest::to_compact` (not base64, not inside DSSE); written
once per distinct root and shared by every attestation, unit and signer with that root. A stored manifest is trusted
only when its recomputed root is the root an attestation signed. Since 2.0 a row may be promised (its value not
fetched yet, see the exchange invariants above); vci before 2.0 reads such a row as unreadable and runs the unit, and
its fetch and push fail in a clone 2.0 fetched into (docs/REFERENCE.md, "Known gaps", has the way back). Exchange is
on `refs/<meta.namespace or meta>/main` with git-meta's merge; transport is the git CLI with a scrubbed environment;
the metadata commit vci rewrites for push uses a fixed committer identity, so it works where no git user is
configured.

## js/vitest-plugin (`@vci/vitest`)

Invoked by the Rust adapter as: `VCI_OUT=<dir> npx vitest run --config <wrapper config> <files…>` with cwd = project dir. The package exports a Vite/Vitest plugin as default export from its main entry, and a helper entry that the wrapper config can use. It writes `$VCI_OUT/<sha256 hex of testId>.jsonl`, one JSON object per line:

```
{"v":1,"kind":"meta","testId":"src/b.test.ts","project":"","vitest":"5.0.2","vite":"8.x","node":"26.9.0","root":"/abs/project"}
{"kind":"module","path":"/abs/path/src/b.ts","via":"vite-graph"}
{"kind":"external","name":"ms","version":"2.1.3"}
{"kind":"read","path":"/abs/path"}
{"kind":"probe","path":"/abs/path"}        // stat/exists/read that failed with ENOENT
{"kind":"readdir","path":"/abs/path"}
{"kind":"stat","path":"/abs/path"}         // pytest only: type observed (realpath() walking a component)
{"kind":"env","key":"TZ"}
{"kind":"taint","reason":"child_process.spawn"}
{"kind":"result","state":"passed","tests":1,"failed":0,"skipped":0,"durationMs":12}
```

Paths are absolute; `testId` is relative to the project root with '/' separators. Rust normalises and hashes.

## vci-adapter (as built)

```rust
pub type ChildEnv = Option<Vec<(OsString, OsString)>>;   // None = inherit; Some = env_clear + exactly these
pub struct ListedFile { pub abs: Utf8PathBuf, pub project: String }
pub struct ToolVersions { pub node: String, pub runner: String, pub bundler: String, pub python: String, pub implementation: String,
                         pub python_libs: String, pub python_dists: Vec<String>,
                         pub go_env: Vec<String>, pub go_arch_level: String, pub go_work: String /* abs go.work, "" or "off" */,
                         pub cargo: String, pub rust_host: String, pub rust_cfg: Vec<String> /* Cargo; runner = rustc */,
                         pub ruby: String, pub ruby_engine: String, pub rails: String, pub ruby_bundler: String,
                         pub ruby_libs: String, pub ruby_db: String, pub ruby_gems: Vec<String> /* Rails; runner = "minitest <ver>[; rspec-core <ver>, ...]" */ }
pub struct AdapterOptions { pub rails_runner: Option<RailsRunner>, pub node_test: NodeTestOptions }   // settings that change how an adapter runs tests (Clone, not Copy)
pub struct NodeTestOptions { pub test_script: Option<String>, pub test_globs: Option<Vec<String>>, pub node_args: Option<Vec<String>> }   // vci.toml keys of a node-test project
pub enum RailsRunner { Minitest, Rspec }   // vci.toml `runner` ("minitest" | "rspec") of a rails project
pub type InstalledExternals = BTreeMap<String, Vec<String>>;   // PEP 503 name -> installed versions
pub struct Observed {            // one per collector JSONL file; anything unexpected becomes a taint
    pub test_id: String, pub project: String, pub root: String, pub node: String,
    pub runner_version: String, pub bundler_version: String, pub collector: String,
    pub adapter: String /* meta.adapter, "vitest" if absent */, pub python: String, pub implementation: String,
    pub platform: String, pub arch: String,
    pub modules, reads, probes, readdirs, stats, writes: BTreeSet<Utf8PathBuf>,
    pub platform_files: BTreeSet<Utf8PathBuf>,   // Go: repository files built only for some GOOS/GOARCH;
                                                 // Cargo: files whose code checks the platform in a way cfg evaluation cannot
    pub cfg_predicates: BTreeSet<String>,        // Cargo: normalised target-dependent cfg predicates of repository code/manifests
    pub path_refs: BTreeMap<Utf8PathBuf, String>, // Cargo: paths the source opens outside the package dirs -> where; must be recorded inputs
    pub excluded: BTreeSet<Utf8PathBuf>,          // Cargo: target dir, repo .git and .vci/out met in a walked dir (Observation::Exclude)
    pub ruby: String, pub ruby_engine: String, pub rails: String, pub ruby_bundler: String,   // Rails collector meta
    pub externals: BTreeSet<(String, String)>, pub env_keys: BTreeSet<String>,
    pub taints: Vec<String>, pub result: Option<vci_core::TestResult>,
}
pub struct RunOutput { pub exit_code: Option<i32>, pub files: Vec<Observed> }
pub trait Adapter: Send + Sync {
    fn name(&self) -> &'static str;
    fn project_dir(&self) -> &Utf8Path;
    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError>;   // vitest list --filesOnly --json=<tmp>
    fn tool_versions(&self) -> Result<ToolVersions, AdapterError>;
    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError>;  // default: tool_versions()
    fn builtin_ignore(&self) -> &'static [&'static str];  // default: []; on top of COMMON_IGNORE (PATH, HOME, ...): visible, hashed only when read
    fn builtin_hash(&self) -> &'static [&'static str];    // default: []; on top of COMMON_HASH (TZ): visible, hashed whenever present (docs/ENV.md tables)
    fn loose_hash(&self) -> &'static [&'static str];      // default: []; loose mode only: vci 1.5's families (GO_LOOSE_HASH = GO*, CGO_* minus locations; PYTHON*, PYTEST_*; RUBY*, BUNDLE_*, RAILS_*, MT_*, ...; NODE_*; RUST*, CARGO*), hashed whenever present unless ignore
    fn warnings(&self, env: &ChildEnv) -> Vec<String>;           // default: []; pytest: interpreter not uv-managed
    fn installed_externals(&self, env: &ChildEnv) -> Result<Option<InstalledExternals>, AdapterError>; // default: None
    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String>; // ["vitest","run","--root",dir,file]
    fn config_candidates(&self) -> Vec<Utf8PathBuf>;
    fn snapshot_candidates(&self, test_abs: &Utf8Path) -> Vec<Utf8PathBuf>;
    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError>;
    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError>;
    fn scratch_dirs(&self) -> Vec<Utf8PathBuf>;   // default: []; Cargo: the target dir (not snapshotted by `vci run`)
    fn declared_env(&self) -> Vec<String>;        // default: []; node-test: NODE_ENV + the test script's assignments (added to [env] hash)
    fn forced_env(&self) -> Vec<(String, String)>; // default: []; node-test: the script's assignments, set in every test process and in the hashed child env
    fn tsconfig_is_input(&self) -> bool;          // default: true; node-test: only with a TypeScript loader preloaded
}
pub struct VitestAdapter;  // VitestAdapter::new(project_dir).with_js_plugin(dir)
pub fn find_js_plugin(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError>; // $VCI_JS_PLUGIN, else node_modules/@vci/vitest
pub struct PytestAdapter;  // PytestAdapter::new(project_dir).with_py_plugin(dir)
pub fn find_py_plugin(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError>; // $VCI_PY_PLUGIN, else py/pytest-plugin near the exe / build checkout / project
pub struct GoAdapter;      // GoAdapter::new(project_dir); `go` from $VCI_GO
pub struct CargoAdapter;   // CargoAdapter::new(project_dir); `cargo` from $VCI_CARGO
pub fn adapter_for(name: &str, project_dir: &Utf8Path) -> Result<Box<dyn Adapter>, AdapterError>; // "vitest" | "pytest" | "go" | "cargo" | "rails" | "node-test"
pub fn adapter_for_with(name: &str, project_dir: &Utf8Path, opts: &AdapterOptions) -> Result<Box<dyn Adapter>, AdapterError>;
pub struct RailsAdapter;   // RailsAdapter::new(project_dir).with_collector(dir).with_runner(Option<RailsRunner>); `ruby` from $VCI_RUBY
pub fn find_ruby_collector(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError>; // $VCI_RUBY_COLLECTOR, else ruby/vci-collector near the exe / build checkout / project
pub const PYTEST_CONFIG_NAMES: &[&str];   // pytest.toml, .pytest.toml, pytest.ini, .pytest.ini, pyproject.toml, tox.ini, setup.cfg
pub const PYTEST_IGNORE: &[&str];   // UV, UV_*, VIRTUAL_ENV, PYTHONPATH, XDG_*_HOME, SSL_CERT_*, *_PROXY
pub const PYTEST_HASH: &[&str];     // PYTHONHASHSEED, PYTHONOPTIMIZE, ..., PYTEST_ADDOPTS, PYTEST_PLUGINS, PYTEST_DISABLE_PLUGIN_AUTOLOAD
pub const GO_IGNORE: &[&str];      // GOPATH, GOROOT, GOCACHE, GOMODCACHE, GOENV, GOPROXY, ..., XDG_*, SSL_CERT_*, *_PROXY
pub const GO_HASH: &[&str];        // ZONEINFO, GOFLAGS, GOEXPERIMENT, GODEBUG, GOTOOLCHAIN, GOOS, GOARCH, GOAMD64, ..., CGO_*, CC, CFLAGS, ..., PKG_CONFIG*
pub const GO_ALWAYS_READ_ENV: &[&str];   // TZ, ZONEINFO
pub const GO_NET_TAINT: &str;            // "go:net:" (the only taint policy.go_allow_net waives; = policy.ignore_taints ["go:net"])
pub const CARGO_IGNORE: &[&str];   // CARGO_HOME, RUSTUP_*, CARGO_TARGET_DIR, CARGO_NET_*, CARGO_HTTP_*, RUSTC_WRAPPER, SCCACHE_*, ... (not RUST_BACKTRACE/RUST_LIB_BACKTRACE/RUST_LOG: removed)
pub const CARGO_HASH: &[&str];     // RUSTFLAGS, RUSTDOCFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_PROFILE_*, RUSTC, RUST_TEST_THREADS, CC, CFLAGS, ..., PKG_CONFIG*
pub const CARGO_UNDECLARED_TAINT: &str;  // "cargo:undeclared-reads" (waived by declaring [[inputs]] for the unit)
pub const RAILS_IGNORE: &[&str];   // LANG, LC_ALL, LC_CTYPE, GEM_HOME, GEM_PATH, BUNDLE_PATH and Bundler's location/install settings, MISE_*, RBENV_*, ...
pub const RAILS_HASH: &[&str];     // RUBYLIB, RUBYGEMS_GEMDEPS, RUBY_YJIT_ENABLE, RUBY_GC_*, ..., DATABASE_URL, *_DATABASE_URL, SECRET_KEY_BASE
pub const RAILS_RUN_VARS: &[&str];       // RUBYOPT, RAILS_ENV, RACK_ENV, BUNDLE_GEMFILE, PARALLEL_WORKERS, DISABLE_SPRING, DISABLE_BOOTSNAP
pub const RAILS_SCRATCH_DIRS: &[&str];   // log, tmp, storage, coverage (git-ignored writes there are allowed)
pub const RAILS_GLOBAL_FILES: &[&str];   // Gemfile, Gemfile.lock, gems.rb, gems.locked, .ruby-version, ..., config/application.rb, bin/rails, test/test_helper.rb
pub const RSPEC_GLOBAL_FILES: &[&str];   // .rspec (RSpec files: RAILS_GLOBAL_FILES without test/test_helper.rb, plus these)
pub fn cfg_predicate_differs(pred: &str, attested_cfg: &[String], current_cfg: &[String]) -> Result<bool, String>;
pub fn unit_package_dir(unit: &Utf8Path) -> Utf8PathBuf;   // "<dir>#<target>" -> "<dir>"
pub fn parse_jsonl_file(path) / parse_jsonl_dir(dir);  // top-level *.jsonl only
```

`run_collect` writes the wrapper config into a fresh temp dir (via `writeWrapperConfig` from `@vci/vitest/wrapper`),
runs `node node_modules/vitest/vitest.mjs run --config <wrapper> <files…>` with `VCI_OUT=<fresh temp dir>` and cwd =
project dir, and sends Vitest's stdout to stderr so the CLI's stdout stays machine-readable.

### pytest adapter

All commands run with cwd = project dir through `uv run --locked --exact --no-env-file` (`$VCI_UV`, default `uv`;
`UV_RUN_ARGS`), with the child env applied, `UV_ENV_FILE` removed, `UV_NO_ENV_FILE=1`,
`PYTHONPYCACHEPREFIX=<persistent external cache dir>` (under `<git-common-dir>/vci/pycache/<key>` or
`$XDG_CACHE_HOME/vci/pycache/<key>`, falling back to a fresh temp dir; repository bytecode is purged before each run so
repo modules are always compiled from the hashed sources while stdlib and virtualenv bytecode stay warm) and
`PYTHONPATH` removed
unless set below:

- `list_test_files`: no process. pytest's collection rules applied in Rust (`crates/vci-adapter/src/pytest_list.rs`):
  the configuration file pytest would find from the project dir, `testpaths` (when that file is in the project dir),
  paths, `--ignore`, `--ignore-glob`, `--collect-in-virtualenv`, `--doctest-modules`, `--doctest-glob`,
  `-p no:doctest` and `-o` in `addopts` and the child's `PYTEST_ADDOPTS`, `python_files`, `norecursedirs`,
  virtualenvs, `__pycache__`, doctest files with a `>>>` example; symlinked directories followed. conftest.py
  (`collect_ignore`, hooks) and plugins are not consulted. Canonical paths, sorted; a file outside the project dir, a
  configuration file that cannot be read, `--pyargs`, and `-c`/`--config-file`/`--rootdir` or paths in
  `PYTEST_ADDOPTS` are errors, so `vci plan` runs everything.
- `tool_versions_with_env` / `installed_externals`: one `uv run --locked python <tmp>/vci_probe.py` (cached per
  adapter) reporting the Python version, `sys.implementation.name`, pytest's distribution version from its
  installed metadata, the bundled sqlite and OpenSSL versions, `sys.base_prefix` and every installed distribution
  (PEP 503 names). The probe reads `METADATA` / `PKG-INFO` on `sys.path` and does not import `importlib.metadata`.
- `run_collect`: one process per file, `$VCI_JOBS` (default CPUs, max 8) at a time:
  `PYTHONPATH=<plugin dir> VCI_OUT=<fresh dir> uv run --locked pytest -p vci_pytest <file>`; each process's output is
  written to stderr as one block; exit code 0 only if every process exited 0 or 5 (no test collected), also when every
  process exited 5 (a file without a test is never attested, so it is all `vci ci` runs once the rest is attested).
- `run_plain`: with files, one `uv run pytest <file>` process per file (`$VCI_JOBS` at a time, output in blocks, exit
  code as for `run_collect`), the isolation attestations are made with; without files, the whole suite in one process.
- `canonical_argv`: `["pytest", "--rootdir", <project dir>, <file>]`; `config_candidates`: the pytest config names
  in the project dir; no snapshot candidates or inferred env patterns; hashed env patterns `PYTHON*`, `PYTEST_*`,
  `!PYTHONPATH`.

Collector records (`docs/spike-pytest.md`): `meta` has `adapter: "pytest"`, `python`, `implementation`, `pytest`,
`platform`, `arch`; `write` records are parsed into `Observed::writes` (the CLI refuses to attest a file with a write
inside the repository); an `env` record with key `*` (environment enumerated) becomes a taint; unknown kinds stay
taints.

### Go adapter

The unit is a package directory with `_test.go` files; `ListedFile::abs` is the package directory and the test id
the directory relative to the repository root (`.` for a module root at the repository root). All commands run
with cwd = project dir (the module root; `go env GOMOD` must be its `go.mod`) and the child env applied:

- `list_test_files`: `go list -json ./...`, packages with `TestGoFiles` or `XTestGoFiles`; a failing `go list` or a
  package `Error` is an error (so `vci plan` runs everything).
- `tool_versions_with_env`: `go env -json GOVERSION GOOS GOARCH GOHOSTOS GOHOSTARCH GOROOT GOMOD GOWORK GOFLAGS
  CGO_ENABLED GOEXPERIMENT GOFIPS140 GODEBUG GOAMD64 GOARM64 ...` (cached per adapter); `runner` = GOVERSION.
  GOOS/GOARCH other than the host's, or a project dir that is not the module root, is an error.
- `installed_externals`: `go list -m -json all`, module path -> `version` (or `version => path@version` for a
  replacement, `local:<dir>` for a directory replacement).
- `run_collect`: `go list -e -deps -test -json <./pkg...>` once, then per package (at most `$VCI_JOBS` at a time)
  `TMPDIR=<fresh> VCI_GO_TESTLOG=<file> go test -count=1 -json -overlay=<json> ./pkg`, where the overlay adds
  `vci_testlog.go` to `$GOROOT/src/internal/testlog`. The log (`start|getenv|open|stat|chdir|exec|taint
  <Go-quoted string>` lines) and the test2json events become one `Observed` per package: `modules` = compile-time
  files, `readdirs` = package and go:embed directories plus directories opened, `reads`/`stats`/`probes` from the
  log (classified by what exists after the run), `externals` = modules as (path, version), `taints` = closure
  analysis, `exec` records and log problems, `env_keys` = looked-up names minus `PWD`/`TMPDIR` plus `TZ`/`ZONEINFO`.
  `GOFLAGS` with `-overlay`, `-modfile` or `-pgo=<file>` is an error.
- `run_plain`: `go test -count=1 -json <./pkg... | ./...>` with a fresh TMPDIR; the events' `Output` is written to
  stderr as text.
- `canonical_argv`: `["go", "test", "-C", <project dir>, "-count=1", "-json", "./<pkg>"]`; `config_candidates`:
  `go.mod`, `go.sum`, `go.work`, `go.work.sum`; no snapshot candidates; built-in ignore
  `GO_IGNORE`; built-in hash `GO_HASH`.

### Cargo adapter

The unit is a cargo test target of a workspace member; `ListedFile::abs` is `<abs package dir>#<target>` and the test id
`<repo-relative package dir>#<target>` (`.#lib` for a package at the repository root), `<target>` one of `lib`, `doc`,
`bin:<name>`, `test:<name>`, `example:<name>`, `bench:<name>`. The project dir must be the workspace root (`cargo
metadata` `workspace_root`) and hold `Cargo.lock`. All commands run with cwd = project dir and the child env applied:

- `list_test_files`: `cargo metadata --format-version 1 --locked --no-deps`, the targets `cargo test --workspace` runs
  (`test`/`doctest` flags, `required-features` on by default). Any error (no Cargo.lock, not the workspace root) is an
  error, so `vci plan` runs everything.
- `tool_versions_with_env` (cached): `cargo -vV`, then the `rustc` next to that cargo (or `$RUSTC`): `rustc -vV`,
  `rustc --print cfg <RUSTFLAGS>`, `rustc --print sysroot`. Errors: `CARGO_BUILD_TARGET` set; a cargo config outside the
  repository with keys that change the build; an in-repository config setting `build.rustc`/`rustdoc`/`target`.
- `installed_externals`: Cargo.lock, name -> `version source checksum` (every locked version).
- `run_collect`: first `cargo clean --locked --target-dir <target dir>/vci -p <every workspace member>` (the
  repository's crates are always rebuilt; a repository crate reported `fresh` that was not cleaned in this run is
  cleaned and its unit run again, once, else the unit is tainted). Then, in one cargo lane (one cargo at a time, each
  with a fresh TMPDIR): a warm-up `cargo test --locked --no-run --manifest-path <pkg>/Cargo.toml --message-format=json
  --target-dir <target dir>/vci` per package with a requested unit (its failure is not fatal; reused repository crates
  are cleaned and the package's warm-up repeated, once), then per unit `cargo test --locked --manifest-path
  <pkg>/Cargo.toml <--lib|--bin n|--test n|--example n|--bench n> --no-run --message-format=json --target-dir <target
  dir>/vci` (`#doc`: `--doc` instead of `--no-run`, which runs the doctests in the lane). The test executable that
  build reports for the unit (same package, `profile.test`, matching kind and name; none: tainted) is run by the
  execution pool (`VCI_CARGO_JOBS` threads, default the CPU count) in the package dir with a fresh TMPDIR and the
  variables `cargo test` sets (`cargo/exec.rs`); its exit status maps to 0 or 101. Each unit's output goes to stderr
  as one block when it finishes. Once every test has run, the units are analysed in parallel with run-wide caches. The
  JSON messages (`compiler-artifact` with `manifest_path`, `filenames`, `features`; `build-script-executed` with `out_dir`,
  `linked_libs`, `linked_paths`) become one `Observed`: `modules` = every file of every repository crate's package dir
  plus dep-info files, `readdirs` = every directory there (symlinked directories walked at their target),
  `excluded` = the target dir / repo `.git` / repo `.vci/out` where a walked directory holds them, `probes` = missing
  `rerun-if-changed` paths, `externals` = (name, `version source checksum`; registry crates checked against their
  `.crate` and the lock checksum, git checkouts against the locked commit, other out-of-repo sources refused),
  `env_keys` = dep-info env deps, `rerun-if-env-changed` and literal `env::var` names, `cfg_predicates` (sources,
  manifests, repository config `[target.'cfg(..)']` tables), `platform_files`, `path_refs`, `taints` = static checks of
  every dep-info file (any extension, OUT_DIR code included), config (runner/linker, wrappers other than sccache) and
  problems. The result:
  `passed` needs exit 0, no failure, nothing filtered out and at least one test (`no-tests`, `filtered`, `failed`
  otherwise); ignored tests count in `tests`, `skipped` is 0.
- `run_plain`: with units, the same warm-up, lane and pool as `run_collect`, without the clean, the reused-crate retry
  and analysis (if the run cannot be set up: `cargo test --locked --manifest-path ... <target> --target-dir <target
  dir>/vci` per unit, one at a time, fresh TMPDIR); output to stderr; without units, `cargo test --locked
  --workspace`.
- `canonical_argv`: `["cargo", "test", "--locked", "--manifest-path", "<pkg>/Cargo.toml", <selector>...]`;
  `config_candidates`: `Cargo.toml`, `Cargo.lock`; built-in ignore `CARGO_IGNORE`; built-in hash
  `CARGO_HASH`; `scratch_dirs`: the target dir.

### node:test adapter

The unit is a test file of a package that runs `node --test` (`adapter = "node-test"`; `NodeTestAdapter::new(project_dir)
.with_options(NodeTestOptions)`, `node` from `$VCI_NODE`). The test command (`Invocation`: assignments, kept node
options, patterns, preloads, env files) comes from the package.json script `test_script` (default `"test"`), read
with a strict `sh` subset (`parse_node_test_script`), or from `test_globs` + `node_args`; anything not understood is
an error of `list_test_files` (so `vci plan` runs everything) and of `run_collect`. All commands run with cwd = project
dir, the child env applied and the script's assignments set:

- `list_test_files`: `node <type-stripping options> --no-warnings --input-type=module -e <list.js> -- <project dir>
  <patterns…>` (`js/vitest-plugin/src/node-test/list.js`, embedded): Node's `fs.globSync` with node:test's exclusion
  of `node_modules` and its default pattern (TypeScript extensions when `process.features.typescript`). A pattern that
  is a directory, a match that is not a file, or node:test's "Could not find" is an error.
- `tool_versions_with_env`: `node --version`; `runner` = `node` = that version.
- `run_collect`: per file (`$VCI_JOBS` at a time), `VCI_OUT=<fresh dir> VCI_TEST_FILE=<abs> VCI_ROOT=<project dir>
  node --require <plugin>/src/node-test/preload.cjs <options> --import <plugin>/src/node-test/late.js
  --test-reporter=<plugin>/src/node-test/reporter.js --test-reporter-destination=<dir>/reporter.out
  --test-reporter=spec --test-reporter-destination=stderr --test <file, glob-escaped>` (`NODE_TEST_CONTEXT` and
  `NODE_TEST_WORKER_ID` removed). The reporter writes the file's JSONL; a `passed` result of a process that exited
  non-zero gets the taint `vci:process-exit:<code>`, and `NODE_OPTIONS` with options other than memory, warning and
  stack-trace ones taints every file.
- `run_plain`: with files, `node <options> --test-reporter=spec --test <file>` per file; without, the package manager's
  `run <script>` (`packageManager`, else the nearest lockfile; npm by default), or `node <node_args> --test <globs>`.
- `canonical_argv`: `["node", <kept options, normalised as --name=value>..., "--test", <file>]` (an unusable command:
  `["node", "--vci-unsupported-command", <file>]`); `config_candidates`: the preloaded files and `--env-file`s;
  `snapshot_candidates`: `<file>.snapshot`; built-in hash `NODE_TEST_HASH` (`LANG`, `LC_ALL`,
  `LC_MESSAGES`, `NODE_OPTIONS`, `UV_THREADPOOL_SIZE`).

Collector records (`js/vitest-plugin/src/node-test/`): `meta` has `adapter: "node-test"` and `node`; records as for
Vitest (`module` via `node-hooks`, `external`, `read`, `probe`, `readdir`, `env`, `taint`) plus `write` (paths the
test created, changed or removed, as for pytest); `result` has `state` (`passed`, `failed`, `no-tests`), `tests`,
`failed`, `skipped` (skipped and todo tests and suites) and `todo`.

### Rails adapter

The unit is a test file of one of two runners. **Minitest**: `test/**/*_test.rb` without
`test/{system,dummy,fixtures}/**`, listed in Rust; the project dir is the application root (it must hold `bin/rails`).
**RSpec**: the files `rspec` would run with no file argument, listed by RSpec itself (see below). Which runner a
project uses: `runner = "minitest" | "rspec"` (top level in the single-project form, or in its `[[projects]]` entry;
read from the base commit in `vci plan`), else detected: RSpec when the lockfile has a `rspec-core` spec and `spec/`
(or `.rspec`) exists with no Minitest file; both when both are present (a file under the Minitest rule is a Minitest
file, every other listed file an RSpec file; if RSpec's listing contains a Minitest file, `list_test_files` is an error
that asks for the setting); Minitest otherwise. With Minitest only, RSpec files (`spec/**/*_spec.rb`) are an error for
`list_test_files` and `run_plain(&[])` when there is no Minitest file, else a warning (likewise Minitest files under
`runner = "rspec"`: a warning). An RSpec project without `config/environment.rb` (a gem) is a plain Ruby project: the
probe only sets up the bundle and the Rails version may be empty.

Every Ruby process runs `ruby <args>` (`$VCI_RUBY`, default `ruby`) with cwd = project dir, the child env applied,
`RUBYLIB` removed, and `RUBYOPT=-r<collector>/vci_collector.rb`, `VCI_RAILS_MODE`, `VCI_RAILS_RUNNER=minitest|rspec`,
`VCI_ROOT` (project), `VCI_REPO` (nearest ancestor with `.git`), `TMPDIR` (a fresh dir),
`RAILS_ENV=test`, `RACK_ENV=test`, `PARALLEL_WORKERS=1`, `DISABLE_SPRING=1`, `DISABLE_BOOTSNAP=1`,
`BUNDLE_GEMFILE=<project>/Gemfile` (or `gems.rb`). The test database is the one `config/database.yml` configures,
used as it is (vci neither redirects nor prepares it; since 1.4.0). A child process of Active Record's schema
maintenance (`ActiveRecord::Migration.load_schema!` in the bundle's activerecord gem running `bin/rails
db:test:prepare`) is started with `VCI_RAILS_MODE=engine`, in which the collector does nothing:

- `tool_versions_with_env` / `installed_externals` (cached): the light probe, `ruby -e 'require "bundler/setup";
  VciCollector::Probe.light!(true)'` (plain Ruby: `light!(false)`), mode `probe`. `RUBYOPT` loads `vci_probe.rb`
  (the collector when that file is absent; the helper requires no gem, because `RUBYOPT` loads it before Bundler,
  and it installs none of the collector's recording hooks). The process prints `VCI-PROBE {ruby, engine, rails,
  bundler, runner, platform, libs, db, gems: [{name, version, platform, source}], gemfile, taints}` at exit (`db`: the
  adapter names of Active Record's test configurations, sorted and `;`-joined, read from
  `config/database.yml` without loading Active Record; it becomes `ruby_db`). `libs` includes
  the TZInfo data source (`tzinfo-data` or `zoneinfo <version>`) without loading tzinfo.
  Taints
  (Bootsnap/Spring active, another Gemfile, load path entries outside the repository/bundle/Ruby) or a Gemfile other
  than the project's are errors. `runner` names the bundle's test frameworks from its specs (`minitest <ver>`, and
  `rspec-core <ver>, rspec-expectations <ver>, ...` when RSpec is in the bundle), the same in every process.
  Booting the application (`require File.expand_path("config/environment")`) is the native-library probe; it still
  loads `vci_collector.rb`.
- RSpec listing (`list_test_files`): mode `plain`, `VCI_RAILS_RUNNER=rspec`, `RUBYOPT` loads
  `vci_rspec_list.rb` (the collector when that file is absent; the helper requires no gem, because
  `RUBYOPT` loads it before Bundler), `ruby -e '$0 = "rspec"; VciCollector::RSpecSupport.list!(ARGV)' --
  --options .rspec`: the helper activates the lockfile versions of `rspec-core`, `rspec-expectations`,
  `rspec-mocks` and their runtime dependencies, falls back to `bundler/setup` when a `.rspec` `--require`
  needs another gem or a loaded gem is not the lockfile version, and RSpec's
  `ConfigurationOptions` configure `RSpec.configuration` (default path, pattern, exclude pattern; `.rspec`'s
  `--require`s are loaded) and the process prints `VCI-RSPEC-LIST {files: [<abs>...], defaultPath, pattern,
  excludePattern}`. A file outside the project dir, or a load error, is an error.
- `run_collect`: per file, one at a time (the files share the test database), mode `collect`,
  `VCI_OUT=<fresh>`, `VCI_TEST_ID=<project-relative file>`: Minitest `ruby bin/rails test <file> --seed 0`; RSpec
  `ruby -e 'require "bundler/setup"; require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke' -- --options
  .rspec <file>` (`RSPEC_RUN_SCRIPT`, `RSPEC_ARGS`).
- `run_plain`: mode `plain` (no output), one process per runner for all the given files, one after the other
  (`ruby bin/rails test <files> --seed 0`, the RSpec command with `<files>`); without files the whole suite, one
  process per runner (`ruby bin/rails test --seed 0`, the RSpec command without a file).
- `canonical_argv`: Minitest `["rails", "test", "--root", <project dir>, "--seed", "0", <file>]`; RSpec `["rails",
  "rspec", "--root", <project dir>, "--options", ".rspec", "--default-seed", "0", <file>]` (a file whose runner cannot
  be decided gets `["rails", "undecided-runner", ...]`, which no attestation has); `config_candidates`:
  `RAILS_GLOBAL_FILES` in the project dir, and `config_candidates_for(<RSpec file>)` the same without
  `test/test_helper.rb` plus `RSPEC_GLOBAL_FILES`; built-in ignore `RAILS_IGNORE`; built-in hash
  `RAILS_HASH` (`SPEC_OPTS` is in neither: removed unless listed); `scratch_dirs`: `<project>/vendor/bundle`.

Collector records (`docs/spike-rails.md`): `meta` has `adapter: "rails"`, `ruby`, `engine`, `rails`, `bundler`,
`runner`, `platform`, `db`, `tz`, `collector`; `module` (every Ruby file compiled from disk, loaded native extensions),
`read`, `probe`, `stat`, `readdir`, `write` (inside the repository), `exclude` (a test environment's SQLite file or its
`-wal`/`-shm`/`-journal` sibling in a directory whose listing is recorded: never an input, left out of that listing;
no other record ever names those files), `external` (`name`, `version` incl. `git <rev>`
for git sources, plus `platform` and `source`, which the parser ignores), `env` (`where` is informational; key `*` =
enumerated), `taint`, `result`. Minitest `result`: `state` is `passed` only with exit status 0, at least one test, no
failure, error or skip and at least one assertion in every test; also `no-tests`, `no-assertions`, `failed`; extra
`assertions`, `noAssertions`, `exitStatus`. RSpec `result` (from a hook on `RSpec::Core::Reporter`): `tests` = examples
run, `failed` = failed examples plus errors outside examples (load errors, `before`/`after(:suite)` and
`after(:context)` errors), `skipped` = pending and skipped examples; `state` is `passed` only with exit status 0, at
least one example run, none failed, pending or skipped and every declared example run (`filtered` otherwise; also
`no-tests`, `failed`); extra `declared`, `errorsOutsideExamples`, `exitStatus`. RSpec taints: `rspec:option-files`,
`rspec:invocation:<class>` (`--bisect`, `--drb`, `--init`, ...), `rspec:drb`, `rspec:dry-run`, `rspec:error-outside-examples:<context>`, `rspec:filtered:...`,
`rspec:quit-early`, `rspec:retry`, `rspec:failure-cleared:<locations>` (an example's failure, recorded through
`Example#display_exception=`, was later reported as a pass), `rspec:status-mismatch` (more failed or pending
`execution_result` statuses than the reporter heard of), `rspec:parallel-tests`, `rspec:minitest-also-ran`,
`rails:code-statistics:...`. `exitStatus` is the status the process leaves with, read from `$!` as the collector's
`at_exit` handler (the last one to run) starts; a non-zero one after a clean framework report adds the taint
`vci:process-exit:<status>`, and `RailsAdapter::run_one` adds the same taint to a `passed` result whenever the child's
exit code is not 0 (or it died from a signal). The CLI allows `write` records only for git-ignored paths under the
project's `RAILS_SCRATCH_DIRS`. Database taints: `rails:sqlite-file:<path>` (a SQLite file other than the test
environment's configured ones or one in vci's temp dir), `rails:sqlite-attach`, `rails:sqlite-load-extension`,
`network:<mysql2|postgresql|trilogy> client` (a client the test opened itself; Active Record's connections are
accepted). A Rails taint is waived only by `policy.ignore_taints` (`policy.rails_allow_db`, removed in 1.4.0, still
parses and has no effect).

## vci-cli predicate and storage

Signer id in store keys: SSH, 16 hex of SHA-256 over the public key blob; keyless (since vci 2.0), 16 hex of SHA-256
over `issuer \n repository \n workflow \n ref \n event \n environment \n runner_environment` of the job's token
(`CertIdentity::signer_id`; repository and workflow lowercased, an absent claim empty, `refs/pull/<n>/...` read as
`refs/pull/*/...` and `refs/heads/gh-readonly-queue/<base>/pr-...` as `refs/heads/gh-readonly-queue/<base>/*`). It
covers every claim an `[[identity]]` can match, so runs identities.toml can trust differently (main and pull requests
of one workflow file) are separate signers and never replace each other's attestations, while the runs of one ref,
and all pull requests together, supersede each other. A keyless certificate's Source Repository URI and Build Signer
URI must be https URLs on the issuer's host (`github.com` for `https://token.actions.githubusercontent.com[/...]`,
`<name>.ghe.com` for `https://token.actions.<name>.ghe.com`, else the issuer's host); otherwise verification fails.
`vci verify` with any of `--allowed-signers`, `--identities`, `--trusted-root` uses only the files given: an envelope
whose kind needs one that was not given is INVALID. `vci plan` reads `.vci/identities.toml` and
`.vci/sigstore-trusted-root.json` from the base commit; without `.vci/allowed_signers` there, an identities.toml is
enough trust to plan (no SSH key is then trusted). An invalid or missing identities.toml or trust root is a warning
and fails every keyless candidate (its unit runs).

The signed predicate is `vci_core::Predicate` flattened, plus `envConfigDigest` (docs/ENV.md), `projectDir` (repo
relative), `runnerProject` (Vitest project name), `projectName` (the `[[projects]]` name; omitted in the
single-project form), and for Go `platformSpecific` (repository files built only for some GOOS/GOARCH, or whose
code refers to `GOOS`/`GOARCH`: the attestation then needs the same OS and architecture), `archSpecific` (why the
results may differ on another architecture, i.e. floating-point code in a non-standard package of the closure: the
attestation then needs the same architecture) and `waived` (every adapter, since vci 1.7.0: the taints, as the
collector reported them, that a policy waived: `policy.ignore_taints`, whose glob patterns match a taint's reason key
`category:kind` (`vci_cli::run::taint_key`; `*` matches any run of characters, a pattern without `:` also matches
its category, `vci:` taints are never waived), `policy.go_allow_net` for `go:net:`, or for Cargo's
`cargo:undeclared-reads` declared `[[inputs]]`. Since vci 1.7.1 `vci run` adds entries of its own for three refusals
`policy.ignore_taints` waives by key: `outside-repository:<absolute path>` (a read outside the repository, one entry
per path; the path is not in the manifest), `wrote-inside-repository: <path>, <path>` (repository-relative paths the
unit wrote; not inputs) and `result:skipped:<skipped> of <tests>` (a `passed` result with `failed` 0 and `skipped`
above 0, which `vci plan`'s result check accepts only with this entry present; a pre-1.7.1 `vci plan` refuses such a
result). `vci plan`'s `waived` check accepts the attestation only while the
base commit's policy still waives every entry; an older vci, which knows only the last two, refuses an entry
`ignore_taints` waived. An old envelope's `rails:network-db:` entry, written under the removed
`policy.rails_allow_db`, is still deserialised and never accepted), for Cargo `cfgPredicates` (checked against `toolchain.rustCfg` and the verifying
host's cfg set), and for every adapter `declaredInputs` (the `[[inputs]] extra` globs of the test id, which must equal
the base config's) and `envSet` (since vci 1.6.0: the names of the variables vci set from `[env] set`, whose manifest
env entries hash the declared value; informational, older vci ignores it), and for Rails (since vci 2.7.36)
`railsInputs` (`"loose"` or `"strict"`: the project's `rails_inputs` when the unit was recorded) and `ignoredInputs`
(the globs, relative to the project dir, whose paths were left out of both manifests: loose mode's
`RAILS_LOOSE_IGNORED_INPUTS`, `.vci-autoload` naming the autoload lookup records, then `ignore_inputs`); `vci plan`
leaves the base config's list out of the current global inputs only for a predicate with `railsInputs`, so one
without it (older vci) is checked against every global input, and an older vci refuses a loose predicate (its
global input set differs); all omitted when empty. Statement subject: `[{ name: testId, digest: { blake3: inputRoot } }]`.
Since vci 1.9.0 `vci run` writes `manifestRef` (= `inputRoot`) and omits `manifest` (see "Manifests by reference"
below); `globalManifest` is always inline.
`input_root` is the per-file manifest root; `global_input_root` is the per-file global manifest root (lockfiles,
package.json, `.npmrc`, config candidates and their relative references, tsconfig chain, `vci.toml`, the test's
snapshot file, and the `NODE_OPTIONS` env hash; for pytest: `vci.toml`, `pyproject.toml`/`uv.lock`/`.python-version`/
`uv.toml` from the project dir up to the repo root, and every pytest config name and `conftest.py` from the test's
directory up to the project dir; for Go: `vci.toml`, `go.mod`/`go.sum`/`go.work`/`go.work.sum` from the project dir
up to the repo root and `vendor/modules.txt` in the project dir; for Cargo: `vci.toml`, `Cargo.toml` from the package dir
up to the repo root, `Cargo.lock`/`rust-toolchain(.toml)`/`.cargo/config(.toml)` from the project dir up to the repo
root; for Rails: `vci.toml`, `RAILS_GLOBAL_FILES` in the project dir (RSpec files: without `test/test_helper.rb`,
with `.rspec`; without what `ignoredInputs` names), and `.ruby-version`/`.tool-versions`/`mise.toml` variants from the project dir up to the repo root). The store key passed to `AttestStore::put` as `input_root` is BLAKE3 over repo id,
test id, input root, global input root, env config digest, toolchain and argv (plus the pytest toolchain fields, the
project name, the Go, Rust and Rails toolchain fields, `platformSpecific`, `archSpecific`, `waived`, `cfgPredicates`, `declaredInputs` and a
non-Vitest adapter name when set), so re-running with identical inputs replaces (renews) the
stored envelope.

Manifests by reference (since vci 1.9.0): the predicate carries `manifestRef` (= `inputRoot`) instead of `manifest`;
`globalManifest` stays inline. `vci run` stores the manifest (`put_manifest`, a no-op when the store holds it) and then
the attestation. Verification (`vci plan`, `explain`, `ci`) loads the manifest by `manifestRef` from the local store
and requires its recomputed root to be `inputRoot`; a predicate with both or neither of `manifest`/`manifestRef`, or a
`manifestRef` other than `inputRoot`, fails the `statement` check; a manifest that is missing (``manifest <root> not in
the store: run `vci fetch` ``), unreadable or corrupt fails the `inputs` check: the unit runs. A pre-1.9 predicate (inline
`manifest`) verifies as before; an older vci cannot deserialize a new predicate (no `manifest`), so the unit runs there.
`vci verify` reads the referenced manifest from `--manifest FILE`, else from the store of the repository it runs in.

Store format 3 and predicate v2 (since vci 2.9.0; the design is docs/design/STORE-V2.md, the store side docs/STORE-BACKENDS.md
section 2): a stored record may be a UTF-8 **text frame** instead of an envelope JSON, under the same key, target and
slot: `vci3` LF the statement bytes exactly as signed LF base64 of the signature frame LF base64 of the descriptor.
A value's first byte says its format (`{` an envelope, `v` a frame; `vci_store::decode_record`, which every reader
goes through); nothing a store holds beside the value (its listing columns, its key's segments) chooses the parser.
The statement is an in-toto Statement with `predicateType` `https://vci.dev/test-attestation/v2`, written as compact
JSON with every object's keys sorted (`vci_core::sorted_compact_json`); the writer's bytes are what the signature
covers and what the store holds, and a reader never re-serializes them. Its predicate (`vci_core::VciPredicateV2`)
carries the unit's own facts, `testId`, `argv`, `commit`, `tree`, `treeDirty`, `issuedAt`, `expiresAt`, `result`,
`tainted`, `declaredInputs`, `platformSpecific`, `archSpecific`, `cfgPredicates`, `waived` as sorted distinct u16 ids
into the tables object's waiver table, `entriesRoot`, and two object ids, `hdr` and `tables`; everything else of v1
(`repoId`, `adapter`, `projectName`, `projectDir`, `runnerProject`, `toolVersion`, `envConfigDigest`,
`globalInputRoot`, the whole `globalManifest`, `ignoredInputs`, `railsInputs`, `envSet`, `toolchain`) is in the hdr
object and bound through its id; `manifestRef` and `manifest` are gone (the descriptor, inside the record, is the
manifest). Statement subject: `[{ name: testId, digest: { blake3: inputRoot } }]`, as for v1. The **objects** of a run
(`vci_core::objects`: `hdr`, kind 1, shared by every run at the same toolchain and global inputs; `tables`, kind 2,
per run and header group; `shape`, kind 3, the sorted distinct `(path, kind, exec)` of every unit of the run and
its groups; `state`, kind 4, the attested sizes and hashes, read by `vci explain` and the plan's failure text only)
are bytes whose id is the BLAKE3 of them; a reader recomputes the id of every object it loads, and a mismatch, a
missing object or a decode failure fails every candidate naming it. The state object is in no signed field: a hash
printed from it is labelled `attested (unsigned, from the run's state object)`, and no verdict reads it.
**`entriesRoot`** is BLAKE3 over the domain tag `vci/entries-root/v1` (`vci_core::ENTRIES_ROOT_DOMAIN`) followed by
the manifest's entries section exactly as `root()` encodes it (`InputManifest::entries_root`); it decides only what
`vci run` deletes (supersession's "same files" test, below) and enters no verdict. The **storage key** is computed
over the resolved view of either predicate version (`vci_core::ResolvedPredicate`: the v1 accessors over a v1
predicate, or over a v2 predicate with its hdr and tables decoded), from decoded values and never from bytes, and
over the waived list **sorted and distinct** (`ResolvedPredicate::waived_canonical`) for both versions, since a v2
statement carries ids that are sorted and distinct and cannot reproduce a v1 list's order or repeats; so a 2.8
record whose `waived` list repeated a string or was unsorted sits in another slot than 2.9's record of the same
facts, beside it, until supersession or expiry removes it. The **signer segment** of the key (the 16 hex after the
test key) is checked since 2.9.0: after the signature verifies, it must equal the verified key's signer id (SSH: 16
hex of SHA-256 over the public key blob, the same digest the `SHA256:` fingerprint is the base64 of; keyless:
`CertIdentity::signer_id`), or the candidate fails `signer`, for a record of either format; 2.8 never compared it, so
a record copied under another signer's slot stayed there until that signer's history deleted it. **Decoder rules**:
a format-3 record and its objects are decoded under the rules of docs/STORE-BACKENDS.md section 2 ("The frame and
the decoder rules": the frame and canonical base64, minimal varints, delta-coded strictly increasing indices in
range, env overrides only where the bitmap says so, canonical `RepoPath`s, the kind byte inside the hashed bytes,
sorted distinct waived ids, the size bounds); a value or object that breaks one fails the candidate's `envelope`,
`statement` or `inputs` check, and the unit runs.

The invariant: *a v2 predicate's `hdr` and `tables` name objects whose BLAKE3 is that id, and the candidate's manifest
is the descriptor resolved against the tables and the shape it names, observed at HEAD, whose `root()` with the
attested externals and env equals the subject digest; a predicate whose hdr, tables or shape is missing, mismatched
or malformed under the decoder rules fails `statement` or `inputs` and the unit runs; the key's signer segment equals
the verified key's signer id or the candidate fails `signer`; supersession and prune delete on the signed
statement's values only.* Rules 1 (identical keys), 2 (foreign keys ignored), 3 (values are UTF-8) and 4 (bytewise
order) of STORE-BACKENDS.md hold unchanged. What is trusted is what it was: the base commit's signer files, a
signature over the exact statement bytes by a key or identity those files trust, and the digests the verifier
recomputes; the descriptor is bound by the root, the hdr, tables and shape bytes by id and root, the state object
never decides, and the hint and columns choose and pre-filter reads only.

What vci-core gives the commands for this (beside `VciPredicate`, which stays for v1 records):

```rust
pub const PREDICATE_TYPE_V2: &str = "https://vci.dev/test-attestation/v2";
pub struct VciPredicateV2 { /* the fields above; to_json writes the signed spelling, from_json checks the ids */ }
pub struct Context { /* a v2 predicate's hdr and tables, decoded */ } impl Context { pub fn decode(p: &VciPredicateV2, hdr: &[u8], tables: &[u8]) -> Result<Self, PredicateError>; }
pub enum ResolvedPredicate<'a> { V1(&'a VciPredicate), V2(V2View<'a>) }   // the v1 accessors over either; waived() resolved through the tables; waived_canonical() sorted and distinct
pub const ENTRIES_ROOT_DOMAIN: &[u8] = b"vci/entries-root/v1";
impl InputManifest {
    pub fn entries_root(&self) -> String;
    /// Observe a resolved set at HEAD through the plan's checkout cache (kind, exec, size, hash as found there).
    pub fn observe(set: &[ShapeEntry], cache: &CheckoutCache, extra_excluded: &[RepoPath]) -> Result<Vec<InputEntry>, ManifestError>;
    /// The manifest whose root() the plan compares with the subject digest: the observed entries, the attested externals and env.
    pub fn from_observed(set: &[ShapeEntry], observed: Vec<InputEntry>, externals: Vec<External>, env: Vec<EnvEntry>) -> Result<Self, ManifestError>;
}
// crates/vci-core/src/frame.rs
pub const FRAME_FIRST_LINE: &str = "vci3"; pub const MAX_RECORD: usize = 1 << 20;
pub enum FrameSig { SshSig(Vec<u8>), Bundle { sig: String, material: SigstoreMaterial } }
pub struct Frame { pub statement: Vec<u8>, pub keyid: String, pub sig: FrameSig, pub descriptor: Vec<u8> }
impl Frame { pub fn decode(value: &[u8]) -> Result<Frame, FrameError>; pub fn encode(&self) -> Result<String, FrameError>; }
pub fn is_frame(value: &[u8]) -> bool;
// crates/vci-core/src/objects.rs
pub fn object_id(bytes: &[u8]) -> ObjectId;        // BLAKE3 of the bytes
pub enum ObjectKind { Hdr = 1, Tables = 2, Shape = 3, State = 4 }   // max_bytes(): 1, 4, 8, 16 MiB
pub struct Hdr; pub struct Tables; pub struct Shape; pub struct State;   // encode() -> Vec<u8>, decode(&[u8]) under the decoder rules
pub struct Descriptor { /* shape id, group, own entries, env, externals */ }
impl Descriptor { pub fn decode(bytes: &[u8], tables: &Tables) -> Result<Self, DecodeError>; pub fn resolve(&self, shape: &Shape, tables: &Tables) -> Result<ResolvedManifest, DecodeError>; }
pub struct Run { /* the hdr per group, tables per group, shape, state and each unit's descriptor */ }
impl Run { pub fn build(units: &[UnitInputs<'_>]) -> Result<Run, EncodeError>; }
// vci-store
pub enum Record<'a> { FormatOne(&'a [u8]), FormatThree(vci_core::Frame) }
pub fn decode_record(bytes: &[u8]) -> Result<Record<'_>, RecordError>;
```

Supersession on store (since vci 1.9.0): after storing an attestation, `vci run` deletes (git-meta tombstones,
published by the next push) the same signer's other attestations of the same test id on the same `toolchain.os` and
`toolchain.arch`, issued no later than the new one, whose manifest entries (files) differ from the new one's, made on
a commit the new `commit` strictly descends from that no branch, remote-tracking branch or tag still contains without
also containing the new commit (`Repo::moved_on`; the current branch's namesakes on the remotes, such as
`origin/<branch>` not yet pushed to, are the same line of work): this line of history no longer has their files.
Kept: other signers', other platforms' (a CI matrix sharing a key), later ones, ones made on the same commit (work in
progress, which an edit may revert), on a commit the new one does not descend from (another branch or pull request),
on one another ref still contains (`main` under a feature branch: every branch made from it needs it) or one this
clone does not have (a shallow clone), ones with the same entries (another environment or toolchain on this tree),
and ones whose payload or manifest cannot be read. It then deletes the stored manifests the deleted attestations
referenced that no attestation left in the store references (none when one cannot be read). `vci prune` (also with
`--superseded`) deletes the stored manifests no remaining attestation's `manifestRef` names (none when an
attestation's value, or the `manifestRef` of one it leaves alone because its payload cannot be parsed, cannot be
read). Since vci 2.9.0 the old records are **read** and `commit`, the platform (`toolchain.os` and `arch`, through
the hdr for a format-3 record), `issuedAt` and the files come from each one's signed statement: "same files"
compares the two records' `entriesRoot` (a format-1 record's is computed from its stored manifest); on a store that
keeps listing columns (SQLite, PostgreSQL, libSQL) the columns, fetched once for the run's units, only choose which
old records to read, so a column someone edited costs one read and never a wrong deletion; on git-meta, whose
fetch leaves values out, the hdr objects the old records name are prefetched once for the run before their
platform is read (a record whose hdr the store lacks is kept). `vci run` then removes, on such a store, the superseded
records' objects that no record references any more (an hour of grace after a put; on git-meta, whose referrer scan
reads every value, they are left to `vci prune`), and the run's state objects older than `[store]
explain_hashes_days`. `vci prune` reads the expired candidates and the records of every unit with one beyond `keep` by the keys' hints (and
every record while the store holds an input manifest, since a 2.8 writer may have left a format-1 value under a
frame's columns), deletes an expired one only when its signed `expiresAt` has passed and orders a unit's records by
their signed `issuedAt` and `tree`, counting a record the hints doomed and the statements keep as unconfirmed and
left alone; then the unreferenced objects and the aged state objects (`--objects`, `--older-than DAYS`).
Since 2.10 one decision per unit and signer (cmds.rs `decide`, on signed values only) also removes the format-1
records issued before the group's newest format-3 one (not under `record_format = 1`, nor one made on a tree some ref has at its tip within `max_age_days`) and, but the group's newest, the records
issued more than `[store] max_age_days` ago whatever their tree, and keeps whatever a plan of the checked-out
commit's tree remembered passing (only expiry and `--superseded` remove it); a referenced manifest the store does
not hold keeps no other manifest. On git-meta it then drops the deletion records older than `[store]
deletion_records_hours` whose deletion is published (neither the local metadata tree nor the remote tip last fetched
or pushed holds the value), publishes the store as one commit past `[store] history_max_commits` in CI only
(`CI` set; the push decides again on the history it fetched, so another clone's rewrite is not rewritten again), and
`AttestationStore::compact` frees the local file's pages (git-meta, SQLite, libSQL's local file).

A clone deletes a manifest knowing only its own attestations, so another clone may hold or have published one that
references it. Every merge of a fetched tip (`vci fetch`, `vci push`, `--fetch`) puts back the manifests it leaves
deleted although an attestation in the store references them, from the fetched tip or the local metadata commit
before the merge (bytes whose recomputed root is the key's), so the next push publishes them again ("put back N input
manifest(s)" note). Only manifests the merge deleted, or that the store deleted while the tip still has them, are
candidates: a merge that deletes no manifest reads no attestation.

Incremental merge (since vci 1.9.0): when the store was materialized from the primary metadata remote before and
`refs/<ns>/local/main` is an ancestor of the fetched tip, vci applies only what `git diff-tree` reports between the two
trees (git-meta's materialize parses both trees in full), with git-meta's fast-forward result: new and changed values
and deletion records, git-meta's legacy delete for values the tip no longer has, every deletion record of the tip that
the store holds with another time or email set back to the tip's, the local ref moved to the tip. The first fetch, a
side remote (`remote.<name>.metaside`, imported by git-meta as rows of their own), local metadata commits and any
entry it does not read the way git-meta does go through git-meta's materialize. After git-meta's merge, a local ref
whose tree is exactly the tip's (such as after the remote's history was rewritten) is pointed at the tip, so the next
fetch is incremental again and a push has nothing to send.

## Environment variables

See `docs/ENV.md`. It is part of the design: `vci.toml` `[env]` lists `set` (vci sets the value in every test
process), `hash` and `ignore`, plus a short built-in list per runner (`Adapter::builtin_hash`, `builtin_ignore` on top
of `COMMON_HASH`/`COMMON_IGNORE`); every other variable is removed from the test process. Precedence: `set` > `hash` >
`ignore` > built-in hash > built-in ignore > removed (`envpolicy::EnvClass`: `Set`, `Hash`, `Ignore`, `BuiltinHash`,
`BuiltinIgnore`, `Stripped`). The old names `global` and `pass_through` (and `env` in `[[env.files]]`) are parsed as
`hash` and `ignore` (`Config::warnings` names them); `mode = "loose"` keeps the 1.5 behaviour with
`Adapter::loose_hash`.

Attestation env section (format unchanged since 1.5 apart from `envSet`):

- `InputManifest.env`: one `EnvEntry { key, hash }` per hashed variable, sorted by key; `hash` is BLAKE3 of the value
  or `ABSENT_HASH` if unset. Hashed: every `set` name (with the declared value), every `hash` or built-in hash variable
  present in the child environment, every exact `hash` name (absent included), and every observed read except
  `ignore` ones and the adapter's own plumbing (`envpolicy::never_hashed`; a removed variable is recorded absent). An
  `ignore` variable a test read is never hashed. The entries are part of the input root.
- `envConfigDigest`: BLAKE3 over `vci/env-config/v2`, the mode, the `set` names and values, and the sorted `hash`,
  `ignore`, built-in hash and built-in ignore lists that apply to the file (`[[env.files]]` included; in loose mode
  also `loose_hash`). The domain was `v1` before 1.6.0, so older attestations fail `env-config` once and re-run.
- `envSet`: the `set` names (informational).

`vci plan` reads the policy from the base `vci.toml`, requires `envConfigDigest` to equal the base policy's digest,
re-hashes every recorded key in the child environment it would give the tests (`set` applied), and requires every key
`FileEnv::required_keys` lists to be recorded. `vci explain` prints env failures as `env:<NAME> (<class>)`.
