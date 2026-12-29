//! `vci`: cryptographically verifiable CI test selection.

// The static musl release builds (Linux) serialize threads on musl's
// allocator: on vex's 16-core runners a plan decoded a 1.9 MB manifest in 2 s
// and checked it for case collisions in 2.5 s, 250 times this Mac's time,
// with 16 verifying threads (vci 2.1.1's VCI_TIMING breakdown). mimalloc is
// per-thread and scales; it is what every build uses now.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod cmds;
mod config;
mod ctx;
mod early;
mod envcmd;
mod envpolicy;
mod externals;
mod global;
mod keys;
mod metrics;
mod partition;
mod plan;
mod run;
mod store;
mod treestat;
mod update;
mod util;

use anyhow::Result;
use camino::Utf8PathBuf;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "vci",
    version,
    about = "Skip CI tests that a trusted signer already ran against identical inputs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Github,
}

#[derive(Clone, Copy, ValueEnum)]
enum EnvFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write vci.toml, .vci/allowed_signers and .git-meta, configure the git-meta remote, install @vci/vitest (Vitest), print a CI snippet (node-test: no install).
    Init {
        /// Add this public key (or private key with a .pub next to it) to allowed_signers.
        #[arg(long)]
        key: Option<Utf8PathBuf>,
        /// Principal for the key (default: git user.email).
        #[arg(long)]
        principal: Option<String>,
        /// Project directory relative to the repo root.
        #[arg(long)]
        project: Option<String>,
        /// Test runner adapter: vitest (default), pytest, go, cargo, rails or node-test.
        #[arg(long)]
        adapter: Option<String>,
        /// Do not run npm install.
        #[arg(long)]
        no_install: bool,
        /// git-meta metadata remote URL for .git-meta (default: origin's URL).
        #[arg(long)]
        meta_url: Option<String>,
        /// Also trust this repository's GitHub Actions workflows signing keylessly (`vci ci --oidc`): write .vci/identities.toml for origin's repository and the Sigstore trust root (.vci/sigstore-trusted-root.json, from `gh attestation trusted-root`).
        #[arg(long)]
        oidc: bool,
    },
    /// Run tests, collect their inputs, sign and store attestations.
    Run {
        /// Test files, package directories for Go, `<package dir>#<target>` units or package directories for Cargo (default: all).
        files: Vec<String>,
        /// SSH key for `ssh-keygen -Y sign` (private key, or .pub with the key in ssh-agent).
        #[arg(long, conflicts_with = "oidc")]
        key: Option<Utf8PathBuf>,
        /// Sign keylessly with the CI job's OIDC token (GitHub Actions with `permissions: id-token: write`) through Sigstore: `--oidc` or `--oidc=github` (fulcio.githubapp.com, timestamp.githubapp.com), `--oidc=public-good` (fulcio.sigstore.dev, timestamp.sigstore.dev). The instance needs the `=`, so `vci run --oidc a_test.go` runs a_test.go.
        #[arg(long, value_name = "INSTANCE", num_args = 0..=1, require_equals = true, default_missing_value = "github")]
        oidc: Option<String>,
        /// Attestation lifetime.
        #[arg(long, default_value = "14d")]
        ttl: String,
        /// Write a JSON summary of every unit (attested or not, with its reason keys) to this file.
        #[arg(long)]
        summary: Option<Utf8PathBuf>,
    },
    /// Decide which test files can be skipped.
    Plan {
        #[arg(long)]
        base_ref: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: Format,
        /// Fetch attestations first, as `vci fetch` does, while the projects are probed (a failure is a warning: only attestations already stored locally are used). REMOTE as in `vci fetch --remote`.
        #[arg(long, value_name = "REMOTE", num_args = 0..=1, default_missing_value = "")]
        fetch: Option<String>,
        /// Only this `[[projects]]` entry (by name; repeatable): the other projects are not listed, probed or verified. Not for the single-project form.
        #[arg(long = "project", value_name = "NAME")]
        project: Vec<String>,
        /// Plan before the toolchain is installed (right after the checkout) and answer whether every unit is skipped: a Rails project whose base vci.toml sets `[projects.policy] toolchain = "declared"` is checked against the toolchain its checkout declares; every other project, and anything that cannot be decided, runs. Writes nothing to the store; exits 0 whatever happens.
        #[arg(long)]
        early: bool,
        /// With --early: answer for partition I of N (as `vci ci --partition I/N` splits what runs): whether this partition has nothing to run.
        #[arg(long, value_name = "I/N", requires = "early")]
        partition: Option<partition::Partition>,
        /// Also write the plan as JSON (what `--format json` prints) to FILE, so that a later step reads this plan instead of planning again.
        #[arg(long, value_name = "FILE")]
        json_file: Option<Utf8PathBuf>,
    },
    /// Plan, run the remaining tests, and write an audit log of the skips (with --key or --oidc: attest what runs).
    #[command(group(clap::ArgGroup::new("signing").args(["key", "oidc"])))]
    Ci {
        #[arg(long)]
        base_ref: Option<String>,
        #[arg(long)]
        audit_log: Option<Utf8PathBuf>,
        /// Run the remaining tests as `vci run --key` does and attest them with this SSH key (private key, or .pub with the key in ssh-agent); with run-all (e.g. policy.no_skip_refs), every unit is attested.
        #[arg(long)]
        key: Option<Utf8PathBuf>,
        /// Run the remaining tests as `vci run --oidc` does and attest them keylessly with the job's OIDC token (GitHub Actions, `permissions: id-token: write`); `--oidc=INSTANCE` as in `vci run --oidc`.
        #[arg(long, value_name = "INSTANCE", num_args = 0..=1, require_equals = true, default_missing_value = "github")]
        oidc: Option<String>,
        /// Attestation lifetime (with --key or --oidc).
        #[arg(long, default_value = "14d", requires = "signing")]
        ttl: String,
        /// Afterwards publish the attestations as `vci push` does (best effort: a failure is a warning, never the exit code). On a shared store (PostgreSQL, or a libSQL server or its replica) this is what stores them: without --push they are signed but not stored.
        #[arg(long, requires = "signing")]
        push: bool,
        /// git-meta remote, or a git remote / URL, to push to (as `vci push --remote`; a store without a remote ignores it with a warning).
        #[arg(long, requires = "push")]
        remote: Option<String>,
        /// Fetch attestations first, as `vci fetch` does, while the projects are probed (a failure is a warning: only attestations already stored locally are used). REMOTE as in `vci fetch --remote`.
        #[arg(long, value_name = "REMOTE", num_args = 0..=1, default_missing_value = "")]
        fetch: Option<String>,
        /// Only this `[[projects]]` entry (by name; repeatable): the other projects are not listed, probed, verified or run. Not for the single-project form.
        #[arg(long = "project", value_name = "NAME")]
        project: Vec<String>,
        /// Run only partition I of N (1-based) of the units the plan runs: a project of files is split by size (every listed file, largest first, to the partition with the fewest bytes; VCI_PARTITION_BY=hash: by test id), any other by test id; the same in every job. Skips are the same in every partition; a project that cannot be listed runs whole in every partition that cannot list it (a `::warning`), so it runs at least once. N jobs with `--key --push` each attest their own share.
        #[arg(long, value_name = "I/N")]
        partition: Option<partition::Partition>,
    },
    /// Verify one attestation envelope (file path or `-`).
    Verify {
        envelope: Utf8PathBuf,
        /// Trust root (default: .vci/allowed_signers at --base-ref, or HEAD).
        #[arg(long)]
        allowed_signers: Option<Utf8PathBuf>,
        /// For a keyless envelope: the identities (default: .vci/identities.toml at --base-ref, or HEAD).
        #[arg(long)]
        identities: Option<Utf8PathBuf>,
        /// For a keyless envelope: the Sigstore trust root (default: .vci/sigstore-trusted-root.json at --base-ref, or HEAD).
        #[arg(long)]
        trusted_root: Option<Utf8PathBuf>,
        #[arg(long)]
        base_ref: Option<String>,
        /// The input manifest the attestation references (its compact encoding, as `git meta get project vci:manifest:<root>` prints it; for a format-3 record, the compact JSON of its resolved manifest). Default: read from the repository's attestation store (git-meta by default) when run inside the repository; a format-3 record then has its set resolved from the run's objects and its root checked only against this file.
        #[arg(long, value_name = "FILE")]
        manifest: Option<Utf8PathBuf>,
        /// Print the DSSE envelope JSON of the record and verify nothing: for a format-3 record (since 2.9.0, the text frame a store holds) the envelope rebuilt from it, the statement bytes unchanged and the signature re-armored, which in-toto tooling verifies as it does a stored envelope; for an envelope, its bytes as read.
        #[arg(long = "envelope")]
        print_envelope: bool,
    },
    /// Publish local attestations from the attestation store (git-meta by default: push refs/meta/main with merge and retry; a SQLite, PostgreSQL or libSQL store has nothing to push).
    Push {
        /// git-meta remote, or a git remote / URL to exchange metadata with (default: the configured git-meta remote, else .git-meta's url, else origin). git-meta only: a store without a remote exits 2.
        #[arg(long)]
        remote: Option<String>,
        /// Publish the metadata as one commit without history (after `vci prune`: what a fetch downloads is then the current attestations, not every version ever published). Other clones merge onto it at their next fetch. git-meta only: other stores exit 2.
        #[arg(long)]
        rewrite_history: bool,
    },
    /// Fetch attestations into the attestation store (git-meta by default: pull refs/meta/main and materialize it locally; a SQLite, PostgreSQL or libSQL store has nothing to fetch).
    Fetch {
        /// git-meta remote, or a git remote / URL to exchange metadata with (default: the configured git-meta remote, else .git-meta's url, else origin). git-meta only: a store without a remote exits 2.
        #[arg(long)]
        remote: Option<String>,
    },
    /// Delete expired, superseded and old attestations and the manifests and objects nothing references from the attestation store (git-meta by default: the local store, publish with `vci push`; since 2.10 it also drops old deletion records and, once the metadata history passes `[store] history_max_commits`, publishes the store as one commit in CI (`CI` set, as GitHub Actions does), elsewhere says to run `vci push --rewrite-history`).
    Prune {
        /// Only list what would be deleted.
        #[arg(long)]
        dry_run: bool,
        /// Keep only the newest one of a unit's attestations by the same signer (the same as `--keep 1`).
        #[arg(long)]
        superseded: bool,
        /// How many of a unit's attestations by the same signer to keep, newest first; one made on a tree some branch or tag still has at its tip is kept too (within --max-age), and so is one a plan of the checked-out commit used. Every stored attestation costs each plan a download.
        #[arg(long, default_value_t = 2)]
        keep: usize,
        /// Remove the attestations issued more than this many days ago that are not their unit's newest by their signer, whatever tree they were made on, unless a plan of the checked-out commit used them (since 2.10); 0: no age limit. Default: `[store] max_age_days` (14).
        #[arg(long, value_name = "DAYS")]
        max_age: Option<u32>,
        /// Only the objects (since 2.9.0): remove the objects of store format 3 no attestation references (hdr, tables, shape and state objects put more than an hour ago) and the state objects older than --older-than, and leave every attestation and input manifest alone. Without it, `vci prune` does this after the attestations and manifests.
        #[arg(long)]
        objects: bool,
        /// Remove the state objects (the attested sizes and hashes `vci explain` prints; no verdict reads them) put more than this many days ago, whether or not an attestation references them, for this run. Default: `[store] explain_hashes_days` (2).
        #[arg(long, value_name = "DAYS")]
        older_than: Option<u32>,
    },
    /// Print the effective environment policy of each project: what vci sets, hashes, ignores and removes (docs/ENV.md).
    Env {
        /// Also compare with the policy in vci.toml at this ref.
        #[arg(long)]
        base_ref: Option<String>,
        /// Only this project (`[[projects]]` name).
        #[arg(long)]
        project: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: EnvFormat,
    },
    /// Show each candidate attestation for a test file (Go: package directory; Cargo: `<package dir>#<target>`) and the first check it failed.
    Explain {
        test_file: String,
        #[arg(long)]
        base_ref: Option<String>,
    },
    /// The attestation store: `vci store info` says which one this repository uses and how it is set up.
    Store {
        #[command(subcommand)]
        cmd: StoreCmd,
    },
    /// Summarize the metrics log: how long recent vci commands and each of their steps took (median, 95th percentile, max). Every command appends a line to <git common dir>/vci-metrics.jsonl (VCI_METRICS=<file> elsewhere, VCI_METRICS=0 off).
    Metrics {
        /// How many of the most recent commands to summarize.
        #[arg(long, default_value_t = 50)]
        last: usize,
        /// Only this command (run, ci, plan, push, fetch, ...).
        #[arg(long)]
        command: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: EnvFormat,
    },
    /// Install the latest release the way this vci was installed: brew upgrade for Homebrew, the install script at the release's tag for a cargo install from its clone, else download the release binary, check its SHA-256 and replace this one. VCI_UPDATE_REPO or VCI_UPDATE_BASE_URL point elsewhere.
    #[command(visible_alias = "upgrade")]
    Update {
        /// Only compare this version with the latest release: exit 0 when it is current, 1 when there is an update; changes nothing.
        #[arg(long)]
        check: bool,
        /// Install this release (X.Y.Z) instead of the latest: a release binary, or the install script at its tag; Homebrew installs only the tap's version.
        #[arg(long, value_name = "X.Y.Z", conflicts_with = "check")]
        version: Option<String>,
        /// Keep the replaced release binary beside the new one, as vci.old.
        #[arg(long, conflicts_with = "check")]
        keep_old: bool,
    },
}

#[derive(Subcommand)]
enum StoreCmd {
    /// Which attestation store this repository uses ($VCI_STORE, else the scheme of $VCI_STORE_URL, else `[store] backend` in the working tree's vci.toml, else the scheme of its `[store] url`, else git-meta), every setting and where it came from (secrets redacted), what the store can do, whether it exists and how many attestations it holds. Exits 0 when the store can be read (also before anything is stored), 2 otherwise.
    Info {
        #[arg(long, value_enum, default_value = "text")]
        format: EnvFormat,
    },
    /// Since 2.9.0: the store format 3 migration of a SQLite, PostgreSQL or libSQL store (git-meta has no schema; docs/STORE-BACKENDS.md). `--begin` adds the format-3 columns and tables in a request of its own, ahead of a rollout (idempotent; the first `vci run` of this vci does the same before its first write). `--finish` ends the migration window once every attestation is a format-3 record: it drops the input manifests and sets schema version 2, after which a vci before 2.9 reads the store as too new and fails open; refused, with the count, while a format-1 attestation remains (exit 1). Exits 2 when the store cannot be opened.
    Upgrade {
        /// Add the format-3 columns and tables (idempotent).
        #[arg(long, required_unless_present = "finish", conflicts_with = "finish")]
        begin: bool,
        /// Drop the input manifests and set schema version 2, once no format-1 attestation remains.
        #[arg(long)]
        finish: bool,
    },
}

impl Cmd {
    /// The subcommand's name, as typed.
    fn name(&self) -> &'static str {
        match self {
            Cmd::Init { .. } => "init",
            Cmd::Run { .. } => "run",
            Cmd::Plan { .. } => "plan",
            Cmd::Ci { .. } => "ci",
            Cmd::Verify { .. } => "verify",
            Cmd::Push { .. } => "push",
            Cmd::Fetch { .. } => "fetch",
            Cmd::Prune { .. } => "prune",
            Cmd::Env { .. } => "env",
            Cmd::Explain { .. } => "explain",
            Cmd::Store { .. } => "store",
            Cmd::Metrics { .. } => "metrics",
            Cmd::Update { .. } => "update",
        }
    }
}

fn explain_id_in(root: &camino::Utf8Path, cwd: &camino::Utf8Path, arg: &str) -> Result<String> {
    // Accept a path relative to cwd (if it exists) or a repo-relative test id.
    // A Cargo unit: `<package dir>#<target>`, the dir relative to cwd.
    if cwd.join(arg).canonicalize_utf8().is_err()
        && let Some((dir, target)) = arg.rsplit_once('#')
        && let Ok(abs) = cwd
            .join(if dir.is_empty() { "." } else { dir })
            .canonicalize_utf8()
        && let Ok(rel) = abs.strip_prefix(root)
    {
        let dir = if rel.as_str().is_empty() {
            "."
        } else {
            rel.as_str()
        };
        return Ok(vci_core::RepoPath::new(&format!("{dir}#{target}"))?
            .as_str()
            .to_owned());
    }
    if let Ok(abs) = cwd.join(arg).canonicalize_utf8()
        && let Ok(rel) = abs.strip_prefix(root)
    {
        // The repository root (a Go module's root package) is spelled `.`.
        return Ok(vci_core::RepoPath::new(if rel.as_str().is_empty() {
            "."
        } else {
            rel.as_str()
        })?
        .as_str()
        .to_owned());
    }
    Ok(vci_core::RepoPath::new(arg)?.as_str().to_owned())
}

/// True when repo-relative `path` is `project_rel` itself or inside it
/// (`"."` contains every repo-relative path).
fn path_within_project(path: &str, project_rel: &str) -> bool {
    project_rel == "."
        || path == project_rel
        || path
            .strip_prefix(project_rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The `[[projects]]` names in `config` whose directory could list `test_id`
/// (empty for the single-project form or when no project matches, so
/// `plan::plan` falls back to every project and preserves exact diagnostics
/// and run-all errors).
fn explain_projects_for_config(config: &config::Config, test_id: &str) -> Vec<String> {
    if !config.is_multi() {
        return Vec::new();
    }
    config
        .project_specs()
        .into_iter()
        .filter(|spec| {
            if spec.adapter == "cargo" {
                test_id
                    .rsplit_once('#')
                    .is_some_and(|(dir, _)| path_within_project(dir, &spec.rel))
            } else {
                path_within_project(test_id, &spec.rel)
            }
        })
        .map(|spec| spec.name)
        .collect()
}

/// Resolve the base commit's `vci.toml` to scope `vci explain` to the
/// project(s) that could own `test_id`; falls back to all projects on any
/// resolution or parse error so `plan::plan` produces its exact error/run-all.
fn explain_projects(repo: &vci_git::Repo, base_ref: Option<&str>, test_id: &str) -> Vec<String> {
    let Ok((_, base)) = plan::resolve_base(repo, base_ref) else {
        return Vec::new();
    };
    let Ok(Some(bytes)) = repo.show_file(&base, config::CONFIG_FILE) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(config) = config::Config::parse(text) else {
        return Vec::new();
    };
    explain_projects_for_config(&config, test_id)
}

fn explain_target(arg: &str, base_ref: Option<&str>) -> Result<(String, Vec<String>)> {
    let (repo, root) = ctx::open_repo()?;
    let id = explain_id_in(&root, &ctx::cwd()?, arg)?;
    let projects = explain_projects(&repo, base_ref, &id);
    Ok((id, projects))
}

/// `--fetch [REMOTE]`: `Some(None)` (bare `--fetch`) fetches from the
/// default remote, as `vci fetch` without `--remote` does.
fn fetch_remote(arg: Option<String>) -> Option<Option<String>> {
    arg.map(|r| Some(r).filter(|r| !r.is_empty()))
}

#[cfg(any(unix, test))]
const FAST_EXIT_BLOCKING_ENVS: &[&str] = &[
    "LLVM_PROFILE_FILE",
    "CARGO_LLVM_COV",
    "ASAN_OPTIONS",
    "TSAN_OPTIONS",
    "MSAN_OPTIONS",
    "LSAN_OPTIONS",
    "UBSAN_OPTIONS",
];

#[cfg(any(unix, test))]
fn env_disables_fast_exit(val: &std::ffi::OsStr) -> bool {
    let Some(s) = val.to_str() else {
        return !val.is_empty();
    };
    let s = s.trim();
    !(s.is_empty()
        || s.eq_ignore_ascii_case("0")
        || s.eq_ignore_ascii_case("false")
        || s.eq_ignore_ascii_case("off")
        || s.eq_ignore_ascii_case("no"))
}

#[cfg(any(unix, test))]
fn should_use_fast_exit_with<F>(get_env: F) -> bool
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    if let Some(val) = get_env("VCI_DISABLE_FAST_EXIT")
        && env_disables_fast_exit(&val)
    {
        return false;
    }
    !FAST_EXIT_BLOCKING_ENVS
        .iter()
        .any(|name| get_env(name).is_some_and(|v| !v.is_empty()))
}

#[cfg(all(unix, not(test)))]
fn exit_process(code: i32) -> ! {
    use std::io::Write as _;

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    if should_use_fast_exit_with(|k| std::env::var_os(k)) {
        unsafe extern "C" {
            fn _exit(status: std::ffi::c_int) -> !;
        }
        // SAFETY: `store::close_all()`, `vci_telemetry::shutdown(otel)`,
        // `metrics::write(...)`, and explicit `stdout`/`stderr` flushes have
        // all completed; invoking `_exit` skips `mimalloc`'s `atexit` arena
        // teardown (`~40–52` `madvise(MADV_DONTNEED)` syscalls right before
        // kernel address-space destruction).
        unsafe { _exit(code) }
    }
    std::process::exit(code)
}

#[cfg(not(all(unix, not(test))))]
fn exit_process(code: i32) -> ! {
    use std::io::Write as _;

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

fn main() {
    // SAFETY: nothing has started a thread yet (this is the first thing
    // `main` does), so changing the environment cannot race a read.
    unsafe { store::take_secrets() };
    let otel = vci_telemetry::init_from_env();
    let started = std::time::Instant::now();
    let argv: Vec<String> = std::env::args().collect();
    let cli = Cli::parse();
    store::set_command(cli.cmd.name());
    let r = match cli.cmd {
        Cmd::Init {
            key,
            principal,
            project,
            adapter,
            no_install,
            meta_url,
            oidc,
        } => cmds::init(
            key.as_deref(),
            principal,
            project,
            adapter,
            !no_install,
            meta_url,
            oidc,
        ),
        Cmd::Run {
            files,
            key,
            oidc,
            ttl,
            summary,
        } => run::run(run::RunArgs {
            files,
            key,
            oidc,
            ttl,
            summary,
        }),
        Cmd::Plan {
            base_ref,
            format,
            fetch,
            project,
            early,
            partition,
            json_file,
        } => {
            let format = match format {
                Format::Text => "text",
                Format::Json => "json",
                Format::Github => "github",
            };
            let opts = plan::PlanOptions {
                base_ref,
                only: None,
                fetch: fetch_remote(fetch),
                projects: project,
                early,
            };
            if early {
                Ok(plan::early(&opts, partition, format, json_file.as_deref()))
            } else {
                plan::plan(&opts)
                    .and_then(|res| {
                        if let Some(f) = &json_file {
                            plan::write_json(&res, f)?;
                        }
                        // A workflow annotation, except where stdout is JSON.
                        if let Some(w) = &res.fetch_failed
                            && format != "json"
                        {
                            println!("::warning title=vci::{}", w.replace(['\r', '\n'], " "));
                        }
                        plan::print(&res, format)
                    })
                    .map(|()| 0)
            }
        }
        Cmd::Ci {
            base_ref,
            audit_log,
            key,
            oidc,
            ttl,
            push,
            remote,
            fetch,
            project,
            partition,
        } => cmds::ci(cmds::CiArgs {
            base_ref,
            audit_log,
            key,
            oidc,
            ttl,
            push,
            remote,
            fetch: fetch_remote(fetch),
            projects: project,
            partition,
        }),
        Cmd::Verify {
            envelope,
            allowed_signers,
            identities,
            trusted_root,
            base_ref,
            manifest,
            print_envelope,
        } => cmds::verify(
            &envelope,
            cmds::VerifyTrust {
                allowed_signers: allowed_signers.as_deref(),
                identities: identities.as_deref(),
                trusted_root: trusted_root.as_deref(),
            },
            base_ref.as_deref(),
            manifest.as_deref(),
            print_envelope,
        ),
        Cmd::Push {
            remote,
            rewrite_history,
        } => cmds::push(remote.as_deref(), rewrite_history),
        Cmd::Fetch { remote } => cmds::fetch(remote.as_deref()),
        Cmd::Prune {
            dry_run,
            superseded,
            keep,
            objects,
            older_than,
            max_age,
        } => cmds::prune(cmds::PruneArgs {
            dry_run,
            superseded,
            keep,
            objects_only: objects,
            older_than,
            max_age,
        }),
        Cmd::Env {
            base_ref,
            project,
            format,
        } => envcmd::env(envcmd::EnvArgs {
            base_ref,
            project,
            json: matches!(format, EnvFormat::Json),
        }),
        Cmd::Explain {
            test_file,
            base_ref,
        } => explain_target(&test_file, base_ref.as_deref()).and_then(|(id, projects)| {
            let res = plan::plan(&plan::PlanOptions {
                base_ref,
                only: Some(id.clone()),
                fetch: None,
                projects,
                early: false,
            })?;
            plan::explain(&res, &id)
        }),
        Cmd::Store {
            cmd: StoreCmd::Info { format },
        } => cmds::store_info(matches!(format, EnvFormat::Json)),
        Cmd::Store {
            cmd: StoreCmd::Upgrade { begin, finish: _ },
        } => cmds::store_upgrade(begin),
        Cmd::Metrics {
            last,
            command,
            format,
        } => metrics::report(last, command.as_deref(), matches!(format, EnvFormat::Json)),
        Cmd::Update {
            check,
            version,
            keep_old,
        } => update::update(update::UpdateArgs {
            check,
            version,
            keep_old,
        }),
    };
    let exit = match &r {
        Ok(code) => *code,
        Err(_) => 2,
    };
    store::close_all();
    vci_telemetry::shutdown(otel);
    metrics::write(
        &argv,
        exit,
        started.elapsed().as_secs_f64(),
        store::used_kind(),
    );
    if let Err(e) = r {
        eprintln!("vci: error: {e:#}");
    }
    exit_process(exit);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--project NAME` is repeatable on `vci ci` and `vci plan`; without it
    /// every project is selected (an empty list).
    #[test]
    fn project_flag_is_repeatable_on_ci_and_plan() {
        let cli = Cli::try_parse_from([
            "vci",
            "ci",
            "--fetch",
            "origin",
            "--base-ref",
            "abc",
            "--project",
            "vex-web",
            "--project=rails",
        ])
        .unwrap();
        let Cmd::Ci {
            project,
            fetch,
            base_ref,
            ..
        } = cli.cmd
        else {
            panic!("not ci")
        };
        assert_eq!(project, ["vex-web", "rails"]);
        assert_eq!(fetch.as_deref(), Some("origin"));
        assert_eq!(base_ref.as_deref(), Some("abc"));

        let cli = Cli::try_parse_from(["vci", "plan", "--project", "b"]).unwrap();
        let Cmd::Plan { project, .. } = cli.cmd else {
            panic!("not plan")
        };
        assert_eq!(project, ["b"]);

        let cli = Cli::try_parse_from(["vci", "ci"]).unwrap();
        let Cmd::Ci { project, .. } = cli.cmd else {
            panic!("not ci")
        };
        assert!(project.is_empty());

        // A name is required; `vci run` has no --project.
        assert!(Cli::try_parse_from(["vci", "ci", "--project"]).is_err());
        assert!(Cli::try_parse_from(["vci", "run", "--project", "b"]).is_err());
        // `vci env --project` is unchanged (one name).
        let cli = Cli::try_parse_from(["vci", "env", "--project", "b"]).unwrap();
        let Cmd::Env { project, .. } = cli.cmd else {
            panic!("not env")
        };
        assert_eq!(project.as_deref(), Some("b"));
    }

    /// `vci store info [--format text|json]`.
    #[test]
    fn store_info_parses() {
        let cli = Cli::try_parse_from(["vci", "store", "info", "--format", "json"]).unwrap();
        assert_eq!(cli.cmd.name(), "store");
        let Cmd::Store {
            cmd: StoreCmd::Info { format },
        } = cli.cmd
        else {
            panic!("not store info")
        };
        assert!(matches!(format, EnvFormat::Json));
        assert!(Cli::try_parse_from(["vci", "store", "info"]).is_ok());
        assert!(Cli::try_parse_from(["vci", "store"]).is_err());
        // Its help gives the whole precedence, `[store] url` included.
        let help = Cli::try_parse_from(["vci", "store", "info", "--help"])
            .err()
            .unwrap()
            .to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            help.contains("else `[store] backend` in the working tree's vci.toml, else the scheme of its `[store] url`, else git-meta"),
            "{help}"
        );
    }

    /// `vci store upgrade --begin | --finish` (2.9): one of the two, never
    /// both and never neither; it is `store`, not `vci upgrade` (the
    /// alias of `vci update`).
    #[test]
    fn store_upgrade_parses_one_step() {
        for (args, want_begin) in [
            (vec!["vci", "store", "upgrade", "--begin"], true),
            (vec!["vci", "store", "upgrade", "--finish"], false),
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert_eq!(cli.cmd.name(), "store");
            let Cmd::Store {
                cmd: StoreCmd::Upgrade { begin, finish },
            } = cli.cmd
            else {
                panic!("{args:?}: not store upgrade")
            };
            assert_eq!(begin, want_begin, "{args:?}");
            assert_eq!(finish, !want_begin, "{args:?}");
        }
        assert!(Cli::try_parse_from(["vci", "store", "upgrade"]).is_err());
        assert!(Cli::try_parse_from(["vci", "store", "upgrade", "--begin", "--finish"]).is_err());
        let help = Cli::try_parse_from(["vci", "store", "upgrade", "--help"])
            .err()
            .unwrap()
            .to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains("sets schema version 2"), "{help}");
        assert!(help.contains("git-meta has no schema"), "{help}");
    }

    /// `vci prune --objects [--older-than DAYS]` and `vci verify
    /// --envelope` (2.9) parse beside the flags they had, which keep their
    /// defaults.
    #[test]
    fn prune_objects_and_verify_envelope_parse() {
        let cli = Cli::try_parse_from(["vci", "prune", "--objects", "--older-than", "0"]).unwrap();
        let Cmd::Prune {
            dry_run,
            superseded,
            keep,
            objects,
            older_than,
            max_age,
        } = cli.cmd
        else {
            panic!("not prune")
        };
        assert!(objects && !dry_run && !superseded);
        assert_eq!((keep, older_than, max_age), (2, Some(0), None));
        let cli = Cli::try_parse_from(["vci", "prune", "--max-age", "7"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Prune {
                max_age: Some(7),
                ..
            }
        ));
        let cli = Cli::try_parse_from(["vci", "prune"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Prune {
                objects: false,
                older_than: None,
                keep: 2,
                ..
            }
        ));
        assert!(Cli::try_parse_from(["vci", "prune", "--older-than", "soon"]).is_err());
        let cli = Cli::try_parse_from(["vci", "verify", "rec.txt", "--envelope"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Verify {
                print_envelope: true,
                ref manifest,
                ref envelope,
                ..
            } if manifest.is_none() && envelope == "rec.txt"
        ));
        assert!(matches!(
            Cli::try_parse_from(["vci", "verify", "-"]).unwrap().cmd,
            Cmd::Verify {
                print_envelope: false,
                ..
            }
        ));
    }

    /// `vci update` (and its alias `vci upgrade`) sits beside `vci store
    /// info`, and names itself `update` either way.
    #[test]
    fn update_parses_beside_store_info() {
        for typed in ["update", "upgrade"] {
            let cli = Cli::try_parse_from(["vci", typed, "--check"]).unwrap();
            assert_eq!(cli.cmd.name(), "update", "{typed}");
            let Cmd::Update {
                check,
                version,
                keep_old,
            } = cli.cmd
            else {
                panic!("{typed}: not update")
            };
            assert!(check && version.is_none() && !keep_old, "{typed}");
        }
        let cli =
            Cli::try_parse_from(["vci", "update", "--version", "2.8.0", "--keep-old"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Update { check: false, version: Some(ref v), keep_old: true } if v == "2.8.0"
        ));
        assert!(Cli::try_parse_from(["vci", "update", "--check", "--keep-old"]).is_err());
        assert_eq!(
            Cli::try_parse_from(["vci", "store", "info"])
                .unwrap()
                .cmd
                .name(),
            "store"
        );
    }

    /// `--partition I/N` (1 <= I <= N); anything else is a usage error.
    #[test]
    fn partition_flag_on_ci() {
        let cli =
            Cli::try_parse_from(["vci", "ci", "--partition", "2/3", "--project", "a"]).unwrap();
        let Cmd::Ci { partition, .. } = cli.cmd else {
            panic!("not ci")
        };
        assert_eq!(partition, Some(partition::Partition { index: 2, count: 3 }));
        let cli = Cli::try_parse_from(["vci", "ci"]).unwrap();
        let Cmd::Ci { partition, .. } = cli.cmd else {
            panic!("not ci")
        };
        assert_eq!(partition, None);
        for bad in ["0/3", "4/3", "3/0", "3", "x/3"] {
            let e = Cli::try_parse_from(["vci", "ci", "--partition", bad])
                .err()
                .unwrap_or_else(|| panic!("{bad} accepted"));
            assert_eq!(e.kind(), clap::error::ErrorKind::ValueValidation, "{bad}");
            assert_eq!(e.exit_code(), 2);
        }
        assert!(Cli::try_parse_from(["vci", "plan", "--partition", "1/2"]).is_err());
    }

    /// The help of `vci push`, `vci fetch` and `vci ci --push` names every
    /// store without an exchange, libSQL (2.8.0) included: on it, as on
    /// PostgreSQL, `vci ci` stores only with `--push`, and push and fetch
    /// have nothing to do.
    #[test]
    fn help_names_libsql_beside_the_other_stores_without_an_exchange() {
        use clap::CommandFactory as _;
        let mut cli = Cli::command();
        // One line, however the help is wrapped.
        let mut help = |sub: &str| -> String {
            let text = cli
                .find_subcommand_mut(sub)
                .unwrap_or_else(|| panic!("no vci {sub}"))
                .render_long_help()
                .to_string();
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        for sub in ["push", "fetch"] {
            let text = help(sub);
            assert!(
                text.contains("a SQLite, PostgreSQL or libSQL store has nothing to"),
                "vci {sub}: {text}"
            );
        }
        let ci = help("ci");
        assert!(
            ci.contains("On a shared store (PostgreSQL, or a libSQL server or its replica)"),
            "{ci}"
        );
    }

    #[test]
    fn explain_projects_scopes_to_owning_project_in_multi_project_config() {
        let demo = config::Config::parse(
            r#"
[[projects]]
name = "py"
path = "demo/pytest-app"
adapter = "pytest"

[[projects]]
name = "go"
path = "./demo/go-app/"
adapter = "go"

[[projects]]
name = "rust"
path = "demo/cargo-app"
adapter = "cargo"

[[projects]]
name = "rails"
path = "demo/rails-app"
adapter = "rails"

[[projects]]
name = "rspec"
path = "demo/rspec-app"
adapter = "rails"
runner = "rspec"
"#,
        )
        .unwrap();

        assert_eq!(
            explain_projects_for_config(&demo, "demo/pytest-app/tests/test_a.py"),
            vec!["py"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/go-app"),
            vec!["go"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/go-app/a"),
            vec!["go"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/cargo-app/a#lib"),
            vec!["rust"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/cargo-app#lib"),
            vec!["rust"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/rails-app/test/a_test.rb"),
            vec!["rails"]
        );
        assert_eq!(
            explain_projects_for_config(&demo, "demo/rspec-app/spec/b_spec.rb"),
            vec!["rspec"]
        );
        // Prefix boundary: `demo/go-app-extra` must not match `demo/go-app`.
        assert!(explain_projects_for_config(&demo, "demo/go-app-extra/a").is_empty());
        // Unknown unit or Cargo package without `#target`: fall back to all projects.
        assert!(explain_projects_for_config(&demo, "other/test.py").is_empty());
        assert!(explain_projects_for_config(&demo, "demo/cargo-app/a").is_empty());
    }

    #[test]
    fn explain_projects_handles_single_project_nested_and_shared_dirs() {
        // Single-project form must return empty so `select_projects` is never called.
        let single = config::Config::parse(
            r#"
project = "demo/cargo-app"
adapter = "cargo"
"#,
        )
        .unwrap();
        assert!(explain_projects_for_config(&single, "demo/cargo-app/a#lib").is_empty());

        // Overlapping / nested directories keep every candidate so cross-project
        // ambiguity detection stays exact.
        let nested = config::Config::parse(
            r#"
[[projects]]
name = "root"
path = "."
adapter = "vitest"

[[projects]]
name = "sub"
path = "packages/sub"
adapter = "pytest"
"#,
        )
        .unwrap();
        assert_eq!(
            explain_projects_for_config(&nested, "packages/sub/test_a.py"),
            vec!["root", "sub"]
        );
        assert_eq!(
            explain_projects_for_config(&nested, "src/app.test.ts"),
            vec!["root"]
        );

        // A root Cargo project only owns `<dir>#<target>` units, so explaining a
        // nested pytest file skips probing Cargo.
        let root_cargo = config::Config::parse(
            r#"
[[projects]]
name = "ws"
path = "."
adapter = "cargo"

[[projects]]
name = "py"
path = "packages/py"
adapter = "pytest"
"#,
        )
        .unwrap();
        assert_eq!(
            explain_projects_for_config(&root_cargo, "packages/py/test_a.py"),
            vec!["py"]
        );
        assert_eq!(
            explain_projects_for_config(&root_cargo, ".#lib"),
            vec!["ws"]
        );

        // Two projects sharing the same directory (different adapters) are both
        // included while an unrelated project is excluded.
        let shared = config::Config::parse(
            r#"
[[projects]]
name = "web"
path = "app"
adapter = "vitest"

[[projects]]
name = "api"
path = "app"
adapter = "rails"

[[projects]]
name = "svc"
path = "svc"
adapter = "go"
"#,
        )
        .unwrap();
        assert_eq!(
            explain_projects_for_config(&shared, "app/spec/a_spec.rb"),
            vec!["web", "api"]
        );
    }

    #[test]
    fn fast_exit_env_guard_disables_for_coverage_sanitizers_and_opt_out() {
        use std::ffi::OsString;

        // Default (no blocking env vars set) enables fast `_exit`.
        assert!(should_use_fast_exit_with(|_| None));

        // Each coverage / sanitizer / profiler env disables fast exit when non-empty.
        for name in [
            "LLVM_PROFILE_FILE",
            "CARGO_LLVM_COV",
            "ASAN_OPTIONS",
            "TSAN_OPTIONS",
            "MSAN_OPTIONS",
            "LSAN_OPTIONS",
            "UBSAN_OPTIONS",
        ] {
            assert!(
                !should_use_fast_exit_with(|k| (k == name).then(|| OsString::from("1"))),
                "{name}=1 must disable fast exit"
            );
            assert!(
                should_use_fast_exit_with(|k| (k == name).then(|| OsString::from(""))),
                "empty {name} must keep fast exit enabled"
            );
        }

        // `VCI_DISABLE_FAST_EXIT` honors truthy/falsy toggles.
        for disable in ["1", "true", "TRUE", "yes", "on", "custom"] {
            assert!(
                !should_use_fast_exit_with(
                    |k| (k == "VCI_DISABLE_FAST_EXIT").then(|| OsString::from(disable))
                ),
                "VCI_DISABLE_FAST_EXIT={disable} must disable fast exit"
            );
        }
        for keep in ["", "0", "false", "FALSE", "off", "no", " 0 "] {
            assert!(
                should_use_fast_exit_with(
                    |k| (k == "VCI_DISABLE_FAST_EXIT").then(|| OsString::from(keep))
                ),
                "VCI_DISABLE_FAST_EXIT={keep:?} must keep fast exit enabled"
            );
        }
    }
}
