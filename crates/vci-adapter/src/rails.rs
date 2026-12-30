//! Rails adapter (Minitest and RSpec), with the `vci_collector` Ruby
//! collector (`ruby/vci-collector`) loaded through `RUBYOPT` before Bundler
//! and Rails boot. `vci run` of several files starts one process per runner
//! with the collector in batch mode (`VCI_RAILS_BATCH` names the list of
//! their test ids; see [`RailsAdapter::run_batch`]): it boots once and forks
//! one process per file, each a one-file run of its file; one file, or
//! `VCI_RAILS_PER_FILE=1`, runs one process per file from the start:
//!
//! ```text
//! RUBYOPT=-r<abs>/vci_collector.rb VCI_RAILS_MODE=collect VCI_OUT=<fresh dir> \
//!   TMPDIR=<fresh dir> RAILS_ENV=test PARALLEL_WORKERS=1 \
//!   DISABLE_SPRING=1 DISABLE_BOOTSNAP=1 BUNDLE_GEMFILE=<project>/Gemfile \
//!   ruby bin/rails test test/models/b_test.rb --seed 0
//! # several files: VCI_RAILS_BATCH=<list> ... bin/rails test <files> --seed 0
//! # an RSpec file (VCI_RAILS_RUNNER=rspec):
//!   ruby -e '<RSPEC_RUN_SCRIPT>' -- --options .rspec spec/models/b_spec.rb
//! ```
//!
//! The test database is the test engine's business: vci uses the databases
//! `config/database.yml` configures for the test environment as they are,
//! and Rails' `maintain_test_schema!` (which may run `bin/rails
//! db:test:prepare`), transactional tests and fixtures give each test its
//! starting state, as in a plain `bin/rails test` or `rspec`. What the
//! database holds is not an input (the collector records `db/schema.rb`,
//! `config/database.yml`, the fixture files and the code where Ruby reads
//! them). Because the files of a project share that database, they run one
//! at a time. `vci ci` runs the remaining files of a project in one process
//! per runner (`bin/rails test <files>`, `rspec <files>`;
//! `VCI_RAILS_MODE=plain`: no recording). Findings: `docs/spike-rails.md`.
//!
//! Which runner a project uses: the `runner` setting of its `vci.toml`
//! entry (from the base commit in `vci plan`), else detected: RSpec when
//! `Gemfile.lock` has `rspec-core` and there is a `spec/` directory (or a
//! `.rspec`) but no Minitest file, Minitest when there is no such RSpec
//! setup, and both when both are present (each file runs with its own
//! runner, as long as RSpec's file pattern lists no Minitest file).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::cache_util::{
    FxHashMap, GitRepo, canonicalize_path_cached, canonicalize_utf8_cached,
    find_git_repo_from_canonical, find_git_repo_with_raw_root, stat_fingerprint_from_meta,
};
use crate::pytest::{
    NativeBinaryIdentity, OneRun, StatFingerprint, env_var_pub, hash_env_matching,
    hash_optional_file, hash_required_file, per_file_jobs, probe_cache_disabled,
    read_checked_cache, stat_fingerprint,
};
#[cfg(target_os = "linux")]
use crate::rails_probe::canonicalize_dir_opath_linux;
#[cfg(all(test, target_os = "linux"))]
use crate::rails_probe::rails_warm_wave_thread_parent_fd_lstat_hits;
#[cfg(test)]
use crate::rails_probe::warm_lstat_live;
use crate::rails_probe::{
    DirectProbeData, FxHashSet, PendingProbeScriptCache, PendingRailsCacheWrites,
    PreparedDirectInputs, ProbeScriptMeta, RAILS_BASE_RUBY_CACHE_BUCKET, RailsExternalCacheRoots,
    RailsWarmStatWave, RelocatablePath, RelocatableRoots, RelocatableTrackedFile,
    RubyExecWarmWitness, SqliteTrackedWitness, WarmLstatKind, WarmLstatResult,
    active_rails_warm_stat_wave, any_base_ruby_flight_in_flight, cached_available_parallelism,
    collect_relocatable_tracked_file_at,
    collect_relocatable_tracked_files_blake3_with_roots_and_nonsymlink,
    collect_relocatable_tracked_files_blake3_with_roots_hint_and_witnesses,
    collect_relocatable_tracked_files_parallel_with_roots,
    collect_relocatable_tracked_files_parallel_with_roots_hint, current_unix_secs,
    enter_rails_async_flush_scope, enter_rails_warm_stat_wave, fast_rails_xdg_bucket_dir,
    hash_dir_immediate_entries, inode_sha256_cache_dirs, is_readonly_external_sys_prefix,
    is_stat_racy, lookup_inproc_probe_script_stat, lookup_ruby_exec_warm_witness,
    lstat_then_stat_live, probe_script_meta_is_in_flight, rails_readonly_plan_snapshot_mode,
    rails_xdg_cache_dirs, rails_xdg_cache_roots_for_git_repo, read_probe_script_meta_cached,
    read_probe_script_meta_cached_with_roots_for_ruby, read_rails_checked_cache_no_stat,
    read_regular_file_bytes_follow_no_stat, read_regular_file_bytes_follow_or_missing_no_stat,
    read_regular_file_with_stat_nonsymlink_pub, read_regular_file_with_stat_or_missing_nonsymlink,
    read_shared_optional_file_cached, register_warm_parent_root_if_plan_wave,
    resolve_ruby_native_executable, resolve_ruby_native_executable_with_roots,
    ruby_exec_warm_witness_batch_lstat_paths_folded, ruby_native_executable_is_in_flight,
    seed_warm_lstat_if_plan_wave, stat_fingerprints_lstat_first_batch_inflight,
    try_deposit_coalesced_probe_script_for_ruby, verify_paths_exist_batched_with_non_symlink,
    verify_relocatable_tracked_files_parallel,
    verify_relocatable_tracked_files_parallel_with_non_symlink,
    verify_ruby_exec_warm_witness_with_lstats_folded, verify_ruby_exec_warm_witness_with_wave,
    warm_lstat_kind_shared, warm_lstat_shared, write_rails_checked_cache,
};
#[cfg(unix)]
use crate::rails_probe::{
    DirentKind, OpenDirStatMode, OpenedDirShared, is_proven_non_symlink_dir_in_wave,
    open_dir_and_read_at_shared_arc, open_dir_and_read_at_shared_arc_with_pre_stat,
    read_regular_file_at_fd_bytes_follow_or_missing_no_stat,
    read_regular_file_at_fd_with_pre_stat_nonsymlink,
    read_regular_file_at_fd_with_pre_stat_or_missing_nonsymlink,
    read_regular_file_at_fd_with_stat_nonsymlink,
    read_regular_file_at_fd_with_stat_or_missing_nonsymlink,
};
#[cfg(all(unix, test))]
use crate::rails_probe::{OpenedDir, RailsOpenDirWave, open_dir_and_read};
#[cfg(unix)]
use crate::rails_probe::{lookup_readonly_external_dir_owner, seed_readonly_external_dir_owner};
#[cfg(test)]
use crate::rails_probe::{
    rails_warm_wave_thread_lstat_live_calls, rails_warm_wave_thread_stat_live_calls,
};
use crate::vitest::{apply_env, describe};
use crate::{
    Adapter, AdapterError, ChildEnv, InstalledExternals, ListedFile, Observed, RunOutput,
    ToolVersions, parse_jsonl_dir, parse_jsonl_text,
};

/// Env var naming the `ruby` binary (default: `ruby` on PATH).
pub const RUBY_BIN_ENV: &str = "VCI_RUBY";

/// Env var naming the `ruby/vci-collector` directory (the one holding
/// `vci_collector.rb`).
pub const RUBY_COLLECTOR_ENV: &str = "VCI_RUBY_COLLECTOR";

const COLLECTOR_FILE: &str = "vci_collector.rb";

/// Listing loads this instead of the collector: the file list does not
/// need the recording hooks, and the plan waits for that process before it
/// reads the store.
const RSPEC_LIST_FILE: &str = "vci_rspec_list.rb";

/// The light probe loads this instead of the collector: the toolchain
/// identity does not need the recording hooks, and the plan waits for
/// that process. The collector when the file is absent.
const RUBY_PROBE_FILE: &str = "vci_probe.rb";

/// Set to `1` (in vci's environment): `vci run` runs one process per Rails
/// test file, as before batch mode (for debugging, or to compare).
pub const RAILS_PER_FILE_ENV: &str = "VCI_RAILS_PER_FILE";

/// Env var (of the Ruby process) naming the file that lists the test ids of
/// a batch run, one per line: the collector's batch mode.
const RAILS_BATCH_ENV: &str = "VCI_RAILS_BATCH";

/// Set by vci (2.5.0, `policy.rails_autoload_lookups`): the collector
/// records the constants looked up in autoload directories instead of their
/// listings. Never inherited.
const RAILS_AUTOLOAD_ENV: &str = "VCI_RAILS_AUTOLOAD_LOOKUPS";

/// Whether the run in progress asked for [`RAILS_AUTOLOAD_ENV`] (projects
/// run one after another).
static AUTOLOAD_LOOKUPS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by vci for a batch (2.11.0): what its boot loads before its files'
/// processes fork (`routes`: the application's routes, see the collector's
/// `Batch.preload_routes!`). Never inherited.
const RAILS_PRELOAD_ENV: &str = "VCI_RAILS_PRELOAD";

/// Set to `0` (in vci's environment): a batch does not draw the routes in
/// its boot, each file's process draws them when it needs them (as before
/// 2.11.0).
pub const RAILS_PRELOAD_ROUTES_ENV: &str = "VCI_RAILS_PRELOAD_ROUTES";

/// Whether the run in progress asked for the routes to be drawn in a
/// batch's boot ([`crate::RunHints::rails_preload_routes`]).
static PRELOAD_ROUTES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set by vci for a batch (2.12.0): what each slot's zygote preloads
/// (`gems` or `common`; unset: no zygote). In vci's own environment it
/// overrides the project's `rails_zygote` (`off`, `gems`, `common`).
pub const RAILS_ZYGOTE_ENV: &str = "VCI_RAILS_ZYGOTE";

/// A file of paths (one a line) a slot's zygote preloads at once, instead of
/// what the batch's first files loaded (a diagnostic switch, 2.12.0): passed
/// to the collector as set in vci's environment.
pub const RAILS_ZYGOTE_HINTS_ENV: &str = "VCI_RAILS_ZYGOTE_HINTS";

/// How many files' loads a slot's zygote waits for (a diagnostic switch,
/// 2.12.0; default twice the slots, at least 16, and only when the batch
/// has four times that many): passed to the collector as set in vci's
/// environment.
pub const RAILS_ZYGOTE_SAMPLES_ENV: &str = "VCI_RAILS_ZYGOTE_SAMPLES";

/// The run in progress's [`crate::RunHints::rails_zygote`] (0 off, 1 gems,
/// 2 common).
static ZYGOTE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The effective `rails_zygote`: `VCI_RAILS_ZYGOTE` in vci's environment
/// when it names one, else the project's setting.
pub fn zygote_wanted(set: crate::RailsZygote) -> crate::RailsZygote {
    std::env::var(RAILS_ZYGOTE_ENV)
        .ok()
        .and_then(|v| crate::RailsZygote::parse(&v))
        .unwrap_or(set)
}

/// Whether vci's environment leaves the routes' preload on (anything but
/// `VCI_RAILS_PRELOAD_ROUTES=0`).
pub fn preload_routes_wanted() -> bool {
    std::env::var(RAILS_PRELOAD_ROUTES_ENV).map_or(true, |v| v.trim() != "0")
}

/// Rails (2.12.0): how many test files one process of a batch's slot runs
/// one after the other, a worker (the project's `rails_worker_files`, which
/// this variable overrides in vci's environment; passed to the collector
/// when above 1). Each file's inputs are then everything its worker
/// observed up to the end of that file.
pub const RAILS_WORKER_FILES_ENV: &str = "VCI_RAILS_WORKER_FILES";

/// The worker size of the run in progress ([`worker_files`]).
static WORKER_FILES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// Test files per worker: `VCI_RAILS_WORKER_FILES` in vci's environment (a
/// positive number), else the project's setting; at least 1.
fn worker_files(configured: u32) -> u32 {
    std::env::var(RAILS_WORKER_FILES_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|k| *k > 0)
        .unwrap_or(configured)
        .max(1)
}

/// Set by vci for a batch (2.3.0): the files to run as several processes,
/// each a share of the file's test methods, as lines `<k>\t<test id>`
/// (see [`shard_counts`]).
const RAILS_SHARDS_ENV: &str = "VCI_RAILS_SHARDS";

/// In vci's environment: a Minitest file whose last run took at least
/// twice this many seconds runs as shards of about this long each, at most
/// one per slot (default 30; 0 turns sharding off).
const RAILS_SHARD_SECONDS_ENV: &str = "VCI_RAILS_SHARD_SECONDS";

/// How many shards each of `files` runs as (only those with more than one):
/// a file whose last run (`last_ms`) took at least twice the target
/// (`VCI_RAILS_SHARD_SECONDS`, default 30 s) runs as `ceil(ms / target)`
/// shards, at most `slots`. One vex file of 46 tests took 258 s in one
/// process, the end of its job's batch, where the other 1,032 files had
/// ended well before.
fn shard_counts(
    files: &[&str],
    last_ms: &BTreeMap<String, u64>,
    slots: usize,
) -> BTreeMap<String, u32> {
    let target = std::env::var(RAILS_SHARD_SECONDS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(30.0);
    let mut out = BTreeMap::new();
    if !target.is_finite() || target <= 0.0 || slots < 2 {
        return out;
    }
    let target_ms = target * 1000.0;
    for f in files {
        let Some(&ms) = last_ms.get(*f) else { continue };
        if (ms as f64) < 2.0 * target_ms {
            continue;
        }
        let k = ((ms as f64 / target_ms).ceil() as usize).clamp(2, slots);
        out.insert((*f).to_owned(), k as u32);
    }
    out
}

/// Set (in vci's environment) to a number: how many slots a batch runs at
/// once, each a process set up as a Rails parallel worker is (a database of
/// its own) that forks one process per file. Without it: `PARALLEL_WORKERS`
/// above 1 (in vci's environment; the test processes always get 1), else
/// `VCI_JOBS` or the processor count capped by the project's
/// `parallelize(workers:)`, and only for a project whose test setup calls
/// Rails' `parallelize` (with processes; `PARALLEL_WORKERS=1` in vci's
/// environment or `workers: 1` turns them off); set, it applies to any
/// project (`1`: one file at a time).
pub const RAILS_JOBS_ENV: &str = "VCI_RAILS_JOBS";

/// Env var (of the Ruby process) naming the per-gem verification cache
/// directory (outside the repository, `TMPDIR`, and `VCI_OUT`).
const RAILS_GEM_VERIFY_CACHE_DIR_ENV: &str = "VCI_RAILS_GEM_VERIFY_CACHE_DIR";

/// Env vars (of the Ruby process) for the fail-closed cached Bundler setup
/// fast-path (`rails_probe::resolve_fast_bundle`).
const RAILS_FAST_BUNDLE_ENV: &str = "VCI_FAST_BUNDLE";
const RAILS_FAST_BUNDLE_WRITE_ENV: &str = "VCI_FAST_BUNDLE_WRITE";

/// Env vars (of the Ruby process): the slots of a batch run (see
/// [`RAILS_JOBS_ENV`]), and what asked for them ([`rails_slots`]).
const RAILS_SLOTS_ENV: &str = "VCI_RAILS_SLOTS";
/// Seconds a test file's process may run before it is stopped (2.7.2;
/// default 600, 0: no limit): in a batch's slot (the collector's watchdog)
/// and when it runs on its own. A stopped file fails and is not attested.
const RAILS_FILE_TIMEOUT_ENV: &str = "VCI_RAILS_FILE_TIMEOUT";

fn file_timeout_secs() -> u64 {
    std::env::var(RAILS_FILE_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(600)
}

/// `cmd`'s output, stopping it (its whole process group) after `secs`
/// seconds (0: no limit); whether it was stopped.
fn output_within(cmd: &mut Command, secs: u64) -> std::io::Result<(std::process::Output, bool)> {
    use std::io::Read as _;
    use std::os::unix::process::CommandExt as _;
    if secs == 0 {
        return cmd.output().map(|o| (o, false));
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let child_id = child.id();
    let pipe = |r: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut r) = r {
                let _ = r.read_to_end(&mut b);
            }
            b
        })
    };
    let out = pipe(child.stdout.take().map(|r| Box::new(r) as _));
    let err = pipe(child.stderr.take().map(|r| Box::new(r) as _));
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = tx.send(child.wait());
    });
    let (status, stopped) = match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
        Ok(res) => (res?, false),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            if let Ok(res) = rx.try_recv() {
                (res?, false)
            } else {
                // The group: a test's own children would keep the pipes open.
                // After `--`, as POSIX asks of a negative operand: without it
                // procps' `kill` (Linux) misreads `-<pgid>`, and may kill vci's
                // own process group, or not the file's (see the credential
                // module's `stop`, in vci-store).
                let _ = Command::new("kill")
                    .args(["-KILL", "--", &format!("-{child_id}")])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = Command::new("kill")
                    .args(["-KILL", &child_id.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let res = rx.recv().map_err(|_| {
                    std::io::Error::other("waiter thread exited without child status")
                })?;
                (res?, true)
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return Err(std::io::Error::other(
                "waiter thread exited without child status",
            ));
        }
    };
    let _ = waiter.join();
    Ok((
        std::process::Output {
            status,
            stdout: out.join().unwrap_or_default(),
            stderr: err.join().unwrap_or_default(),
        },
        stopped,
    ))
}
const RAILS_SLOTS_ASKED_ENV: &str = "VCI_RAILS_SLOTS_ASKED";

/// Set to `0` (in vci's environment; passed on to the Ruby process): in a
/// batch, each file's process writes all of its output, as a one-file run
/// does, instead of only what is not in the lines every file of its boot
/// (or slot) shares, which the boot writes once ([`merge_shared`]). For
/// debugging, or to compare.
pub const RAILS_SHARED_OUTPUT_ENV: &str = "VCI_RAILS_SHARED_OUTPUT";

/// Set to `0` (in vci's environment, 2.11.0): a batch's file process makes
/// all of its output at exit and splits off what its boot shares, instead
/// of making only the lines of what it recorded after the fork.
pub const RAILS_OWN_OUTPUT_ENV: &str = "VCI_RAILS_OWN_OUTPUT";

/// The fixed Minitest seed of every run (`--seed`): the order of the tests in
/// a file and `Kernel#rand` (Minitest seeds it) are the same where the file
/// was attested and in `vci ci`.
pub const RAILS_SEED: &str = "0";

/// A test framework of the Rails adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RailsRunner {
    /// `bin/rails test <file>` (`test/**/*_test.rb`).
    Minitest,
    /// `rspec <file>` (the files RSpec's own configuration lists).
    Rspec,
}

impl RailsRunner {
    /// The `runner` value in `vci.toml`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "minitest" => Some(Self::Minitest),
            "rspec" => Some(Self::Rspec),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minitest => "minitest",
            Self::Rspec => "rspec",
        }
    }
}

/// The runners of a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Minitest,
    Rspec,
    /// Minitest files (`test/**/*_test.rb`) with `bin/rails test`, every
    /// other listed file with RSpec.
    Both,
}

/// `rspec` as vci runs it: Bundler first (what `bundle exec` does), then
/// RSpec's own runner with `$0 = "rspec"` (RSpec adds its default path only
/// for that command name). The arguments follow `--`.
pub const RSPEC_RUN_SCRIPT: &str =
    "require \"bundler/setup\"; require \"rspec/core\"; $0 = \"rspec\"; RSpec::Core::Runner.invoke";

/// Lists the files `rspec` would run (`VciCollector::RSpecSupport.list!`).
/// The helper activates the lockfile's RSpec gems and falls back to
/// `bundler/setup` when a required file needs the rest of the bundle.
const RSPEC_LIST_SCRIPT: &str = "$0 = \"rspec\"; VciCollector::RSpecSupport.list!(ARGV)";

/// Arguments every RSpec process gets: read the project's `.rspec` and no
/// other options file (`~/.rspec`, `$XDG_CONFIG_HOME/rspec/options` and
/// `.rspec-local` are never read).
pub const RSPEC_ARGS: &[&str] = &["--options", ".rspec"];

/// The seed RSpec defaults to under vci (the collector sets it; RSpec's own
/// default is random). Recorded in the canonical argv.
pub const RSPEC_DEFAULT_SEED: &str = "0";

/// Global inputs of an RSpec file on top of [`RAILS_GLOBAL_FILES`] (without
/// `test/test_helper.rb`): the options file RSpec reads.
pub const RSPEC_GLOBAL_FILES: &[&str] = &[".rspec"];

/// Directories of a Rails project (relative to it) that tests may write to:
/// a write there is allowed when git ignores the path (derived state that is
/// never in a checkout). Reading back a file the same process created is not
/// an input; reading one that existed before is (it will not match a fresh
/// checkout, so that file runs in CI).
pub const RAILS_SCRATCH_DIRS: &[&str] = &["log", "tmp", "storage", "coverage"];

/// Built-in ignore for Rails (docs/ENV.md): where Ruby, RubyGems, Bundler and
/// version managers find things, and the locale. The gems and Ruby they lead
/// to are checked directly (exact Ruby version, the resolved bundle, every
/// loaded gem's version), and so is the default encoding the locale decides
/// (the toolchain's `encoding=`). Reads of them by RubyGems' and Bundler's own code are not
/// observations; a test that reads one gets it hashed.
pub const RAILS_IGNORE: &[&str] = &[
    // The default encoding they decide is recorded in the toolchain.
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "GEM_HOME",
    "GEM_PATH",
    "GEM_SPEC_CACHE",
    "BUNDLE_PATH",
    "BUNDLE_APP_CONFIG",
    "BUNDLE_USER_HOME",
    "BUNDLE_USER_CACHE",
    "BUNDLE_USER_CONFIG",
    "BUNDLE_USER_PLUGIN",
    "BUNDLE_CACHE_PATH",
    "BUNDLE_GLOBAL_GEM_CACHE",
    "BUNDLE_BIN",
    "BUNDLE_JOBS",
    "BUNDLE_RETRY",
    "BUNDLE_DEPLOYMENT",
    "BUNDLE_FROZEN",
    "BUNDLE_SILENCE_ROOT_WARNING",
    "MISE_*",
    "__MISE_*",
    "RBENV_*",
    "ASDF_*",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Hashed whenever present in loose mode (deprecated), where every variable
/// reaches the tests: vci 1.5's list of what the runtime reads where nothing
/// observes it, kept so that loose mode hashes what it did. Strict mode removes
/// these unless they are built-in or vci.toml lists them.
pub const RAILS_LOOSE_HASH: &[&str] = &[
    "RUBY*",
    "!RUBYOPT",
    "RAILS_*",
    "!RAILS_ENV",
    "RACK_*",
    "!RACK_ENV",
    "BUNDLE_*",
    "!BUNDLE_GEMFILE",
    "!BUNDLE_PATH",
    "!BUNDLE_APP_CONFIG",
    "!BUNDLE_USER_*",
    "!BUNDLE_CACHE_PATH",
    "!BUNDLE_GLOBAL_GEM_CACHE",
    "!BUNDLE_BIN",
    "!BUNDLE_JOBS",
    "!BUNDLE_RETRY",
    "!BUNDLE_DEPLOYMENT",
    "!BUNDLE_FROZEN",
    "!BUNDLE_SILENCE_ROOT_WARNING",
    "BUNDLER_*",
    "GEM_*",
    "!GEM_HOME",
    "!GEM_PATH",
    "!GEM_SPEC_CACHE",
    "DATABASE_URL",
    "*_DATABASE_URL",
    "SECRET_KEY_BASE",
    "SECRET_KEY_BASE_DUMMY",
    "MT_*",
    "MINITEST_*",
    "SEED",
    "TESTOPTS",
    "TEST",
    "TESTS",
    "N",
    "DEFAULT_TEST",
    "DEFAULT_TEST_EXCLUDE",
    "SCHEMA",
    "BOOTSNAP_*",
    "SPRING_*",
    // libvips and GLib read theirs in C when ruby-vips loads (VIPS_CONCURRENCY,
    // VIPS_BLOCK_UNTRUSTED, G_DEBUG, ...).
    "VIPS_*",
    "G_*",
    // RSpec reads its options from SPEC_OPTS too.
    "SPEC_OPTS",
    // OpenSSL reads its configuration file (OPENSSL_CONF), module directory
    // (OPENSSL_MODULES) and the like in C when Ruby's openssl loads.
    // SSL_CERT_FILE and SSL_CERT_DIR are not here: the collector refuses a
    // file that verifies with a store holding OpenSSL's default paths.
    "OPENSSL_*",
];

/// Built-in hash for Rails (docs/ENV.md): what Ruby reads in C at startup
/// (`RUBYLIB`, the VM and GC settings)
/// and the database and secret settings Rails takes from the environment
/// when it boots. Every other variable (`SEED`, `TESTOPTS`, `SPEC_OPTS`,
/// `BUNDLE_WITHOUT`, `RAILS_MASTER_KEY`, ...) is removed unless vci.toml lists
/// it; `RAILS_ENV`, `RACK_ENV` and `RUBYOPT` are vci's ([`RAILS_RUN_VARS`]).
pub const RAILS_HASH: &[&str] = &[
    "RUBYLIB",
    "RUBYGEMS_GEMDEPS",
    "RUBY_YJIT_ENABLE",
    "RUBY_GC_*",
    "RUBY_THREAD_VM_STACK_SIZE",
    "RUBY_THREAD_MACHINE_STACK_SIZE",
    "RUBY_FIBER_VM_STACK_SIZE",
    "RUBY_FIBER_MACHINE_STACK_SIZE",
    "RUBY_FREE_AT_EXIT",
    "RUBY_CRASH_REPORT",
    "RUBY_BOX",
    "RUBY_MN_THREADS",
    "RUBY_MAX_CPU",
    "DATABASE_URL",
    "*_DATABASE_URL",
    "SECRET_KEY_BASE",
];

/// Variables vci sets for every Rails test process (never inputs).
pub const RAILS_RUN_VARS: &[&str] = &[
    "RUBYOPT",
    "RAILS_ENV",
    "RACK_ENV",
    "BUNDLE_GEMFILE",
    "PARALLEL_WORKERS",
    "DISABLE_SPRING",
    "DISABLE_BOOTSNAP",
];

/// Files whose content decides how every test of the project boots (global
/// inputs, relative to the project dir; missing ones are recorded as absent).
pub const RAILS_GLOBAL_FILES: &[&str] = &[
    "Gemfile",
    "Gemfile.lock",
    "gems.rb",
    "gems.locked",
    ".ruby-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    "mise.local.toml",
    ".mise.local.toml",
    ".mise/config.toml",
    ".config/mise.toml",
    "config/application.rb",
    "config/boot.rb",
    "config/environment.rb",
    "config/environments/test.rb",
    "config.ru",
    "bin/rails",
    "test/test_helper.rb",
    "Rakefile",
];

/// Ruby version-manager files in [`RAILS_GLOBAL_FILES`] that `vci-cli`'s
/// `rails_observations` unconditionally walks from `project_dir` up to
/// `repo_root`, so returning them again from `config_candidates_for` would
/// duplicate every `statx` on those paths for every test file.
const RAILS_RUBY_VERSION_FILES: &[&str] = &[
    ".ruby-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    "mise.local.toml",
    ".mise.local.toml",
    ".mise/config.toml",
    ".config/mise.toml",
];

/// `rails_inputs = "loose"` (the default since 2.7.36): what a unit's
/// manifest leaves out, as globs relative to the Rails root (`dir/**` also
/// matches `dir` itself, so its listing goes too). Rails reads these while
/// it boots, so recorded they were inputs of every test file of the
/// project, and a change to one (a route, an initializer, a migration, a
/// translation) ran every test again. Left out, a pull request that only
/// changes one of them skips what it would skip without it; a run where
/// nothing is skipped (the default branch's, `policy.no_skip_refs`) runs
/// the tests against it. `.vci-autoload` is the autoload lookup records
/// (`<dir>/.vci-autoload` and `.vci-autoload/<name>`, wherever they are):
/// a file added to an autoload directory runs nothing again. What stays an
/// input: `Gemfile.lock` and the rest of the bundle, `db/schema.rb` and
/// `db/structure.sql`, `config/database.yml`, `test/test_helper.rb`,
/// `test/support/**`, `spec/*_helper.rb`, and every file read after boot
/// (models, services, fixtures, templates, the test file itself).
pub const RAILS_LOOSE_IGNORED_INPUTS: &[&str] = &[
    "config/application.rb",
    "config/boot.rb",
    "config/environment.rb",
    "config/environments/**",
    "config/initializers/**",
    "config/routes.rb",
    "config/routes/**",
    "config/locales/**",
    "config/puma.rb",
    "config/spring.rb",
    "config.ru",
    "db/migrate/**",
    AUTOLOAD_INPUTS,
];

/// The item of [`RAILS_LOOSE_IGNORED_INPUTS`] (and of `ignore_inputs`)
/// that names the autoload lookup records: any path with a `.vci-autoload`
/// component.
pub const AUTOLOAD_INPUTS: &str = ".vci-autoload";

/// What a probe process reports: the toolchain (`vci plan` and `vci run`
/// read it without booting the application, see [`RailsAdapter::light_probe`])
/// and, from a booted application, the native libraries it opened.
#[derive(Debug, Clone)]
struct Probe {
    versions: ToolVersions,
    /// gem name -> versions in the bundle.
    gems: InstalledExternals,
    /// `native:<file name>` -> versions: the native libraries the process
    /// opened through FFI (a booted application's, for the externals check).
    natives: InstalledExternals,
    /// Set when the probe without booting could not read the test
    /// environment's database adapters (config/database.yml's ERB uses the
    /// application): why.
    db_error: Option<String>,
}

/// The script of the probe that boots the application.
const BOOT_SCRIPT: &str = "require File.expand_path(\"config/environment\")";

/// Env var (of a boot started ahead of time, [`StartedProbe`]): its run
/// directory. Its stdin is then a pipe vci holds open and never writes to;
/// when the pipe ends (vci exited, however: a SIGTERM or a SIGKILL runs
/// none of vci's own cleanup), the collector removes that directory and
/// ends the process.
const RAILS_PROBE_PIPE_ENV: &str = "VCI_RAILS_PROBE_PIPE";

/// Env var (of a collect-mode Ruby process): path where the collector writes
/// the booted application's `VCI-PROBE` line once Rails initializes, so
/// `vci run` checks the booted application against the light probe without
/// booting Rails a second time. Never inherited.
const RAILS_BOOT_PROBE_FILE_ENV: &str = "VCI_BOOT_PROBE_FILE";

/// Env var (of a batch collect-mode Ruby process): path holding the light
/// probe's expected fields so the batch aborts right after boot when the
/// booted application disagrees or is tainted, before running any test file.
/// Never inherited.
const RAILS_LIGHT_PROBE_FILE_ENV: &str = "VCI_LIGHT_PROBE_FILE";

/// The `-e` script of the probe that does not boot the application.
fn light_script(rails_app: bool) -> String {
    format!("require \"bundler/setup\"; VciCollector::Probe.light!({rails_app})")
}

type OptionalFileCache = BTreeMap<PathBuf, (StatFingerprint, bool, Arc<Vec<u8>>)>;
type LockfileCacheEntry = (Utf8PathBuf, StatFingerprint, bool, Arc<Vec<u8>>);
type WalkCacheWriter<'a> = &'a dyn Fn(Box<dyn FnOnce() + Send>);
type PreloadedProbeFile = ProbeScriptMeta;

struct PreloadedProjectLightFiles {
    gemfile_bytes: Vec<u8>,
    gemfile_stat: Option<(StatFingerprint, bool)>,
    lockfile: Utf8PathBuf,
    lockfile_bytes: Arc<Vec<u8>>,
    lockfile_stat: Option<(StatFingerprint, bool)>,
    db_yml_bytes: Option<Vec<u8>>,
    db_yml_stat: Option<(StatFingerprint, bool)>,
}

#[derive(Clone, Debug)]
struct WarmLocalInputs {
    local_files: Vec<(Utf8PathBuf, StatFingerprint)>,
    shared_checks: Vec<WarmStatCheck>,
    warm_ok: bool,
}
type EnvCollectorFlightKey = (String, Option<PathBuf>);

/// The Rails adapter.
#[derive(Debug)]
pub struct RailsAdapter {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    project_dir_canonical: bool,
    ruby: OsString,
    collector: Option<Utf8PathBuf>,
    collector_file_cache: OnceLock<Result<Utf8PathBuf, String>>,
    repo_root_cache: OnceLock<(Utf8PathBuf, Option<GitRepo>)>,
    /// The `runner` setting; `None`: detected (see [`RailsAdapter::mode`]).
    runner: Option<RailsRunner>,
    mode: OnceLock<Result<Mode, String>>,
    /// The probe without booting the application (the toolchain).
    light: OnceLock<Result<Probe, String>>,
    /// The probe of the booted application.
    probe: OnceLock<Result<Probe, String>>,
    /// Result of verifying the booted application against `light` during
    /// `vci run` (populated from the test runner's own boot or, when no test
    /// booted Rails, from a standalone boot probe).
    boot_checked: OnceLock<Result<(), String>>,
    /// A boot started ahead of time ([`Adapter::start_native_externals`]),
    /// taken by the first probe of the booted application.
    started: std::sync::Mutex<Option<StartedProbe>>,
    /// Adapter-local stat-validated lockfile bytes shared between `detect_mode`
    /// (`rspec_in_lockfile`) and `hash_light_probe_inputs_for` to avoid reading
    /// `Gemfile.lock` twice on the same adapter.
    lockfile_cache: std::sync::Mutex<Option<LockfileCacheEntry>>,
    /// Memoized config candidate path lists for Minitest and RSpec test files
    /// (excluding [`RAILS_RUBY_VERSION_FILES`], which the CLI observes once in
    /// its ancestor walk starting at `project_dir`).
    config_candidates_minitest: OnceLock<Vec<Utf8PathBuf>>,
    config_candidates_rspec: OnceLock<Vec<Utf8PathBuf>>,
    /// Per-adapter stat-validated directory listing of `project_dir` used to
    /// skip ENOENT `statx`/`openat` calls on absent top-level files (`gems.rb`,
    /// `gems.locked`, `.tool-versions`, `mise.toml`, `.mise.toml`, `.bundle`,
    /// `spec`, `.rspec`).
    project_dir_entries_cache: ProjectDirEntriesCache,
    /// Per-adapter stat-validated immediate directory listing of
    /// `project_dir/spec` (when it is a non-symlink directory).
    #[cfg(test)]
    spec_dir_entries_cache: std::sync::Mutex<Option<(StatFingerprint, Arc<BTreeSet<OsString>>)>>,
    /// Per-adapter stat-validated optional-file byte cache for repeated
    /// light-probe input hashing within the same adapter instance.
    optional_file_cache: std::sync::Mutex<OptionalFileCache>,
    /// Asynchronous raw-POSIX cache write buffers awaited and freed on drop
    /// (after `vci-cli` finishes `treestat` + Merkle + store verification).
    pending_cache_writes: std::sync::Mutex<PendingRailsCacheWrites>,
}

type ProjectDirEntriesResult = (Arc<BTreeSet<OsString>>, Option<Arc<std::fs::File>>);

#[derive(Debug, Default)]
enum ProjectDirEntriesFlight {
    #[default]
    Empty,
    InFlight(Arc<OnceLock<Option<ProjectDirEntriesResult>>>),
    Ready(
        StatFingerprint,
        Arc<BTreeSet<OsString>>,
        Option<Arc<std::fs::File>>,
    ),
}

#[derive(Debug)]
struct ProjectDirEntriesCache {
    state: std::sync::Mutex<ProjectDirEntriesFlight>,
    cv: std::sync::Condvar,
}

impl ProjectDirEntriesCache {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(ProjectDirEntriesFlight::Empty),
            cv: std::sync::Condvar::new(),
        }
    }
}

/// Execute a bounded Rails XDG cache write directly inline on the calling
/// thread with panic isolation (`catch_unwind`).
///
/// Running these small atomic writes (`0.6–25 KiB`, stack-buffered
/// `O_CREAT|O_EXCL` temp file and `rename` with TLS scratch buffers) directly
/// on the calling thread avoids spawning a dedicated OS thread, allocator arena
/// `madvise` churn, and `getrandom` RNG seeding while preserving canonical lock
/// ordering (`0` nested locks held at every call site).
fn run_rails_cache_write_inline(work: impl FnOnce()) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
}

/// A probe process started without waiting for it.
struct StartedProbe {
    /// The process, until a probe takes it to wait for it.
    child: Option<std::process::Child>,
    describe: String,
    /// Its run directory, kept until it has finished.
    _dirs: RunDirs,
}

/// A boot started ahead of time that no probe took (the plan compared no
/// native library after all) is killed and reaped when the adapter goes,
/// before its run directory is removed. Waiting for it instead would hold
/// the plan's exit for the rest of a boot nobody reads (seconds on vex);
/// left alone (as before 2.9) it outlived vci, booting the application
/// beside the tests `vci ci` runs next, in a run directory removed under
/// it. When vci ends without dropping the adapter (a signal), the boot
/// ends itself: its stdin pipe ends with vci ([`RAILS_PROBE_PIPE_ENV`]).
impl Drop for StartedProbe {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl std::fmt::Debug for StartedProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StartedProbe({})", self.describe)
    }
}

fn collector_ok(dir: &Utf8Path) -> bool {
    let cand = dir.join(COLLECTOR_FILE);
    match warm_lstat_kind_shared(cand.as_std_path()) {
        WarmLstatKind::RegularFile => true,
        WarmLstatKind::Absent | WarmLstatKind::Dir => false,
        WarmLstatKind::Other => cand.is_file(),
    }
}

/// Probe a bundled collector candidate directory relative to `exe_canon_dir` (or
/// its parent): when the first relative path component beneath `exe_canon_dir`
/// or `exe_canon_dir.parent()` (e.g. `<exe_dir>/ruby` or `<exe_parent>/share`)
/// is `Absent`, the deeper `<cand>/vci_collector.rb` is guaranteed `Absent` in
/// one `lstat` and the cached `Absent` component lets
/// `shallowest_absent_parent_dir` fold the check later with zero extra `ENOENT`
/// syscalls. Also returns `Some(first_path)` when that first component was
/// proven a non-symlink directory beneath a canonical `base` so callers can
/// seed `known_ancestors` without re-statting `first_path`.
fn bundled_collector_cand_lstat_with_proven_dir(
    dir: &Utf8Path,
    exe_canon_dir: Option<&Utf8Path>,
) -> (WarmLstatResult, Option<Utf8PathBuf>) {
    let mut proven_first_dir = None;
    if let Some(exe_dir) = exe_canon_dir {
        let mut bases = [Some(exe_dir), exe_dir.parent()];
        for base in bases.iter_mut().flatten() {
            if let Ok(rel) = dir.as_std_path().strip_prefix(base.as_std_path())
                && let Some(std::path::Component::Normal(first)) = rel.components().next()
            {
                let first_path = base.as_std_path().join(first);
                match warm_lstat_shared(&first_path) {
                    WarmLstatResult::Absent => return (WarmLstatResult::Absent, None),
                    WarmLstatResult::Dir(_) => {
                        proven_first_dir = Utf8PathBuf::from_path_buf(first_path).ok();
                    }
                    _ => {}
                }
                break;
            }
        }
    }
    (
        warm_lstat_shared(dir.join(COLLECTOR_FILE).as_std_path()),
        proven_first_dir,
    )
}

fn bundled_collector_cand_lstat(
    dir: &Utf8Path,
    exe_canon_dir: Option<&Utf8Path>,
) -> WarmLstatResult {
    bundled_collector_cand_lstat_with_proven_dir(dir, exe_canon_dir).0
}

/// Canonicalize `path` quickly when any `known_canonical` path shares a
/// non-root ancestor with `path` by verifying only the remaining suffix
/// components via `symlink_metadata`, falling back to `canonicalize_utf8_cached`
/// on any symlink, non-normal component, or missing component.
fn canonicalize_utf8_with_known_canonical_ancestors(
    path: &Utf8Path,
    known_canonicals: &[&Utf8Path],
) -> std::io::Result<Utf8PathBuf> {
    let std_path = path.as_std_path();
    if path.is_absolute()
        && std_path.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::Normal(_)
            )
        })
        && active_rails_warm_stat_wave().is_some_and(|w| w.is_proven_non_symlink_dir(std_path))
    {
        return Ok(path.to_owned());
    }
    if !known_canonicals.is_empty() && path.is_absolute() {
        let all_normal = std_path.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::Normal(_)
            )
        });
        if all_normal {
            // Find the deepest non-root ancestor of `path` that is also an
            // ancestor of any known-canonical path.
            for anc in std_path.ancestors() {
                if anc.parent().is_none() || anc.as_os_str().is_empty() {
                    break;
                }
                if known_canonicals
                    .iter()
                    .any(|kc| kc.as_std_path().starts_with(anc))
                {
                    if let Ok(rel) = std_path.strip_prefix(anc) {
                        let mut cur = anc.to_path_buf();
                        let mut clean = true;
                        for comp in rel.components() {
                            let std::path::Component::Normal(seg) = comp else {
                                clean = false;
                                break;
                            };
                            cur.push(seg);
                            match warm_lstat_kind_shared(&cur) {
                                WarmLstatKind::Dir | WarmLstatKind::RegularFile => {}
                                _ => {
                                    clean = false;
                                    break;
                                }
                            }
                        }
                        if clean {
                            return Ok(path.to_owned());
                        }
                    }
                    break;
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(canon) = canonicalize_dir_via_proc_self_fd(path) {
        return Ok(canon);
    }
    canonicalize_utf8_cached(path)
}

fn canonicalize_utf8_with_known_canonical_ancestor(
    path: &Utf8Path,
    known_canonical: Option<&Utf8Path>,
) -> std::io::Result<Utf8PathBuf> {
    match known_canonical {
        Some(kc) => canonicalize_utf8_with_known_canonical_ancestors(path, &[kc]),
        None => canonicalize_utf8_with_known_canonical_ancestors(path, &[]),
    }
}

#[cfg(target_os = "linux")]
fn canonicalize_dir_via_proc_self_fd(path: &Utf8Path) -> Option<Utf8PathBuf> {
    let canon = canonicalize_dir_opath_linux(path.as_std_path())?;
    Utf8PathBuf::from_path_buf(canon).ok()
}

static EXPLICIT_COLLECTOR_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn explicit_collector_is_in_flight() -> bool {
    EXPLICIT_COLLECTOR_IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire) > 0
}

/// (both `$VCI_RUBY_COLLECTOR` and `RailsAdapter::with_collector`) so
/// concurrent co-located Rails/RSpec projects perform `statx` + `canonicalize`
/// once while re-validating `vci_collector.rb` fail-closed on subsequent calls.
fn resolve_explicit_collector_dir(
    raw: &str,
    known_canonical: Option<&Utf8Path>,
    missing_err: impl FnOnce() -> String,
    canon_err: impl FnOnce(std::io::Error) -> String,
) -> Result<Utf8PathBuf, AdapterError> {
    enum ExplicitCollectorFlight {
        InFlight,
        Ready(Utf8PathBuf),
        Failed,
    }
    type ExplicitCollectorSlot = Arc<(
        std::sync::Mutex<ExplicitCollectorFlight>,
        std::sync::Condvar,
    )>;
    type ExplicitCollectorMap =
        std::sync::Mutex<FxHashMap<EnvCollectorFlightKey, ExplicitCollectorSlot>>;
    static EXPLICIT_COLLECTOR_DIR: OnceLock<ExplicitCollectorMap> = OnceLock::new();

    struct ExplicitCollectorGuard {
        slot: ExplicitCollectorSlot,
        done: bool,
    }
    impl ExplicitCollectorGuard {
        fn new(slot: ExplicitCollectorSlot) -> Self {
            EXPLICIT_COLLECTOR_IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Self { slot, done: false }
        }

        fn complete(mut self, canon: Option<Utf8PathBuf>) {
            let (lock, cv) = &*self.slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = match canon {
                Some(c) => ExplicitCollectorFlight::Ready(c),
                None => ExplicitCollectorFlight::Failed,
            };
            EXPLICIT_COLLECTOR_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            cv.notify_all();
            self.done = true;
        }
    }
    impl Drop for ExplicitCollectorGuard {
        fn drop(&mut self) {
            if !self.done {
                let (lock, cv) = &*self.slot;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, ExplicitCollectorFlight::InFlight) {
                    *st = ExplicitCollectorFlight::Failed;
                    cv.notify_all();
                }
                EXPLICIT_COLLECTOR_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
    }

    let p_raw = Utf8PathBuf::from(raw);
    let cwd = if p_raw.is_absolute() {
        None
    } else {
        Some(std::env::current_dir()?)
    };
    let key: EnvCollectorFlightKey = (raw.to_owned(), cwd.clone());
    let map = EXPLICIT_COLLECTOR_DIR.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()));
    let (slot, is_owner, cached_ready) = {
        let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= 32 && !g.contains_key(&key) {
            g.clear();
        }
        match g.get(&key) {
            Some(existing) => {
                let (lock, _) = &**existing;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    ExplicitCollectorFlight::Ready(c) => {
                        (Arc::clone(existing), false, Some(c.clone()))
                    }
                    ExplicitCollectorFlight::Failed => {
                        *st = ExplicitCollectorFlight::InFlight;
                        (Arc::clone(existing), true, None)
                    }
                    ExplicitCollectorFlight::InFlight => (Arc::clone(existing), false, None),
                }
            }
            None => {
                let s = Arc::new((
                    std::sync::Mutex::new(ExplicitCollectorFlight::InFlight),
                    std::sync::Condvar::new(),
                ));
                g.insert(key, Arc::clone(&s));
                (s, true, None)
            }
        }
    };

    let resolve_path = || -> Result<Utf8PathBuf, AdapterError> {
        match &cwd {
            None => Ok(p_raw.clone()),
            Some(d) => Ok(Utf8PathBuf::from_path_buf(d.clone())
                .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                .join(&p_raw)),
        }
    };

    if let Some(cached_canon) = cached_ready {
        if rails_readonly_plan_snapshot_mode() || collector_ok(&cached_canon) {
            return Ok(cached_canon);
        }
        // Underlying directory changed or removed: fail closed and re-resolve.
        let p = resolve_path()?;
        if !collector_ok(&p) {
            let (lock, cv) = &*slot;
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            *st = ExplicitCollectorFlight::Failed;
            cv.notify_all();
            return Err(AdapterError::NotFound(missing_err()));
        }
        let canon = canonicalize_utf8_with_known_canonical_ancestor(&p, known_canonical)
            .map_err(|e| AdapterError::NotFound(canon_err(e)))?;
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        *st = ExplicitCollectorFlight::Ready(canon.clone());
        cv.notify_all();
        return Ok(canon);
    }

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        while matches!(*st, ExplicitCollectorFlight::InFlight) {
            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if let ExplicitCollectorFlight::Ready(canon) = &*st {
            return Ok(canon.clone());
        }
        drop(st);
        let p = resolve_path()?;
        if !collector_ok(&p) {
            return Err(AdapterError::NotFound(missing_err()));
        }
        return canonicalize_utf8_with_known_canonical_ancestor(&p, known_canonical)
            .map_err(|e| AdapterError::NotFound(canon_err(e)));
    }

    let guard = ExplicitCollectorGuard::new(slot);
    let p = resolve_path()?;
    if !collector_ok(&p) {
        guard.complete(None);
        return Err(AdapterError::NotFound(missing_err()));
    }
    let canon = canonicalize_utf8_with_known_canonical_ancestor(&p, known_canonical)
        .map_err(|e| AdapterError::NotFound(canon_err(e)))?;
    guard.complete(Some(canon.clone()));
    Ok(canon)
}

enum CollectorFlight {
    Empty,
    InFlight,
    Ready(Option<Utf8PathBuf>),
}

fn default_collector_flight() -> &'static (std::sync::Mutex<CollectorFlight>, std::sync::Condvar) {
    static DEFAULT_COLLECTOR: OnceLock<(std::sync::Mutex<CollectorFlight>, std::sync::Condvar)> =
        OnceLock::new();
    DEFAULT_COLLECTOR.get_or_init(|| {
        (
            std::sync::Mutex::new(CollectorFlight::Empty),
            std::sync::Condvar::new(),
        )
    })
}

fn default_collector_is_in_flight() -> bool {
    if std::env::var_os(RUBY_COLLECTOR_ENV).is_some_and(|v| !v.is_empty()) {
        return false;
    }
    let flight = default_collector_flight();
    match flight.0.try_lock() {
        Ok(st) => matches!(*st, CollectorFlight::InFlight),
        Err(_) => true,
    }
}

/// Build ordered candidate collector directories for the binary's own bundled
/// installation (`current_exe()` ancestors, then `CARGO_MANIFEST_DIR/../..`).
///
/// Precedence is preserved (`exe` ancestors before `CARGO_MANIFEST_DIR`) while
/// skipping filesystem root (`/`), exact `temp_dir` (e.g. `/tmp`, never its
/// subdirectories), `share/vci/ruby-collector` beyond `depth <= 1` (`<dir>/vci`
/// and `<prefix>/bin/vci`), and `ruby/vci-collector` beyond `depth <= 4`
/// (covering `target/<triple>/debug/deps/<test>`).
fn bundled_collector_candidates(
    exe: Option<&Utf8Path>,
    temp_dir: Option<&Utf8Path>,
    manifest_dir: Option<&Utf8Path>,
) -> Vec<Utf8PathBuf> {
    let mut out: Vec<Utf8PathBuf> = Vec::with_capacity(8);
    if let Some(exe) = exe {
        for (depth, d) in exe.ancestors().skip(1).enumerate() {
            if d.parent().is_none() || depth > 4 {
                break;
            }
            if temp_dir.is_some_and(|td| td == d) {
                continue;
            }
            out.push(d.join("ruby/vci-collector"));
            if depth <= 1 {
                out.push(d.join("share/vci/ruby-collector"));
            }
        }
    }
    if let Some(src) = manifest_dir
        .and_then(Utf8Path::parent)
        .and_then(Utf8Path::parent)
    {
        let cand = src.join("ruby/vci-collector");
        if !out.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

/// Locate the directory holding `vci_collector.rb`: `$VCI_RUBY_COLLECTOR`,
/// else `ruby/vci-collector` (or `share/vci/ruby-collector`) next to or
/// above the `vci` executable, else `ruby/vci-collector` of the source
/// checkout `vci` was built from, else above the project dir.
pub fn find_ruby_collector(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    find_ruby_collector_with_known_canonical(project_dir, None)
}

fn current_exe_utf8_cached() -> Option<&'static Utf8Path> {
    static EXE: OnceLock<Option<Utf8PathBuf>> = OnceLock::new();
    EXE.get_or_init(|| {
        // On Linux `/proc/self/exe` is already canonicalized by the kernel
        // (`d_path`); read into a stack buffer first to avoid `std::env::current_exe`'s
        // intermediate `Vec` / `OsString` resize churn on fresh worker threads.
        #[cfg(target_os = "linux")]
        let exe_path = {
            let mut stack = [std::mem::MaybeUninit::<u8>::uninit(); 512];
            let n = unsafe {
                libc::readlink(
                    c"/proc/self/exe".as_ptr(),
                    stack.as_mut_ptr().cast::<libc::c_char>(),
                    stack.len(),
                )
            };
            if n > 0 && (n as usize) < stack.len() {
                let bytes =
                    unsafe { std::slice::from_raw_parts(stack.as_ptr().cast::<u8>(), n as usize) };
                if let Ok(s) = std::str::from_utf8(bytes)
                    && !s.ends_with(" (deleted)")
                {
                    return Some(Utf8PathBuf::from(s));
                }
            }
            std::env::current_exe().ok()
        };
        #[cfg(not(target_os = "linux"))]
        let exe_path = std::env::current_exe().ok()?.canonicalize().ok();
        exe_path.and_then(|p| Utf8PathBuf::from_path_buf(p).ok())
    })
    .as_deref()
}

fn find_ruby_collector_with_known_canonical(
    project_dir: &Utf8Path,
    known_canonical: Option<&Utf8Path>,
) -> Result<Utf8PathBuf, AdapterError> {
    if let Ok(v) = std::env::var(RUBY_COLLECTOR_ENV)
        && !v.is_empty()
    {
        return resolve_explicit_collector_dir(
            &v,
            known_canonical,
            || {
                format!(
                    "{RUBY_COLLECTOR_ENV}={v} does not contain {COLLECTOR_FILE}; it must name the ruby/vci-collector directory of vci"
                )
            },
            |e| format!("cannot canonicalize collector {v}: {e}"),
        );
    }
    // Process-wide singleflight OnceLock cache for the binary's own bundled
    // collector (non-env, non-project-dir) so concurrent and sequential
    // co-located Ruby/Rails/RSpec projects share one `/proc/self/exe` +
    // bounded ancestor `statx` walk with zero follow-up `collector_ok` `statx`
    // (`$VCI_RUBY_COLLECTOR`, `with_collector`, `project_dir` fallback, and
    // `vci_probe.rb` metadata all remain fail-closed stat-validated).
    struct CollectorInitGuard<'a> {
        state: &'a (std::sync::Mutex<CollectorFlight>, std::sync::Condvar),
        done: bool,
    }
    impl Drop for CollectorInitGuard<'_> {
        fn drop(&mut self) {
            if !self.done {
                let mut st = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(*st, CollectorFlight::InFlight) {
                    *st = CollectorFlight::Empty;
                    self.state.1.notify_all();
                }
            }
        }
    }

    let flight = default_collector_flight();
    let cached = {
        let mut st = flight.0.lock().unwrap_or_else(|e| e.into_inner());
        match &*st {
            CollectorFlight::Ready(dir) => Some(dir.clone()),
            CollectorFlight::InFlight => {
                while matches!(*st, CollectorFlight::InFlight) {
                    st = flight.1.wait(st).unwrap_or_else(|e| e.into_inner());
                }
                match &*st {
                    CollectorFlight::Ready(dir) => Some(dir.clone()),
                    _ => None,
                }
            }
            CollectorFlight::Empty => {
                *st = CollectorFlight::InFlight;
                None
            }
        }
    };
    let resolved = match cached {
        Some(dir) => dir,
        None => {
            let mut guard = CollectorInitGuard {
                state: flight,
                done: false,
            };
            let exe_utf8 = current_exe_utf8_cached().map(Utf8Path::to_owned);
            let exe_canon_dir = exe_utf8
                .as_deref()
                .and_then(Utf8Path::parent)
                .map(Utf8Path::to_owned);
            let temp_dir = Utf8PathBuf::from_path_buf(std::env::temp_dir()).ok();
            let global_candidates = bundled_collector_candidates(
                exe_utf8.as_deref(),
                temp_dir.as_deref(),
                Some(Utf8Path::new(env!("CARGO_MANIFEST_DIR"))),
            );
            let mut known_ancestors: Vec<&Utf8Path> = Vec::with_capacity(2);
            if let Some(d) = exe_canon_dir.as_deref() {
                known_ancestors.push(d);
            }
            if let Some(kc) = known_canonical {
                known_ancestors.push(kc);
            }
            let mut found = None;
            for c in global_candidates {
                let (lstat_res, proven_first_dir) =
                    bundled_collector_cand_lstat_with_proven_dir(&c, exe_canon_dir.as_deref());
                let ok = match lstat_res {
                    WarmLstatResult::RegularFile(_) => true,
                    WarmLstatResult::Absent | WarmLstatResult::Dir(_) => false,
                    WarmLstatResult::Other => c.join(COLLECTOR_FILE).is_file(),
                };
                if ok {
                    let mut cand_ancestors: Vec<&Utf8Path> =
                        Vec::with_capacity(known_ancestors.len() + 1);
                    if let Some(ref pfd) = proven_first_dir {
                        cand_ancestors.push(pfd.as_path());
                    }
                    cand_ancestors.extend_from_slice(&known_ancestors);
                    if let Ok(canon) =
                        canonicalize_utf8_with_known_canonical_ancestors(&c, &cand_ancestors)
                    {
                        found = Some(canon);
                        break;
                    }
                }
            }
            {
                let mut st = flight.0.lock().unwrap_or_else(|e| e.into_inner());
                *st = CollectorFlight::Ready(found.clone());
                flight.1.notify_all();
                guard.done = true;
            }
            found
        }
    };
    if let Some(dir) = resolved {
        return Ok(dir);
    }
    for d in project_dir.ancestors() {
        let c = d.join("ruby/vci-collector");
        if collector_ok(&c) {
            return Ok(canonicalize_utf8_cached(&c)?);
        }
    }
    Err(AdapterError::NotFound(format!(
        "the vci Ruby collector ({COLLECTOR_FILE}) was not found: set {RUBY_COLLECTOR_ENV} to the ruby/vci-collector directory of vci"
    )))
}

fn utf8_tmp(t: &tempfile::TempDir) -> Result<Utf8PathBuf, AdapterError> {
    let p = Utf8Path::from_path(t.path())
        .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))?;
    Ok(p.canonicalize_utf8().unwrap_or_else(|_| p.to_owned()))
}

/// Fresh temp dirs of one Ruby process.
/// The arguments that run `script` as a Ruby program: a file `name` in the
/// run's directory, so that Bundler may restart the process with the
/// version the lockfile names, as it does for `bin/rails test` (2.7.20:
/// Bundler never restarts `ruby -e`, so when vex's lockfile moved to Bundler
/// 4.0.23, installed in the bundle path only, the toolchain probe saw the
/// default 2.6.9 and the tests 4.0.23, and no file was attested). The
/// collector is told its path (`VCI_SCRIPT`): vci's program, not an input.
/// `-e` when the file cannot be written.
fn script_args(cmd: &mut Command, dirs: &RunDirs, name: &str, script: &str) {
    let path = dirs.base.join(name);
    match std::fs::write(&path, script) {
        Ok(()) => {
            cmd.env("VCI_SCRIPT", path.as_str()).arg(path.as_str());
        }
        Err(_) => {
            cmd.args(["-e", script, "--"]);
        }
    }
}

struct RunDirs {
    _tmp: tempfile::TempDir,
    /// Holds `tmp` and `out` (and a batch run's file list).
    base: Utf8PathBuf,
    tmpdir: Utf8PathBuf,
    out: Utf8PathBuf,
}

impl RunDirs {
    fn new() -> Result<Self, AdapterError> {
        let t = tempfile::Builder::new().prefix("vci-rails-").tempdir()?;
        let base = utf8_tmp(&t)?;
        let (tmpdir, out) = (base.join("tmp"), base.join("out"));
        for d in [&tmpdir, &out] {
            std::fs::create_dir(d)?;
        }
        Ok(Self {
            _tmp: t,
            base,
            tmpdir,
            out,
        })
    }
}

impl RailsAdapter {
    /// `project_dir` must be absolute (it is canonicalised if possible).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = if project_dir.is_absolute() {
            project_dir.to_owned()
        } else {
            std::env::current_dir()
                .ok()
                .and_then(|d| Utf8PathBuf::from_path_buf(d).ok())
                .map_or_else(|| project_dir.to_owned(), |d| d.join(project_dir))
        };
        let (project_dir, project_dir_canonical) = match canonicalize_utf8_cached(&raw_project_dir)
        {
            Ok(c) => (c, true),
            Err(_) => (raw_project_dir.clone(), false),
        };
        let ruby = std::env::var_os(RUBY_BIN_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "ruby".into());
        Self {
            project_dir,
            raw_project_dir,
            project_dir_canonical,
            ruby,
            collector: None,
            collector_file_cache: OnceLock::new(),
            repo_root_cache: OnceLock::new(),
            runner: None,
            mode: OnceLock::new(),
            light: OnceLock::new(),
            probe: OnceLock::new(),
            boot_checked: OnceLock::new(),
            started: std::sync::Mutex::new(None),
            lockfile_cache: std::sync::Mutex::new(None),
            config_candidates_minitest: OnceLock::new(),
            config_candidates_rspec: OnceLock::new(),
            project_dir_entries_cache: ProjectDirEntriesCache::new(),
            #[cfg(test)]
            spec_dir_entries_cache: std::sync::Mutex::new(None),
            optional_file_cache: std::sync::Mutex::new(BTreeMap::new()),
            pending_cache_writes: std::sync::Mutex::new(PendingRailsCacheWrites::default()),
        }
    }

    /// Stat-validated immediate directory entries of `self.project_dir`.
    /// Revalidates `self.project_dir`'s stat on sequential calls and skips
    /// caching while the directory's mtime/ctime is racy (within the current
    /// second) so same-second file creations or deletions are always observed.
    /// Uses singleflight so concurrent listing and toolchain-probe threads
    /// share one `getdents64` pass without issuing a redundant follow-up
    /// `statx` when waking from the active flight.
    fn project_dir_entries(&self) -> Option<Arc<BTreeSet<OsString>>> {
        self.project_dir_entries_with_fd().0
    }

    /// Like [`Self::project_dir_entries`], also returning the short-lived open
    /// directory `File` on Unix when `project_dir` was freshly opened so
    /// immediate project files (`Gemfile`, `Gemfile.lock`, `.ruby-version`,
    /// `config/database.yml`, `.bundle/config`, `.rspec`) can be opened via
    /// `openat(dir_fd, name, O_NOFOLLOW | O_CLOEXEC)` without re-walking the
    /// full project path.
    fn project_dir_entries_with_fd(
        &self,
    ) -> (Option<Arc<BTreeSet<OsString>>>, Option<Arc<std::fs::File>>) {
        struct FlightGuard<'a> {
            cache: &'a ProjectDirEntriesCache,
            res: Arc<OnceLock<Option<ProjectDirEntriesResult>>>,
            done: bool,
        }
        impl Drop for FlightGuard<'_> {
            fn drop(&mut self) {
                if !self.done {
                    let _ = self.res.set(None);
                    let mut st = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
                    if matches!(&*st, ProjectDirEntriesFlight::InFlight(r) if Arc::ptr_eq(r, &self.res))
                    {
                        *st = ProjectDirEntriesFlight::Empty;
                    }
                    self.cache.cv.notify_all();
                }
            }
        }

        let now = current_unix_secs();
        let (owner_res, cached_ready) = loop {
            let mut st = self
                .project_dir_entries_cache
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match &*st {
                ProjectDirEntriesFlight::Ready(cached_st, names, cached_fd) => {
                    break (
                        None,
                        Some((cached_st.clone(), Arc::clone(names), cached_fd.clone())),
                    );
                }
                ProjectDirEntriesFlight::InFlight(res) => {
                    let res = Arc::clone(res);
                    while matches!(&*st, ProjectDirEntriesFlight::InFlight(r) if Arc::ptr_eq(r, &res))
                    {
                        st = self
                            .project_dir_entries_cache
                            .cv
                            .wait(st)
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    if let Some(Some((names, fd))) = res.get() {
                        return (Some(Arc::clone(names)), fd.clone());
                    }
                    continue;
                }
                ProjectDirEntriesFlight::Empty => {
                    let res = Arc::new(OnceLock::new());
                    *st = ProjectDirEntriesFlight::InFlight(Arc::clone(&res));
                    break (Some(res), None);
                }
            }
        };

        if let Some((cached_st, names, cached_fd)) = cached_ready {
            if rails_readonly_plan_snapshot_mode() || crate::cache_util::recheck_plan_wave_active()
            {
                return (Some(names), cached_fd);
            }
            let Some(dir_stat) = stat_fingerprint(self.project_dir.as_std_path()) else {
                return (None, None);
            };
            if !is_stat_racy(&dir_stat, now) && cached_st == dir_stat {
                return (Some(names), cached_fd);
            }
            // Directory mutated or is racy: re-read fail-closed, forwarding
            // the freshly-fetched `dir_stat` so non-racy `O_NOFOLLOW` opens
            // elide `fstat_fingerprint_and_uid`.
            #[cfg(unix)]
            let (fresh_stat, fresh_names, dir_fd) = {
                let (opened, fd) = match open_dir_and_read_at_shared_arc_with_pre_stat(
                    None,
                    self.project_dir.as_std_path(),
                    true,
                    OpenDirStatMode::NeedStat,
                    true,
                    Some(&dir_stat),
                ) {
                    (OpenedDirShared::Symlink, _) => open_dir_and_read_at_shared_arc(
                        None,
                        self.project_dir.as_std_path(),
                        false,
                        OpenDirStatMode::NeedStat,
                        true,
                    ),
                    other => other,
                };
                match opened {
                    OpenedDirShared::Ok { stat, entries } => {
                        let set: BTreeSet<OsString> =
                            entries.iter().map(|(n, _)| n.clone()).collect();
                        (stat, set, fd.map(Arc::new))
                    }
                    _ => return (None, None),
                }
            };
            #[cfg(not(unix))]
            let (fresh_stat, fresh_names, dir_fd) = {
                let Ok(rd) = std::fs::read_dir(self.project_dir.as_std_path()) else {
                    return (None, None);
                };
                let mut set = BTreeSet::new();
                for ent in rd {
                    let Ok(ent) = ent else {
                        return (None, None);
                    };
                    set.insert(ent.file_name());
                }
                (dir_stat, set, None)
            };
            let arc = Arc::new(fresh_names);
            let stored_fd = if rails_readonly_plan_snapshot_mode() {
                dir_fd.clone()
            } else {
                None
            };
            let mut st = self
                .project_dir_entries_cache
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !matches!(*st, ProjectDirEntriesFlight::InFlight(_)) {
                if !is_stat_racy(&fresh_stat, now) {
                    *st = ProjectDirEntriesFlight::Ready(fresh_stat, Arc::clone(&arc), stored_fd);
                } else {
                    *st = ProjectDirEntriesFlight::Empty;
                }
            }
            return (Some(arc), dir_fd);
        }

        let res = owner_res.expect("owner must have flight result");
        let mut guard = FlightGuard {
            cache: &self.project_dir_entries_cache,
            res: Arc::clone(&res),
            done: false,
        };
        #[cfg(unix)]
        let (dir_stat, names, dir_fd) = {
            let stat_mode = if crate::cache_util::recheck_plan_wave_active() {
                OpenDirStatMode::KindsOnly
            } else {
                OpenDirStatMode::NeedStat
            };
            let (opened, fd) = match open_dir_and_read_at_shared_arc(
                None,
                self.project_dir.as_std_path(),
                true,
                stat_mode,
                true,
            ) {
                (OpenedDirShared::Symlink, _) => open_dir_and_read_at_shared_arc(
                    None,
                    self.project_dir.as_std_path(),
                    false,
                    stat_mode,
                    true,
                ),
                other => other,
            };
            match opened {
                OpenedDirShared::Ok { stat, entries } => {
                    let set: BTreeSet<OsString> = entries.iter().map(|(n, _)| n.clone()).collect();
                    (stat, set, fd.map(Arc::new))
                }
                _ => return (None, None),
            }
        };
        #[cfg(not(unix))]
        let (dir_stat, names, dir_fd) = {
            let Some(dir_stat) = stat_fingerprint(self.project_dir.as_std_path()) else {
                return (None, None);
            };
            let Ok(rd) = std::fs::read_dir(self.project_dir.as_std_path()) else {
                return (None, None);
            };
            let mut names = BTreeSet::new();
            for ent in rd {
                let Ok(ent) = ent else {
                    return (None, None);
                };
                names.insert(ent.file_name());
            }
            (dir_stat, names, None)
        };
        let arc = Arc::new(names);
        let stored_fd = if rails_readonly_plan_snapshot_mode()
            || crate::cache_util::recheck_plan_wave_active()
        {
            dir_fd.clone()
        } else {
            None
        };
        let _ = res.set(Some((Arc::clone(&arc), stored_fd.clone())));
        {
            let mut st = self
                .project_dir_entries_cache
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if (dir_stat.ino != 0 && !is_stat_racy(&dir_stat, now))
                || crate::cache_util::recheck_plan_wave_active()
            {
                *st = ProjectDirEntriesFlight::Ready(dir_stat, Arc::clone(&arc), stored_fd);
            } else {
                *st = ProjectDirEntriesFlight::Empty;
            }
            self.project_dir_entries_cache.cv.notify_all();
            guard.done = true;
        }
        (Some(arc), dir_fd)
    }

    /// Seed `project_dir_entries_cache` from an already stat-validated warm
    /// XDG cache entry (`rails-light-warm-v1` or `rails-walk-v1`) so sibling
    /// phases (`list_test_files`, `warnings`, `run_light`) skip re-scanning
    /// `project_dir` via `getdents64`.
    fn seed_project_dir_entries(
        &self,
        dir_stat: StatFingerprint,
        entries: Arc<BTreeSet<OsString>>,
    ) {
        let now = current_unix_secs();
        if dir_stat.ino == 0 || is_stat_racy(&dir_stat, now) {
            return;
        }
        let mut st = self
            .project_dir_entries_cache
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if matches!(*st, ProjectDirEntriesFlight::Empty) {
            *st = ProjectDirEntriesFlight::Ready(dir_stat, entries, None);
            self.project_dir_entries_cache.cv.notify_all();
        }
    }

    /// Return the already-cached `(dir_stat, entries)` for `self.project_dir`
    /// without issuing any syscall.
    fn cached_project_dir_entries_and_stat(
        &self,
    ) -> Option<(StatFingerprint, Arc<BTreeSet<OsString>>)> {
        let st = self
            .project_dir_entries_cache
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match &*st {
            ProjectDirEntriesFlight::Ready(dir_stat, names, _) if dir_stat.ino != 0 => {
                Some((dir_stat.clone(), Arc::clone(names)))
            }
            _ => None,
        }
    }

    /// Stat-validated immediate directory entries of `self.project_dir/spec`
    /// when `spec` is a real (non-symlink) directory. Returns `None` if `spec`
    /// is absent, a symlink, or unreadable, and skips caching while `spec`'s
    /// mtime/ctime is racy (within the current second).
    #[cfg(test)]
    fn spec_dir_entries(&self) -> Option<Arc<BTreeSet<OsString>>> {
        let spec_dir = self.project_dir.join("spec");
        let lmeta = std::fs::symlink_metadata(spec_dir.as_std_path()).ok()?;
        if !lmeta.file_type().is_dir() {
            if let Ok(mut g) = self.spec_dir_entries_cache.lock() {
                *g = None;
            }
            return None;
        }
        let now = current_unix_secs();
        let dir_stat = stat_fingerprint_from_meta(&lmeta);
        if !is_stat_racy(&dir_stat, now)
            && let Ok(g) = self.spec_dir_entries_cache.lock()
            && let Some((cached_st, names)) = g.as_ref()
            && cached_st == &dir_stat
        {
            return Some(Arc::clone(names));
        }
        let rd = std::fs::read_dir(spec_dir.as_std_path()).ok()?;
        let mut names = BTreeSet::new();
        for ent in rd {
            let ent = ent.ok()?;
            names.insert(ent.file_name());
        }
        let arc = Arc::new(names);
        if let Ok(mut g) = self.spec_dir_entries_cache.lock() {
            if !is_stat_racy(&dir_stat, now) {
                *g = Some((dir_stat, Arc::clone(&arc)));
            } else {
                *g = None;
            }
        }
        Some(arc)
    }

    /// Read an optional file with per-adapter stat-validated caching.
    /// Fails closed on same-second (racy) mtime/ctime or non-`NotFound` errors,
    /// matching `hash_optional_file` semantics identically.
    #[cfg_attr(not(test), allow(dead_code))]
    fn read_optional_file_cached(&self, path: &Path) -> std::io::Result<Option<Arc<Vec<u8>>>> {
        self.read_optional_file_cached_with_stat(path)
            .map(|opt| opt.map(|(_, bytes)| bytes))
    }

    #[allow(clippy::type_complexity)]
    fn read_optional_file_cached_with_stat(
        &self,
        path: &Path,
    ) -> std::io::Result<Option<(Option<(StatFingerprint, bool)>, Arc<Vec<u8>>)>> {
        self.read_optional_file_cached_with_stat_at(None, None, path, true)
    }

    #[allow(clippy::type_complexity)]
    fn read_optional_file_cached_with_stat_at(
        &self,
        dir_fd: Option<&std::fs::File>,
        rel_name: Option<&OsStr>,
        path: &Path,
        need_stat: bool,
    ) -> std::io::Result<Option<(Option<(StatFingerprint, bool)>, Arc<Vec<u8>>)>> {
        let now = current_unix_secs();
        let cached = self
            .optional_file_cache
            .lock()
            .ok()
            .and_then(|g| g.get(path).cloned());
        let mut fresh_pre_stat: Option<StatFingerprint> = None;
        if let Some((cached_st, is_non_symlink, bytes)) = cached {
            if rails_readonly_plan_snapshot_mode() {
                return Ok(Some((Some((cached_st, is_non_symlink)), bytes)));
            }
            if !is_stat_racy(&cached_st, now)
                && let Ok(lmeta) = std::fs::symlink_metadata(path)
                && (!is_non_symlink || !lmeta.file_type().is_symlink())
            {
                let cur_st = if lmeta.file_type().is_symlink() {
                    stat_fingerprint(path)
                } else {
                    Some(stat_fingerprint_from_meta(&lmeta))
                };
                if cur_st.as_ref() == Some(&cached_st) {
                    return Ok(Some((Some((cached_st, is_non_symlink)), bytes)));
                }
                if !lmeta.file_type().is_symlink() {
                    fresh_pre_stat = cur_st;
                }
            }
        }
        if !need_stat {
            #[cfg(unix)]
            let bytes_res = match (dir_fd, rel_name) {
                (Some(fd), Some(rel)) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_bytes_follow_or_missing_no_stat(fd.as_raw_fd(), rel)
                }
                _ => read_regular_file_bytes_follow_or_missing_no_stat(path),
            };
            #[cfg(not(unix))]
            let bytes_res = {
                let _ = (dir_fd, rel_name);
                read_regular_file_bytes_follow_or_missing_no_stat(path)
            };
            return match bytes_res {
                Some(Some(bytes)) => Ok(Some((None, Arc::new(bytes)))),
                Some(None) => Ok(None),
                None => Err(std::io::Error::other("read optional file failed")),
            };
        }
        #[cfg(unix)]
        let read_res = match (dir_fd, rel_name) {
            (Some(fd), Some(rel)) => {
                use std::os::fd::AsRawFd;
                read_regular_file_at_fd_with_pre_stat_or_missing_nonsymlink(
                    fd.as_raw_fd(),
                    rel,
                    path,
                    fresh_pre_stat.as_ref(),
                )
            }
            _ => read_regular_file_with_stat_or_missing_nonsymlink(path),
        };
        #[cfg(not(unix))]
        let read_res = {
            let _ = (dir_fd, rel_name, fresh_pre_stat);
            read_regular_file_with_stat_or_missing_nonsymlink(path)
        };
        match read_res {
            Some(Some((st, bytes, is_non_symlink))) => {
                let arc = Arc::new(bytes);
                if let Ok(mut g) = self.optional_file_cache.lock() {
                    if !is_stat_racy(&st, now) {
                        g.insert(
                            path.to_path_buf(),
                            (st.clone(), is_non_symlink, Arc::clone(&arc)),
                        );
                    } else {
                        g.remove(path);
                    }
                }
                return Ok(Some((Some((st, is_non_symlink)), arc)));
            }
            Some(None) => {
                if let Ok(mut g) = self.optional_file_cache.lock() {
                    g.remove(path);
                }
                return Ok(None);
            }
            None => {}
        }
        if let Ok(mut g) = self.optional_file_cache.lock() {
            g.remove(path);
        }
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some((None, Arc::new(bytes)))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn external_cache_roots(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
    ) -> Option<Arc<RailsExternalCacheRoots>> {
        if probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE") {
            return None;
        }
        let (repo_root, known_git_repo) = self.repo_root_and_git_repo_with_entries(entries);
        Some(rails_xdg_cache_roots_for_git_repo(
            &self.project_dir,
            &self.raw_project_dir,
            repo_root,
            known_git_repo.as_ref(),
            self.project_dir_canonical,
            env,
        ))
    }

    fn spawn_cache_write(&self, work: impl FnOnce() + Send + 'static) {
        let _flush_guard = enter_rails_async_flush_scope(&self.pending_cache_writes);
        run_rails_cache_write_inline(work);
    }

    #[cfg(test)]
    pub(crate) fn flush_pending_cache_writes(&self) {
        self.pending_cache_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush();
    }

    /// The project's `runner` setting (`None`: detect it).
    pub fn with_runner(mut self, runner: Option<RailsRunner>) -> Self {
        self.runner = runner;
        self
    }

    /// Which runners the project uses: the setting, else detected from the
    /// checkout (see the module docs).
    fn mode(&self) -> Result<Mode, AdapterError> {
        self.mode_with_entries(&None, None)
    }

    fn mode_with_entries(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
    ) -> Result<Mode, AdapterError> {
        self.mode
            .get_or_init(|| Ok(self.detect_mode_with_entries(env, entries)))
            .clone()
            .map_err(AdapterError::NotFound)
    }

    #[cfg(test)]
    fn detect_mode(&self) -> Mode {
        self.detect_mode_with_entries(&None, None)
    }

    fn detect_mode_with_entries(
        &self,
        env: &ChildEnv,
        preloaded_entries: Option<&BTreeSet<OsString>>,
    ) -> Mode {
        match self.runner {
            Some(RailsRunner::Minitest) => Mode::Minitest,
            Some(RailsRunner::Rspec) => Mode::Rspec,
            None => {
                let owned;
                let entries = match preloaded_entries {
                    Some(e) => Some(e),
                    None => {
                        owned = self.project_dir_entries();
                        owned.as_deref()
                    }
                };
                if !self.rspec_set_up_with_entries(entries) {
                    Mode::Minitest
                } else if entries.is_some_and(|e| !e.contains(OsStr::new("test")))
                    || self
                        .list_minitest_cached(env, entries, None)
                        .is_ok_and(|f| f.is_empty())
                {
                    Mode::Rspec
                } else {
                    Mode::Both
                }
            }
        }
    }

    /// RSpec is set up: `rspec-core` is in the lockfile and there is a
    /// `spec/` directory or a `.rspec`.
    fn rspec_set_up_with_entries(&self, entries: Option<&BTreeSet<OsString>>) -> bool {
        let may_have_spec = entries.is_none_or(|e| e.contains(OsStr::new("spec")));
        let may_have_dot_rspec = entries.is_none_or(|e| e.contains(OsStr::new(".rspec")));
        if !may_have_spec && !may_have_dot_rspec {
            return false;
        }
        let has_marker = (may_have_spec
            && match warm_lstat_kind_shared(self.project_dir.join("spec").as_std_path()) {
                WarmLstatKind::Dir => true,
                WarmLstatKind::Absent | WarmLstatKind::RegularFile => false,
                WarmLstatKind::Other => self.project_dir.join("spec").is_dir(),
            })
            || (may_have_dot_rspec
                && match warm_lstat_kind_shared(self.project_dir.join(".rspec").as_std_path()) {
                    WarmLstatKind::RegularFile => true,
                    WarmLstatKind::Absent | WarmLstatKind::Dir => false,
                    WarmLstatKind::Other => self.project_dir.join(".rspec").is_file(),
                });
        if !has_marker {
            return false;
        }
        self.rspec_in_project_lockfile_with_entries(entries)
    }

    /// Stat-validated adapter-local lockfile reader shared between `detect_mode`
    /// (`rspec_in_project_lockfile`) and `hash_light_probe_inputs_for` so
    /// concurrent listing and toolchain-probe threads read `Gemfile.lock` once.
    fn read_lockfile_cached(&self, path: &Utf8Path) -> Option<Arc<Vec<u8>>> {
        self.read_lockfile_cached_with_stat(path)
            .map(|(_, _, bytes)| bytes)
    }

    fn read_lockfile_cached_with_stat(
        &self,
        path: &Utf8Path,
    ) -> Option<(StatFingerprint, bool, Arc<Vec<u8>>)> {
        let (st_opt, bytes) = self.read_lockfile_cached_with_stat_at(None, None, path, true)?;
        let (st, is_non_symlink) = st_opt?;
        Some((st, is_non_symlink, bytes))
    }

    #[allow(clippy::type_complexity)]
    fn read_lockfile_cached_with_stat_at(
        &self,
        dir_fd: Option<&std::fs::File>,
        rel_name: Option<&OsStr>,
        path: &Utf8Path,
        need_stat: bool,
    ) -> Option<(Option<(StatFingerprint, bool)>, Arc<Vec<u8>>)> {
        let now = current_unix_secs();
        let mut guard = self
            .lockfile_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut fresh_pre_stat: Option<StatFingerprint> = None;
        if let Some((cached_p, cached_st, is_non_symlink, bytes)) = guard.as_ref()
            && cached_p == path
        {
            if rails_readonly_plan_snapshot_mode() {
                return Some((
                    Some((cached_st.clone(), *is_non_symlink)),
                    Arc::clone(bytes),
                ));
            }
            if !is_stat_racy(cached_st, now)
                && let Ok(lmeta) = std::fs::symlink_metadata(path.as_std_path())
                && (!*is_non_symlink || !lmeta.file_type().is_symlink())
            {
                let cur_st = if lmeta.file_type().is_symlink() {
                    stat_fingerprint(path.as_std_path())
                } else {
                    Some(stat_fingerprint_from_meta(&lmeta))
                };
                if cur_st.as_ref() == Some(cached_st) {
                    return Some((
                        Some((cached_st.clone(), *is_non_symlink)),
                        Arc::clone(bytes),
                    ));
                }
                if !lmeta.file_type().is_symlink() {
                    fresh_pre_stat = cur_st;
                }
            }
        }
        if !need_stat {
            drop(guard);
            #[cfg(unix)]
            let bytes = match (dir_fd, rel_name) {
                (Some(fd), Some(rel)) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_bytes_follow_or_missing_no_stat(fd.as_raw_fd(), rel)??
                }
                _ => read_regular_file_bytes_follow_no_stat(path.as_std_path())?,
            };
            #[cfg(not(unix))]
            let bytes = {
                let _ = (dir_fd, rel_name);
                read_regular_file_bytes_follow_no_stat(path.as_std_path())?
            };
            return Some((None, Arc::new(bytes)));
        }
        #[cfg(unix)]
        let (st, bytes, is_non_symlink) = match (dir_fd, rel_name) {
            (Some(fd), Some(rel)) => {
                use std::os::fd::AsRawFd;
                read_regular_file_at_fd_with_pre_stat_nonsymlink(
                    fd.as_raw_fd(),
                    rel,
                    path.as_std_path(),
                    fresh_pre_stat.as_ref(),
                )?
            }
            _ => read_regular_file_with_stat_nonsymlink_pub(path.as_std_path())?,
        };
        #[cfg(not(unix))]
        let (st, bytes, is_non_symlink) = {
            let _ = (dir_fd, rel_name, fresh_pre_stat);
            read_regular_file_with_stat_nonsymlink_pub(path.as_std_path())?
        };
        let arc = Arc::new(bytes);
        if !is_stat_racy(&st, now) {
            *guard = Some((
                path.to_owned(),
                st.clone(),
                is_non_symlink,
                Arc::clone(&arc),
            ));
        } else if guard.as_ref().is_some_and(|(p, _, _, _)| p == path) {
            *guard = None;
        }
        Some((Some((st, is_non_symlink)), arc))
    }

    fn rspec_in_project_lockfile_with_entries(&self, entries: Option<&BTreeSet<OsString>>) -> bool {
        for n in ["Gemfile.lock", "gems.locked"] {
            if let Some(e) = entries
                && !e.contains(OsStr::new(n))
            {
                continue;
            }
            let p = self.project_dir.join(n);
            let Some(bytes) = self.read_lockfile_cached(&p) else {
                continue;
            };
            let has_rspec = std::str::from_utf8(&bytes)
                .is_ok_and(|t| t.lines().any(|l| l.starts_with("    rspec-core (")));
            if has_rspec {
                return true;
            }
        }
        false
    }

    /// The runner of a project-relative test file (`None`: the project's
    /// runners could not be decided).
    pub fn runner_of(&self, project_rel: &str) -> Option<RailsRunner> {
        match self.mode().ok()? {
            Mode::Minitest => Some(RailsRunner::Minitest),
            Mode::Rspec => Some(RailsRunner::Rspec),
            Mode::Both if is_minitest_path(project_rel) => Some(RailsRunner::Minitest),
            Mode::Both => Some(RailsRunner::Rspec),
        }
    }

    fn runner_of_abs(&self, abs: &Utf8Path) -> Option<RailsRunner> {
        let rel = abs.strip_prefix(&self.project_dir).ok()?;
        self.runner_of(rel.as_str())
    }

    /// Use this collector directory instead of looking it up.
    pub fn with_collector(mut self, dir: impl Into<Utf8PathBuf>) -> Self {
        self.collector = Some(dir.into());
        self
    }

    fn collector_file(&self) -> Result<Utf8PathBuf, AdapterError> {
        self.collector_file_cache
            .get_or_init(|| {
                let dir = match &self.collector {
                    Some(p) => resolve_explicit_collector_dir(
                        p.as_str(),
                        self.project_dir_canonical
                            .then_some(self.project_dir.as_path()),
                        || format!("{p} does not contain {COLLECTOR_FILE}"),
                        |e| format!("cannot canonicalize collector {p}: {e}"),
                    )
                    .map_err(|e| e.to_string())?,
                    None => find_ruby_collector_with_known_canonical(
                        &self.project_dir,
                        self.project_dir_canonical
                            .then_some(self.project_dir.as_path()),
                    )
                    .map_err(|e| e.to_string())?,
                };
                Ok(dir.join(COLLECTOR_FILE))
            })
            .clone()
            .map_err(AdapterError::NotFound)
    }

    /// The repository holding the project (the nearest ancestor with `.git`).
    fn repo_root(&self) -> Utf8PathBuf {
        self.repo_root_with_entries(None)
    }

    fn repo_root_and_git_repo_with_entries(
        &self,
        project_entries: Option<&BTreeSet<OsString>>,
    ) -> &(Utf8PathBuf, Option<GitRepo>) {
        self.repo_root_cache.get_or_init(|| {
            let start: &Utf8Path = if let Some(entries) = project_entries {
                if entries.contains(OsStr::new(".git")) {
                    &self.project_dir
                } else {
                    // `.git` is already known absent in `self.project_dir`: start at parent.
                    match self.project_dir.parent() {
                        Some(p) => p,
                        None => return (self.project_dir.clone(), None),
                    }
                }
            } else {
                &self.project_dir
            };
            let (git_repo, raw_root) = if self.project_dir_canonical {
                find_git_repo_from_canonical_shared(start)
                    .map(|g| {
                        let r = g.raw_root.clone();
                        (Some(g), Some(r))
                    })
                    .unwrap_or_else(|| find_git_repo_with_raw_root_shared(start))
            } else {
                find_git_repo_with_raw_root_shared(start)
            };
            let root = raw_root.unwrap_or_else(|| self.project_dir.clone());
            (root, git_repo)
        })
    }

    fn repo_root_with_entries(&self, project_entries: Option<&BTreeSet<OsString>>) -> Utf8PathBuf {
        self.repo_root_and_git_repo_with_entries(project_entries)
            .0
            .clone()
    }

    fn gemfile(&self) -> Utf8PathBuf {
        let entries = self.project_dir_entries();
        self.gemfile_with_entries(entries.as_deref())
    }

    fn gemfile_with_entries(&self, entries: Option<&BTreeSet<OsString>>) -> Utf8PathBuf {
        if let Some(entries) = entries {
            if !entries.contains(OsStr::new("Gemfile")) && entries.contains(OsStr::new("gems.rb")) {
                return self.project_dir.join("gems.rb");
            }
            return self.project_dir.join("Gemfile");
        }
        let gems_rb = self.project_dir.join("gems.rb");
        if !self.project_dir.join("Gemfile").exists() && gems_rb.exists() {
            gems_rb
        } else {
            self.project_dir.join("Gemfile")
        }
    }

    /// `ruby <args>` in the project dir with `env` applied and vci's run
    /// conditions: the collector in `mode`, the test environment, one
    /// process (no parallel workers, no Spring, no Bootsnap caches), the
    /// project's Gemfile, a fresh temp directory.
    fn ruby_cmd(
        &self,
        env: &ChildEnv,
        mode: &str,
        dirs: &RunDirs,
        collector: &Utf8Path,
    ) -> Command {
        self.ruby_cmd_for(env, mode, dirs, collector, RailsRunner::Minitest)
    }

    /// [`RailsAdapter::ruby_cmd`] for a process of `runner`.
    fn ruby_cmd_for(
        &self,
        env: &ChildEnv,
        mode: &str,
        dirs: &RunDirs,
        collector: &Utf8Path,
        runner: RailsRunner,
    ) -> Command {
        let mut c = Command::new(&self.ruby);
        c.current_dir(&self.project_dir).stdin(Stdio::null());
        apply_env(&mut c, env);
        // VCI_RAILS_BATCH_PID: the collector names the batch's own process
        // there (a stale one would make it take itself for a test's child).
        for k in [
            "RUBYLIB",
            "VCI_OUT",
            "VCI_TEST_ID",
            "VCI_RAILS_BATCH",
            "VCI_RAILS_BATCH_PID",
            RAILS_SHARDS_ENV,
            RAILS_AUTOLOAD_ENV,
            RAILS_PRELOAD_ENV,
            RAILS_ZYGOTE_ENV,
            RAILS_ZYGOTE_HINTS_ENV,
            RAILS_ZYGOTE_SAMPLES_ENV,
            "SPRING_SERVER_COMMAND",
            RAILS_PROBE_PIPE_ENV,
            RAILS_BOOT_PROBE_FILE_ENV,
            RAILS_LIGHT_PROBE_FILE_ENV,
            RAILS_FAST_BUNDLE_ENV,
            RAILS_FAST_BUNDLE_WRITE_ENV,
        ] {
            c.env_remove(k);
        }
        if mode == "collect" && AUTOLOAD_LOOKUPS.load(std::sync::atomic::Ordering::Relaxed) {
            c.env(RAILS_AUTOLOAD_ENV, "1");
        }
        if mode == "collect"
            && env_var_pub(env, RAILS_GEM_VERIFY_CACHE_DIR_ENV)
                .is_none_or(|v| v.to_string_lossy().trim().is_empty())
            && !probe_cache_disabled(env, "VCI_RAILS_GEM_VERIFY_CACHE")
            && !probe_cache_disabled(env, "VCI_RAILS_GEM_INDEX_CACHE")
            && let Some(dir) = self.gem_verify_cache_dir(env, dirs)
        {
            c.env(RAILS_GEM_VERIFY_CACHE_DIR_ENV, dir.as_str());
        }
        c.env("RUBYOPT", format!("-r{collector}"))
            .env("VCI_RAILS_MODE", mode)
            .env("VCI_RAILS_RUNNER", runner.as_str())
            .env("VCI_ROOT", self.project_dir.as_str())
            .env("VCI_REPO", self.repo_root().as_str())
            .env("TMPDIR", dirs.tmpdir.as_str())
            .env("RAILS_ENV", "test")
            .env("RACK_ENV", "test")
            .env("PARALLEL_WORKERS", "1")
            .env("DISABLE_SPRING", "1")
            .env("DISABLE_BOOTSNAP", "1")
            .env("BUNDLE_GEMFILE", self.gemfile().as_str());
        c
    }

    fn gem_verify_cache_dir(&self, env: &ChildEnv, dirs: &RunDirs) -> Option<Utf8PathBuf> {
        let repo_root = self.repo_root();
        let forbidden = [
            repo_root.as_std_path(),
            self.project_dir.as_std_path(),
            self.raw_project_dir.as_std_path(),
            dirs.tmpdir.as_std_path(),
            dirs.out.as_std_path(),
        ];
        rails_xdg_cache_dirs(&self.project_dir, &self.raw_project_dir, env, "gem-verify")
            .into_iter()
            .find(|dir| {
                let p = dir.as_std_path();
                p.is_absolute() && !forbidden.iter().any(|root| p.starts_with(root))
            })
    }

    fn resolve_fast_bundle_for(
        &self,
        env: &ChildEnv,
        dirs: &RunDirs,
        collector: &Utf8Path,
    ) -> Option<crate::rails_probe::FastBundleConfig> {
        crate::rails_probe::resolve_fast_bundle(&crate::rails_probe::FastBundleInput {
            ruby: &self.ruby,
            project_dir: &self.project_dir,
            raw_project_dir: &self.raw_project_dir,
            repo_root: &self.repo_root(),
            gemfile: &self.gemfile(),
            collector,
            tmpdir: &dirs.tmpdir,
            outdir: &dirs.out,
            env,
        })
    }

    fn apply_fast_bundle(
        cmd: &mut Command,
        fb: Option<crate::rails_probe::FastBundleConfig>,
        has_boot_probe: bool,
    ) {
        let Some(fb) = fb else {
            return;
        };
        if !has_boot_probe && fb.hit {
            cmd.env(RAILS_FAST_BUNDLE_ENV, fb.cache_path.as_str());
        } else {
            cmd.env(RAILS_FAST_BUNDLE_WRITE_ENV, fb.cache_path.as_str());
        }
    }

    /// Resolve `fast_bundle` and (when needed) `try_cached_boot_check`
    /// concurrently before spawning Ruby so cross-clone cache verifications
    /// overlap instead of serializing on the pre-spawn critical path.
    fn prepare_boot_and_fast_bundle(
        &self,
        env: &ChildEnv,
        dirs: &RunDirs,
        collector: &Utf8Path,
    ) -> Option<crate::rails_probe::FastBundleConfig> {
        if self.needs_boot_check() {
            std::thread::scope(|s| {
                let fb = s.spawn(|| self.resolve_fast_bundle_for(env, dirs, collector));
                self.try_cached_boot_check(env);
                fb.join().ok().flatten()
            })
        } else {
            self.resolve_fast_bundle_for(env, dirs, collector)
        }
    }

    fn not_installed(&self, e: std::io::Error) -> AdapterError {
        if e.kind() == std::io::ErrorKind::NotFound {
            AdapterError::NotFound(format!(
                "`{}` was not found: the rails adapter needs Ruby on PATH (the version in .ruby-version), or {RUBY_BIN_ENV} naming it",
                self.ruby.to_string_lossy()
            ))
        } else {
            AdapterError::Io(e)
        }
    }

    /// The probe of the booted application (once): `vci run` compares it
    /// with [`RailsAdapter::light_probe`]
    /// ([`Adapter::check_run_environment`]), and `vci plan` reads the native
    /// libraries from it when an attestation records one (the only boot of
    /// the plan).
    fn probe(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        self.probe
            .get_or_init(|| self.run_probe(env).map_err(|e| e.to_string()))
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "Rails application probe".into(),
                detail: e,
            })
    }

    /// The toolchain without booting the application (once): Bundler sets up
    /// the bundle, and the collector loads what booting would load for the
    /// toolchain (`VciCollector::Probe.light!`). The light probe reads
    /// config/database.yml for the database adapters and the TZInfo data
    /// source without loading tzinfo; only when the database file needs
    /// the application (its ERB uses it) is the application booted for them.
    /// A project without Rails is probed this way already (`require
    /// "bundler/setup"`).
    fn light_probe(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        let _warm_wave = enter_rails_warm_stat_wave(env);
        self.light
            .get_or_init(|| self.run_light(env).map_err(|e| e.to_string()))
            .clone()
            .map_err(|e| AdapterError::Parse {
                what: "Rails toolchain probe".into(),
                detail: e,
            })
    }

    /// Resolve the light-probe file (`vci_probe.rb` beside the collector, else
    /// the collector) and, when `vci_probe.rb` is present, return its cached
    /// bytes + parsed collector version in the same pass so `run_light` never
    /// issues a separate `is_file()` `statx` before `read_probe_file_cached`.
    /// Return the path to `vci_probe.rb` (falling back to `vci_collector.rb`)
    /// along with its stat-validated `(size, blake3, collector_version)` metadata
    /// from the coalesced `rails-base-ruby-v1` entry or legacy
    /// `rails-probe-script-v1` (skipping the ~30 KiB file read on warm XDG hits)
    /// and any deferred background XDG cache write.
    fn light_probe_file_with_cached_meta(
        &self,
        cache_roots: Option<&RailsExternalCacheRoots>,
        ruby_bin: Option<&NativeBinaryIdentity>,
    ) -> Result<
        (
            Utf8PathBuf,
            Option<PreloadedProbeFile>,
            Option<PendingProbeScriptCache>,
        ),
        AdapterError,
    > {
        let collector = self.collector_file()?;
        let helper = collector.with_file_name(RUBY_PROBE_FILE);
        if let Some((meta, pending)) = read_probe_script_meta_cached_with_roots_for_ruby(
            helper.as_std_path(),
            cache_roots,
            ruby_bin,
        ) {
            Ok((helper, Some(meta), pending))
        } else {
            Ok((collector, None, None))
        }
    }

    #[cfg(test)]
    fn light_probe_file_with_cached(
        &self,
    ) -> Result<(Utf8PathBuf, Option<PreloadedProbeFile>), AdapterError> {
        let (path, meta, _) = self.light_probe_file_with_cached_meta(None, None)?;
        Ok((path, meta))
    }

    #[cfg(test)]
    fn read_project_light_files(&self, gemfile: &Utf8Path) -> Option<PreloadedProjectLightFiles> {
        self.read_project_light_files_with_dir_fd(gemfile, None, None, true)
    }

    fn read_project_light_files_with_dir_fd(
        &self,
        gemfile: &Utf8Path,
        project_entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
        need_stat: bool,
    ) -> Option<PreloadedProjectLightFiles> {
        // When `gemfile` is a direct child of `self.project_dir`, short-circuit
        // if `project_entries` already proved it absent, and open via `openat`
        // when `project_dir_fd` is available.
        let gemfile_rel: Option<&OsStr> = gemfile
            .strip_prefix(&self.project_dir)
            .ok()
            .map(Utf8Path::as_str)
            .filter(|r| !r.is_empty() && !r.contains('/'))
            .map(OsStr::new);
        if let (Some(entries), Some(rel)) = (project_entries, gemfile_rel)
            && !entries.contains(rel)
        {
            return None;
        }
        let (gemfile_bytes, gemfile_stat) = if !need_stat {
            #[cfg(unix)]
            let bytes = match (project_dir_fd, gemfile_rel) {
                (Some(fd), Some(rel)) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_bytes_follow_or_missing_no_stat(fd.as_raw_fd(), rel)??
                }
                _ => read_regular_file_bytes_follow_no_stat(gemfile.as_std_path())?,
            };
            #[cfg(not(unix))]
            let bytes = read_regular_file_bytes_follow_no_stat(gemfile.as_std_path())?;
            (bytes, None)
        } else {
            #[cfg(unix)]
            let (st, bytes, is_non_symlink) = match (project_dir_fd, gemfile_rel) {
                (Some(fd), Some(rel)) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_with_stat_nonsymlink(
                        fd.as_raw_fd(),
                        rel,
                        gemfile.as_std_path(),
                    )?
                }
                _ => read_regular_file_with_stat_nonsymlink_pub(gemfile.as_std_path())?,
            };
            #[cfg(not(unix))]
            let (st, bytes, is_non_symlink) =
                read_regular_file_with_stat_nonsymlink_pub(gemfile.as_std_path())?;
            (bytes, Some((st, is_non_symlink)))
        };

        let lockfile_name = if gemfile.file_name() == Some("gems.rb") {
            "gems.locked"
        } else {
            "Gemfile.lock"
        };
        if let Some(entries) = project_entries
            && !entries.contains(OsStr::new(lockfile_name))
        {
            return None;
        }
        let lockfile = self.project_dir.join(lockfile_name);
        let (lockfile_stat, lockfile_bytes) = self.read_lockfile_cached_with_stat_at(
            project_dir_fd,
            Some(OsStr::new(lockfile_name)),
            &lockfile,
            need_stat,
        )?;
        let gemfile_str = std::str::from_utf8(&gemfile_bytes).ok()?;
        if gemfile_is_dynamic(gemfile_str) {
            return None;
        }
        let (db_yml_bytes, db_yml_stat) =
            if project_entries.is_some_and(|e| !e.contains(OsStr::new("config"))) {
                (None, None)
            } else {
                let db_yml = self.project_dir.join("config").join("database.yml");
                if !need_stat {
                    #[cfg(unix)]
                    let db_res = match project_dir_fd {
                        Some(fd) => {
                            use std::os::fd::AsRawFd;
                            read_regular_file_at_fd_bytes_follow_or_missing_no_stat(
                                fd.as_raw_fd(),
                                OsStr::new("config/database.yml"),
                            )?
                        }
                        None => {
                            read_regular_file_bytes_follow_or_missing_no_stat(db_yml.as_std_path())?
                        }
                    };
                    #[cfg(not(unix))]
                    let db_res =
                        read_regular_file_bytes_follow_or_missing_no_stat(db_yml.as_std_path())?;
                    match db_res {
                        Some(bytes) => {
                            if bytes.windows(2).any(|w| w == b"<%") {
                                return None;
                            }
                            (Some(bytes), None)
                        }
                        None => (None, None),
                    }
                } else {
                    #[cfg(unix)]
                    let db_res = match project_dir_fd {
                        Some(fd) => {
                            use std::os::fd::AsRawFd;
                            read_regular_file_at_fd_with_stat_or_missing_nonsymlink(
                                fd.as_raw_fd(),
                                OsStr::new("config/database.yml"),
                                db_yml.as_std_path(),
                            )?
                        }
                        None => {
                            read_regular_file_with_stat_or_missing_nonsymlink(db_yml.as_std_path())?
                        }
                    };
                    #[cfg(not(unix))]
                    let db_res =
                        read_regular_file_with_stat_or_missing_nonsymlink(db_yml.as_std_path())?;
                    match db_res {
                        Some((st, bytes, is_non_symlink)) => {
                            if bytes.windows(2).any(|w| w == b"<%") {
                                return None;
                            }
                            (Some(bytes), Some((st, is_non_symlink)))
                        }
                        None => (None, None),
                    }
                }
            };
        Some(PreloadedProjectLightFiles {
            gemfile_bytes,
            gemfile_stat,
            lockfile,
            lockfile_bytes,
            lockfile_stat,
            db_yml_bytes,
            db_yml_stat,
        })
    }

    fn try_read_rails_light_warm_envelope(
        &self,
        dirs: &[Utf8PathBuf],
        warm_key: &str,
        now: i64,
    ) -> Option<Probe> {
        let entry: RailsLightWarmEnvelope = read_rails_checked_cache_no_stat(dirs, warm_key)?;
        let (probe, dir_stat, project_entries) =
            verify_rails_light_warm_envelope(&entry, &self.project_dir, now)?;
        self.seed_project_dir_entries(dir_stat, project_entries);
        #[cfg(test)]
        {
            *rails_light_warm_hit_counts()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(self.project_dir.clone())
                .or_insert(0) += 1;
        }
        Some(probe)
    }

    fn run_light(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        let cache_disabled = probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE");
        let recheck = plan_recheck_enabled(env);
        let warm_key = (!cache_disabled && !recheck).then(|| {
            rails_light_warm_cache_key(
                &self.project_dir,
                &self.raw_project_dir,
                &self.ruby,
                self.runner,
                self.collector.as_deref(),
                env,
            )
        });
        let fast_warm_dir = warm_key.as_ref().and_then(|_| {
            fast_rails_xdg_bucket_dir(
                env,
                RAILS_LIGHT_WARM_CACHE_BUCKET,
                &self.project_dir,
                &self.raw_project_dir,
                None,
            )
        });
        if let (Some(key), Some(dir)) = (warm_key.as_deref(), fast_warm_dir.as_ref()) {
            let now = current_unix_secs();
            if let Some(p) =
                self.try_read_rails_light_warm_envelope(std::slice::from_ref(dir), key, now)
            {
                return Ok(p);
            }
        }

        // Resolve purely project-local directory/repo/Gemfile paths and XDG
        // cache roots before touching any shared singleflight (collector, Ruby
        // executable, or base-Ruby ELF) so sibling projects (`rspec`) never
        // stall before completing their own independent preparation.
        let (project_entries, project_dir_fd) = self.project_dir_entries_with_fd();
        let rails_app = !self.plain_ruby_with_entries(project_entries.as_deref());
        let (repo_root, known_git_repo) =
            self.repo_root_and_git_repo_with_entries(project_entries.as_deref());
        let repo_root = repo_root.clone();
        let gemfile = self.gemfile_with_entries(project_entries.as_deref());
        let cache_roots = (!cache_disabled).then(|| {
            rails_xdg_cache_roots_for_git_repo(
                &self.project_dir,
                &self.raw_project_dir,
                &repo_root,
                known_git_repo.as_ref(),
                self.project_dir_canonical,
                env,
            )
        });
        if let (Some(key), Some(roots)) = (warm_key.as_deref(), cache_roots.as_deref()) {
            let now = current_unix_secs();
            if let Some(p) =
                roots.read_bucket_with_lazy_fallback(RAILS_LIGHT_WARM_CACHE_BUCKET, |dirs| {
                    let filtered: Vec<Utf8PathBuf> = dirs
                        .iter()
                        .filter(|d| fast_warm_dir.as_ref() != Some(*d))
                        .cloned()
                        .collect();
                    if filtered.is_empty() {
                        return None;
                    }
                    self.try_read_rails_light_warm_envelope(&filtered, key, now)
                })
            {
                return Ok(p);
            }
        }
        let primary_base_cold = cache_roots.as_deref().is_none_or(|r| {
            r.primary_existing_dir(RAILS_BASE_RUBY_CACHE_BUCKET)
                .is_none()
        });
        let ruby_in_flight =
            !cache_disabled && ruby_native_executable_is_in_flight(&self.ruby, env);

        let preloaded_files = (!cache_disabled
            && (default_collector_is_in_flight()
                || explicit_collector_is_in_flight()
                || probe_script_meta_is_in_flight()
                || ruby_in_flight
                || any_base_ruby_flight_in_flight()))
        .then(|| {
            self.read_project_light_files_with_dir_fd(
                &gemfile,
                project_entries.as_deref(),
                project_dir_fd.as_deref(),
                !recheck,
            )
        })
        .flatten();

        // When a sibling thread is actively resolving the shared Ruby binary
        // on a cold cache, overlap `collector_file()` + `vci_probe.rb` prep
        // BEFORE blocking on `resolve_ruby_native_executable_with_roots`.
        let (
            preloaded_ruby,
            pending_ruby_exec_cache,
            loaded,
            preloaded_probe,
            pending_probe_script_cache,
        ) = if !cache_disabled && ruby_in_flight && primary_base_cold {
            let (loaded, preloaded_probe, pending_probe_script_cache) =
                self.light_probe_file_with_cached_meta(cache_roots.as_deref(), None)?;
            let (preloaded_ruby, pending_ruby_exec_cache) =
                resolve_ruby_native_executable_with_roots(&self.ruby, env, cache_roots.as_deref());
            (
                preloaded_ruby,
                pending_ruby_exec_cache,
                loaded,
                preloaded_probe,
                pending_probe_script_cache,
            )
        } else {
            let (preloaded_ruby, pending_ruby_exec_cache) = if !cache_disabled {
                resolve_ruby_native_executable_with_roots(&self.ruby, env, cache_roots.as_deref())
            } else {
                (None, None)
            };
            let (loaded, preloaded_probe, pending_probe_script_cache) = self
                .light_probe_file_with_cached_meta(
                    cache_roots.as_deref(),
                    preloaded_ruby.as_ref(),
                )?;
            (
                preloaded_ruby,
                pending_ruby_exec_cache,
                loaded,
                preloaded_probe,
                pending_probe_script_cache,
            )
        };

        let mut warm_local = WarmLocalInputs {
            local_files: Vec::new(),
            shared_checks: Vec::new(),
            warm_ok: warm_key.is_some(),
        };
        let mut prepared = self.light_probe_cache_key_with_inputs_and_warm_for(
            env,
            rails_app,
            &loaded,
            preloaded_probe,
            &repo_root,
            &gemfile,
            project_entries.as_deref(),
            project_dir_fd.as_deref(),
            preloaded_files,
            preloaded_ruby.clone(),
            warm_key.is_some().then_some(&mut warm_local),
        );
        drop(project_dir_fd);
        let (cache_dirs, warm_cache_dirs, cache_roots) = if prepared.is_some()
            && let Some(roots) = cache_roots
        {
            let dirs = roots.write_dirs(RAILS_LIGHT_CACHE_BUCKET);
            let wdirs = if warm_key.is_some() {
                roots.write_dirs(RAILS_LIGHT_WARM_CACHE_BUCKET)
            } else {
                Vec::new()
            };
            (dirs, wdirs, Some(roots))
        } else {
            (Vec::new(), Vec::new(), None)
        };
        if let Some((_, pre)) = prepared.as_mut() {
            pre.light_cache_dirs = cache_dirs.clone();
            pre.light_cache_parent_exists = Vec::new();
            pre.light_cache_roots = cache_roots.clone();
        }
        let warm_ctx = if warm_local.warm_ok
            && let Some(wkey) = warm_key
            && !warm_cache_dirs.is_empty()
            && let Some(ruby_witness) = lookup_ruby_exec_warm_witness(&self.ruby, env)
            && let Some(probe_script_stat) = lookup_inproc_probe_script_stat(loaded.as_std_path())
            && let Some((project_dir_stat, project_entries_arc)) =
                self.cached_project_dir_entries_and_stat()
        {
            Some(WarmEnvelopeBuildCtx {
                dirs: warm_cache_dirs,
                key: wkey,
                project_dir: self.project_dir.clone(),
                repo_root: repo_root.clone(),
                rails_app,
                project_dir_stat,
                project_entries: project_entries_arc,
                ruby_witness,
                probe_script_path: loaded.clone(),
                probe_script_stat,
                has_explicit_collector: self.collector.is_some()
                    || std::env::var_os(RUBY_COLLECTOR_ENV).is_some_and(|v| !v.is_empty()),
                warm_local,
            })
        } else {
            None
        };
        let cache_key = prepared.as_ref().map(|(k, _)| k.as_str());
        let preloaded_inputs = prepared.as_ref().map(|(_, p)| p);
        if let Some(key) = cache_key
            && let Some(roots) = cache_roots.as_ref()
            && let Some((p, entry, non_symlink_hint)) =
                roots.read_bucket_with_lazy_fallback(RAILS_LIGHT_CACHE_BUCKET, |dirs| {
                    read_rails_light_cache_with_entry(
                        dirs,
                        key,
                        &self.project_dir,
                        &repo_root,
                        &gemfile,
                        rails_app,
                    )
                })
        {
            if pending_probe_script_cache.is_some()
                || pending_ruby_exec_cache.is_some()
                || warm_ctx.is_some()
            {
                self.spawn_cache_write(move || {
                    if let Some(ctx) = warm_ctx
                        && let Some(env_entry) = build_rails_light_warm_envelope(
                            &ctx,
                            &entry,
                            (!non_symlink_hint.is_empty()).then_some(&non_symlink_hint),
                        )
                    {
                        write_rails_checked_cache(&ctx.dirs, &ctx.key, &env_entry);
                    }
                    if let Some(ruby_exec_cache) = pending_ruby_exec_cache {
                        ruby_exec_cache.write();
                    }
                    if let Some(probe_cache) = pending_probe_script_cache {
                        probe_cache.write();
                    }
                });
            }
            return Ok(p);
        }

        enum LightWritePayload {
            Direct(Box<DirectProbeData>),
            Raw(String),
        }

        let (mut p, write_payload, direct_deps, raw_deps, pending_base_cache, pending_sqlite_cache) =
            if let Some(direct) = crate::rails_probe::try_direct_ruby_light_probe_with_preloaded(
                &crate::rails_probe::DirectProbeInput {
                    ruby: &self.ruby,
                    project_dir: &self.project_dir,
                    raw_project_dir: &self.raw_project_dir,
                    repo_root: &repo_root,
                    gemfile: &gemfile,
                    loaded: &loaded,
                    rails_app,
                    env,
                },
                preloaded_inputs,
            ) && let Ok(probe) = probe_from_direct(&direct.data, &gemfile, rails_app)
            {
                (
                    probe,
                    LightWritePayload::Direct(Box::new(direct.data)),
                    Some(direct.deps),
                    None,
                    direct.pending_base_cache,
                    direct.pending_sqlite_cache,
                )
            } else {
                let (probe, raw_line, raw_deps, _) = self.run_probe_script_with_raw(
                    env,
                    &light_script(rails_app),
                    rails_app,
                    &loaded,
                )?;
                (
                    probe,
                    LightWritePayload::Raw(raw_line),
                    None,
                    raw_deps,
                    None,
                    None,
                )
            };
        let light_write_task = if p.db_error.is_none()
            && p.natives.is_empty()
            && let Some(key) = cache_key
            && !cache_dirs.is_empty()
        {
            if let Some(mut deps) = direct_deps {
                deps.project_dir_canonical = self.project_dir_canonical;
                Some((
                    cache_dirs,
                    key.to_owned(),
                    self.project_dir.clone(),
                    repo_root,
                    gemfile,
                    true,
                    write_payload,
                    deps,
                    warm_ctx,
                ))
            } else if let Some(deps_line) = raw_deps.as_deref()
                && let Ok(mut deps) = serde_json::from_str::<RailsLightDeps>(deps_line)
            {
                deps.project_dir_canonical = self.project_dir_canonical;
                Some((
                    cache_dirs,
                    key.to_owned(),
                    self.project_dir.clone(),
                    repo_root,
                    gemfile,
                    false,
                    write_payload,
                    deps,
                    warm_ctx,
                ))
            } else {
                None
            }
        } else {
            None
        };
        let (pending_probe_script_cache, pending_sqlite_cache, pending_base_cache) =
            if let Some(mut base_cache) = pending_base_cache {
                if base_cache.has_base_payload() {
                    let probe_rem = pending_probe_script_cache
                        .and_then(|pc| base_cache.attach_probe_script(pc));
                    let sqlite_rem =
                        pending_sqlite_cache.and_then(|sc| base_cache.attach_sqlite_dso(sc));
                    (probe_rem, sqlite_rem, Some(base_cache))
                } else {
                    (
                        pending_probe_script_cache,
                        pending_sqlite_cache,
                        Some(base_cache),
                    )
                }
            } else {
                let probe_rem = match (pending_probe_script_cache, preloaded_ruby.as_ref()) {
                    (Some(pc), Some(ruby_bin)) => {
                        try_deposit_coalesced_probe_script_for_ruby(ruby_bin, pc)
                    }
                    (pc, _) => pc,
                };
                (probe_rem, pending_sqlite_cache, None)
            };

        if pending_ruby_exec_cache.is_some()
            || pending_probe_script_cache.is_some()
            || pending_base_cache.is_some()
            || pending_sqlite_cache.is_some()
            || light_write_task.is_some()
        {
            self.spawn_cache_write(move || {
                // Write the per-project `rails-light-v3` file first so any
                // concurrent sibling project (`rails` / `rspec`) finishing
                // right behind us can deposit its `sqlite3_dso` / `probe_script`
                // / `ld_sonames` before `base_cache.write()` atomically sweeps
                // and persists the single coalesced `rails-base-ruby-v1` file.
                if let Some((
                    dirs,
                    key,
                    project_dir,
                    repo_root,
                    gemfile,
                    from_direct_probe,
                    payload,
                    deps,
                    warm_ctx,
                )) = light_write_task
                    && let Some(raw_line) = match payload {
                        LightWritePayload::Direct(data) => data.to_probe_line(),
                        LightWritePayload::Raw(line) => Some(line),
                    }
                    && let Some(entry) = build_rails_light_cache_entry(
                        &dirs,
                        &project_dir,
                        &repo_root,
                        &gemfile,
                        from_direct_probe,
                        &raw_line,
                        &deps,
                    )
                {
                    write_rails_checked_cache(&dirs, &key, &entry);
                    if let Some(ctx) = warm_ctx
                        && let Some(env_entry) = build_rails_light_warm_envelope(
                            &ctx,
                            &entry,
                            Some(&deps.non_symlink_gem_and_spec_paths),
                        )
                    {
                        write_rails_checked_cache(&ctx.dirs, &ctx.key, &env_entry);
                    }
                }
                if let Some(ruby_exec_cache) = pending_ruby_exec_cache {
                    ruby_exec_cache.write();
                }
                if let Some(probe_cache) = pending_probe_script_cache {
                    probe_cache.write();
                }
                if let Some(base_cache) = pending_base_cache {
                    base_cache.write();
                }
                if let Some(sqlite_cache) = pending_sqlite_cache {
                    sqlite_cache.write();
                }
            });
        }
        if let Some(why) = p.db_error.take() {
            let booted = self.probe(env).map_err(|e| AdapterError::NotFound(format!(
                "config/database.yml could not be read without booting the application ({why}), and booting it failed: {e}"
            )))?;
            p.versions.ruby_db = booted.versions.ruby_db;
        }
        Ok(p)
    }

    fn hash_light_probe_env(h: &mut Sha256, env: &ChildEnv, portable: bool) {
        hash_env_matching(h, env, |k| {
            matches!(
                k,
                "DATABASE_URL"
                    | "LANG"
                    | "LC_ALL"
                    | "LC_CTYPE"
                    | "TZ"
                    | "TZDIR"
                    | "HOME"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "LD_LIBRARY_PATH"
                    | "LD_PRELOAD"
                    | "DYLD_LIBRARY_PATH"
                    | "DYLD_FALLBACK_LIBRARY_PATH"
                    | "DYLD_INSERT_LIBRARIES"
            ) || (!portable && k == "XDG_CACHE_HOME")
                || k.ends_with("_DATABASE_URL")
                || (k.starts_with("BUNDLE_") && k != "BUNDLE_GEMFILE")
                || k.starts_with("BUNDLER_")
                || k.starts_with("GEM_")
                || k.starts_with("RUBYGEMS_")
                || (k.starts_with("RUBY") && !matches!(k, "RUBYOPT" | "RUBYLIB"))
                || (k.starts_with("RAILS_") && k != "RAILS_ENV")
                || (k.starts_with("RACK_") && k != "RACK_ENV")
                || k.starts_with("MISE_")
                || k.starts_with("RBENV_")
                || k.starts_with("ASDF_")
                || k.starts_with("CHRUBY_")
        });
    }

    fn hash_light_probe_inputs(
        &self,
        h: &mut Sha256,
        env: &ChildEnv,
        rails_app: bool,
        loaded: &Utf8Path,
        portable: bool,
    ) -> Option<PreparedDirectInputs> {
        let (project_entries, project_dir_fd) = self.project_dir_entries_with_fd();
        let repo_root = self.repo_root_with_entries(project_entries.as_deref());
        let gemfile = self.gemfile_with_entries(project_entries.as_deref());
        self.hash_light_probe_inputs_for(
            h,
            env,
            rails_app,
            loaded,
            None,
            portable,
            &repo_root,
            &gemfile,
            project_entries.as_deref(),
            project_dir_fd.as_deref(),
            None,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn hash_light_probe_inputs_for(
        &self,
        h: &mut Sha256,
        env: &ChildEnv,
        rails_app: bool,
        loaded: &Utf8Path,
        preloaded_probe: Option<PreloadedProbeFile>,
        portable: bool,
        repo_root: &Utf8Path,
        gemfile: &Utf8Path,
        preloaded_project_entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
        preloaded_files: Option<PreloadedProjectLightFiles>,
        preloaded_ruby: Option<NativeBinaryIdentity>,
        mut warm_out: Option<&mut WarmLocalInputs>,
    ) -> Option<PreparedDirectInputs> {
        if probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE") {
            return None;
        }
        if loaded.file_name() != Some(RUBY_PROBE_FILE) {
            return None;
        }
        let need_stat = warm_out.is_some();
        let (
            ruby_bin,
            PreloadedProjectLightFiles {
                gemfile_bytes,
                gemfile_stat,
                lockfile,
                lockfile_bytes,
                lockfile_stat,
                db_yml_bytes,
                db_yml_stat,
            },
        ) = if let Some(files) = preloaded_files {
            let ruby_bin = match preloaded_ruby {
                Some(rb) => rb,
                None => resolve_ruby_native_executable(&self.ruby, env)?,
            };
            (ruby_bin, files)
        } else if let Some(ruby_bin) = preloaded_ruby {
            let files = self.read_project_light_files_with_dir_fd(
                gemfile,
                preloaded_project_entries,
                project_dir_fd,
                need_stat,
            )?;
            (ruby_bin, files)
        } else if ruby_native_executable_is_in_flight(&self.ruby, env)
            || any_base_ruby_flight_in_flight()
        {
            // Overlap project-local file reads while a sibling thread
            // finishes resolving the shared Ruby executable or base Ruby.
            let files = self.read_project_light_files_with_dir_fd(
                gemfile,
                preloaded_project_entries,
                project_dir_fd,
                need_stat,
            )?;
            (resolve_ruby_native_executable(&self.ruby, env)?, files)
        } else {
            let ruby_bin = resolve_ruby_native_executable(&self.ruby, env)?;
            let files = self.read_project_light_files_with_dir_fd(
                gemfile,
                preloaded_project_entries,
                project_dir_fd,
                need_stat,
            )?;
            (ruby_bin, files)
        };

        if let Some(warm) = warm_out.as_deref_mut() {
            if let Some((ref st, true)) = gemfile_stat
                && st.ino != 0
            {
                warm.local_files.push((gemfile.to_owned(), st.clone()));
            } else {
                warm.warm_ok = false;
            }
            if let Some((ref st, true)) = lockfile_stat
                && st.ino != 0
            {
                warm.local_files.push((lockfile.clone(), st.clone()));
            } else {
                warm.warm_ok = false;
            }
            if let Some((ref st, is_non_symlink)) = db_yml_stat {
                if is_non_symlink && st.ino != 0 {
                    warm.local_files.push((
                        self.project_dir.join("config").join("database.yml"),
                        st.clone(),
                    ));
                } else {
                    warm.warm_ok = false;
                }
            }
        }

        let mut shared_dir_stats: FxHashMap<PathBuf, Option<(StatFingerprint, bool)>> =
            FxHashMap::default();
        let mut hash_shared_optional_file_capture =
            |h: &mut Sha256,
             label: &str,
             path: &Path,
             is_two_level: bool,
             warm_out: &mut Option<&mut WarmLocalInputs>|
             -> std::io::Result<Option<Vec<u8>>> {
                h.update(label.as_bytes());
                h.update(b"\0");
                match read_shared_optional_file_cached(path, &mut shared_dir_stats)? {
                    Some(bytes) => {
                        h.update(b"F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(bytes.as_slice());
                        h.update(b"\0");
                        if let Some(warm) = warm_out.as_deref_mut()
                            && warm.warm_ok
                        {
                            record_optional_file_warm_watch(
                                path,
                                true,
                                is_two_level,
                                Some(&shared_dir_stats),
                                warm,
                            );
                        }
                        Ok(Some((*bytes).clone()))
                    }
                    None => {
                        h.update(b"A\0");
                        if let Some(warm) = warm_out.as_deref_mut()
                            && warm.warm_ok
                        {
                            record_optional_file_warm_watch(
                                path,
                                false,
                                is_two_level,
                                Some(&shared_dir_stats),
                                warm,
                            );
                        }
                        Ok(None)
                    }
                }
            };

        h.update(if portable {
            b"vci-rails-light-portable-v1\0".as_slice()
        } else {
            b"vci-rails-light-v2\0".as_slice()
        });
        h.update(std::env::consts::OS.as_bytes());
        h.update(b"\0");
        h.update(std::env::consts::ARCH.as_bytes());
        h.update(b"\0");
        h.update(if rails_app { b"rails\0" } else { b"plain\0" });
        if portable {
            let repo_roots = RelocatableRoots::new_with_canonical(
                repo_root,
                repo_root,
                self.project_dir_canonical
                    && self
                        .project_dir
                        .as_std_path()
                        .starts_with(repo_root.as_std_path()),
                &[],
            );
            RelocatablePath::from_path_with_roots(self.project_dir.as_std_path(), &repo_roots)?
                .hash_into(h);
            let proj_roots = RelocatableRoots::new_with_canonical(
                &self.project_dir,
                repo_root,
                self.project_dir_canonical,
                &[],
            );
            RelocatablePath::from_path_with_roots(gemfile.as_std_path(), &proj_roots)?.hash_into(h);
        } else {
            h.update(self.project_dir.as_str().as_bytes());
            h.update(b"\0");
            h.update(repo_root.as_str().as_bytes());
            h.update(b"\0");
            h.update(gemfile.as_str().as_bytes());
            h.update(b"\0");
        }
        ruby_bin.hash_into(h);

        let probe_meta = match preloaded_probe {
            Some(meta) => meta,
            None => read_probe_script_meta_cached(loaded.as_std_path(), &[], &[])?.0,
        };
        h.update(b"vci_probe.rb-blake3\0F");
        h.update(probe_meta.size.to_le_bytes());
        h.update(probe_meta.blake3.as_bytes());
        h.update(b"\0");
        h.update(b"gemfile\0F");
        h.update((gemfile_bytes.len() as u64).to_le_bytes());
        h.update(&gemfile_bytes);
        h.update(b"\0");
        h.update(b"lockfile\0F");
        h.update((lockfile_bytes.len() as u64).to_le_bytes());
        h.update(lockfile_bytes.as_slice());
        h.update(b"\0");

        h.update(b"config/database.yml\0");
        match db_yml_bytes.as_deref() {
            Some(bytes) => {
                h.update(b"F");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(bytes);
                h.update(b"\0");
            }
            None => h.update(b"A\0"),
        }

        let owned_project_entries;
        let project_entries: Option<&BTreeSet<OsString>> = match preloaded_project_entries {
            Some(e) => Some(e),
            None => {
                owned_project_entries = self.project_dir_entries();
                owned_project_entries.as_deref()
            }
        };
        let mut hash_project_optional_file =
            |h: &mut Sha256, rel: &str, path: &Utf8Path| -> std::io::Result<Option<Vec<u8>>> {
                h.update(rel.as_bytes());
                h.update(b"\0");
                let top = rel.split('/').next().unwrap_or(rel);
                if let Some(entries) = project_entries
                    && !entries.contains(OsStr::new(top))
                {
                    h.update(b"A\0");
                    return Ok(None);
                }
                match self.read_optional_file_cached_with_stat_at(
                    project_dir_fd,
                    Some(OsStr::new(rel)),
                    path.as_std_path(),
                    warm_out.is_some(),
                )? {
                    Some((stat_opt, bytes)) => {
                        h.update(b"F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(bytes.as_slice());
                        h.update(b"\0");
                        if let Some(warm) = warm_out.as_deref_mut()
                            && warm.warm_ok
                        {
                            if let Some((st, true)) = stat_opt
                                && st.ino != 0
                            {
                                warm.local_files.push((path.to_owned(), st));
                            } else {
                                warm.warm_ok = false;
                            }
                        }
                        Ok(Some((*bytes).clone()))
                    }
                    None => {
                        h.update(b"A\0");
                        Ok(None)
                    }
                }
            };

        let mut ruby_version_bytes: Option<Option<Vec<u8>>> = None;
        let mut project_bundle_config_bytes: Option<Option<Vec<u8>>> = None;
        for rel in [
            "Gemfile",
            "Gemfile.lock",
            "gems.rb",
            "gems.locked",
            ".ruby-version",
            ".tool-versions",
            "mise.toml",
            ".mise.toml",
            ".bundle/config",
        ] {
            let p = self.project_dir.join(rel);
            if p == gemfile {
                h.update(rel.as_bytes());
                h.update(b"\0F");
                h.update((gemfile_bytes.len() as u64).to_le_bytes());
                h.update(&gemfile_bytes);
                h.update(b"\0");
            } else if p == lockfile {
                h.update(rel.as_bytes());
                h.update(b"\0F");
                h.update((lockfile_bytes.len() as u64).to_le_bytes());
                h.update(lockfile_bytes.as_slice());
                h.update(b"\0");
            } else if rel == ".ruby-version" {
                ruby_version_bytes = Some(hash_project_optional_file(h, rel, &p).ok()?);
            } else if rel == ".bundle/config" {
                project_bundle_config_bytes = Some(hash_project_optional_file(h, rel, &p).ok()?);
            } else {
                hash_project_optional_file(h, rel, &p).ok()?;
            }
        }
        let mut repo_bundle_config_bytes: Option<Option<Vec<u8>>> = None;
        if repo_root != self.project_dir {
            let p = repo_root.join(".bundle/config");
            repo_bundle_config_bytes = Some(
                hash_shared_optional_file_capture(
                    h,
                    "repo/.bundle/config",
                    p.as_std_path(),
                    true,
                    &mut warm_out,
                )
                .ok()?,
            );
        }
        if let Some(app_cfg) = env_var_pub(env, "BUNDLE_APP_CONFIG")
            && !app_cfg.is_empty()
        {
            let p = PathBuf::from(app_cfg).join("config");
            hash_optional_file(h, "BUNDLE_APP_CONFIG/config", &p).ok()?;
            if let Some(warm) = warm_out.as_deref_mut()
                && warm.warm_ok
            {
                let present = !matches!(warm_lstat_kind_shared(&p), WarmLstatKind::Absent);
                record_optional_file_warm_watch(&p, present, true, None, warm);
            }
        }
        let mut home_bundle_config_bytes: Option<Option<Vec<u8>>> = None;
        if let Some(user_cfg) = env_var_pub(env, "BUNDLE_USER_CONFIG")
            && !user_cfg.is_empty()
        {
            let p = Path::new(&user_cfg);
            hash_optional_file(h, "BUNDLE_USER_CONFIG", p).ok()?;
            if let Some(warm) = warm_out.as_deref_mut()
                && warm.warm_ok
            {
                let present = !matches!(warm_lstat_kind_shared(p), WarmLstatKind::Absent);
                record_optional_file_warm_watch(p, present, false, None, warm);
            }
        } else if let Some(user_home) = env_var_pub(env, "BUNDLE_USER_HOME")
            && !user_home.is_empty()
        {
            let p = PathBuf::from(user_home).join("config");
            hash_optional_file(h, "BUNDLE_USER_HOME/config", &p).ok()?;
            if let Some(warm) = warm_out.as_deref_mut()
                && warm.warm_ok
            {
                let present = !matches!(warm_lstat_kind_shared(&p), WarmLstatKind::Absent);
                record_optional_file_warm_watch(&p, present, true, None, warm);
            }
        } else if let Some(home) = env_var_pub(env, "HOME")
            && !home.is_empty()
        {
            let p = PathBuf::from(&home).join(".bundle").join("config");
            home_bundle_config_bytes = Some(
                hash_shared_optional_file_capture(
                    h,
                    "HOME/.bundle/config",
                    &p,
                    true,
                    &mut warm_out,
                )
                .ok()?,
            );
        }
        if let Some(home) = env_var_pub(env, "HOME")
            && !home.is_empty()
        {
            let p = PathBuf::from(home).join(".gemrc");
            hash_shared_optional_file_capture(h, "HOME/.gemrc", &p, false, &mut warm_out).ok()?;
        }

        Self::hash_light_probe_env(h, env, portable);

        Some(PreparedDirectInputs {
            ruby_bin,
            gemfile_bytes,
            lockfile_bytes,
            db_yml_bytes,
            loaded_bytes: None,
            collector_version: probe_meta.collector_version,
            ruby_version_bytes,
            project_bundle_config_bytes,
            repo_bundle_config_bytes,
            home_bundle_config_bytes,
            project_dir_canonical: self.project_dir_canonical,
            light_cache_dirs: Vec::new(),
            light_cache_parent_exists: Vec::new(),
            light_cache_roots: None,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    #[cfg_attr(not(test), allow(dead_code))]
    fn light_probe_cache_key_with_inputs_for(
        &self,
        env: &ChildEnv,
        rails_app: bool,
        loaded: &Utf8Path,
        preloaded_probe: Option<PreloadedProbeFile>,
        repo_root: &Utf8Path,
        gemfile: &Utf8Path,
        project_entries: Option<&BTreeSet<OsString>>,
        preloaded_files: Option<PreloadedProjectLightFiles>,
        preloaded_ruby: Option<NativeBinaryIdentity>,
    ) -> Option<(String, PreparedDirectInputs)> {
        self.light_probe_cache_key_with_inputs_and_warm_for(
            env,
            rails_app,
            loaded,
            preloaded_probe,
            repo_root,
            gemfile,
            project_entries,
            None,
            preloaded_files,
            preloaded_ruby,
            None,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn light_probe_cache_key_with_inputs_and_warm_for(
        &self,
        env: &ChildEnv,
        rails_app: bool,
        loaded: &Utf8Path,
        preloaded_probe: Option<PreloadedProbeFile>,
        repo_root: &Utf8Path,
        gemfile: &Utf8Path,
        project_entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
        preloaded_files: Option<PreloadedProjectLightFiles>,
        preloaded_ruby: Option<NativeBinaryIdentity>,
        warm_out: Option<&mut WarmLocalInputs>,
    ) -> Option<(String, PreparedDirectInputs)> {
        let mut h = Sha256::new();
        let inputs = self.hash_light_probe_inputs_for(
            &mut h,
            env,
            rails_app,
            loaded,
            preloaded_probe,
            true,
            repo_root,
            gemfile,
            project_entries,
            project_dir_fd,
            preloaded_files,
            preloaded_ruby,
            warm_out,
        )?;
        Some((hex::encode(h.finalize()), inputs))
    }

    #[cfg(test)]
    fn light_probe_cache_key(
        &self,
        env: &ChildEnv,
        rails_app: bool,
        loaded: &Utf8Path,
    ) -> Option<String> {
        let project_entries = self.project_dir_entries();
        let repo_root = self.repo_root_with_entries(project_entries.as_deref());
        let gemfile = self.gemfile_with_entries(project_entries.as_deref());
        self.light_probe_cache_key_with_inputs_for(
            env,
            rails_app,
            loaded,
            None,
            &repo_root,
            &gemfile,
            project_entries.as_deref(),
            None,
            None,
        )
        .map(|(k, _)| k)
    }

    /// Boot the application (test environment) once with the collector in
    /// probe mode: versions, the resolved bundle, the databases, the native
    /// libraries it opened.
    fn run_probe(&self, env: &ChildEnv) -> Result<Probe, AdapterError> {
        // A plain Ruby project (RSpec without Rails) has no application to
        // boot: its bundle is the toolchain.
        let rails_app = !self.plain_ruby();
        let script = if rails_app {
            BOOT_SCRIPT
        } else {
            "require \"bundler/setup\""
        };
        self.run_probe_script(env, script, rails_app)
    }

    /// Start the boot probe without waiting for it (see
    /// [`Adapter::start_native_externals`]); nothing when one ran or started
    /// already, or for a project without an application to boot.
    fn start_boot_probe(&self, env: &ChildEnv) {
        if self.plain_ruby() || self.probe.get().is_some() {
            return;
        }
        let Ok(mut slot) = self.started.lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let (Ok(collector), Ok(dirs)) = (self.collector_file(), RunDirs::new()) else {
            return;
        };
        let mut cmd = self.ruby_cmd(env, "probe", &dirs, &collector);
        script_args(&mut cmd, &dirs, "vci-probe.rb", BOOT_SCRIPT);
        cmd.stdin(Stdio::piped())
            .env(RAILS_PROBE_PIPE_ENV, dirs.base.as_str())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let describe = describe(&cmd);
        if let Ok(child) = cmd.spawn() {
            *slot = Some(StartedProbe {
                child: Some(child),
                describe,
                _dirs: dirs,
            });
        }
    }

    /// A probe process: `ruby -e <script>` with the collector in probe mode,
    /// which prints the `VCI-PROBE` line at exit.
    fn run_probe_script(
        &self,
        env: &ChildEnv,
        script: &str,
        rails_app: bool,
    ) -> Result<Probe, AdapterError> {
        let collector = self.collector_file()?;
        self.run_probe_script_with(env, script, rails_app, &collector)
    }

    /// The file the light probe loads: [`RUBY_PROBE_FILE`] beside the
    /// collector when it is present, else the collector.
    fn light_probe_file(&self) -> Result<Utf8PathBuf, AdapterError> {
        let collector = self.collector_file()?;
        let helper = collector.with_file_name(RUBY_PROBE_FILE);
        Ok(if helper.is_file() { helper } else { collector })
    }

    /// A probe process loading `loaded` (`RUBYOPT`): the collector, or the
    /// light-probe helper.
    fn run_probe_script_with(
        &self,
        env: &ChildEnv,
        script: &str,
        rails_app: bool,
        loaded: &Utf8Path,
    ) -> Result<Probe, AdapterError> {
        let (probe, _, _, _) = self.run_probe_script_with_raw(env, script, rails_app, loaded)?;
        Ok(probe)
    }

    fn run_probe_with_deps(
        &self,
        env: &ChildEnv,
    ) -> Result<(Probe, Option<RailsBootDeps>), AdapterError> {
        let rails_app = !self.plain_ruby();
        let script = if rails_app {
            BOOT_SCRIPT
        } else {
            "require \"bundler/setup\""
        };
        let collector = self.collector_file()?;
        let (probe, _, _, boot_deps_raw) =
            self.run_probe_script_with_raw(env, script, rails_app, &collector)?;
        let boot_deps = boot_deps_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<RailsBootDeps>(s).ok());
        Ok((probe, boot_deps))
    }

    fn run_probe_script_with_raw(
        &self,
        env: &ChildEnv,
        script: &str,
        rails_app: bool,
        loaded: &Utf8Path,
    ) -> Result<(Probe, String, Option<String>, Option<String>), AdapterError> {
        let _s = vci_core::span!(
            info,
            "vci.adapter.tool",
            tool = "ruby probe",
            boot = script == BOOT_SCRIPT
        );
        let dirs = RunDirs::new()?;
        let mut cmd = self.ruby_cmd(env, "probe", &dirs, loaded);
        script_args(&mut cmd, &dirs, "vci-probe.rb", script);
        // A boot started ahead of time (2.7.26) is waited for instead.
        let started = if rails_app && script == BOOT_SCRIPT {
            self.started.lock().ok().and_then(|mut s| s.take())
        } else {
            None
        };
        let (out, described) = match started {
            Some(mut sp) => {
                let mut child = sp
                    .child
                    .take()
                    .expect("a started probe holds its process until taken");
                // Its stdin stays open until it has finished:
                // `wait_with_output` would close it first, which the boot
                // takes for vci's exit.
                let stdin = child.stdin.take();
                let out = child.wait_with_output().map_err(|e| self.not_installed(e));
                drop(stdin);
                (out?, std::mem::take(&mut sp.describe))
            }
            None => (
                cmd.output().map_err(|e| self.not_installed(e))?,
                describe(&cmd),
            ),
        };
        if !out.status.success() {
            return Err(AdapterError::Command {
                cmd: described,
                status: out.status.to_string(),
                stderr: format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
                .trim_end()
                .to_owned(),
            });
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE "))
            .ok_or_else(|| AdapterError::Parse {
                what: "Rails application probe".into(),
                detail: format!(
                    "no VCI-PROBE line in {stdout:?} (stderr: {})",
                    String::from_utf8_lossy(&out.stderr)
                ),
            })?;
        let deps = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE-DEPS "))
            .map(str::to_owned);
        let boot_deps = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE-BOOT-DEPS "))
            .map(str::to_owned);
        let probe = parse_probe(line, &self.gemfile(), rails_app)?;
        Ok((probe, line.to_owned(), deps, boot_deps))
    }

    /// The toolchain of the booted application, as [`Adapter::tool_versions`]
    /// reports it without booting it (what `vci run` compares, see
    /// [`Adapter::check_run_environment`]).
    pub fn booted_tool_versions(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        Ok(self.probe(env)?.versions)
    }

    /// An RSpec project without Rails (no `config/environment.rb`): a gem
    /// or plain Ruby code with a Gemfile.
    fn plain_ruby(&self) -> bool {
        self.plain_ruby_with_entries(None)
    }

    fn plain_ruby_with_entries(&self, entries: Option<&BTreeSet<OsString>>) -> bool {
        if matches!(self.runner, Some(RailsRunner::Minitest)) {
            return false;
        }
        // Check `config/environment.rb` before `self.mode()` so Rails apps
        // never serialize `resolve_toolchain` behind `list_test_files`'s
        // `detect_mode()` lock initialization.
        let has_config = entries.is_none_or(|e| e.contains(OsStr::new("config")));
        let has_env_rb = has_config
            && match warm_lstat_kind_shared(
                self.project_dir.join("config/environment.rb").as_std_path(),
            ) {
                WarmLstatKind::RegularFile => true,
                WarmLstatKind::Absent | WarmLstatKind::Dir => false,
                WarmLstatKind::Other => self.project_dir.join("config/environment.rb").is_file(),
            };
        !has_env_rb && matches!(self.mode_with_entries(&None, entries), Ok(Mode::Rspec))
    }

    /// The command running test files (none: the whole suite) with
    /// `runner`: `bin/rails test <files> --seed 0`, or `rspec --options
    /// .rspec <files>`.
    fn test_cmd(
        &self,
        env: &ChildEnv,
        mode: &str,
        dirs: &RunDirs,
        collector: &Utf8Path,
        runner: RailsRunner,
        files: &[&str],
    ) -> Command {
        let mut cmd = self.ruby_cmd_for(env, mode, dirs, collector, runner);
        match runner {
            RailsRunner::Minitest => {
                cmd.args(["bin/rails", "test"]);
                cmd.args(files.iter().map(|f| file_arg(f)));
                cmd.args(["--seed", RAILS_SEED]);
            }
            RailsRunner::Rspec => {
                script_args(&mut cmd, dirs, "vci-rspec.rb", RSPEC_RUN_SCRIPT);
                cmd.args(RSPEC_ARGS);
                cmd.args(files.iter().map(|f| file_arg(f)));
            }
        }
        cmd
    }

    /// The runner of `file`, or an error naming why it cannot be decided.
    fn runner_for_run(&self, file: &str) -> Result<RailsRunner, AdapterError> {
        self.runner_of(file).ok_or_else(|| {
            AdapterError::NotFound(format!(
                "cannot decide whether {file} is a Minitest or an RSpec file"
            ))
        })
    }

    /// Whether this Rails project still needs its booted application verified
    /// against the light probe during `vci run`.
    fn needs_boot_check(&self) -> bool {
        !self.plain_ruby() && self.boot_checked.get().is_none()
    }

    /// Compare a booted application probe against [`RailsAdapter::light_probe`]
    /// and cache the outcome in `self.boot_checked` (and `self.probe` on
    /// parse success).
    fn verify_booted_probe(
        &self,
        env: &ChildEnv,
        booted: Result<Probe, AdapterError>,
    ) -> Result<(), AdapterError> {
        self.verify_booted_probe_with_deps(env, booted, None)
    }

    fn verify_booted_probe_with_deps(
        &self,
        env: &ChildEnv,
        booted: Result<Probe, AdapterError>,
        boot_deps: Option<&RailsBootDeps>,
    ) -> Result<(), AdapterError> {
        if let Some(res) = self.boot_checked.get() {
            return res.clone().map_err(AdapterError::NotFound);
        }
        let light = self.light_probe(env)?;
        match booted {
            Err(e) => {
                let _ = self.boot_checked.set(Err(e.to_string()));
                Err(e)
            }
            Ok(booted) => {
                let _ = self.probe.set(Ok(booted.clone()));
                let diffs = probe_differences(&light, &booted);
                if diffs.is_empty() {
                    let _ = self.boot_checked.set(Ok(()));
                    if booted.natives.is_empty()
                        && booted.db_error.is_none()
                        && let Some(deps) = boot_deps
                    {
                        self.maybe_write_boot_check_cache(env, &light, deps);
                    }
                    Ok(())
                } else {
                    let msg = format!(
                        "the booted application reports another toolchain than vci reads without booting it (what attestations record and `vci plan` compares): {}",
                        diffs.join("; ")
                    );
                    let _ = self.boot_checked.set(Err(msg.clone()));
                    Err(AdapterError::NotFound(msg))
                }
            }
        }
    }

    /// Read and verify the `VCI-PROBE` line written by a collect-mode Ruby
    /// process when it booted Rails. Returns `Ok(false)` when no boot probe
    /// file was written (e.g., the process ran a plain Ruby test that never
    /// loaded Rails).
    fn read_boot_probe_file(&self, path: &Utf8Path, env: &ChildEnv) -> Result<bool, AdapterError> {
        if !path.is_file() {
            return Ok(false);
        }
        let text = std::fs::read_to_string(path)?;
        let line = text
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE "))
            .ok_or_else(|| AdapterError::Parse {
                what: "Rails application probe".into(),
                detail: format!("no VCI-PROBE line in boot probe {path}"),
            })?;
        let boot_deps = text
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE-BOOT-DEPS "))
            .and_then(|s| serde_json::from_str::<RailsBootDeps>(s).ok());
        let parsed = parse_probe(line, &self.gemfile(), true);
        self.verify_booted_probe_with_deps(env, parsed, boot_deps.as_ref())?;
        Ok(true)
    }

    /// Write the light probe's expected fields to `path` for batch fail-fast.
    fn write_light_probe_file(&self, env: &ChildEnv, path: &Utf8Path) -> Option<()> {
        let light = self.light_probe(env).ok()?;
        std::fs::write(path, format_light_probe(&light, &self.gemfile())).ok()
    }

    fn boot_check_cache_key(&self, env: &ChildEnv, light: &Probe) -> Option<String> {
        if self.plain_ruby()
            || probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE")
            || probe_cache_disabled(env, RAILS_BOOT_CHECK_CACHE_ENV)
        {
            return None;
        }
        let loaded = self.light_probe_file().ok()?;
        let collector = self.collector_file().ok()?;

        let mut h = Sha256::new();
        h.update(b"vci-rails-boot-check-v2\0");
        self.hash_light_probe_inputs(&mut h, env, true, &loaded, true)?;
        hash_required_file(&mut h, "vci_collector.rb", collector.as_std_path()).ok()?;
        let gemfile = self.gemfile();
        let rel_gemfile = gemfile
            .strip_prefix(&self.project_dir)
            .unwrap_or(gemfile.as_path());
        let light_summary = format_light_probe(light, rel_gemfile);
        h.update(b"light_summary\0");
        h.update((light_summary.len() as u64).to_le_bytes());
        h.update(light_summary.as_bytes());
        h.update(b"\0");
        hash_env_matching(&mut h, env, |k| !is_boot_check_ignored_env(k));

        let project_entries = self.project_dir_entries();
        for rel in [
            "spec/rails_helper.rb",
            "spec/spec_helper.rb",
            "test/test_helper.rb",
            ".rspec",
            "config.ru",
            "Rakefile",
            "db/schema.rb",
            "db/structure.sql",
        ] {
            let top = rel.split('/').next().unwrap_or(rel);
            if let Some(entries) = project_entries.as_ref()
                && !entries.contains(OsStr::new(top))
            {
                h.update(rel.as_bytes());
                h.update(b"\0A\0");
                continue;
            }
            hash_optional_regular_file(&mut h, rel, self.project_dir.join(rel).as_std_path())?;
        }
        hash_tree_contents_and_names(
            &mut h,
            "config",
            self.project_dir.join("config").as_std_path(),
        )?;
        Some(hex::encode(h.finalize()))
    }

    fn boot_check_cache_dirs(&self, env: &ChildEnv) -> Vec<Utf8PathBuf> {
        rails_xdg_cache_dirs(
            &self.project_dir,
            &self.raw_project_dir,
            env,
            RAILS_BOOT_CHECK_CACHE_BUCKET,
        )
    }

    fn try_cached_boot_check(&self, env: &ChildEnv) -> bool {
        let Ok(light) = self.light_probe(env) else {
            return false;
        };
        let Some(key) = self.boot_check_cache_key(env, &light) else {
            return false;
        };
        let dirs = self.boot_check_cache_dirs(env);
        if dirs.is_empty() {
            return false;
        }
        if read_boot_check_cache(&dirs, &key, &self.project_dir, &self.repo_root()) {
            let _ = self.boot_checked.set(Ok(()));
            return true;
        }
        false
    }

    fn maybe_write_boot_check_cache(&self, env: &ChildEnv, light: &Probe, deps: &RailsBootDeps) {
        if deps.has_path_gem {
            return;
        }
        let Some(key) = self.boot_check_cache_key(env, light) else {
            return;
        };
        let dirs = self.boot_check_cache_dirs(env);
        if dirs.is_empty() {
            return;
        }
        if read_boot_check_cache(&dirs, &key, &self.project_dir, &self.repo_root()) {
            return;
        }
        let collector = self.collector_file().ok();
        write_boot_check_cache(
            &dirs,
            &key,
            &self.project_dir,
            &self.repo_root(),
            collector.as_deref(),
            deps,
        );
    }

    /// Ensure the booted application has been verified before `run_collect_timed`
    /// returns. When no test process booted Rails (e.g., only a plain
    /// `spec_helper` spec ran in a Rails project) and the run could otherwise
    /// attest or exit cleanly, reuse a fail-closed cached boot check when
    /// nothing affecting Rails boot changed, or fall back to booting the
    /// application once via [`RailsAdapter::run_probe_with_deps`].
    fn finish_boot_check(
        &self,
        env: &ChildEnv,
        exit: Option<i32>,
        observed: &[Observed],
    ) -> Result<(), AdapterError> {
        if self.plain_ruby() {
            return Ok(());
        }
        if let Some(res) = self.boot_checked.get() {
            return res.clone().map_err(AdapterError::NotFound);
        }
        let has_passing = observed.iter().any(|o| {
            o.result
                .as_ref()
                .is_some_and(|r| r.state == "passed" && r.failed == 0)
        });
        if has_passing || exit == Some(0) {
            if self.try_cached_boot_check(env) {
                return Ok(());
            }
            match self.run_probe_with_deps(env) {
                Ok((booted, boot_deps)) => {
                    self.verify_booted_probe_with_deps(env, Ok(booted), boot_deps.as_ref())?;
                }
                Err(e) => {
                    self.verify_booted_probe_with_deps(env, Err(e), None)?;
                }
            }
        }
        Ok(())
    }

    /// One test file with the collector on: `bin/rails test <file> --seed
    /// 0`, or `rspec --options .rspec <file>`.
    fn run_one(
        &self,
        collector: &Utf8Path,
        file: &str,
        env: &ChildEnv,
    ) -> Result<OneRun, AdapterError> {
        if let Some(Err(msg)) = self.boot_checked.get() {
            return Err(AdapterError::NotFound(msg.clone()));
        }
        let runner = self.runner_for_run(file)?;
        let dirs = RunDirs::new()?;
        let mut cmd = self.test_cmd(env, "collect", &dirs, collector, runner, &[file]);
        cmd.env("VCI_OUT", dirs.out.as_str())
            .env("VCI_TEST_ID", file);
        let fb = self.prepare_boot_and_fast_bundle(env, &dirs, collector);
        let boot_probe = if self.needs_boot_check() {
            let p = dirs.base.join("boot-probe.txt");
            cmd.env(RAILS_BOOT_PROBE_FILE_ENV, p.as_str());
            Some(p)
        } else {
            None
        };
        Self::apply_fast_bundle(&mut cmd, fb, boot_probe.is_some());
        let limit = file_timeout_secs();
        let (out, stopped) = output_within(&mut cmd, limit).map_err(|e| self.not_installed(e))?;
        let mut log = format!(
            "vci: {} (exit {})\n",
            describe(&cmd),
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )
        .into_bytes();
        log.extend_from_slice(&out.stdout);
        log.extend_from_slice(&out.stderr);
        if stopped {
            log.extend_from_slice(
                format!("vci: {file}: its process ran past {limit} s and was stopped ({RAILS_FILE_TIMEOUT_ENV}); not attested\n")
                    .as_bytes(),
            );
            return Ok((None, Vec::new(), log));
        }
        if let Some(p) = &boot_probe {
            self.read_boot_probe_file(p, env)?;
        }
        let mut files = parse_jsonl_dir(&dirs.out)?;
        exit_code_must_agree(&mut files, out.status.code());
        Ok((out.status.code(), files, log))
    }

    /// One plain process (no recording) of `runner` for `files` (none: the
    /// whole suite).
    fn run_one_plain(
        &self,
        collector: &Utf8Path,
        runner: RailsRunner,
        files: &[&str],
        env: &ChildEnv,
    ) -> Result<OneRun, AdapterError> {
        let dirs = RunDirs::new()?;
        let mut cmd = self.test_cmd(env, "plain", &dirs, collector, runner, files);
        let out = cmd.output().map_err(|e| self.not_installed(e))?;
        let mut log = format!(
            "vci: {} (exit {})\n",
            describe(&cmd),
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )
        .into_bytes();
        log.extend_from_slice(&out.stdout);
        log.extend_from_slice(&out.stderr);
        Ok((out.status.code(), vec![], log))
    }

    /// Several files of `runner` with the collector in batch mode: `bin/rails
    /// test <files> --seed 0` or `rspec --options .rspec <files>`,
    /// `VCI_RAILS_BATCH` naming the list of their test ids. The process boots
    /// once (per helper the files' first statements require) and forks one
    /// process per file, one at a time, each a one-file run of its file from
    /// then on (see `VciCollector::Batch` in `vci_collector.rb`): each file's
    /// output is the one its one-file run writes, and its exit status is its
    /// own process's ([`read_batch`]). The files the batch could not run
    /// that way are returned to be run again one process per file.
    fn run_batch(
        &self,
        collector: &Utf8Path,
        runner: RailsRunner,
        files: &[&str],
        env: &ChildEnv,
        shards: &BTreeMap<String, u32>,
    ) -> Result<BatchRun, AdapterError> {
        if let Some(Err(msg)) = self.boot_checked.get() {
            return Err(AdapterError::NotFound(msg.clone()));
        }
        let dirs = RunDirs::new()?;
        let list = dirs.base.join("batch-files.txt");
        let mut text = files.join("\n");
        text.push('\n');
        std::fs::write(&list, text)?;
        let mut cmd = self.test_cmd(env, "collect", &dirs, collector, runner, files);
        let (slots, asked) = rails_slots();
        cmd.env("VCI_OUT", dirs.out.as_str())
            .env(RAILS_BATCH_ENV, list.as_str())
            .env(RAILS_SLOTS_ENV, slots.to_string())
            .env(RAILS_FILE_TIMEOUT_ENV, file_timeout_secs().to_string());
        let fb = self.prepare_boot_and_fast_bundle(env, &dirs, collector);
        let boot_probe = if self.needs_boot_check() {
            let bp = dirs.base.join("boot-probe.txt");
            cmd.env(RAILS_BOOT_PROBE_FILE_ENV, bp.as_str());
            let lp = dirs.base.join("light-probe.txt");
            if self.write_light_probe_file(env, &lp).is_some() {
                cmd.env(RAILS_LIGHT_PROBE_FILE_ENV, lp.as_str());
            }
            Some(bp)
        } else {
            None
        };
        Self::apply_fast_bundle(&mut cmd, fb, boot_probe.is_some());
        if let Some(asked) = asked {
            cmd.env(RAILS_SLOTS_ASKED_ENV, asked);
        }
        for k in [
            RAILS_SHARED_OUTPUT_ENV,
            RAILS_OWN_OUTPUT_ENV,
            RAILS_ZYGOTE_HINTS_ENV,
            RAILS_ZYGOTE_SAMPLES_ENV,
        ] {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        if PRELOAD_ROUTES.load(std::sync::atomic::Ordering::Relaxed) {
            cmd.env(RAILS_PRELOAD_ENV, "routes");
        }
        match ZYGOTE.load(std::sync::atomic::Ordering::Relaxed) {
            1 => {
                cmd.env(RAILS_ZYGOTE_ENV, "gems");
            }
            2 => {
                cmd.env(RAILS_ZYGOTE_ENV, "common");
            }
            _ => {}
        }
        let workers = WORKER_FILES.load(std::sync::atomic::Ordering::Relaxed);
        if workers > 1 && runner == RailsRunner::Minitest {
            cmd.env(RAILS_WORKER_FILES_ENV, workers.to_string());
        } else {
            cmd.env_remove(RAILS_WORKER_FILES_ENV);
        }
        // Measurement switches of the collector (see its EXPERIMENT and
        // Profile): passed on as set in vci's environment.
        for k in [
            "VCI_RAILS_EXPERIMENT",
            "VCI_RAILS_PROFILE",
            "VCI_RAILS_PROFILE_LOADS",
        ] {
            if let Ok(v) = std::env::var(k) {
                cmd.env(k, v);
            }
        }
        if !shards.is_empty() {
            let lines: Vec<String> = shards.iter().map(|(f, k)| format!("{k}\t{f}")).collect();
            cmd.env(RAILS_SHARDS_ENV, lines.join("\n"));
            if std::env::var_os("VCI_TIMING").is_some() {
                let mut v: Vec<(&String, &u32)> = shards.iter().collect();
                v.sort_by_key(|(_, k)| std::cmp::Reverse(**k));
                eprintln!(
                    "vci: {} long file(s) run as shards: {}",
                    shards.len(),
                    v.iter()
                        .take(5)
                        .map(|(f, k)| format!("{f} ({k})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        // macOS's Objective-C runtime kills a forked process that touches a
        // class another thread was initializing at the fork (vex-api's
        // boot: `+[__NSCFConstantString initialize] may have been in
        // progress in another thread when fork() was called`), unless this
        // is set when the process starts (the runtime's own switch for that
        // check). Only the runtime reads it; a lookup from Ruby would be
        // recorded like any other.
        if cfg!(target_os = "macos") {
            cmd.env("OBJC_DISABLE_INITIALIZE_FORK_SAFETY", "YES");
        }
        let timing = vci_core::metrics::on();
        // When the process starts (wall clock, ms): the collector reports
        // how long the process took to reach its slots from here, which
        // includes what runs before the collector is loaded.
        if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            cmd.env("VCI_BATCH_SPAWNED_MS", d.as_millis().to_string());
        }
        let t = std::time::Instant::now();
        // The batch's output goes to files and vci waits for the Ruby
        // process itself, not for its pipes to close (2.2.6): a test that
        // leaves a process running in the background (a server, a helper)
        // keeps an inherited pipe open, and `output()` waited for it, about
        // 90 s a full vex job, after every slot had exited.
        let out = {
            let stdout_path = dirs.base.join("batch-stdout");
            let stderr_path = dirs.base.join("batch-stderr");
            let stdout = std::fs::File::create(&stdout_path)?;
            let stderr = std::fs::File::create(&stderr_path)?;
            let status = cmd
                .stdin(std::process::Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .map_err(|e| self.not_installed(e))?
                .wait()?;
            std::process::Output {
                status,
                stdout: std::fs::read(&stdout_path)?,
                stderr: std::fs::read(&stderr_path)?,
            }
        };
        if timing {
            vci_core::timing_line!(
                "rails batch: the Ruby process (boot, slots, files): {:.2}s",
                t.elapsed().as_secs_f64()
            );
        }
        if let Some(p) = &boot_probe {
            self.read_boot_probe_file(p, env)?;
        }
        let shown = match runner {
            RailsRunner::Minitest => format!(
                "ruby bin/rails test <{} files> --seed {RAILS_SEED}",
                files.len()
            ),
            RailsRunner::Rspec => format!("rspec --options .rspec <{} files>", files.len()),
        };
        let t = std::time::Instant::now();
        let (observed, fallback, code, slots) = read_batch(&dirs.out, files)?;
        if timing {
            vci_core::timing_line!(
                "rails batch: read the files' outputs: {:.2}s",
                t.elapsed().as_secs_f64()
            );
        }
        // The batch's temp directory (what its tests left there) goes now,
        // and its cost shows under VCI_TIMING.
        let t = std::time::Instant::now();
        let _ = std::fs::remove_dir_all(dirs.tmpdir.as_std_path());
        if timing {
            vci_core::timing_line!(
                "rails batch: remove what the tests left in the temp directory: {:.2}s",
                t.elapsed().as_secs_f64()
            );
        }
        let mut log = format!(
            "vci: {shown}, booted once, one process per file (exit {}){}\n",
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string()),
            if slots.count > 1 {
                format!(", {} slots at once", slots.count)
            } else {
                String::new()
            },
        )
        .into_bytes();
        if slots.count > 1 && !slots.file_ms.is_empty() {
            let n = slots.file_ms.len() as f64;
            let sum: u64 = slots.file_ms.iter().sum();
            let max = slots.file_ms.iter().max().copied().unwrap_or(0);
            log.extend_from_slice(
                format!(
                    "vci: slots set up in {:.1} s at most; a file's process took {:.1} s on average, {:.1} s at most\n",
                    slots.setup_ms as f64 / 1000.0,
                    sum as f64 / 1000.0 / n,
                    max as f64 / 1000.0
                )
                .as_bytes(),
            );
            if !slots.file_cpu_ms.is_empty() {
                let n = slots.file_cpu_ms.len() as f64;
                let u: u64 = slots.file_cpu_ms.iter().map(|c| c.0).sum();
                let s: u64 = slots.file_cpu_ms.iter().map(|c| c.1).sum();
                log.extend_from_slice(
                    format!(
                        "vci: a file's process used {:.2} CPU-s on average ({:.2} s user, {:.2} s system), {:.0} CPU-s in all\n",
                        (u + s) as f64 / 1000.0 / n,
                        u as f64 / 1000.0 / n,
                        s as f64 / 1000.0 / n,
                        (u + s) as f64 / 1000.0
                    )
                    .as_bytes(),
                );
            }
            if !slots.zygotes.is_empty() {
                let z = &slots.zygotes;
                let max = |f: fn(&Zygote) -> u64| z.iter().map(f).max().unwrap_or(0);
                log.extend_from_slice(
                    format!(
                        "vci: {} slot zygote(s) preloaded what {} files of the batch loaded: up to {} gem or Ruby files and {} application files ({} records, {} in the repository outside gems), in {:.2} s at most ({:.2} s with their shared output)\n",
                        z.len(),
                        max(|z| z.samples),
                        max(|z| z.gems),
                        max(|z| z.app),
                        max(|z| z.records),
                        max(|z| z.repo),
                        max(|z| z.load_ms) as f64 / 1000.0,
                        max(|z| z.ms) as f64 / 1000.0,
                    )
                    .as_bytes(),
                );
            }
            if let Some(why) = slots.zygotes_failed.first() {
                log.extend_from_slice(
                    format!(
                        "vci: {} slot zygote(s) failed, their slots ran their files as before: {why}\n",
                        slots.zygotes_failed.len()
                    )
                    .as_bytes(),
                );
            }
            // Where the batch's wall time went: a slot's files add up to
            // its busy time; the rest it waited (the queue, a fork, the
            // database, the CPU).
            if slots.last_at > 0 && !slots.slot_ms.is_empty() {
                let busiest = slots.slot_ms.values().max().copied().unwrap_or(0);
                let idlest = slots.slot_ms.values().min().copied().unwrap_or(0);
                log.extend_from_slice(
                    format!(
                        "vci: the slots' last file ended {:.1} s after the slots started; a slot's files add up to {:.1} s at most, {:.1} s at least\n",
                        slots.last_at as f64 / 1000.0,
                        busiest as f64 / 1000.0,
                        idlest as f64 / 1000.0
                    )
                    .as_bytes(),
                );
            }
            // The rest of the Ruby process's time: the boot before the
            // slots, and the slots' cleanup after their last file.
            log.extend_from_slice(
                format!(
                    "vci: the batch booted in {:.1} s before the slots started; a slot's cleanup took {:.1} s at most, the last ending {:.1} s after the slots started\n",
                    slots.boot_ms as f64 / 1000.0,
                    slots.cleanup_ms as f64 / 1000.0,
                    slots.cleanup_end_at as f64 / 1000.0
                )
                .as_bytes(),
            );
            if let Some(ms) = slots.spawn_to_slots_ms {
                log.extend_from_slice(
                    format!(
                        "vci: the batch's process reached its slots {:.1} s after vci started it\n",
                        ms as f64 / 1000.0
                    )
                    .as_bytes(),
                );
            }
            if let Some((waited, said, tmp)) = slots.after_slots {
                log.extend_from_slice(
                    format!(
                        "vci: every slot had exited {:.1} s after the slots started; then reading the slots' lines took {:.1} s, checking the shared temp directory {:.1} s\n",
                        waited as f64 / 1000.0,
                        said as f64 / 1000.0,
                        tmp as f64 / 1000.0
                    )
                    .as_bytes(),
                );
            }
        }
        if !slots.workers.is_empty() {
            let n: u64 = slots.workers.values().sum();
            let most = slots.workers.values().max().copied().unwrap_or(0);
            log.extend_from_slice(
                format!(
                    "vci: {n} file(s) ran in {} worker process(es) of up to {workers} files each (rails_worker_files), {most} at most: each file's inputs are what its worker observed up to its end\n",
                    slots.workers.len(),
                )
                .as_bytes(),
            );
        }
        if slots.groups.len() > 1 {
            let mut g = slots.groups.clone();
            g.sort_by_key(|x| std::cmp::Reverse(x.2));
            let parts: Vec<String> = g
                .iter()
                .take(6)
                .map(|(boot, n, ms)| {
                    let name = boot.rsplit('/').next().unwrap_or(boot);
                    format!("{name} ({n} file(s), {:.1} s)", *ms as f64 / 1000.0)
                })
                .collect();
            log.extend_from_slice(
                format!(
                    "vci: the batch ran {} group(s) of files {}: {}\n",
                    slots.groups.len(),
                    if slots.groups_at_once {
                        "at once"
                    } else {
                        "one after the other"
                    },
                    parts.join(", ")
                )
                .as_bytes(),
            );
        }
        if let Some(&(ms, records, repo)) = slots.preload_routes.iter().max_by_key(|p| p.0) {
            log.extend_from_slice(
                format!(
                    "vci: the batch drew the application's routes in its boot in {:.1} s, before its files' processes forked ({records} path(s) recorded, {repo} of them in the repository: inputs of every file of the group)\n",
                    ms as f64 / 1000.0
                )
                .as_bytes(),
            );
        }
        if !slots.output_ms.is_empty() {
            let n = slots.output_ms.len() as f64;
            let sum: u64 = slots.output_ms.iter().sum();
            let max = slots.output_ms.iter().max().copied().unwrap_or(0);
            let shared = if slots.shared_ms.is_empty() {
                "none of it shared".to_owned()
            } else {
                format!(
                    "what the files of a boot share written {} time(s), in {:.1} s at most",
                    slots.shared_ms.len(),
                    slots.shared_ms.iter().max().copied().unwrap_or(0) as f64 / 1000.0
                )
            };
            log.extend_from_slice(
                format!(
                    "vci: a file's process wrote its output in {:.2} s on average, {:.2} s at most ({shared})\n",
                    sum as f64 / 1000.0 / n,
                    max as f64 / 1000.0
                )
                .as_bytes(),
            );
            let p = slots.output_parts_ms;
            if p.iter().any(|x| *x > 0) {
                log.extend_from_slice(
                    format!(
                        "vci: of which on average: before building the lines {:.2} s, building them {:.2} s, splitting off what the boot shares {:.2} s, writing {:.2} s\n",
                        p[0] as f64 / 1000.0 / n,
                        p[1] as f64 / 1000.0 / n,
                        p[2] as f64 / 1000.0 / n,
                        p[3] as f64 / 1000.0 / n
                    )
                    .as_bytes(),
                );
            }
            if !slots.tests_ms.is_empty() && !slots.file_ms.is_empty() {
                let t = slots.tests_ms.iter().sum::<u64>() as f64 / slots.tests_ms.len() as f64;
                let f = slots.file_ms.iter().sum::<u64>() as f64 / slots.file_ms.len() as f64;
                log.extend_from_slice(
                    format!(
                        "vci: a file's tests took {:.2} s on average by the test framework's clock, its process {:.2} s: {:.2} s a file outside the tests\n",
                        t / 1000.0,
                        f / 1000.0,
                        (f - t) / 1000.0
                    )
                    .as_bytes(),
                );
            }
            if !slots.lines_parts_ms.is_empty() {
                let parts: Vec<String> = slots
                    .lines_parts_ms
                    .iter()
                    .map(|(k, v)| format!("{k} {:.3} s", *v as f64 / 1000.0 / n))
                    .collect();
                log.extend_from_slice(
                    format!(
                        "vci: building the lines, on average: {}\n",
                        parts.join(", ")
                    )
                    .as_bytes(),
                );
            }
        }
        log.extend_from_slice(&out.stdout);
        log.extend_from_slice(&out.stderr);
        Ok(BatchRun {
            code,
            files: observed,
            fallback,
            log,
        })
    }

    /// Processes at a time for `vci run` one process per file: one. The
    /// files of a project share the test environment's database (as in
    /// `bin/rails test`, which runs them in one process), and Rails'
    /// `maintain_test_schema!` may rebuild it (`bin/rails db:test:prepare`)
    /// when it is not current. (A batch runs its files in slots, each with a
    /// database of its own: [`rails_slots`].)
    fn jobs(&self) -> usize {
        1
    }

    /// One plain process per `(runner, files)` group, one after the other
    /// (they share the test database); its log goes to stderr. The exit
    /// code: the first non-zero one (`None`: a process died from a signal).
    fn run_plain_groups(
        &self,
        collector: &Utf8Path,
        groups: &[(RailsRunner, Vec<&str>)],
        env: &ChildEnv,
    ) -> Result<Option<i32>, AdapterError> {
        let mut code = Some(0);
        for (r, files) in groups {
            let (c, _, log) = self.run_one_plain(collector, *r, files, env)?;
            use std::io::Write as _;
            let _ = std::io::stderr().write_all(&log);
            match (code, c) {
                (Some(0), c) => code = c,
                (Some(_), None) => code = None,
                _ => {}
            }
        }
        Ok(code)
    }
}

/// Files of a batch run to run again one process per file, with why.
type Fallback = Vec<(String, String)>;

/// What a batch run gave: the exit code of the files it ran (see
/// [`read_batch`]), their observations, the files to run again one process
/// per file, and its log.
struct BatchRun {
    code: Option<i32>,
    files: Vec<Observed>,
    fallback: Fallback,
    log: Vec<u8>,
}

/// What `batch/files.jsonl` says of a batch's slots: how many ran files,
/// the longest setup of one (ms), how long each file's process took (ms),
/// per slot the sum of its files' process times (ms), and when the last
/// line was written, in ms since the slots were started (`at`); and what
/// `batch/output.jsonl` says of the files' output: how long each file's
/// process took to write it (ms), and each writing of the lines a boot's or
/// slot's files share (ms).
#[derive(Debug, Default)]
struct SlotStats {
    count: usize,
    setup_ms: u64,
    file_ms: Vec<u64>,
    slot_ms: BTreeMap<u64, u64>,
    last_at: u64,
    /// From the collector's load to the slots' start (the boot).
    boot_ms: u64,
    /// From vci starting the Ruby process to the slots' start (wall
    /// clock): the boot plus what ran before the collector was loaded.
    spawn_to_slots_ms: Option<u64>,
    /// The longest slot cleanup (parallelize_teardown), and when the last
    /// one ended (ms after the slots started).
    cleanup_ms: u64,
    cleanup_end_at: u64,
    /// After the slots, in the batch's own process: when every slot had
    /// exited (ms after the slots started), and how long reading the slots'
    /// lines and checking the shared temp directory took (ms).
    after_slots: Option<(u64, u64, u64)>,
    /// Each group of the batch (files sharing a boot), in the order run:
    /// its boot's first statement, its file count, its time (ms).
    groups: Vec<(String, u64, u64)>,
    /// Whether the groups ran at once (2.2.12) rather than in turn.
    groups_at_once: bool,
    output_ms: Vec<u64>,
    /// Sums over the files of their output's parts (2.7.13): from the
    /// tests' end to building the lines, building them, splitting off what
    /// the boot shares, writing.
    output_parts_ms: [u64; 4],
    /// Each file's tests' own time as the test framework measured it
    /// (2.7.16), against its process's time (`file_ms`).
    tests_ms: Vec<u64>,
    /// Each file's process's CPU time (2.12.0), user and system (ms), as its
    /// slot measured it once it was waited for: from the fork to its exit,
    /// the exit included.
    file_cpu_ms: Vec<(u64, u64)>,
    /// The slots' zygotes (2.12.0), as each said once its preload was
    /// done; and why each zygote that failed did.
    zygotes: Vec<Zygote>,
    zygotes_failed: Vec<String>,
    /// Sums over the files of each part of building their lines (2.7.14).
    lines_parts_ms: BTreeMap<String, u64>,
    shared_ms: Vec<u64>,
    /// The routes drawn in a group's boot (2.11.0, the collector's
    /// `Batch.preload_routes!`), per group: its time (ms), what it
    /// recorded, and how many of those records are in the repository.
    preload_routes: Vec<(u64, u64, u64)>,
    /// Workers (2.12.0): the files a worker ran, by its first file.
    workers: BTreeMap<String, u64>,
}

/// What a slot's zygote preloaded (2.12.0, the collector's `Batch::Zygote`).
#[derive(Debug, Default, Clone)]
struct Zygote {
    /// The files' loads it was planned from.
    samples: u64,
    /// Gem (and Ruby library) files, and application files, planned.
    gems: u64,
    app: u64,
    /// What it recorded, and of that, in the repository (outside gems).
    records: u64,
    repo: u64,
    /// Its preload, and the preload with its shared lines and collection.
    load_ms: u64,
    ms: u64,
}

/// The slots of a batch run, and what decided their number (the value of
/// `VCI_RAILS_SLOTS_ASKED`): `"1"` when [`RAILS_JOBS_ENV`] asked for them
/// (any project), `"workers"` when `PARALLEL_WORKERS` above 1 in vci's
/// environment did (it overrides the project's `parallelize(workers:)`, as
/// in Rails), none otherwise (the project's `parallelize(workers:)` caps
/// them). `PARALLEL_WORKERS` set to anything else (`1`, `0`) turns Rails'
/// parallel workers off, and with them the slots.
fn rails_slots() -> (usize, Option<&'static str>) {
    rails_slots_from(
        |k| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()),
        cached_available_parallelism,
    )
}

/// [`rails_slots`] with the environment read through `var` and the
/// processor count from `cpus`.
fn rails_slots_from(
    var: impl Fn(&str) -> Option<String>,
    cpus: impl Fn() -> usize,
) -> (usize, Option<&'static str>) {
    let n = |k: &str| {
        var(k)
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
    };
    if let Some(w) = n(RAILS_JOBS_ENV) {
        return (w, Some("1"));
    }
    if let Some(v) = var("PARALLEL_WORKERS") {
        return match v.trim().parse::<usize>() {
            Ok(w) if w > 1 => (w, Some("workers")),
            _ => (1, None),
        };
    }
    (n(crate::JOBS_ENV).unwrap_or_else(cpus), None)
}

/// A batch run's output in `out`: every file's `<sha256(id)>.jsonl`, written
/// by its own process as a one-file run writes it, and `batch/files.jsonl`
/// with a line per file: `{"id", "exit"}` (its process's exit status, null
/// when a signal killed it; `"slot"`: the slot that ran it) or `{"id",
/// "why"}` (it must run on its own; it overrides an earlier `{"id",
/// "exit"}`: the batch found after the file ran that its run cannot stand).
/// The last value returned says what the slots did (no slots: one file at
/// a time).
/// A file's output may name the lines it shares with the other files of its
/// boot or slot, which are then read with it ([`merge_shared`]); when they
/// cannot be, the file falls back.
/// Each file's [`Observed`] is checked against its own exit status as
/// [`RailsAdapter::run_one`] checks a one-file run's. A file without a line
/// or without output, or every file when there is no `files.jsonl`, falls
/// back. The exit code is the first non-zero one of the files' processes
/// (`None`: one died from a signal), a failed result counting as 1 when its
/// process exited 0 (Minitest without `allow_fork` keeps a forked process's
/// status at 0).
fn read_batch(
    out: &Utf8Path,
    files: &[&str],
) -> Result<(Vec<Observed>, Fallback, Option<i32>, SlotStats), AdapterError> {
    let everyone = |why: String| {
        (
            Vec::new(),
            files
                .iter()
                .map(|f| (f.to_string(), why.clone()))
                .collect::<Vec<_>>(),
            Some(0),
            SlotStats::default(),
        )
    };
    let text = match std::fs::read_to_string(out.join("batch/files.jsonl")) {
        Ok(t) => t,
        Err(e) => {
            return Ok(everyone(format!(
                "the batch run said nothing of its files ({e})"
            )));
        }
    };
    // id => Ok(exit status) or Err(why it must run on its own).
    let mut said: BTreeMap<String, Result<Option<i32>, String>> = BTreeMap::new();
    // id => the slot that ran it.
    let mut slot_of: BTreeMap<String, u64> = BTreeMap::new();
    let mut slots: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    // id => its place in a worker (2.12.0), when one ran it.
    let mut in_worker: BTreeMap<String, u64> = BTreeMap::new();
    // id => the limit its process ran past (VCI_RAILS_FILE_TIMEOUT, 2.7.2).
    let mut timed_out: BTreeMap<String, u64> = BTreeMap::new();
    let mut stats = SlotStats::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            return Ok(everyone(format!(
                "the batch run's files.jsonl has a bad line {line:?}"
            )));
        };
        if let Some(at) = v.get("at").and_then(Value::as_u64) {
            stats.last_at = stats.last_at.max(at);
        }
        let Some(id) = v.get("id").and_then(Value::as_str) else {
            if let Some(ms) = v.get("setup_ms").and_then(Value::as_u64) {
                stats.setup_ms = stats.setup_ms.max(ms);
            }
            if let Some(ms) = v.get("boot_ms").and_then(Value::as_u64) {
                stats.boot_ms = stats.boot_ms.max(ms);
            }
            if let Some(ms) = v.get("spawn_to_slots_ms").and_then(Value::as_u64) {
                stats.spawn_to_slots_ms = Some(ms);
            }
            if let Some(ms) = v.get("cleanup_ms").and_then(Value::as_u64) {
                stats.cleanup_ms = stats.cleanup_ms.max(ms);
            }
            if let Some(at) = v.get("cleanup_end_at").and_then(Value::as_u64) {
                stats.cleanup_end_at = stats.cleanup_end_at.max(at);
            }
            if let Some(g) = v.get("group") {
                stats.groups.push((
                    g.get("boot")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    g.get("files").and_then(Value::as_u64).unwrap_or(0),
                    g.get("ms").and_then(Value::as_u64).unwrap_or(0),
                ));
                stats.groups_at_once |= g.get("at_once").and_then(Value::as_bool) == Some(true);
            }
            if let Some(p) = v.get("preload")
                && p.get("what").and_then(Value::as_str) == Some("routes")
            {
                let g = |k: &str| p.get(k).and_then(Value::as_u64).unwrap_or(0);
                stats
                    .preload_routes
                    .push((g("ms"), g("records"), g("repo")));
            }
            if let Some(z) = v.get("zygote") {
                let g = |k: &str| z.get(k).and_then(Value::as_u64).unwrap_or(0);
                match z.get("failed").and_then(Value::as_str) {
                    Some(why) => stats.zygotes_failed.push(why.to_owned()),
                    None => stats.zygotes.push(Zygote {
                        samples: g("samples"),
                        gems: g("gems"),
                        app: g("app"),
                        records: g("records"),
                        repo: g("repo"),
                        load_ms: g("load_ms"),
                        ms: g("ms"),
                    }),
                }
            }
            if let Some(a) = v.get("after_slots") {
                let g = |k: &str| a.get(k).and_then(Value::as_u64).unwrap_or(0);
                stats.after_slots = Some((g("waited_at"), g("said_ms"), g("tmp_ms")));
            }
            continue;
        };
        if let Some(t) = v.get("timed_out").and_then(Value::as_u64) {
            timed_out.insert(id.to_owned(), t);
        }
        match v.get("why").and_then(Value::as_str) {
            // A why stands, whatever was said of the file before.
            Some(why) => {
                said.insert(id.to_owned(), Err(why.to_owned()));
            }
            None => {
                if let Some(s) = v.get("slot").and_then(Value::as_u64) {
                    slots.insert(s);
                    slot_of.insert(id.to_owned(), s);
                }
                if let Some(w) = v.get("worker").and_then(Value::as_array)
                    && let (Some(first), Some(at)) = (
                        w.first().and_then(Value::as_str),
                        w.get(1).and_then(Value::as_u64),
                    )
                {
                    in_worker.insert(id.to_owned(), at);
                    *stats.workers.entry(first.to_owned()).or_insert(0) += 1;
                }
                if let Some(ms) = v.get("ms").and_then(Value::as_u64) {
                    stats.file_ms.push(ms);
                    if let Some(s) = v.get("slot").and_then(Value::as_u64) {
                        *stats.slot_ms.entry(s).or_insert(0) += ms;
                    }
                }
                if let Some(cpu) = v.get("cpu").and_then(Value::as_array)
                    && let [u, s] = cpu.as_slice()
                    && let (Some(u), Some(s)) = (u.as_u64(), s.as_u64())
                {
                    stats.file_cpu_ms.push((u, s));
                }
                let c = v
                    .get("exit")
                    .and_then(Value::as_i64)
                    .and_then(|c| i32::try_from(c).ok());
                // A sharded file has a line per shard: the first failure
                // stands.
                let e = said.entry(id.to_owned()).or_insert(Ok(c));
                if matches!(e, Ok(Some(0))) && c != Some(0) {
                    *e = Ok(c);
                }
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string(out.join("batch/output.jsonl")) {
        for v in t
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        {
            let Some(ms) = v.get("ms").and_then(Value::as_u64) else {
                continue;
            };
            if v.get("file").is_some() {
                stats.output_ms.push(ms);
                for (i, k) in ["before_ms", "lines_ms", "split_ms", "write_ms"]
                    .iter()
                    .enumerate()
                {
                    if let Some(x) = v.get(*k).and_then(Value::as_u64) {
                        stats.output_parts_ms[i] += x;
                    }
                }
                if let Some(o) = v.as_object() {
                    for (k, x) in o {
                        if let (Some(part), Some(x)) = (
                            k.strip_prefix("lines_").and_then(|r| r.strip_suffix("_ms")),
                            x.as_u64(),
                        ) {
                            *stats.lines_parts_ms.entry(part.to_owned()).or_insert(0) += x;
                        }
                    }
                }
            } else if v.get("shared").is_some() {
                stats.shared_ms.push(ms);
            }
        }
    }
    let (mut own, broken) = read_batch_outputs(out)?;
    let mut observed = Vec::new();
    let mut fallback = Vec::new();
    let mut code = Some(0);
    for f in files {
        // A file stopped for running too long fails, is not attested and
        // does not run again on its own (it would hang there too).
        if let Some(t) = timed_out.get(*f) {
            eprintln!(
                "vci: {f}: its process ran past {t} s and was stopped (VCI_RAILS_FILE_TIMEOUT); not attested"
            );
            code = None;
            said.remove(*f);
            own.remove(*f);
            continue;
        }
        let c = match said.remove(*f) {
            None => {
                fallback.push((
                    f.to_string(),
                    "the batch run said nothing of it (its boot or the run ended early)".into(),
                ));
                continue;
            }
            Some(Err(why)) => {
                fallback.push((f.to_string(), why));
                continue;
            }
            Some(Ok(c)) => c,
        };
        if let Some(why) = broken.get(*f) {
            fallback.push((f.to_string(), why.clone()));
            continue;
        }
        let Some(mut o) = own.remove(*f) else {
            fallback.push((
                f.to_string(),
                format!(
                    "its process wrote no output (exit {})",
                    c.map_or_else(|| "signal".to_owned(), |c| c.to_string())
                ),
            ));
            continue;
        };
        exit_code_must_agree(std::slice::from_mut(&mut o), c);
        let c = if c == Some(0) && failed(&o) {
            Some(1)
        } else {
            c
        };
        // A file that failed in a slot runs again on its own, from a fresh
        // boot and database: an earlier file of the slot may have left what
        // its tests collide with (a Rails worker has the same exposure).
        // The retry's result is the file's; this one counts for nothing.
        // A file that failed in a worker (2.12.0) too: the files before it
        // in its process may have left what made it fail.
        if c != Some(0) && (slots.len() > 1 || in_worker.contains_key(*f)) {
            let slot = slot_of
                .get(*f)
                .map_or_else(|| "a slot".to_owned(), |s| format!("slot {s}"));
            let place = match in_worker.get(*f) {
                Some(at) => format!(", file {} of its worker process", at + 1),
                None => String::new(),
            };
            fallback.push((
                f.to_string(),
                format!(
                    "its process failed in {slot}{place} (exit {}): it runs again on its own",
                    c.map_or_else(|| "signal".to_owned(), |c| c.to_string())
                ),
            ));
            continue;
        }
        match (code, c) {
            (Some(0), c) => code = c,
            (Some(_), None) => code = None,
            _ => {}
        }
        if let Some(r) = &o.result {
            stats.tests_ms.push(r.duration_ms);
        }
        observed.push(o);
    }
    stats.count = slots.len();
    Ok((observed, fallback, code, stats))
}

/// The files' outputs of a batch run (every top-level `*.jsonl` in `out`),
/// by test id, each read with the lines it shares with the other files of
/// its boot or slot when it names them ([`merge_shared`]); and the files
/// whose shared lines could not be read, with why.
fn read_batch_outputs(out: &Utf8Path) -> Result<BatchOutputs, AdapterError> {
    let mut names: Vec<Utf8PathBuf> = Vec::new();
    for ent in out.read_dir_utf8()? {
        let ent = ent?;
        if ent.file_type()?.is_file() && ent.path().extension() == Some("jsonl") {
            names.push(ent.path().to_owned());
        }
    }
    names.sort();
    let shared = std::sync::Mutex::new(SharedLines::new());
    let mut own = BTreeMap::new();
    let mut broken = BTreeMap::new();
    // A sharded file's outputs (2.3.0), put together below.
    let mut shards: BTreeMap<String, Vec<Observed>> = BTreeMap::new();
    // Each output is read, put together with its shared lines and parsed on
    // one of several threads (2.11.0: one after the other, a vex job's 896
    // outputs, each with its boot's 14,000 shared lines, took 4.6 s), then
    // taken in the order of their names, as before.
    let read = |p: &Utf8PathBuf| -> Result<ReadOutput, AdapterError> {
        let text = std::fs::read_to_string(p)?;
        Ok(match merge_shared(&text, out, &shared) {
            Ok(merged) => {
                let mut o =
                    parse_jsonl_text(merged.as_ref().map(|(_, m)| m.as_str()).unwrap_or(&text), p);
                o.shared_group = merged.map(|(name, _)| name);
                Ok(o)
            }
            Err(why) => Err((parse_jsonl_text(&text, p), why)),
        })
    };
    let jobs = if names.len() < 8 {
        1
    } else {
        cached_available_parallelism().clamp(1, names.len())
    };
    let mut parsed: Vec<Option<Result<ReadOutput, AdapterError>>> =
        (0..names.len()).map(|_| None).collect();
    if jobs <= 1 {
        for (i, p) in names.iter().enumerate() {
            parsed[i] = Some(read(p));
        }
    } else {
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..jobs)
                .map(|_| {
                    scope.spawn(|| {
                        let mut done = Vec::new();
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(p) = names.get(i) else { break };
                            done.push((i, read(p)));
                        }
                        done
                    })
                })
                .collect();
            for w in workers {
                if let Ok(done) = w.join() {
                    for (i, r) in done {
                        parsed[i] = Some(r);
                    }
                }
            }
        });
    }
    for (p, r) in names.iter().zip(parsed) {
        let r = match r {
            Some(r) => r?,
            None => read(p)?,
        };
        match r {
            Ok(o) => {
                if o.shard.is_some() {
                    shards.entry(o.test_id.clone()).or_default().push(o);
                } else if own.contains_key(&o.test_id) {
                    broken.insert(
                        o.test_id.clone(),
                        "the batch wrote two outputs of it".to_owned(),
                    );
                } else {
                    own.insert(o.test_id.clone(), o);
                }
            }
            Err((o, why)) => {
                broken.insert(
                    o.test_id,
                    format!(
                        "its output names lines it shares with the other files of its boot, which vci could not read ({why})"
                    ),
                );
            }
        }
    }
    for (id, parts) in shards {
        if own.remove(&id).is_some() {
            broken.insert(
                id,
                "the batch wrote an output of it whole and of its shards".to_owned(),
            );
            continue;
        }
        match Observed::merge_shards(parts) {
            Ok(o) => {
                own.insert(id, o);
            }
            Err(why) => {
                broken.insert(id, why);
            }
        }
    }
    Ok((own, broken))
}

/// One output of a batch, read: its [`Observed`] put together with the
/// lines it shares, or, when they cannot be read, the output alone and why.
type ReadOutput = Result<Observed, (Observed, String)>;

/// Each file's [`Observed`] by test id, and why some files' outputs cannot
/// be read, by test id.
type BatchOutputs = (BTreeMap<String, Observed>, BTreeMap<String, String>);

/// The shared lines of a batch's boot or slot, by file name: their sha256
/// (hex) and raw file text, or why they cannot be read.
type SharedLines = BTreeMap<String, std::sync::Arc<Result<(String, String), String>>>;

/// The output a file's process wrote in a batch (`own`) put together with
/// the lines it shares with the other files of its boot or slot, when it
/// names them: a line `{"kind":"shared","base":<name>,"sha256":<hex>,
/// "drop":[<index>, ...]}` (the collector's `Batch.split`) names
/// `<out>/batch/<name>`, which the boot's or slot's process wrote once
/// before any of its files' processes forked (lines of what it had observed
/// until then, which each of them inherited: `Batch.share!`), with the
/// sha256 of its content, and the indexes (from 0) of its lines that are
/// not this file's. Returns those lines but the dropped ones, then `own`
/// but the `shared` line: the output the process writes when nothing is
/// shared, line for line (in another order); `None` when `own` names no
/// shared lines (it is whole). An error says why the two cannot be put
/// together (a missing or changed file, a bad name or index, two `shared`
/// lines). With the merged output comes the shared file's name: the
/// group of files that share it.
fn merge_shared(
    own: &str,
    out: &Utf8Path,
    cache: &std::sync::Mutex<SharedLines>,
) -> Result<Option<(String, String)>, String> {
    let mut refs = own.lines().filter(|l| l.contains(r#""kind":"shared""#));
    let Some(line) = refs.next() else {
        return Ok(None);
    };
    if refs.next().is_some() {
        return Err("more than one line names them".into());
    }
    let v: Value = serde_json::from_str(line).map_err(|e| format!("a bad line {line:?}: {e}"))?;
    if v.get("kind").and_then(Value::as_str) != Some("shared") {
        return Err(format!("a bad line {line:?}"));
    }
    let name = v
        .get("base")
        .and_then(Value::as_str)
        .filter(|n| {
            !n.is_empty()
                && !n.starts_with('.')
                && n.ends_with(".jsonl")
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
        .ok_or_else(|| format!("a bad name in {line:?}"))?;
    let want = v
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no sha256 in {line:?}"))?;
    let drop: Vec<u64> = v
        .get("drop")
        .and_then(Value::as_array)
        .and_then(|a| a.iter().map(Value::as_u64).collect())
        .ok_or_else(|| format!("no list of dropped lines in {line:?}"))?;
    // Each shared file is read once, by the first file that names it; the
    // others wait for it, then put their output together without the lock.
    let entry = {
        let mut cache = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache
            .entry(name.to_owned())
            .or_insert_with(|| {
                use sha2::{Digest, Sha256};
                let path = out.join("batch").join(name);
                std::sync::Arc::new(
                    std::fs::read_to_string(&path)
                        .map(|t| {
                            let sha = hex::encode(Sha256::digest(t.as_bytes()));
                            (sha, t)
                        })
                        .map_err(|e| format!("{path}: {e}")),
                )
            })
            .clone()
    };
    let (sha, raw) = entry.as_ref().as_ref().map_err(Clone::clone)?;
    if sha != want {
        return Err(format!(
            "batch/{name} does not have the sha256 the file's output names"
        ));
    }
    let mut text = if drop.is_empty() {
        let mut s = String::with_capacity(raw.len() + own.len() + 1);
        s.push_str(raw);
        if !raw.is_empty() && !raw.ends_with('\n') {
            s.push('\n');
        }
        s
    } else {
        let lines: Vec<&str> = raw.lines().collect();
        let mut keep = vec![true; lines.len()];
        for i in drop {
            let slot = usize::try_from(i)
                .ok()
                .and_then(|i| keep.get_mut(i))
                .ok_or_else(|| format!("batch/{name} has no line {i}"))?;
            *slot = false;
        }
        let mut s = String::with_capacity(raw.len() + own.len() + 1);
        for (l, k) in lines.iter().zip(keep) {
            if k {
                s.push_str(l);
                s.push('\n');
            }
        }
        s
    };
    for l in own.lines().filter(|l| !std::ptr::eq(*l, line)) {
        text.push_str(l);
        text.push('\n');
    }
    Ok(Some((name.to_owned(), text)))
}

/// A result that failed (a test failed or errored).
fn failed(o: &Observed) -> bool {
    o.result
        .as_ref()
        .is_some_and(|r| r.state == "failed" && r.failed > 0)
}

/// Run each file one process per file, never in batch mode (set in vci's
/// environment).
fn per_file_forced() -> bool {
    std::env::var(RAILS_PER_FILE_ENV).is_ok_and(|v| !v.is_empty() && v != "0")
}

/// Taint (prefix of) a passing result whose process did not exit 0.
const RAILS_EXIT_TAINT: &str = "vci:process-exit:";

/// A file whose test framework reported a pass is still refused when its
/// process did not exit 0 (or died from a signal): an `at_exit` handler that
/// ran after the results were reported (SimpleCov's `minimum_coverage`,
/// minitest/autorun loaded into an RSpec process, a test's own `at_exit {
/// exit 1 }`) failed the run, as it fails a plain run. Independent of the
/// exit status the collector records.
fn exit_code_must_agree(files: &mut [Observed], code: Option<i32>) {
    if code == Some(0) {
        return;
    }
    let how = code.map_or_else(
        || "was killed by a signal".to_owned(),
        |c| format!("exited {c}"),
    );
    for o in files.iter_mut() {
        // A pass with skipped tests too: those are attested when the policy
        // waives `result:skipped`.
        if o.result
            .as_ref()
            .is_some_and(|r| r.state == "passed" && r.failed == 0)
        {
            o.taints.push(format!(
                "{RAILS_EXIT_TAINT}{} (the process {how} after the test framework reported a pass: an at_exit handler such as SimpleCov's minimum_coverage failed the run)",
                code.map_or_else(|| "signal".to_owned(), |c| c.to_string())
            ));
        }
    }
}

/// A test file argument that cannot be mistaken for an option.
fn file_arg(file: &str) -> String {
    if file.starts_with('-') {
        format!("./{file}")
    } else {
        file.to_owned()
    }
}

/// Construct a [`Probe`] directly from [`DirectProbeData`] without a
/// foreground JSON serialize/deserialize round-trip, enforcing the exact same
/// validation invariants as [`parse_probe`].
fn probe_from_direct(
    data: &DirectProbeData,
    gemfile: &Utf8Path,
    rails_app: bool,
) -> Result<Probe, AdapterError> {
    let bad = |d: String| AdapterError::Parse {
        what: "Rails application probe".into(),
        detail: d,
    };
    for (k, v) in [
        ("ruby", data.ruby.as_str()),
        ("engine", data.engine.as_str()),
        ("rails", data.rails.as_str()),
        ("bundler", data.bundler.as_str()),
        ("runner", data.runner.as_str()),
    ] {
        if k == "rails" && !rails_app {
            continue;
        }
        if v.is_empty() {
            return Err(bad(format!(
                "missing {k} (is this a Rails application, or a Ruby project with a Gemfile?)"
            )));
        }
    }
    if Utf8Path::new(&data.gemfile) != gemfile {
        return Err(bad(format!(
            "Bundler used {}, not the project's {gemfile}",
            data.gemfile
        )));
    }
    let mut gems: InstalledExternals = BTreeMap::new();
    for (name, ver, _) in &data.gems {
        if name.is_empty() || ver.is_empty() {
            return Err(bad(format!("bad gem entry {name}=={ver}")));
        }
        let vs = gems.entry(name.clone()).or_default();
        if !vs.iter().any(|x| x == ver) {
            vs.push(ver.clone());
        }
    }
    let mut ruby_gems: Vec<String> = gems
        .iter()
        .flat_map(|(n, vs)| vs.iter().map(move |v| format!("{n}=={v}")))
        .collect();
    ruby_gems.sort();
    Ok(Probe {
        versions: ToolVersions {
            runner: data.runner.clone(),
            ruby: data.ruby.clone(),
            ruby_engine: data.engine.clone(),
            rails: data.rails.clone(),
            ruby_bundler: data.bundler.clone(),
            ruby_libs: data.libs.clone(),
            ruby_db: data.db.clone(),
            ruby_gems,
            ..Default::default()
        },
        gems,
        natives: BTreeMap::new(),
        db_error: None,
    })
}

fn parse_probe(line: &str, gemfile: &Utf8Path, rails_app: bool) -> Result<Probe, AdapterError> {
    let bad = |d: String| AdapterError::Parse {
        what: "Rails application probe".into(),
        detail: d,
    };
    let v: Value = serde_json::from_str(line).map_err(|e| bad(e.to_string()))?;
    let s = |k: &str| -> String {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    for k in ["ruby", "engine", "rails", "bundler", "runner"] {
        if k == "rails" && !rails_app {
            continue;
        }
        if s(k).is_empty() {
            return Err(bad(format!(
                "missing {k} (is this a Rails application, or a Ruby project with a Gemfile?)"
            )));
        }
    }
    if let Some(t) = v.get("taints").and_then(Value::as_array)
        && !t.is_empty()
    {
        let t: Vec<&str> = t.iter().filter_map(Value::as_str).collect();
        return Err(bad(format!(
            "the application cannot be attested: {}",
            t.join(", ")
        )));
    }
    let used = s("gemfile");
    if Utf8Path::new(&used) != gemfile {
        return Err(bad(format!(
            "Bundler used {used}, not the project's {gemfile}"
        )));
    }
    let mut gems: InstalledExternals = BTreeMap::new();
    for g in v
        .get("gems")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("missing gems".into()))?
    {
        let name = g.get("name").and_then(Value::as_str).unwrap_or_default();
        let ver = g.get("version").and_then(Value::as_str).unwrap_or_default();
        if name.is_empty() || ver.is_empty() {
            return Err(bad(format!("bad gem entry {g}")));
        }
        let vs = gems.entry(name.to_owned()).or_default();
        if !vs.iter().any(|x| x == ver) {
            vs.push(ver.to_owned());
        }
    }
    let mut ruby_gems: Vec<String> = gems
        .iter()
        .flat_map(|(n, vs)| vs.iter().map(move |v| format!("{n}=={v}")))
        .collect();
    ruby_gems.sort();
    // Native libraries the application opened through FFI while it booted
    // (`native:<file name>` -> `sha256:<hex>`): a test file that recorded one
    // is checked against what this process opens, like a gem. Not part of
    // the toolchain's bundle list.
    let mut natives: InstalledExternals = BTreeMap::new();
    if let Some(list) = v.get("natives").and_then(Value::as_array) {
        for n in list {
            let name = n.get("name").and_then(Value::as_str).unwrap_or_default();
            let ver = n.get("version").and_then(Value::as_str).unwrap_or_default();
            if !name.starts_with("native:") || ver.is_empty() {
                return Err(bad(format!("bad native library entry {n}")));
            }
            let vs = natives.entry(name.to_owned()).or_default();
            if !vs.iter().any(|x| x == ver) {
                vs.push(ver.to_owned());
            }
        }
    }
    // The probe without booting reports `"db": null` (and why) when it could
    // not read config/database.yml without the application.
    let db_error = match v.get("db") {
        Some(Value::Null) => Some(
            v.get("dbError")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
        ),
        _ => None,
    };
    Ok(Probe {
        versions: ToolVersions {
            runner: s("runner"),
            ruby: s("ruby"),
            ruby_engine: s("engine"),
            rails: s("rails"),
            ruby_bundler: s("bundler"),
            ruby_libs: s("libs"),
            ruby_db: s("db"),
            ruby_gems,
            ..Default::default()
        },
        gems,
        natives,
        db_error,
    })
}

/// Where the toolchain read without booting the application (`light`)
/// differs from the booted application's (`booted`), as `what: without
/// booting X, booted Y`.
fn probe_differences(light: &Probe, booted: &Probe) -> Vec<String> {
    let (l, b) = (&light.versions, &booted.versions);
    let mut out = Vec::new();
    for (what, x, y) in [
        ("ruby", &l.ruby, &b.ruby),
        ("ruby engine", &l.ruby_engine, &b.ruby_engine),
        ("rails", &l.rails, &b.rails),
        ("bundler", &l.ruby_bundler, &b.ruby_bundler),
        ("test frameworks", &l.runner, &b.runner),
        ("libraries", &l.ruby_libs, &b.ruby_libs),
        ("database adapters", &l.ruby_db, &b.ruby_db),
    ] {
        if x != y {
            out.push(format!("{what}: without booting {x:?}, booted {y:?}"));
        }
    }
    if l.ruby_gems != b.ruby_gems || light.gems != booted.gems {
        let only = |a: &[String], z: &[String]| -> Vec<String> {
            a.iter().filter(|g| !z.contains(g)).cloned().collect()
        };
        out.push(format!(
            "bundle: without booting only {:?}, booted only {:?}",
            only(&l.ruby_gems, &b.ruby_gems),
            only(&b.ruby_gems, &l.ruby_gems)
        ));
    }
    out
}

/// Tab-separated expected light-probe fields for batch fail-fast in Ruby
/// (`VCI_LIGHT_PROBE_FILE`).
fn format_light_probe(light: &Probe, gemfile: &Utf8Path) -> String {
    let v = &light.versions;
    let mut out = String::new();
    for (k, val) in [
        ("ruby", v.ruby.as_str()),
        ("engine", v.ruby_engine.as_str()),
        ("rails", v.rails.as_str()),
        ("bundler", v.ruby_bundler.as_str()),
        ("runner", v.runner.as_str()),
        ("libs", v.ruby_libs.as_str()),
        ("db", v.ruby_db.as_str()),
        ("gemfile", gemfile.as_str()),
    ] {
        out.push_str(k);
        out.push('\t');
        out.push_str(val);
        out.push('\n');
    }
    for g in &v.ruby_gems {
        out.push_str("gem\t");
        out.push_str(g);
        out.push('\n');
    }
    out
}

const RAILS_LIGHT_CACHE_BUCKET: &str = "rails-light-v3";
const RAILS_LIGHT_WARM_CACHE_BUCKET: &str = "rails-light-warm-v1";
const RAILS_LIGHT_WARM_SCHEMA: u32 = 4;

fn plan_recheck_enabled(env: &ChildEnv) -> bool {
    let is_on = |v: Option<OsString>| v.is_some_and(|s| !s.is_empty() && s != OsStr::new("0"));
    is_on(env_var_pub(env, "VCI_PLAN_RECHECK")) || is_on(std::env::var_os("VCI_PLAN_RECHECK"))
}

mod warm_compact_stat {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::StatFingerprint;

    type Tuple = (u64, u64, u64, i64, u32, i64, u32, u32);

    pub(super) fn serialize<S: Serializer>(st: &StatFingerprint, s: S) -> Result<S::Ok, S::Error> {
        let t: Tuple = (
            st.dev,
            st.ino,
            st.size,
            st.mtime_sec,
            st.mtime_nsec,
            st.ctime_sec,
            st.ctime_nsec,
            st.mode,
        );
        t.serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<StatFingerprint, D::Error> {
        let (dev, ino, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, mode) =
            Tuple::deserialize(d)?;
        Ok(StatFingerprint {
            dev,
            ino,
            size,
            mtime_sec,
            mtime_nsec,
            ctime_sec,
            ctime_nsec,
            mode,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum WarmStatCheck {
    #[serde(rename = "f")]
    RegularFile(String, #[serde(with = "warm_compact_stat")] StatFingerprint),
    #[serde(rename = "d")]
    Dir(String, #[serde(with = "warm_compact_stat")] StatFingerprint),
    #[serde(rename = "a")]
    Absent(String),
    #[serde(rename = "e")]
    ExistsNonSymlink(String),
}

impl WarmStatCheck {
    fn path(&self) -> &str {
        match self {
            Self::RegularFile(p, _)
            | Self::Dir(p, _)
            | Self::Absent(p)
            | Self::ExistsNonSymlink(p) => p,
        }
    }

    fn verify_with_result(&self, written_at_sec: i64, now: i64, res: &WarmLstatResult) -> bool {
        match self {
            Self::RegularFile(_, exp) => {
                exp.ino != 0
                    && !is_stat_racy(exp, written_at_sec)
                    && !is_stat_racy(exp, now)
                    && matches!(res, WarmLstatResult::RegularFile(st) if st == exp)
            }
            Self::Dir(_, exp) => {
                exp.ino != 0
                    && !is_stat_racy(exp, written_at_sec)
                    && !is_stat_racy(exp, now)
                    && matches!(res, WarmLstatResult::Dir(st) if st == exp)
            }
            Self::Absent(_) => matches!(res, WarmLstatResult::Absent),
            Self::ExistsNonSymlink(_) => {
                matches!(
                    res,
                    WarmLstatResult::Dir(_) | WarmLstatResult::RegularFile(_)
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WarmExternalStat {
    p: String,
    #[serde(with = "warm_compact_stat")]
    s: StatFingerprint,
}

/// Parent-directory stamp folding `>= 2` non-symlink external regular files
/// living directly in a read-only, non-user-writable system/toolchain library
/// directory (e.g. `/usr/lib/x86_64-linux-gnu`). Under read-only `vci plan`
/// with `VCI_PLAN_RECHECK` unset, validating `lstat(d) == Dir(s)` replaces
/// per-file `statx` calls; under `VCI_PLAN_RECHECK=1` (or outside snapshot
/// mode), folding is strictly bypassed and every entry in `members` is
/// re-statted individually.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FoldedExternalDir {
    d: String,
    #[serde(with = "warm_compact_stat")]
    s: StatFingerprint,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    members: Vec<WarmExternalStat>,
}

/// Parent-directory stamp folding `>= 2` sibling `Absent` / `ExistsNonSymlink`
/// shared checks whose direct entry (or shallowest absent ancestor) sits in
/// the same non-symlink parent directory (e.g. `<repo>/.git` + `<repo>/.bundle`,
/// `<exe_dir>/ruby` + `<exe_dir>/share`, `$HOME/.bundle` + `$HOME/.gemrc`).
/// Under `VCI_PLAN_RECHECK=1` (or outside snapshot mode), folding is strictly
/// bypassed and every check in `checks` is re-verified individually.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FoldedSharedDir {
    d: String,
    #[serde(with = "warm_compact_stat")]
    s: StatFingerprint,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    checks: Vec<WarmStatCheck>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RailsLightWarmEnvelope {
    schema: u32,
    written_at_sec: i64,
    project_dir: String,
    origin_gemfile: String,
    rails_app: bool,
    probe_line: String,
    #[serde(with = "warm_compact_stat")]
    project_dir_stat: StatFingerprint,
    project_entries: Vec<String>,
    ruby_check: RubyExecWarmWitness,
    probe_script_path: String,
    #[serde(with = "warm_compact_stat")]
    probe_script_stat: StatFingerprint,
    local_checks: Vec<WarmStatCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folded_local_dirs: Vec<FoldedSharedDir>,
    shared_checks: Vec<WarmStatCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folded_shared_dirs: Vec<FoldedSharedDir>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folded_toolchain_dirs: Vec<WarmStatCheck>,
    tracked_external_stats: Vec<WarmExternalStat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folded_external_dirs: Vec<FoldedExternalDir>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    ruby_folded_under_ext_dir: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    absent_zoneinfo: Vec<String>,
}

struct WarmEnvelopeBuildCtx {
    dirs: Vec<Utf8PathBuf>,
    key: String,
    project_dir: Utf8PathBuf,
    repo_root: Utf8PathBuf,
    rails_app: bool,
    project_dir_stat: StatFingerprint,
    project_entries: Arc<BTreeSet<OsString>>,
    ruby_witness: RubyExecWarmWitness,
    probe_script_path: Utf8PathBuf,
    probe_script_stat: StatFingerprint,
    has_explicit_collector: bool,
    warm_local: WarmLocalInputs,
}

#[cfg(test)]
fn rails_light_warm_hit_counts() -> &'static std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()))
}

fn rails_light_warm_cache_key(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    ruby: &OsStr,
    runner: Option<RailsRunner>,
    collector: Option<&Utf8Path>,
    env: &ChildEnv,
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-light-warm-v1\0");
    h.update(RAILS_LIGHT_WARM_SCHEMA.to_le_bytes());
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0");
    h.update(raw_project_dir.as_str().as_bytes());
    h.update(b"\0");
    h.update(ruby.as_encoded_bytes());
    h.update(b"\0");
    match runner {
        None => h.update(b"auto\0"),
        Some(RailsRunner::Minitest) => h.update(b"minitest\0"),
        Some(RailsRunner::Rspec) => h.update(b"rspec\0"),
    }
    if let Some(c) = collector {
        h.update(b"C");
        h.update(c.as_str().as_bytes());
    }
    h.update(b"\0");
    if let Some(v) = std::env::var_os(RUBY_COLLECTOR_ENV) {
        h.update(b"E");
        h.update(v.as_encoded_bytes());
    }
    h.update(b"\0");
    if let Some(exe) = current_exe_utf8_cached() {
        h.update(exe.as_str().as_bytes());
    }
    h.update(b"\0");
    if let Some(path) = env_var_pub(env, "PATH") {
        h.update(path.as_encoded_bytes());
    }
    h.update(b"\0");
    RailsAdapter::hash_light_probe_env(&mut h, env, false);
    hex::encode(h.finalize())
}

fn record_optional_file_warm_watch(
    path: &Path,
    present: bool,
    is_two_level: bool,
    shared_dir_stats: Option<&FxHashMap<PathBuf, Option<(StatFingerprint, bool)>>>,
    warm: &mut WarmLocalInputs,
) {
    let Some(path_str) = path.to_str() else {
        warm.warm_ok = false;
        return;
    };
    if !present {
        if is_two_level {
            let Some(parent) = path.parent() else {
                warm.warm_ok = false;
                return;
            };
            let Some(parent_str) = parent.to_str() else {
                warm.warm_ok = false;
                return;
            };
            if let Some(memo) = shared_dir_stats
                && let Some(entry) = memo.get(parent)
            {
                match entry {
                    None => {
                        warm.shared_checks
                            .push(WarmStatCheck::Absent(parent_str.to_owned()));
                    }
                    Some((pst, true)) if pst.ino != 0 => {
                        warm.shared_checks
                            .push(WarmStatCheck::Dir(parent_str.to_owned(), pst.clone()));
                    }
                    _ => {
                        warm.warm_ok = false;
                    }
                }
                return;
            }
            match warm_lstat_shared(parent) {
                WarmLstatResult::Absent => {
                    warm.shared_checks
                        .push(WarmStatCheck::Absent(parent_str.to_owned()));
                }
                WarmLstatResult::Dir(pst) if pst.ino != 0 => {
                    warm.shared_checks
                        .push(WarmStatCheck::Dir(parent_str.to_owned(), pst));
                }
                _ => {
                    warm.warm_ok = false;
                }
            }
        } else {
            warm.shared_checks
                .push(WarmStatCheck::Absent(path_str.to_owned()));
        }
        return;
    }

    if is_two_level {
        let Some(parent) = path.parent() else {
            warm.warm_ok = false;
            return;
        };
        let Some(parent_str) = parent.to_str() else {
            warm.warm_ok = false;
            return;
        };
        match warm_lstat_shared(parent) {
            WarmLstatResult::Dir(pst) if pst.ino != 0 => {
                warm.shared_checks
                    .push(WarmStatCheck::Dir(parent_str.to_owned(), pst));
            }
            _ => {
                warm.warm_ok = false;
                return;
            }
        }
    }
    match warm_lstat_shared(path) {
        WarmLstatResult::RegularFile(fst) if fst.ino != 0 => {
            warm.shared_checks
                .push(WarmStatCheck::RegularFile(path_str.to_owned(), fst));
        }
        _ => {
            warm.warm_ok = false;
        }
    }
}

fn push_unique_warm_check(
    out: &mut Vec<WarmStatCheck>,
    seen: &mut BTreeMap<String, WarmStatCheck>,
    chk: WarmStatCheck,
) -> bool {
    let key = chk.path().to_owned();
    if let Some(prev) = seen.get(&key) {
        return prev == &chk;
    }
    seen.insert(key, chk.clone());
    out.push(chk);
    true
}

fn push_unique_external_stat(
    out: &mut Vec<WarmExternalStat>,
    seen: &mut BTreeMap<String, StatFingerprint>,
    path: String,
    stat: StatFingerprint,
) -> bool {
    if let Some(prev) = seen.get(&path) {
        return prev == &stat;
    }
    seen.insert(path.clone(), stat.clone());
    out.push(WarmExternalStat { p: path, s: stat });
    true
}

/// Single-`lstat` check for a readonly external system/toolchain directory:
/// returns `Some((st, allowed))` with at most one `symlink_metadata` call
/// (zero syscalls on snapshot-wave cache hit, including directories seeded via
/// `warm_lstat_live`, `open_dir_and_read`, or `CanonCache`) and seeds
/// `RailsWarmStatWave` + the shared owner cache so sibling `rails`/`rspec`
/// projects never re-stat it.
fn lstat_readonly_external_dir_live(dir: &Path) -> Option<(StatFingerprint, bool)> {
    if !is_readonly_external_sys_prefix(dir) {
        return None;
    }
    #[cfg(unix)]
    {
        if let Some(root) = readonly_toolchain_fold_root(dir) {
            register_warm_parent_root_if_plan_wave(&root);
        }
        if let Some(cached_st) =
            active_rails_warm_stat_wave().and_then(|wave| wave.get_verified_dir_fp(dir))
            && let Some(hit) = lookup_readonly_external_dir_owner(dir, &cached_st)
        {
            return Some((cached_st, hit));
        }
        let WarmLstatResult::Dir(st) = warm_lstat_shared(dir) else {
            return None;
        };
        if let Some(allowed) = lookup_readonly_external_dir_owner(dir, &st) {
            return Some((st, allowed));
        }
        let (live_st, uid) = crate::rails_probe::warm_lstat_dir_with_uid_live(dir)?;
        seed_warm_lstat_if_plan_wave(dir, WarmLstatResult::Dir(live_st.clone()));
        let allowed = seed_readonly_external_dir_owner(dir, &live_st, uid);
        Some((live_st, allowed))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

#[cfg(test)]
fn is_foldable_readonly_external_dir(dir: &Path, st: &StatFingerprint) -> bool {
    if !is_readonly_external_sys_prefix(dir) || st.ino == 0 || (st.mode & 0o002) != 0 {
        return false;
    }
    #[cfg(unix)]
    {
        if let Some(hit) = lookup_readonly_external_dir_owner(dir, st) {
            return hit;
        }
        lstat_readonly_external_dir_live(dir).is_some_and(|(_, allowed)| allowed)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, st);
        false
    }
}

/// Returns an immutable system/hosted-toolcache Ruby toolchain or gem-tree
/// root directory (`/opt/hostedtoolcache/<tool>/<version>/<arch>`,
/// `/usr/lib/ruby`, `/usr/lib64/ruby`, or `/usr/local/lib/ruby`) when `path`
/// lies strictly beneath one, so dispersed read-only Ruby stdlib, runtime
/// DSO, and Bundler gem files fold under a single root-owned non-writable
/// directory stamp when `VCI_PLAN_RECHECK` is unset.
fn readonly_toolchain_fold_root(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut comps = path.components();
    let Component::RootDir = comps.next()? else {
        return None;
    };
    let Component::Normal(c1) = comps.next()? else {
        return None;
    };
    let Component::Normal(c2) = comps.next()? else {
        return None;
    };
    if c1 == OsStr::new("opt") && c2 == OsStr::new("hostedtoolcache") {
        let Component::Normal(tool) = comps.next()? else {
            return None;
        };
        let Component::Normal(version) = comps.next()? else {
            return None;
        };
        let Component::Normal(arch) = comps.next()? else {
            return None;
        };
        // Must have at least one component strictly beneath `<arch>`.
        comps.next()?;
        let mut root = PathBuf::from("/");
        root.push(c1);
        root.push(c2);
        root.push(tool);
        root.push(version);
        root.push(arch);
        return Some(root);
    }
    if c1 == OsStr::new("usr") && (c2 == OsStr::new("lib") || c2 == OsStr::new("lib64")) {
        let Component::Normal(c3) = comps.next()? else {
            return None;
        };
        if c3 == OsStr::new("ruby") {
            // Must have at least one component strictly beneath `/usr/lib{,64}/ruby`.
            comps.next()?;
            let mut root = PathBuf::from("/");
            root.push(c1);
            root.push(c2);
            root.push(c3);
            return Some(root);
        }
    } else if c1 == OsStr::new("usr") && c2 == OsStr::new("local") {
        let Component::Normal(c3) = comps.next()? else {
            return None;
        };
        let Component::Normal(c4) = comps.next()? else {
            return None;
        };
        if (c3 == OsStr::new("lib") || c3 == OsStr::new("lib64")) && c4 == OsStr::new("ruby") {
            comps.next()?;
            let mut root = PathBuf::from("/");
            root.push(c1);
            root.push(c2);
            root.push(c3);
            root.push(c4);
            return Some(root);
        }
    }
    None
}

fn verify_readonly_dir_chain<F, L>(
    root: &Path,
    leaf_dir: &Path,
    check_stat: &F,
    lstat_dir: &L,
    cache: &mut BTreeMap<PathBuf, bool>,
) -> bool
where
    F: Fn(&StatFingerprint) -> bool,
    L: Fn(&Path) -> Option<(StatFingerprint, bool)>,
{
    if !leaf_dir.starts_with(root) {
        return false;
    }
    let mut to_check = Vec::new();
    let mut cur = leaf_dir;
    while cur != root {
        if let Some(&ok) = cache.get(cur) {
            if !ok {
                return false;
            }
            break;
        }
        to_check.push(cur.to_path_buf());
        let Some(p) = cur.parent() else {
            return false;
        };
        cur = p;
    }
    for d in to_check.into_iter().rev() {
        let ok = matches!(
            lstat_dir(&d),
            Some((ref st, true)) if check_stat(st)
        );
        cache.insert(d, ok);
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
fn fold_external_stats_into_dirs<F, A>(
    stats: Vec<WarmExternalStat>,
    non_symlink_hint: Option<&FxHashSet<String>>,
    check_stat: &F,
    allow_dir: A,
) -> (Vec<WarmExternalStat>, Vec<FoldedExternalDir>)
where
    F: Fn(&StatFingerprint) -> bool,
    A: Fn(&Path, &StatFingerprint) -> bool,
{
    let lstat_dir = |dir: &Path| {
        let WarmLstatResult::Dir(pst) = warm_lstat_shared(dir) else {
            return None;
        };
        let allowed = allow_dir(dir, &pst);
        Some((pst, allowed))
    };
    fold_external_stats_into_dirs_with_toolchain_root(
        stats,
        non_symlink_hint,
        check_stat,
        &lstat_dir,
        readonly_toolchain_fold_root,
    )
}

fn fold_external_stats_into_dirs_with_toolchain_root<F, L, R>(
    stats: Vec<WarmExternalStat>,
    non_symlink_hint: Option<&FxHashSet<String>>,
    check_stat: &F,
    lstat_dir: &L,
    toolchain_root_for: R,
) -> (Vec<WarmExternalStat>, Vec<FoldedExternalDir>)
where
    F: Fn(&StatFingerprint) -> bool,
    L: Fn(&Path) -> Option<(StatFingerprint, bool)>,
    R: Fn(&Path) -> Option<PathBuf>,
{
    let mut by_parent: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (idx, ext) in stats.iter().enumerate() {
        if let Some(parent) = Path::new(&ext.p).parent()
            && !parent.as_os_str().is_empty()
        {
            by_parent.entry(parent.to_path_buf()).or_default().push(idx);
        }
    }

    let mut folded_indices = vec![false; stats.len()];
    let mut folded_dirs = Vec::new();
    for (parent, indices) in by_parent {
        if indices.len() < 2 {
            continue;
        }
        let Some(parent_str) = parent.to_str() else {
            continue;
        };
        let Some((pst, true)) = lstat_dir(&parent) else {
            continue;
        };
        if !check_stat(&pst) {
            continue;
        }
        // Only fold direct non-symlink regular files whose `lstat` matches the
        // tracked stat so symlinks targeting another directory stay checked
        // individually.
        let mut eligible = Vec::with_capacity(indices.len());
        for idx in indices {
            let ext = &stats[idx];
            let confirmed_non_symlink = non_symlink_hint.is_some_and(|h| h.contains(&ext.p))
                || matches!(
                    warm_lstat_shared(Path::new(&ext.p)),
                    WarmLstatResult::RegularFile(ref lst) if lst == &ext.s
                );
            if confirmed_non_symlink {
                eligible.push(idx);
            }
        }
        if eligible.len() < 2 {
            continue;
        }
        let mut members = Vec::with_capacity(eligible.len());
        for idx in eligible {
            folded_indices[idx] = true;
            members.push(stats[idx].clone());
        }
        folded_dirs.push(FoldedExternalDir {
            d: parent_str.to_owned(),
            s: pst,
            members,
        });
    }

    // Pass 2: fold remaining dispersed non-symlink entries beneath the same
    // immutable root-owned toolchain installation root (e.g.,
    // `/opt/hostedtoolcache/Ruby/3.4.9/x64` holding `libruby.so`, `psych.so`,
    // `encdb.so`, `transdb.so`, and default `bundler`) after verifying every
    // intermediate directory along the chain is a non-symlink readonly dir.
    let mut by_toolchain_root: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (idx, ext) in stats.iter().enumerate() {
        if folded_indices[idx] {
            continue;
        }
        if let Some(root) = toolchain_root_for(Path::new(&ext.p)) {
            by_toolchain_root.entry(root).or_default().push(idx);
        }
    }
    let mut dir_chain_cache: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for (root, indices) in by_toolchain_root {
        if indices.len() < 2 {
            continue;
        }
        let Some(root_str) = root.to_str() else {
            continue;
        };
        let Some((root_st, true)) = lstat_dir(&root) else {
            continue;
        };
        if !check_stat(&root_st) {
            continue;
        }
        dir_chain_cache.insert(root.clone(), true);
        // Register the immutable toolchain root in the shared wave's canonical
        // dir-fd table and batch-prewarm every intermediate directory beneath
        // `root` in one singleflight `lstat_batch` so sibling `rails` + `rspec`
        // waves coalesce all Ruby/Bundler/gem-root ancestor lstats via one
        // shared `O_PATH` dir-fd instead of sequential `AT_FDCWD` walks.
        if let Some(wave) = active_rails_warm_stat_wave()
            && !wave.is_bypass()
        {
            wave.register_parent_root(&root);
            let mut chain_dirs: Vec<PathBuf> = Vec::new();
            let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
            for &idx in &indices {
                let mut cur = Path::new(&stats[idx].p).parent();
                while let Some(d) = cur {
                    if d == root.as_path() || !d.starts_with(&root) {
                        break;
                    }
                    if seen_dirs.insert(d.to_path_buf()) {
                        chain_dirs.push(d.to_path_buf());
                    }
                    cur = d.parent();
                }
            }
            if !chain_dirs.is_empty() {
                let _ = wave.lstat_batch(&chain_dirs);
            }
        }
        let mut eligible = Vec::with_capacity(indices.len());
        for idx in indices {
            let ext = &stats[idx];
            let p = Path::new(&ext.p);
            let Some(parent) = p.parent() else {
                continue;
            };
            if !verify_readonly_dir_chain(
                &root,
                parent,
                check_stat,
                lstat_dir,
                &mut dir_chain_cache,
            ) {
                continue;
            }
            let confirmed_non_symlink = non_symlink_hint.is_some_and(|h| h.contains(&ext.p))
                || matches!(
                    warm_lstat_shared(p),
                    WarmLstatResult::RegularFile(ref lst) | WarmLstatResult::Dir(ref lst)
                        if lst == &ext.s
                );
            if confirmed_non_symlink {
                eligible.push(idx);
            }
        }
        if eligible.len() < 2 {
            continue;
        }
        let mut members = Vec::with_capacity(eligible.len());
        for idx in eligible {
            folded_indices[idx] = true;
            members.push(stats[idx].clone());
        }
        folded_dirs.push(FoldedExternalDir {
            d: root_str.to_owned(),
            s: root_st,
            members,
        });
    }

    let remaining = stats
        .into_iter()
        .enumerate()
        .filter_map(|(i, ext)| (!folded_indices[i]).then_some(ext))
        .collect();
    (remaining, folded_dirs)
}

fn can_fold_ruby_under_ext_dirs<F, L>(
    ruby_witness: &RubyExecWarmWitness,
    folded_external_dirs: &[FoldedExternalDir],
    check_stat: &F,
    lstat_dir: &L,
) -> bool
where
    F: Fn(&StatFingerprint) -> bool,
    L: Fn(&Path) -> Option<(StatFingerprint, bool)>,
{
    if ruby_witness.resolved_path.is_empty()
        || ruby_witness.resolved_path != ruby_witness.canonical_path
        || ruby_witness.resolved_parent_dev_ino.is_none()
        || (ruby_witness.stat.mode & 0o111) == 0
    {
        return false;
    }
    let resolved = Path::new(&ruby_witness.resolved_path);
    let Some(parent) = resolved.parent() else {
        return false;
    };
    let Some(fd) = folded_external_dirs
        .iter()
        .find(|fd| parent.starts_with(Path::new(&fd.d)))
    else {
        return false;
    };
    let root = Path::new(&fd.d);
    let mut cache = BTreeMap::new();
    cache.insert(root.to_path_buf(), true);
    if !verify_readonly_dir_chain(root, parent, check_stat, lstat_dir, &mut cache) {
        return false;
    }
    matches!(
        warm_lstat_shared(resolved),
        WarmLstatResult::RegularFile(ref st) if st == &ruby_witness.stat
    )
}

fn shallowest_absent_parent_dir(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    // Zero-syscall fast jump: if an ancestor of `path` is already cached as
    // `Absent` in the active snapshot wave (e.g. from top-down collector
    // probing), jump straight to the shallowest cached `Absent` ancestor
    // instead of issuing redundant intermediate `ENOENT` `statx` calls.
    if rails_readonly_plan_snapshot_mode()
        && let Some(wave) = active_rails_warm_stat_wave()
    {
        let mut probe = path;
        while let Some(parent) = probe.parent() {
            if parent.as_os_str().is_empty() || parent == probe {
                break;
            }
            if matches!(
                wave.lookup_cached_lstat(parent),
                Some(WarmLstatResult::Absent)
            ) {
                cur = parent;
            }
            probe = parent;
        }
    }
    loop {
        let parent = cur.parent()?;
        if parent.as_os_str().is_empty() || parent == cur {
            return None;
        }
        match warm_lstat_shared(parent) {
            WarmLstatResult::Dir(_) => return Some(parent.to_path_buf()),
            WarmLstatResult::Absent => cur = parent,
            _ => return None,
        }
    }
}

/// Fold direct non-symlink `Absent` and `ExistsNonSymlink` project-local checks
/// under already-verified non-racy `project_dir` or `local_checks` `Dir` stamps
/// (or a shared non-racy in-project parent directory with `>= 2` eligible
/// checks).
///
/// Soundness invariant: NEVER folds `WarmStatCheck::RegularFile` or
/// `WarmStatCheck::Dir` entries, because in-place edits (`O_WRONLY|O_TRUNC`)
/// Pre-count valid fold ancestor candidates across eligible checks so
/// `WarmStatCheck::Absent(p)` entries whose ancestors are neither already
/// watched nor shared with any other eligible check skip wasted live
/// `shallowest_absent_parent_dir` `lstat` calls.
fn count_foldable_ancestors<'a, P>(
    checks: &'a [WarmStatCheck],
    is_allowed_parent: &P,
) -> FxHashMap<&'a Path, usize>
where
    P: Fn(&Path) -> bool,
{
    let mut counts: FxHashMap<&'a Path, usize> = FxHashMap::default();
    for chk in checks {
        match chk {
            WarmStatCheck::ExistsNonSymlink(p) => {
                if let Some(parent) = Path::new(p).parent()
                    && is_allowed_parent(parent)
                {
                    *counts.entry(parent).or_insert(0) += 1;
                }
            }
            WarmStatCheck::Absent(p) => {
                for anc in Path::new(p).ancestors().skip(1) {
                    if !is_allowed_parent(anc) {
                        break;
                    }
                    *counts.entry(anc).or_insert(0) += 1;
                }
            }
            WarmStatCheck::RegularFile(_, _) | WarmStatCheck::Dir(_, _) => {}
        }
    }
    counts
}

fn collect_known_existing_dirs<'a, P>(
    checks: &'a [WarmStatCheck],
    extra_existing_path: Option<&'a Path>,
    already_watched_dirs: &'a BTreeMap<PathBuf, StatFingerprint>,
    is_allowed_parent: &P,
) -> BTreeSet<&'a Path>
where
    P: Fn(&Path) -> bool,
{
    let mut dirs: BTreeSet<&'a Path> = BTreeSet::new();
    let mut mark_ancestors = |p: &'a Path, include_self: bool| {
        for anc in p.ancestors().skip(usize::from(!include_self)) {
            if !is_allowed_parent(anc) {
                break;
            }
            if !dirs.insert(anc) {
                break;
            }
        }
    };
    if let Some(p) = extra_existing_path {
        mark_ancestors(p, true);
    }
    for watched in already_watched_dirs.keys() {
        mark_ancestors(watched.as_path(), true);
    }
    for chk in checks {
        match chk {
            WarmStatCheck::Dir(p, _) => mark_ancestors(Path::new(p), true),
            WarmStatCheck::RegularFile(p, _) | WarmStatCheck::ExistsNonSymlink(p) => {
                mark_ancestors(Path::new(p), false);
            }
            WarmStatCheck::Absent(_) => {}
        }
    }
    dirs
}

fn absent_has_foldable_ancestor<P>(
    path: &Path,
    already_watched_dirs: &BTreeMap<PathBuf, StatFingerprint>,
    known_existing_dirs: &BTreeSet<&Path>,
    ancestor_counts: &FxHashMap<&Path, usize>,
    is_allowed_parent: &P,
) -> bool
where
    P: Fn(&Path) -> bool,
{
    for anc in path.ancestors().skip(1) {
        if !is_allowed_parent(anc) {
            break;
        }
        if already_watched_dirs.contains_key(anc)
            || ancestor_counts.get(anc).copied().unwrap_or(0) >= 2
        {
            return true;
        }
        // Once we reach a directory already known to exist, `shallowest_absent_parent_dir`
        // cannot climb past it; checking higher ancestors would only trigger a dead `lstat`.
        if known_existing_dirs.contains(anc) {
            break;
        }
    }
    false
}

/// to a regular file in a user-writable directory leave the parent directory's
/// `(dev, ino, size, mtime, ctime)` unchanged on POSIX/Linux.
fn fold_local_checks_into_dirs<F>(
    checks: Vec<WarmStatCheck>,
    project_dir: &Path,
    project_dir_stat: &StatFingerprint,
    check_stat: &F,
) -> (Vec<WarmStatCheck>, Vec<FoldedSharedDir>)
where
    F: Fn(&StatFingerprint) -> bool,
{
    let mut already_watched_dirs: BTreeMap<PathBuf, StatFingerprint> = BTreeMap::new();
    if check_stat(project_dir_stat) {
        already_watched_dirs.insert(project_dir.to_path_buf(), project_dir_stat.clone());
    }
    for chk in &checks {
        if let WarmStatCheck::Dir(p, st) = chk
            && check_stat(st)
        {
            already_watched_dirs.insert(PathBuf::from(p), st.clone());
        }
    }

    let is_allowed_parent = |parent: &Path| parent.starts_with(project_dir);
    let ancestor_counts = count_foldable_ancestors(&checks, &is_allowed_parent);
    let known_existing_dirs = collect_known_existing_dirs(
        &checks,
        Some(project_dir),
        &already_watched_dirs,
        &is_allowed_parent,
    );

    let mut by_parent: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (idx, chk) in checks.iter().enumerate() {
        let parent = match chk {
            WarmStatCheck::ExistsNonSymlink(p) => Path::new(p).parent().map(Path::to_path_buf),
            WarmStatCheck::Absent(p) => {
                let path = Path::new(p);
                if absent_has_foldable_ancestor(
                    path,
                    &already_watched_dirs,
                    &known_existing_dirs,
                    &ancestor_counts,
                    &is_allowed_parent,
                ) {
                    shallowest_absent_parent_dir(path)
                } else {
                    None
                }
            }
            WarmStatCheck::RegularFile(_, _) | WarmStatCheck::Dir(_, _) => None,
        };
        let Some(parent) = parent else {
            continue;
        };
        if !is_allowed_parent(&parent) {
            continue;
        }
        by_parent.entry(parent).or_default().push(idx);
    }

    let mut folded_indices = vec![false; checks.len()];
    let mut folded_dirs = Vec::new();
    for (parent, indices) in by_parent {
        let Some(parent_str) = parent.to_str() else {
            continue;
        };
        let pst = if let Some(existing) = already_watched_dirs.get(&parent) {
            existing.clone()
        } else {
            if indices.len() < 2 {
                continue;
            }
            let WarmLstatResult::Dir(st) = warm_lstat_shared(&parent) else {
                continue;
            };
            if !check_stat(&st) {
                continue;
            }
            st
        };
        let mut group = Vec::with_capacity(indices.len());
        for idx in indices {
            folded_indices[idx] = true;
            group.push(checks[idx].clone());
        }
        folded_dirs.push(FoldedSharedDir {
            d: parent_str.to_owned(),
            s: pst,
            checks: group,
        });
    }

    let remaining = checks
        .into_iter()
        .enumerate()
        .filter_map(|(i, chk)| (!folded_indices[i]).then_some(chk))
        .collect();
    (remaining, folded_dirs)
}

/// Fold `shared_checks` `WarmStatCheck::Dir` entries (e.g. system gem
/// `gems/` and `specifications/` directories) that lie strictly beneath an
/// already-verified immutable root-owned `FoldedExternalDir` toolchain root.
fn fold_toolchain_dir_checks<F, L>(
    checks: Vec<WarmStatCheck>,
    folded_external_dirs: &[FoldedExternalDir],
    check_stat: &F,
    lstat_dir: &L,
) -> (Vec<WarmStatCheck>, Vec<WarmStatCheck>)
where
    F: Fn(&StatFingerprint) -> bool,
    L: Fn(&Path) -> Option<(StatFingerprint, bool)>,
{
    if folded_external_dirs.is_empty() {
        return (checks, Vec::new());
    }
    let mut folded_indices = vec![false; checks.len()];
    let mut folded_toolchain = Vec::new();
    let mut cache: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for (idx, chk) in checks.iter().enumerate() {
        let WarmStatCheck::Dir(p, st) = chk else {
            continue;
        };
        if !check_stat(st) {
            continue;
        }
        let dir = Path::new(p);
        let Some(fd) = folded_external_dirs.iter().find(|fd| {
            let root = Path::new(&fd.d);
            dir != root && dir.starts_with(root)
        }) else {
            continue;
        };
        let root = Path::new(&fd.d);
        cache.entry(root.to_path_buf()).or_insert(true);
        if !verify_readonly_dir_chain(root, dir, check_stat, lstat_dir, &mut cache) {
            continue;
        }
        if matches!(lstat_dir(dir), Some((ref lst, true)) if lst == st) {
            folded_indices[idx] = true;
            folded_toolchain.push(chk.clone());
        }
    }
    let remaining = checks
        .into_iter()
        .enumerate()
        .filter_map(|(i, chk)| (!folded_indices[i]).then_some(chk))
        .collect();
    (remaining, folded_toolchain)
}

#[cfg(test)]
fn fold_shared_checks_into_dirs<F>(
    checks: Vec<WarmStatCheck>,
    check_stat: &F,
) -> (Vec<WarmStatCheck>, Vec<FoldedSharedDir>)
where
    F: Fn(&StatFingerprint) -> bool,
{
    fold_shared_checks_into_dirs_with_known_existing(checks, None, check_stat)
}

fn fold_shared_checks_into_dirs_with_known_existing<F>(
    checks: Vec<WarmStatCheck>,
    known_existing_anchor: Option<&Path>,
    check_stat: &F,
) -> (Vec<WarmStatCheck>, Vec<FoldedSharedDir>)
where
    F: Fn(&StatFingerprint) -> bool,
{
    let temp_dir = std::env::temp_dir();
    let mut already_watched_dirs: BTreeMap<PathBuf, StatFingerprint> = BTreeMap::new();
    for chk in &checks {
        if let WarmStatCheck::Dir(p, st) = chk
            && check_stat(st)
        {
            already_watched_dirs.insert(PathBuf::from(p), st.clone());
        }
    }
    let is_allowed_parent = |parent: &Path| {
        parent != Path::new("/") && parent != Path::new("/tmp") && parent != temp_dir
    };
    let ancestor_counts = count_foldable_ancestors(&checks, &is_allowed_parent);
    let known_existing_dirs = collect_known_existing_dirs(
        &checks,
        known_existing_anchor,
        &already_watched_dirs,
        &is_allowed_parent,
    );
    let mut by_parent: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (idx, chk) in checks.iter().enumerate() {
        let parent = match chk {
            WarmStatCheck::ExistsNonSymlink(p) => Path::new(p).parent().map(Path::to_path_buf),
            WarmStatCheck::Absent(p) => {
                let path = Path::new(p);
                if absent_has_foldable_ancestor(
                    path,
                    &already_watched_dirs,
                    &known_existing_dirs,
                    &ancestor_counts,
                    &is_allowed_parent,
                ) {
                    shallowest_absent_parent_dir(path)
                } else {
                    None
                }
            }
            WarmStatCheck::RegularFile(_, _) | WarmStatCheck::Dir(_, _) => None,
        };
        let Some(parent) = parent else {
            continue;
        };
        if !is_allowed_parent(&parent) {
            continue;
        }
        by_parent.entry(parent).or_default().push(idx);
    }

    let mut folded_indices = vec![false; checks.len()];
    let mut folded_dirs = Vec::new();
    for (parent, indices) in by_parent {
        let Some(parent_str) = parent.to_str() else {
            continue;
        };
        let pst = if let Some(existing) = already_watched_dirs.get(&parent) {
            existing.clone()
        } else {
            if indices.len() < 2 {
                continue;
            }
            let WarmLstatResult::Dir(st) = warm_lstat_shared(&parent) else {
                continue;
            };
            if !check_stat(&st) {
                continue;
            }
            st
        };
        let mut group = Vec::with_capacity(indices.len());
        for idx in indices {
            folded_indices[idx] = true;
            group.push(checks[idx].clone());
        }
        folded_dirs.push(FoldedSharedDir {
            d: parent_str.to_owned(),
            s: pst,
            checks: group,
        });
    }

    let remaining = checks
        .into_iter()
        .enumerate()
        .filter_map(|(i, chk)| (!folded_indices[i]).then_some(chk))
        .collect();
    (remaining, folded_dirs)
}

fn verify_rails_light_warm_envelope(
    entry: &RailsLightWarmEnvelope,
    project_dir: &Utf8Path,
    now: i64,
) -> Option<(Probe, StatFingerprint, Arc<BTreeSet<OsString>>)> {
    let active_wave = active_rails_warm_stat_wave();
    let allow_dir_fold = rails_readonly_plan_snapshot_mode()
        && active_wave.as_deref().is_some_and(|w| !w.is_bypass());
    verify_rails_light_warm_envelope_inner(
        entry,
        project_dir,
        now,
        active_wave.as_deref(),
        allow_dir_fold,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
fn verify_rails_light_warm_envelope_with_wave(
    entry: &RailsLightWarmEnvelope,
    project_dir: &Utf8Path,
    now: i64,
    wave: Option<&RailsWarmStatWave>,
) -> Option<(Probe, StatFingerprint, Arc<BTreeSet<OsString>>)> {
    let allow_dir_fold = wave.is_some_and(|w| !w.is_bypass());
    verify_rails_light_warm_envelope_inner(entry, project_dir, now, wave, allow_dir_fold)
}

fn verify_rails_light_warm_envelope_inner(
    entry: &RailsLightWarmEnvelope,
    project_dir: &Utf8Path,
    now: i64,
    wave: Option<&RailsWarmStatWave>,
    allow_dir_fold: bool,
) -> Option<(Probe, StatFingerprint, Arc<BTreeSet<OsString>>)> {
    if entry.schema != RAILS_LIGHT_WARM_SCHEMA
        || entry.project_dir != project_dir.as_str()
        || entry.origin_gemfile.is_empty()
        || entry.probe_line.is_empty()
    {
        return None;
    }
    if entry.project_dir_stat.ino == 0
        || is_stat_racy(&entry.project_dir_stat, entry.written_at_sec)
        || is_stat_racy(&entry.project_dir_stat, now)
        || entry.probe_script_stat.ino == 0
        || is_stat_racy(&entry.probe_script_stat, entry.written_at_sec)
        || is_stat_racy(&entry.probe_script_stat, now)
    {
        return None;
    }
    for ext in &entry.tracked_external_stats {
        if ext.s.ino == 0 || is_stat_racy(&ext.s, entry.written_at_sec) || is_stat_racy(&ext.s, now)
        {
            return None;
        }
    }
    for fd in &entry.folded_local_dirs {
        if fd.s.ino == 0 || is_stat_racy(&fd.s, entry.written_at_sec) || is_stat_racy(&fd.s, now) {
            return None;
        }
    }
    for fd in &entry.folded_shared_dirs {
        if fd.s.ino == 0 || is_stat_racy(&fd.s, entry.written_at_sec) || is_stat_racy(&fd.s, now) {
            return None;
        }
    }
    for chk in &entry.folded_toolchain_dirs {
        match chk {
            WarmStatCheck::Dir(p, st)
                if st.ino != 0
                    && !is_stat_racy(st, entry.written_at_sec)
                    && !is_stat_racy(st, now)
                    && entry.folded_external_dirs.iter().any(|fd| {
                        let root = Path::new(&fd.d);
                        let dir = Path::new(p);
                        dir != root && dir.starts_with(root)
                    }) => {}
            _ => return None,
        }
    }
    for fd in &entry.folded_external_dirs {
        if fd.s.ino == 0 || is_stat_racy(&fd.s, entry.written_at_sec) || is_stat_racy(&fd.s, now) {
            return None;
        }
        for ext in &fd.members {
            if ext.s.ino == 0
                || is_stat_racy(&ext.s, entry.written_at_sec)
                || is_stat_racy(&ext.s, now)
            {
                return None;
            }
        }
    }

    // Parent-dir folding is active only in read-only plan snapshot mode when
    // `VCI_PLAN_RECHECK` is unset (`allow_dir_fold == true`). Under
    // `VCI_PLAN_RECHECK=1` (or outside snapshot mode), every folded check and
    // member is re-verified individually while still sharing verified live
    // `lstat` proofs across sibling `rails` + `rspec` projects within the
    // active wave (`wave`). Even when no shared wave is active, route all
    // checks through a call-scoped `RailsWarmStatWave` so duplicate paths
    // within the same envelope stat at most once.
    let fallback_wave;
    let active_wave: &RailsWarmStatWave = match wave {
        Some(w) => w,
        None => {
            fallback_wave = RailsWarmStatWave::new(false);
            &fallback_wave
        }
    };
    if !active_wave.is_bypass() {
        // Register the shared parent strictly above `project_dir` (e.g. `demo/`
        // for sibling `rails-app` and `rspec-app`) and canonical Ruby/Bundler
        // toolchain roots so all warm `lstat`s across sibling `rails` + `rspec`
        // waves use relative `newfstatat` against wave-shared
        // `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` fds while still
        // catching any symlink replacement of `project_dir` itself.
        if let Some(project_parent) = project_dir.as_std_path().parent() {
            active_wave.register_parent_root(project_parent);
        }
        for fd in &entry.folded_external_dirs {
            if !fd.members.is_empty() && !allow_dir_fold {
                active_wave.register_parent_root(Path::new(&fd.d));
            }
        }
        // Only pay `openat(O_PATH) + close` for a Ruby toolchain root when
        // enough tracked external stats live beneath it to amortize the fd.
        if entry.tracked_external_stats.len() >= 10 {
            let mut last_toolchain_root: Option<PathBuf> = None;
            if let Some(root) =
                readonly_toolchain_fold_root(Path::new(&entry.ruby_check.resolved_path))
            {
                active_wave.register_parent_root(&root);
                last_toolchain_root = Some(root);
            }
            for e in &entry.tracked_external_stats {
                if let Some(root) = readonly_toolchain_fold_root(Path::new(&e.p))
                    && last_toolchain_root.as_deref() != Some(root.as_path())
                {
                    active_wave.register_parent_root(&root);
                    last_toolchain_root = Some(root);
                }
            }
        }
    }

    // 1. Validate project-local files/dirs first so modified apps fail fast.
    //    Any `RegularFile` or `Dir` entry inside `folded_local_dirs` is always
    //    re-verified individually even when `allow_dir_fold` is true (defense
    //    in depth against POSIX in-place file edits that preserve parent dir
    //    `mtime`/`ctime`).
    let mut local_paths =
        Vec::with_capacity(entry.local_checks.len() + 1 + entry.folded_local_dirs.len());
    for chk in &entry.local_checks {
        local_paths.push(PathBuf::from(chk.path()));
    }
    let project_dir_idx = local_paths.len();
    local_paths.push(project_dir.as_std_path().to_path_buf());
    let folded_local_dirs_start = local_paths.len();
    for fd in &entry.folded_local_dirs {
        local_paths.push(PathBuf::from(&fd.d));
    }
    let folded_local_checks_start = local_paths.len();
    let mut extra_local_checks: Vec<&WarmStatCheck> = Vec::new();
    for fd in &entry.folded_local_dirs {
        for chk in &fd.checks {
            let must_verify = !allow_dir_fold
                || matches!(
                    chk,
                    WarmStatCheck::RegularFile(_, _) | WarmStatCheck::Dir(_, _)
                );
            if must_verify {
                local_paths.push(PathBuf::from(chk.path()));
                extra_local_checks.push(chk);
            }
        }
    }
    let local_results = active_wave.lstat_batch(&local_paths);
    if local_results.len() != local_paths.len() {
        return None;
    }
    for (chk, res) in entry
        .local_checks
        .iter()
        .zip(&local_results[..project_dir_idx])
    {
        if !chk.verify_with_result(entry.written_at_sec, now, res) {
            return None;
        }
    }
    if !matches!(
        &local_results[project_dir_idx],
        WarmLstatResult::Dir(st) if st == &entry.project_dir_stat
    ) {
        return None;
    }
    for (fd, res) in entry
        .folded_local_dirs
        .iter()
        .zip(&local_results[folded_local_dirs_start..folded_local_checks_start])
    {
        if !matches!(res, WarmLstatResult::Dir(st) if st == &fd.s) {
            return None;
        }
    }
    for (chk, res) in extra_local_checks
        .iter()
        .zip(&local_results[folded_local_checks_start..])
    {
        if !chk.verify_with_result(entry.written_at_sec, now, res) {
            return None;
        }
    }

    // 2. Coalesce all shared lstat checks (`ruby_check`, `probe_script`,
    //    `shared_checks`, `absent_zoneinfo`, folded parent-dir stamps, and
    //    shared external `!is_in_repo` stats) through a single per-path wave
    //    singleflight `lstat_batch` so sibling `rails` + `rspec` projects share
    //    every overlapping Ruby-runtime / ancestor / external lstat via the
    //    canonical `O_PATH` dir-fd table, falling back to `stat_batch` only for
    //    symlink external entries (`WarmLstatResult::Other`). Under
    //    `VCI_PLAN_RECHECK=1` (or outside snapshot mode), every member of every
    //    `folded_external_dirs` is also re-verified individually.
    let recheck_folded_shared_count: usize = if allow_dir_fold {
        0
    } else {
        entry
            .folded_shared_dirs
            .iter()
            .map(|d| d.checks.len())
            .sum::<usize>()
            + entry.folded_toolchain_dirs.len()
    };
    let recheck_folded_ext_count: usize = if allow_dir_fold {
        0
    } else {
        entry
            .folded_external_dirs
            .iter()
            .map(|d| d.members.len())
            .sum()
    };
    let total_ext = entry.tracked_external_stats.len() + recheck_folded_ext_count;
    let fold_ruby = allow_dir_fold
        && entry.ruby_folded_under_ext_dir
        && entry
            .folded_external_dirs
            .iter()
            .any(|fd| Path::new(&entry.ruby_check.resolved_path).starts_with(Path::new(&fd.d)));
    let mut shared_paths = Vec::with_capacity(
        entry.ruby_check.earlier_dirs.len()
            + 3
            + entry.shared_checks.len()
            + entry.absent_zoneinfo.len()
            + entry.folded_shared_dirs.len()
            + entry.folded_external_dirs.len()
            + recheck_folded_shared_count
            + total_ext,
    );
    let ruby_in_batch = ruby_exec_warm_witness_batch_lstat_paths_folded(
        &entry.ruby_check,
        fold_ruby,
        &mut shared_paths,
    );
    let ruby_batch_len = shared_paths.len();
    let probe_idx = shared_paths.len();
    shared_paths.push(PathBuf::from(&entry.probe_script_path));
    let shared_start = shared_paths.len();
    for chk in &entry.shared_checks {
        shared_paths.push(PathBuf::from(chk.path()));
    }
    let absent_start = shared_paths.len();
    for abs in &entry.absent_zoneinfo {
        shared_paths.push(PathBuf::from(abs));
    }
    let folded_shared_dirs_start = shared_paths.len();
    for fd in &entry.folded_shared_dirs {
        shared_paths.push(PathBuf::from(&fd.d));
    }
    let folded_ext_dirs_start = shared_paths.len();
    for fd in &entry.folded_external_dirs {
        shared_paths.push(PathBuf::from(&fd.d));
    }
    let folded_shared_checks_start = shared_paths.len();
    if !allow_dir_fold {
        for fd in &entry.folded_shared_dirs {
            for chk in &fd.checks {
                shared_paths.push(PathBuf::from(chk.path()));
            }
        }
        for chk in &entry.folded_toolchain_dirs {
            shared_paths.push(PathBuf::from(chk.path()));
        }
    }
    let ext_start = shared_paths.len();
    let mut ext_expected: Vec<&StatFingerprint> = Vec::with_capacity(total_ext);
    for e in &entry.tracked_external_stats {
        if let Some(cached_st) = active_wave.lookup_cached_stat(Path::new(&e.p)) {
            if cached_st != e.s {
                return None;
            }
            continue;
        }
        shared_paths.push(PathBuf::from(&e.p));
        ext_expected.push(&e.s);
    }
    if !allow_dir_fold {
        for fd in &entry.folded_external_dirs {
            for m in &fd.members {
                if let Some(cached_st) = active_wave.lookup_cached_stat(Path::new(&m.p)) {
                    if cached_st != m.s {
                        return None;
                    }
                    continue;
                }
                shared_paths.push(PathBuf::from(&m.p));
                ext_expected.push(&m.s);
            }
        }
    }

    let shared_results = active_wave.lstat_batch(&shared_paths);
    if shared_results.len() != shared_paths.len() {
        return None;
    }
    if ruby_in_batch {
        if !verify_ruby_exec_warm_witness_with_lstats_folded(
            &entry.ruby_check,
            entry.written_at_sec,
            now,
            fold_ruby,
            &shared_results[..ruby_batch_len],
        ) {
            return None;
        }
    } else if !verify_ruby_exec_warm_witness_with_wave(
        &entry.ruby_check,
        entry.written_at_sec,
        now,
        Some(active_wave),
    ) {
        return None;
    }
    if !matches!(
        &shared_results[probe_idx],
        WarmLstatResult::RegularFile(st) if st == &entry.probe_script_stat
    ) {
        return None;
    }
    for (chk, res) in entry
        .shared_checks
        .iter()
        .zip(&shared_results[shared_start..absent_start])
    {
        if !chk.verify_with_result(entry.written_at_sec, now, res) {
            return None;
        }
    }
    for res in &shared_results[absent_start..folded_shared_dirs_start] {
        if !matches!(res, WarmLstatResult::Absent) {
            return None;
        }
    }
    for (fd, res) in entry
        .folded_shared_dirs
        .iter()
        .zip(&shared_results[folded_shared_dirs_start..folded_ext_dirs_start])
    {
        if !matches!(res, WarmLstatResult::Dir(st) if st == &fd.s) {
            return None;
        }
    }
    for (fd, res) in entry
        .folded_external_dirs
        .iter()
        .zip(&shared_results[folded_ext_dirs_start..folded_shared_checks_start])
    {
        if !matches!(res, WarmLstatResult::Dir(st) if st == &fd.s) {
            return None;
        }
    }
    if !allow_dir_fold {
        let mut idx = folded_shared_checks_start;
        for fd in &entry.folded_shared_dirs {
            for chk in &fd.checks {
                if !chk.verify_with_result(entry.written_at_sec, now, &shared_results[idx]) {
                    return None;
                }
                idx += 1;
            }
        }
        for chk in &entry.folded_toolchain_dirs {
            if !chk.verify_with_result(entry.written_at_sec, now, &shared_results[idx]) {
                return None;
            }
            idx += 1;
        }
    }
    if !ext_expected.is_empty() {
        let mut symlink_ext_paths: Vec<PathBuf> = Vec::new();
        let mut symlink_ext_expected: Vec<&StatFingerprint> = Vec::new();
        for (i, (expected, res)) in ext_expected
            .into_iter()
            .zip(&shared_results[ext_start..])
            .enumerate()
        {
            match res {
                WarmLstatResult::RegularFile(st) | WarmLstatResult::Dir(st) => {
                    if st != expected {
                        return None;
                    }
                }
                WarmLstatResult::Absent => return None,
                WarmLstatResult::Other => {
                    symlink_ext_paths.push(shared_paths[ext_start + i].clone());
                    symlink_ext_expected.push(expected);
                }
            }
        }
        if !symlink_ext_paths.is_empty() {
            let ext_results = active_wave.stat_batch(&symlink_ext_paths);
            if ext_results.len() != symlink_ext_expected.len() {
                return None;
            }
            for (expected, res) in symlink_ext_expected.into_iter().zip(ext_results.iter()) {
                if res.as_ref() != Some(expected) {
                    return None;
                }
            }
        }
    }

    let probe = parse_probe(
        &entry.probe_line,
        Utf8Path::new(&entry.origin_gemfile),
        entry.rails_app,
    )
    .ok()?;
    let entries_set: BTreeSet<OsString> = entry
        .project_entries
        .iter()
        .map(|s| OsString::from(s.as_str()))
        .collect();
    Some((probe, entry.project_dir_stat.clone(), Arc::new(entries_set)))
}

fn build_rails_light_warm_envelope(
    ctx: &WarmEnvelopeBuildCtx,
    entry: &RailsLightCacheEntry,
    non_symlink_hint: Option<&FxHashSet<String>>,
) -> Option<RailsLightWarmEnvelope> {
    build_rails_light_warm_envelope_at(ctx, entry, non_symlink_hint, current_unix_secs())
}

fn build_rails_light_warm_envelope_at(
    ctx: &WarmEnvelopeBuildCtx,
    entry: &RailsLightCacheEntry,
    non_symlink_hint: Option<&FxHashSet<String>>,
    now: i64,
) -> Option<RailsLightWarmEnvelope> {
    let written_at_sec = entry.written_at_sec.max(now);
    let check_stat = |st: &StatFingerprint| -> bool {
        st.ino != 0 && !is_stat_racy(st, written_at_sec) && !is_stat_racy(st, now)
    };
    if !check_stat(&ctx.project_dir_stat)
        || !check_stat(&ctx.probe_script_stat)
        || !check_stat(&ctx.ruby_witness.stat)
    {
        return None;
    }
    let mut project_entries_utf8 = Vec::with_capacity(ctx.project_entries.len());
    for name in ctx.project_entries.iter() {
        project_entries_utf8.push(name.to_str()?.to_owned());
    }
    project_entries_utf8.sort();

    let mut local_checks: Vec<WarmStatCheck> = Vec::new();
    let mut local_seen: BTreeMap<String, WarmStatCheck> = BTreeMap::new();
    let mut shared_checks: Vec<WarmStatCheck> = Vec::new();
    let mut shared_seen: BTreeMap<String, WarmStatCheck> = BTreeMap::new();
    let mut tracked_external_stats: Vec<WarmExternalStat> = Vec::new();
    let mut ext_seen: BTreeMap<String, StatFingerprint> = BTreeMap::new();
    let mut absent_zoneinfo: Vec<String> = Vec::new();
    let mut absent_zone_seen: BTreeSet<String> = BTreeSet::new();

    // 1. Captured project-local files (`Gemfile`, `Gemfile.lock`,
    //    `config/database.yml`, `.ruby-version`, `.bundle/config`, etc.).
    let mut has_project_bundle_config = false;
    let project_bundle_cfg = ctx.project_dir.join(".bundle/config");
    for (path, st) in &ctx.warm_local.local_files {
        if !check_stat(st) {
            return None;
        }
        if path == &project_bundle_cfg {
            has_project_bundle_config = true;
            // Verify `.bundle` itself is a non-symlink dir at write time
            // (`project_dir_stat` already catches unlinking/replacing `.bundle`
            // with a symlink later, so no duplicate `d: .bundle` statx needed).
            let bundle_dir = ctx.project_dir.join(".bundle");
            let bundle_is_dir = {
                #[cfg(unix)]
                {
                    is_proven_non_symlink_dir_in_wave(bundle_dir.as_std_path())
                        || matches!(
                            warm_lstat_kind_shared(bundle_dir.as_std_path()),
                            WarmLstatKind::Dir
                        )
                }
                #[cfg(not(unix))]
                {
                    matches!(
                        warm_lstat_kind_shared(bundle_dir.as_std_path()),
                        WarmLstatKind::Dir
                    )
                }
            };
            if !bundle_is_dir {
                return None;
            }
        }
        if !push_unique_warm_check(
            &mut local_checks,
            &mut local_seen,
            WarmStatCheck::RegularFile(path.to_string(), st.clone()),
        ) {
            return None;
        }
    }

    // 2. Watch `project_dir/config` (covers `config/environment.rb` and absent
    //    `config/database.yml`) and `project_dir/.bundle` (only when `.bundle`
    //    exists without `.bundle/config`) whenever present in `project_entries`.
    if ctx.project_entries.contains(OsStr::new("config")) {
        let cfg_dir = ctx.project_dir.join("config");
        let WarmLstatResult::Dir(cfg_st) = warm_lstat_shared(cfg_dir.as_std_path()) else {
            return None;
        };
        if !check_stat(&cfg_st) {
            return None;
        }
        if !push_unique_warm_check(
            &mut local_checks,
            &mut local_seen,
            WarmStatCheck::Dir(cfg_dir.to_string(), cfg_st),
        ) {
            return None;
        }
        let env_rb = cfg_dir.join("environment.rb");
        if !matches!(
            warm_lstat_kind_shared(env_rb.as_std_path()),
            WarmLstatKind::RegularFile | WarmLstatKind::Absent
        ) {
            return None;
        }
    }
    if ctx.project_entries.contains(OsStr::new(".bundle")) && !has_project_bundle_config {
        let bdir = ctx.project_dir.join(".bundle");
        let WarmLstatResult::Dir(bst) = warm_lstat_shared(bdir.as_std_path()) else {
            return None;
        };
        if !check_stat(&bst) {
            return None;
        }
        if !push_unique_warm_check(
            &mut local_checks,
            &mut local_seen,
            WarmStatCheck::Dir(bdir.to_string(), bst),
        ) {
            return None;
        }
    }

    // 3. Watch `repo_root` discovery: intermediate dirs between `project_dir`
    //    and `repo_root` must not gain a `.git`, and `repo_root/.git` must
    //    remain a non-symlink dir/file if `repo_root != project_dir`.
    if ctx.repo_root != ctx.project_dir {
        if !ctx.project_dir.starts_with(&ctx.repo_root) {
            return None;
        }
        let mut cur = ctx.project_dir.parent();
        while let Some(d) = cur {
            if d == ctx.repo_root.as_path() {
                break;
            }
            let git_cand = d.join(".git");
            if !matches!(
                warm_lstat_kind_shared(git_cand.as_std_path()),
                WarmLstatKind::Absent
            ) {
                return None;
            }
            if !push_unique_warm_check(
                &mut shared_checks,
                &mut shared_seen,
                WarmStatCheck::Absent(git_cand.to_string()),
            ) {
                return None;
            }
            cur = d.parent();
        }
        let repo_git = ctx.repo_root.join(".git");
        match warm_lstat_kind_shared(repo_git.as_std_path()) {
            WarmLstatKind::Dir | WarmLstatKind::RegularFile => {
                if !push_unique_warm_check(
                    &mut shared_checks,
                    &mut shared_seen,
                    WarmStatCheck::ExistsNonSymlink(repo_git.to_string()),
                ) {
                    return None;
                }
            }
            WarmLstatKind::Absent => {
                if !push_unique_warm_check(
                    &mut shared_checks,
                    &mut shared_seen,
                    WarmStatCheck::Absent(repo_git.to_string()),
                ) {
                    return None;
                }
            }
            WarmLstatKind::Other => return None,
        }
    }

    // 4. Shared optional config watches (`repo/.bundle/config`,
    //    `HOME/.bundle/config`, `HOME/.gemrc`, `BUNDLE_*`).
    for chk in &ctx.warm_local.shared_checks {
        match chk {
            WarmStatCheck::RegularFile(_, st) | WarmStatCheck::Dir(_, st) if !check_stat(st) => {
                return None;
            }
            _ => {}
        }
        if !push_unique_warm_check(&mut shared_checks, &mut shared_seen, chk.clone()) {
            return None;
        }
    }

    // 5. Watch higher-priority default collector candidates (if using bundled
    //    collector resolution rather than explicit `with_collector` /
    //    `VCI_RUBY_COLLECTOR`).
    if !ctx.has_explicit_collector {
        let exe_utf8 = current_exe_utf8_cached();
        let exe_canon_dir = exe_utf8.and_then(|e| e.parent());
        let temp_dir = Utf8PathBuf::from_path_buf(std::env::temp_dir()).ok();
        let global_candidates = bundled_collector_candidates(
            exe_utf8,
            temp_dir.as_deref(),
            Some(Utf8Path::new(env!("CARGO_MANIFEST_DIR"))),
        );
        let probe_parent = ctx.probe_script_path.parent()?;
        let mut matched_global = false;
        for c in global_candidates {
            if c == probe_parent {
                matched_global = true;
                break;
            }
            let cand_file = c.join(COLLECTOR_FILE);
            match bundled_collector_cand_lstat(&c, exe_canon_dir) {
                WarmLstatResult::Absent => {
                    if !push_unique_warm_check(
                        &mut shared_checks,
                        &mut shared_seen,
                        WarmStatCheck::Absent(cand_file.to_string()),
                    ) {
                        return None;
                    }
                }
                WarmLstatResult::RegularFile(_) => {
                    if canonicalize_utf8_cached(&c)
                        .ok()
                        .is_some_and(|canon| canon == probe_parent)
                    {
                        matched_global = true;
                        break;
                    }
                    return None;
                }
                _ => return None,
            }
        }
        if !matched_global {
            return None;
        }
    }

    // 6. Validate and record `gem_paths` and `spec_files` via parent-dir
    //    `lstat` (replacing `getdents64` scans on `gems/` & `specifications/`)
    //    plus direct `lstat`/`stat` checks for entries with recorded stats.
    //    At write time, verify intermediate in-repo ancestors are non-symlink
    //    dirs; at read time, `lstat(parent_dir)` + exact `(dev, ino, mtime,
    //    ctime)` + `project_dir_stat` catch any addition, deletion, rename,
    //    symlink replacement, or repointed ancestor without 11 redundant
    //    intermediate `statx` calls per app.
    let same_clone = entry.origin_project_dir == ctx.project_dir.as_str();
    if !same_clone && !entry.from_direct_probe {
        return None;
    }
    let mut verified_in_repo_ancestors: BTreeMap<PathBuf, Option<StatFingerprint>> =
        BTreeMap::new();
    if let Some(project_parent) = ctx.project_dir.as_std_path().parent() {
        register_warm_parent_root_if_plan_wave(project_parent);
    }
    let verify_in_repo_ancestors_non_symlink =
        |dir: &Path,
         need_top_stat: bool,
         verified: &mut BTreeMap<PathBuf, Option<StatFingerprint>>|
         -> Option<Option<StatFingerprint>> {
            if !dir.starts_with(ctx.project_dir.as_std_path()) {
                return None;
            }
            if dir == ctx.project_dir.as_std_path() {
                return Some(need_top_stat.then(|| ctx.project_dir_stat.clone()));
            }
            if let Some(cached) = verified.get(dir)
                && (!need_top_stat || cached.is_some())
            {
                return Some(if need_top_stat { cached.clone() } else { None });
            }
            let mut cur = dir;
            let mut top_stat: Option<StatFingerprint> = None;
            while cur != ctx.project_dir.as_std_path() {
                let need_stat = need_top_stat && cur == dir;
                if let Some(cached) = verified.get(cur)
                    && (!need_stat || cached.is_some())
                {
                    if need_stat {
                        top_stat = cached.clone();
                    }
                    break;
                }
                if !need_stat {
                    #[cfg(unix)]
                    if is_proven_non_symlink_dir_in_wave(cur) {
                        verified.insert(cur.to_path_buf(), None);
                        cur = cur.parent()?;
                        continue;
                    }
                }
                let WarmLstatResult::Dir(st) = warm_lstat_shared(cur) else {
                    return None;
                };
                if need_stat {
                    top_stat = Some(st.clone());
                }
                verified.insert(cur.to_path_buf(), Some(st));
                cur = cur.parent()?;
            }
            if need_top_stat {
                let st = top_stat.or_else(|| verified.get(dir).and_then(Option::clone))?;
                Some(Some(st))
            } else {
                Some(None)
            }
        };
    let mut watched_in_repo_parents: BTreeSet<PathBuf> = BTreeSet::new();
    let mut watched_ext_parents: BTreeSet<PathBuf> = BTreeSet::new();
    for (is_dir, list) in [(true, &entry.gem_paths), (false, &entry.spec_files)] {
        for (rp, expected) in list {
            let p = rp.resolve(&ctx.project_dir, &ctx.repo_root);
            let p_str = p.to_str()?;
            if let Some(exp) = expected.as_ref()
                && (same_clone || !rp.is_in_repo())
            {
                if !check_stat(exp) {
                    return None;
                }
                if !rp.is_in_repo() {
                    if !push_unique_external_stat(
                        &mut tracked_external_stats,
                        &mut ext_seen,
                        p_str.to_owned(),
                        exp.clone(),
                    ) {
                        return None;
                    }
                } else {
                    if let Some(parent) = p.parent()
                        && verify_in_repo_ancestors_non_symlink(
                            parent,
                            false,
                            &mut verified_in_repo_ancestors,
                        )
                        .is_none()
                    {
                        return None;
                    }
                    let chk = match (is_dir, warm_lstat_shared(&p)) {
                        (true, WarmLstatResult::Dir(st)) if st == *exp => {
                            WarmStatCheck::Dir(p_str.to_owned(), st)
                        }
                        (false, WarmLstatResult::RegularFile(st)) if st == *exp => {
                            WarmStatCheck::RegularFile(p_str.to_owned(), st)
                        }
                        _ => return None,
                    };
                    if !push_unique_warm_check(&mut local_checks, &mut local_seen, chk) {
                        return None;
                    }
                }
            } else {
                let proven_non_symlink = non_symlink_hint.is_some_and(|h| h.contains(p_str));
                if !proven_non_symlink {
                    match (is_dir, warm_lstat_kind_shared(&p)) {
                        (true, WarmLstatKind::Dir) | (false, WarmLstatKind::RegularFile) => {}
                        _ => return None,
                    }
                }
                let parent = p.parent()?;
                if parent.starts_with(ctx.project_dir.as_std_path()) {
                    if watched_in_repo_parents.insert(parent.to_path_buf()) {
                        let pst = verify_in_repo_ancestors_non_symlink(
                            parent,
                            true,
                            &mut verified_in_repo_ancestors,
                        )??;
                        let parent_str = parent.to_str()?;
                        if !check_stat(&pst) {
                            return None;
                        }
                        if !push_unique_warm_check(
                            &mut local_checks,
                            &mut local_seen,
                            WarmStatCheck::Dir(parent_str.to_owned(), pst),
                        ) {
                            return None;
                        }
                    }
                } else if watched_ext_parents.insert(parent.to_path_buf()) {
                    let parent_str = parent.to_str()?;
                    let WarmLstatResult::Dir(pst) = warm_lstat_shared(parent) else {
                        return None;
                    };
                    if !check_stat(&pst) {
                        return None;
                    }
                    if !push_unique_warm_check(
                        &mut shared_checks,
                        &mut shared_seen,
                        WarmStatCheck::Dir(parent_str.to_owned(), pst),
                    ) {
                        return None;
                    }
                }
            }
        }
    }

    // 7. `ext_files` and `extra_verified_files` (native `.so` extensions,
    //    `libruby`, `libsqlite3`, `bundler`, etc.).
    for tf in entry
        .ext_files
        .iter()
        .chain(entry.extra_verified_files.iter())
    {
        let p = tf.path.resolve(&ctx.project_dir, &ctx.repo_root);
        let p_str = p.to_str()?;
        if !tf.path.is_in_repo() {
            if !check_stat(&tf.stat) {
                return None;
            }
            if !push_unique_external_stat(
                &mut tracked_external_stats,
                &mut ext_seen,
                p_str.to_owned(),
                tf.stat.clone(),
            ) {
                return None;
            }
        } else {
            if let Some(parent) = p.parent()
                && verify_in_repo_ancestors_non_symlink(
                    parent,
                    false,
                    &mut verified_in_repo_ancestors,
                )
                .is_none()
            {
                return None;
            }
            let WarmLstatResult::RegularFile(st) = warm_lstat_shared(&p) else {
                return None;
            };
            if !check_stat(&st) || (same_clone && st != tf.stat) {
                return None;
            }
            if !push_unique_warm_check(
                &mut local_checks,
                &mut local_seen,
                WarmStatCheck::RegularFile(p_str.to_owned(), st),
            ) {
                return None;
            }
        }
    }

    // 8. `zoneinfo_files`.
    for zf in &entry.zoneinfo_files {
        match zf.state.as_ref() {
            None => {
                if !matches!(
                    warm_lstat_shared(Path::new(&zf.path)),
                    WarmLstatResult::Absent
                ) {
                    return None;
                }
                if absent_zone_seen.insert(zf.path.clone()) {
                    absent_zoneinfo.push(zf.path.clone());
                }
            }
            Some((st, _)) => {
                if !check_stat(st) {
                    return None;
                }
                if !push_unique_external_stat(
                    &mut tracked_external_stats,
                    &mut ext_seen,
                    zf.path.clone(),
                    st.clone(),
                ) {
                    return None;
                }
            }
        }
    }

    let (local_checks, folded_local_dirs) = fold_local_checks_into_dirs(
        local_checks,
        ctx.project_dir.as_std_path(),
        &ctx.project_dir_stat,
        &check_stat,
    );
    let (tracked_external_stats, folded_external_dirs) =
        fold_external_stats_into_dirs_with_toolchain_root(
            tracked_external_stats,
            non_symlink_hint,
            &check_stat,
            &lstat_readonly_external_dir_live,
            readonly_toolchain_fold_root,
        );
    let (shared_checks, folded_toolchain_dirs) = fold_toolchain_dir_checks(
        shared_checks,
        &folded_external_dirs,
        &check_stat,
        &lstat_readonly_external_dir_live,
    );
    let (shared_checks, folded_shared_dirs) = fold_shared_checks_into_dirs_with_known_existing(
        shared_checks,
        Some(ctx.project_dir.as_std_path()),
        &check_stat,
    );
    let ruby_folded_under_ext_dir = can_fold_ruby_under_ext_dirs(
        &ctx.ruby_witness,
        &folded_external_dirs,
        &check_stat,
        &lstat_readonly_external_dir_live,
    );

    Some(RailsLightWarmEnvelope {
        schema: RAILS_LIGHT_WARM_SCHEMA,
        written_at_sec,
        project_dir: ctx.project_dir.to_string(),
        origin_gemfile: entry.origin_gemfile.clone(),
        rails_app: ctx.rails_app,
        probe_line: entry.probe_line.clone(),
        project_dir_stat: ctx.project_dir_stat.clone(),
        project_entries: project_entries_utf8,
        ruby_check: ctx.ruby_witness.clone(),
        probe_script_path: ctx.probe_script_path.to_string(),
        probe_script_stat: ctx.probe_script_stat.clone(),
        local_checks,
        folded_local_dirs,
        shared_checks,
        folded_shared_dirs,
        folded_toolchain_dirs,
        tracked_external_stats,
        folded_external_dirs,
        ruby_folded_under_ext_dir,
        absent_zoneinfo,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RailsLightDeps {
    pub(crate) has_path_gem: bool,
    pub(crate) gem_paths: Vec<String>,
    pub(crate) spec_files: Vec<String>,
    pub(crate) ext_files: Vec<String>,
    pub(crate) zoneinfo_files: Vec<String>,
    #[serde(default)]
    pub(crate) extra_verified_files: Vec<String>,
    #[serde(skip)]
    pub(crate) gem_path_stats: BTreeMap<String, StatFingerprint>,
    #[serde(skip)]
    pub(crate) spec_file_stats: BTreeMap<String, StatFingerprint>,
    #[serde(skip)]
    pub(crate) non_symlink_gem_and_spec_paths: FxHashSet<String>,
    #[serde(skip)]
    pub(crate) precomputed_sha256s: BTreeMap<String, String>,
    #[serde(skip)]
    pub(crate) precomputed_blake3s: BTreeMap<String, String>,
    #[serde(skip)]
    pub(crate) precomputed_elf_witnesses: BTreeMap<String, SqliteTrackedWitness>,
    #[serde(skip)]
    pub(crate) precomputed_stats: BTreeMap<String, StatFingerprint>,
    #[serde(skip)]
    pub(crate) ext_files_canonical: bool,
    #[serde(skip)]
    pub(crate) project_dir_canonical: bool,
    #[serde(skip)]
    pub(crate) canonical_prefixes: Vec<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedZoneinfoFile {
    path: String,
    /// `None` = file must be absent; `Some((stat, sha256_hex))` = stat fast
    /// path with content SHA-256 fallback when mtime/ctime changes.
    state: Option<(StatFingerprint, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RailsLightCacheEntry {
    written_at_sec: i64,
    origin_project_dir: String,
    origin_gemfile: String,
    gemfile: RelocatablePath,
    from_direct_probe: bool,
    probe_line: String,
    gem_paths: Vec<(RelocatablePath, Option<StatFingerprint>)>,
    spec_files: Vec<(RelocatablePath, Option<StatFingerprint>)>,
    ext_files: Vec<RelocatableTrackedFile>,
    #[serde(default)]
    extra_verified_files: Vec<RelocatableTrackedFile>,
    zoneinfo_files: Vec<CachedZoneinfoFile>,
}

/// Conservative check for Ruby constructs in a `Gemfile` / `gems.rb` that may
/// read environment variables, external files, or arbitrary runtime state not
/// covered by the light-probe cache key. Any dynamic construct causes the
/// cache to be bypassed and the live probe to run.
pub(crate) fn gemfile_is_dynamic(content: &str) -> bool {
    const DYNAMIC_IDENTS: &[&str] = &[
        "ENV",
        "eval_gemfile",
        "gemspec",
        "require",
        "require_relative",
        "load",
        "system",
        "exec",
        "open",
        "File",
        "IO",
        "Dir",
        "Pathname",
        "Kernel",
        "Open3",
        "Process",
    ];

    for raw_line in content.lines() {
        let bytes = raw_line.as_bytes();
        let mut code = String::with_capacity(raw_line.len());
        let mut i = 0;
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if q == b'"' && b == b'#' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    return true;
                } else if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match b {
                b'#' => break,
                b'"' | b'\'' => {
                    quote = Some(b);
                    code.push(' ');
                }
                b'`' => return true,
                b'%' if i + 1 < bytes.len() && bytes[i + 1] == b'x' => return true,
                _ => code.push(b as char),
            }
            i += 1;
        }
        if quote.is_some() {
            return true;
        }

        let mut start = None;
        for (idx, ch) in code.char_indices() {
            let is_ident = ch.is_ascii_alphanumeric() || ch == '_';
            match (start, is_ident) {
                (None, true) => start = Some(idx),
                (Some(s), false) => {
                    let tok = &code[s..idx];
                    if DYNAMIC_IDENTS.contains(&tok) {
                        return true;
                    }
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            let tok = &code[s..];
            if DYNAMIC_IDENTS.contains(&tok) {
                return true;
            }
        }

        if let Some(pos) = raw_line.find("file:") {
            let rest = raw_line[pos + 5..].trim_start();
            let ok = rest.starts_with("\".ruby-version\"") || rest.starts_with("'.ruby-version'");
            if !ok {
                return true;
            }
        }
    }
    false
}

fn verify_rails_light_cache_entry(
    entry: &RailsLightCacheEntry,
    digest_dirs: &[Utf8PathBuf],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    gemfile: &Utf8Path,
    rails_app: bool,
) -> Option<(Probe, FxHashSet<String>)> {
    let same_clone = entry.origin_project_dir == project_dir.as_str();
    if !same_clone && !entry.from_direct_probe {
        return None;
    }
    if entry.gemfile.resolve(project_dir, repo_root) != gemfile.as_std_path() {
        return None;
    }

    let verify_dirs_specs_zones = || -> Option<FxHashSet<String>> {
        let active_wave = active_rails_warm_stat_wave();
        if let Some(wave) = active_wave.as_deref() {
            wave.register_parent_root(repo_root.as_std_path());
            if let Some(parent) = project_dir.as_std_path().parent() {
                wave.register_parent_root(parent);
            }
        }
        let mut batched_exist: Vec<(PathBuf, bool)> = Vec::new();
        let mut ext_stat_checks: Vec<(PathBuf, &StatFingerprint)> = Vec::new();
        let mut repo_stat_checks: Vec<(PathBuf, &StatFingerprint)> = Vec::new();
        for (rp, expected) in &entry.gem_paths {
            let p = rp.resolve(project_dir, repo_root);
            if let Some(exp) = expected.as_ref()
                && (same_clone || !rp.is_in_repo())
            {
                if rp.is_in_repo() {
                    repo_stat_checks.push((p, exp));
                } else {
                    ext_stat_checks.push((p, exp));
                }
            } else {
                batched_exist.push((p, true));
            }
        }
        for (rp, expected) in &entry.spec_files {
            let p = rp.resolve(project_dir, repo_root);
            if let Some(exp) = expected.as_ref()
                && (same_clone || !rp.is_in_repo())
            {
                if rp.is_in_repo() {
                    repo_stat_checks.push((p, exp));
                } else {
                    ext_stat_checks.push((p, exp));
                }
            } else {
                batched_exist.push((p, false));
            }
        }
        let mut proven_from_stats: Vec<String> = Vec::new();
        if !ext_stat_checks.is_empty() {
            let paths: Vec<PathBuf> = ext_stat_checks.iter().map(|(p, _)| p.clone()).collect();
            let got = stat_fingerprints_lstat_first_batch_inflight(&paths);
            for ((p, exp), (st, is_non_symlink)) in ext_stat_checks.into_iter().zip(got) {
                if st.as_ref() != Some(exp) {
                    return None;
                }
                if is_non_symlink && let Some(s) = p.to_str() {
                    proven_from_stats.push(s.to_owned());
                }
            }
        }
        if !repo_stat_checks.is_empty() {
            let got = match active_wave.as_deref() {
                Some(w) => {
                    let paths: Vec<PathBuf> =
                        repo_stat_checks.iter().map(|(p, _)| p.clone()).collect();
                    w.lstat_then_stat_batch(&paths)
                }
                None => repo_stat_checks
                    .iter()
                    .map(|(p, _)| lstat_then_stat_live(p))
                    .collect(),
            };
            for ((p, exp), (st, is_non_symlink)) in repo_stat_checks.into_iter().zip(got) {
                if st.as_ref() != Some(exp) {
                    return None;
                }
                if is_non_symlink && let Some(s) = p.to_str() {
                    proven_from_stats.push(s.to_owned());
                }
            }
        }
        let mut proven_non_symlinks = verify_paths_exist_batched_with_non_symlink(&batched_exist)?;
        proven_non_symlinks.extend(proven_from_stats);
        for zf in &entry.zoneinfo_files {
            let p = Path::new(&zf.path);
            match zf.state.as_ref() {
                None => {
                    if !matches!(warm_lstat_kind_shared(p), WarmLstatKind::Absent) {
                        return None;
                    }
                }
                Some((expected_stat, expected_sha)) => {
                    let (st_opt, is_non_symlink) = match active_wave.as_deref() {
                        Some(w) => w.lstat_then_stat(p),
                        None => lstat_then_stat_live(p),
                    };
                    let st = st_opt?;
                    if is_non_symlink && let Some(s) = p.to_str() {
                        proven_non_symlinks.insert(s.to_owned());
                    }
                    if st == *expected_stat && !is_stat_racy(&st, entry.written_at_sec) {
                        continue;
                    }
                    let bytes = read_regular_file_bytes_follow_no_stat(p)?;
                    let got = hex::encode(Sha256::digest(&bytes));
                    if got != *expected_sha {
                        return None;
                    }
                }
            }
        }
        Some(proven_non_symlinks)
    };

    let mut proven_non_symlinks = verify_dirs_specs_zones()?;
    let ext_and_extra: Vec<(&RelocatableTrackedFile, bool)> = entry
        .ext_files
        .iter()
        .chain(entry.extra_verified_files.iter().filter(|f| {
            // Avoid re-statting files (such as `sqlite3.gemspec`) that were
            // already stat-verified in `entry.spec_files` on a non-racy
            // same-clone check.
            if !same_clone || is_stat_racy(&f.stat, entry.written_at_sec) {
                return true;
            }
            #[cfg(unix)]
            if (f.stat.mode & 0o170000) != 0o100000 {
                return true;
            }
            let resolved = f.path.resolve(project_dir, repo_root);
            let same_origin =
                !f.origin_path.is_empty() && resolved.to_string_lossy().as_ref() == f.origin_path;
            if !same_origin {
                return true;
            }
            !entry
                .spec_files
                .iter()
                .any(|(rp, st)| rp == &f.path && st.as_ref() == Some(&f.stat))
        }))
        .map(|f| (f, false))
        .collect();
    verify_relocatable_tracked_files_parallel_with_non_symlink(
        &ext_and_extra,
        project_dir,
        repo_root,
        entry.written_at_sec,
        digest_dirs,
        Some(&mut proven_non_symlinks),
    )?;
    let probe = parse_probe(
        &entry.probe_line,
        Utf8Path::new(&entry.origin_gemfile),
        rails_app,
    )
    .ok()?;
    Some((probe, proven_non_symlinks))
}

#[cfg_attr(not(test), allow(dead_code))]
fn read_rails_light_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    gemfile: &Utf8Path,
    rails_app: bool,
) -> Option<Probe> {
    read_rails_light_cache_with_entry(dirs, key, project_dir, repo_root, gemfile, rails_app)
        .map(|(p, _, _)| p)
}

fn read_rails_light_cache_with_entry(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    gemfile: &Utf8Path,
    rails_app: bool,
) -> Option<(Probe, RailsLightCacheEntry, FxHashSet<String>)> {
    let entry: RailsLightCacheEntry = read_rails_checked_cache_no_stat(dirs, key)?;
    let digest_dirs = inode_sha256_cache_dirs(dirs);
    let (probe, proven_non_symlinks) = verify_rails_light_cache_entry(
        &entry,
        &digest_dirs,
        project_dir,
        repo_root,
        gemfile,
        rails_app,
    )?;
    Some((probe, entry, proven_non_symlinks))
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
fn write_rails_light_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    gemfile: &Utf8Path,
    from_direct_probe: bool,
    probe_line: &str,
    deps: &RailsLightDeps,
) {
    if let Some(entry) = build_rails_light_cache_entry(
        dirs,
        project_dir,
        repo_root,
        gemfile,
        from_direct_probe,
        probe_line,
        deps,
    ) {
        write_rails_checked_cache(dirs, key, &entry);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_rails_light_cache_entry(
    dirs: &[Utf8PathBuf],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    gemfile: &Utf8Path,
    from_direct_probe: bool,
    probe_line: &str,
    deps: &RailsLightDeps,
) -> Option<RailsLightCacheEntry> {
    if deps.has_path_gem {
        return None;
    }
    let roots = RelocatableRoots::new_with_canonical(
        project_dir,
        repo_root,
        deps.project_dir_canonical,
        &deps.canonical_prefixes,
    );
    let gemfile_rel = RelocatablePath::from_path_with_roots(gemfile.as_std_path(), &roots)?;
    let written_at_sec = current_unix_secs();
    let collect_rel_stats = |paths: &[String],
                             cached: &BTreeMap<String, StatFingerprint>,
                             is_dir: bool|
     -> Option<Vec<(RelocatablePath, Option<StatFingerprint>)>> {
        let mut out = Vec::with_capacity(paths.len());
        let proj_path = project_dir.as_std_path();
        let repo_path = repo_root.as_std_path();
        for p in paths {
            let path = Path::new(p);
            let rp = if let Ok(rel) = path.strip_prefix(proj_path) {
                RelocatablePath::Project(rel.to_str()?.to_owned())
            } else if repo_path != proj_path
                && let Ok(rel) = path.strip_prefix(repo_path)
            {
                RelocatablePath::Repo(rel.to_str()?.to_owned())
            } else if deps.non_symlink_gem_and_spec_paths.contains(p) {
                if is_dir
                    && deps
                        .extra_verified_files
                        .iter()
                        .any(|ef| ef.starts_with(p.as_str()))
                {
                    RelocatablePath::from_non_symlink_dir_with_roots(path, &roots)?
                } else {
                    RelocatablePath::from_non_symlink_path_with_roots(path, &roots)?
                }
            } else {
                RelocatablePath::from_path_with_roots(path, &roots)?
            };
            // For direct-probe gems (both in-repo and external `BUNDLE_PATH` /
            // `GEM_HOME`), `try_direct_probe` depends only on each gem dir /
            // gemspec existing with the expected type (any gem whose content is
            // read — `sqlite3.gemspec`, `sqlite3.rb`, `sqlite3_native.so`,
            // `tzinfo-data/lib/tzinfo/data.rb` — is individually stat+hash
            // tracked in `ext_files` / `extra_verified_files`). Storing `None`
            // unless a stat was already precomputed (e.g. symlink `Other`
            // entries, `bundler` in `default_gem_dir`, or `sqlite3.gemspec`)
            // eliminates ~206 redundant `statx` calls on cold cache write AND
            // ~208 on warm cache read (batched via `read_dir_kinds`).
            let st = if from_direct_probe && (rp.is_in_repo() || !cached.contains_key(p)) {
                None
            } else {
                Some(match cached.get(p) {
                    Some(s) => s.clone(),
                    None => stat_fingerprint(Path::new(p))?,
                })
            };
            out.push((rp, st));
        }
        Some(out)
    };
    let gem_paths = collect_rel_stats(&deps.gem_paths, &deps.gem_path_stats, true)?;
    let spec_files = collect_rel_stats(&deps.spec_files, &deps.spec_file_stats, false)?;
    let precomputed_stats = (!deps.precomputed_stats.is_empty()).then_some(&deps.precomputed_stats);
    let non_symlink_paths = (!deps.non_symlink_gem_and_spec_paths.is_empty())
        .then_some(&deps.non_symlink_gem_and_spec_paths);
    let (ext_files, extra_verified_files) = if from_direct_probe {
        let ext_items: Vec<(&Path, bool, Option<&str>)> = deps
            .ext_files
            .iter()
            .map(|p| {
                (
                    Path::new(p.as_str()),
                    false,
                    deps.precomputed_blake3s.get(p).map(String::as_str),
                )
            })
            .collect();
        let precomputed_witnesses =
            (!deps.precomputed_elf_witnesses.is_empty()).then_some(&deps.precomputed_elf_witnesses);
        let ext_files = collect_relocatable_tracked_files_blake3_with_roots_hint_and_witnesses(
            &ext_items,
            &roots,
            written_at_sec,
            precomputed_stats,
            precomputed_witnesses,
            deps.ext_files_canonical,
        )?;
        let extra_items: Vec<(&Path, bool, Option<&str>)> = deps
            .extra_verified_files
            .iter()
            .map(|p| {
                (
                    Path::new(p.as_str()),
                    false,
                    deps.precomputed_blake3s.get(p).map(String::as_str),
                )
            })
            .collect();
        let extra_verified_files =
            collect_relocatable_tracked_files_blake3_with_roots_and_nonsymlink(
                &extra_items,
                &roots,
                written_at_sec,
                precomputed_stats,
                non_symlink_paths,
                false,
            )?;
        (ext_files, extra_verified_files)
    } else {
        let digest_dirs = inode_sha256_cache_dirs(dirs);
        let ext_items: Vec<(&Path, bool, Option<&str>)> = deps
            .ext_files
            .iter()
            .map(|p| {
                (
                    Path::new(p.as_str()),
                    false,
                    deps.precomputed_sha256s.get(p).map(String::as_str),
                )
            })
            .collect();
        let ext_files = collect_relocatable_tracked_files_parallel_with_roots_hint(
            &ext_items,
            &roots,
            written_at_sec,
            &digest_dirs,
            precomputed_stats,
            deps.ext_files_canonical,
        )?;
        let extra_items: Vec<(&Path, bool, Option<&str>)> = deps
            .extra_verified_files
            .iter()
            .map(|p| {
                (
                    Path::new(p.as_str()),
                    false,
                    deps.precomputed_sha256s.get(p).map(String::as_str),
                )
            })
            .collect();
        let extra_verified_files = collect_relocatable_tracked_files_parallel_with_roots(
            &extra_items,
            &roots,
            written_at_sec,
            &digest_dirs,
            precomputed_stats,
        )?;
        (ext_files, extra_verified_files)
    };
    let mut zoneinfo_files = Vec::with_capacity(deps.zoneinfo_files.len());
    for p in &deps.zoneinfo_files {
        match std::fs::read(p) {
            Ok(bytes) => {
                let st = stat_fingerprint(Path::new(p))?;
                zoneinfo_files.push(CachedZoneinfoFile {
                    path: p.clone(),
                    state: Some((st, hex::encode(Sha256::digest(&bytes)))),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                zoneinfo_files.push(CachedZoneinfoFile {
                    path: p.clone(),
                    state: None,
                });
            }
            Err(_) => return None,
        }
    }
    Some(RailsLightCacheEntry {
        written_at_sec,
        origin_project_dir: project_dir.to_string(),
        origin_gemfile: gemfile.to_string(),
        gemfile: gemfile_rel,
        from_direct_probe,
        probe_line: probe_line.to_owned(),
        gem_paths,
        spec_files,
        ext_files,
        extra_verified_files,
        zoneinfo_files,
    })
}

const RAILS_BOOT_CHECK_CACHE_BUCKET: &str = "rails-boot-check-v2";
const RAILS_BOOT_CHECK_CACHE_ENV: &str = "VCI_RAILS_BOOT_CHECK_CACHE";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RailsBootDeps {
    has_path_gem: bool,
    loaded_files: Vec<String>,
    gem_paths: Vec<String>,
    spec_files: Vec<String>,
    ext_files: Vec<String>,
    zoneinfo_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirSnapshot {
    rel_path: String,
    exists: bool,
    is_db_tree: bool,
    entries: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RelocatableGemDir {
    path: RelocatablePath,
    origin_path: String,
    stat: StatFingerprint,
    #[serde(default)]
    dir_digest: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RailsBootCheckCacheEntry {
    written_at_sec: i64,
    dir_snapshots: Vec<DirSnapshot>,
    tracked_files: Vec<RelocatableTrackedFile>,
    gem_paths: Vec<RelocatableGemDir>,
    spec_and_ext_files: Vec<RelocatableTrackedFile>,
    zoneinfo_files: Vec<(RelocatablePath, Option<RelocatableTrackedFile>)>,
}

fn is_boot_check_ignored_env(k: &str) -> bool {
    matches!(
        k,
        "RUBYLIB"
            | "RUBYOPT"
            | "TMPDIR"
            | "RAILS_ENV"
            | "RACK_ENV"
            | "PARALLEL_WORKERS"
            | "DISABLE_SPRING"
            | "DISABLE_BOOTSNAP"
            | "BUNDLE_GEMFILE"
            | "SPRING_SERVER_COMMAND"
            | "SHLVL"
            | "_"
            | "PWD"
            | "OLDPWD"
            | "TERM"
            | "COLORTERM"
            | "RUST_LOG"
            | "XDG_CACHE_HOME"
            | "VCI_OUT"
            | "VCI_TEST_ID"
            | "VCI_ROOT"
            | "VCI_REPO"
            | "VCI_TIMING"
            | "VCI_METRICS"
            | "VCI_PROFILE"
            | "VCI_PROBE_CACHE"
            | "VCI_SIGNING_KEY"
            | "VCI_STORE_URL"
            | "VCI_STORE_TOKEN"
            | "VCI_OTEL_ENDPOINT"
            | "VCI_RUBY_COLLECTOR"
            | "VCI_PY_PLUGIN"
            | "VCI_JS_PLUGIN"
            | "VCI_FAST_BUNDLE"
            | "VCI_FAST_BUNDLE_WRITE"
            | "VCI_JOBS"
    ) || k.starts_with("VCI_RAILS_")
        || k.starts_with("OTEL_")
}

fn hash_optional_regular_file(h: &mut Sha256, label: &str, path: &Path) -> Option<()> {
    h.update(label.as_bytes());
    h.update(b"\0");
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            h.update(b"A\0");
            Some(())
        }
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = std::fs::read(path).ok()?;
            h.update(b"F");
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            h.update(b"\0");
            Some(())
        }
        // Symlink, directory, special file, or IO error -> fail closed.
        _ => None,
    }
}

fn hash_tree_contents_and_names(h: &mut Sha256, label: &str, root: &Path) -> Option<()> {
    h.update(label.as_bytes());
    h.update(b"\0");
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            h.update(b"A\0");
            return Some(());
        }
        Ok(meta) if meta.file_type().is_dir() => {
            h.update(b"D\0");
        }
        _ => return None,
    }
    hash_dir_recursive(h, root)
}

fn hash_dir_recursive(h: &mut Sha256, dir: &Path) -> Option<()> {
    let mut names: Vec<(String, PathBuf, Option<bool>)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        let fast_is_dir = match entry.file_type() {
            Ok(ft) if ft.is_symlink() => return None,
            Ok(ft) if ft.is_dir() => Some(true),
            Ok(ft) if ft.is_file() => Some(false),
            _ => None,
        };
        names.push((name, entry.path(), fast_is_dir));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    h.update((names.len() as u64).to_le_bytes());
    for (name, path, fast_is_dir) in names {
        let is_dir = match fast_is_dir {
            Some(d) => d,
            None => {
                let meta = std::fs::symlink_metadata(&path).ok()?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return None;
                }
                if ft.is_dir() {
                    true
                } else if ft.is_file() {
                    false
                } else {
                    return None;
                }
            }
        };
        if is_dir {
            h.update(b"D");
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update(b"\0");
            hash_dir_recursive(h, &path)?;
        } else {
            let bytes = std::fs::read(&path).ok()?;
            h.update(b"F");
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update(b"\0");
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            h.update(b"\0");
        }
    }
    Some(())
}

fn is_runtime_sqlite_db_entry(name: &str) -> bool {
    name.ends_with(".sqlite3")
        || name.ends_with(".sqlite3-wal")
        || name.ends_with(".sqlite3-shm")
        || name.ends_with(".sqlite3-journal")
}

fn read_dir_snapshot_entries(dir: &Path, is_db_tree: bool) -> Option<Vec<(String, bool)>> {
    let mut entries: Vec<(String, bool)> = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        if is_db_tree && is_runtime_sqlite_db_entry(&name) {
            continue;
        }
        let is_dir = match entry.file_type() {
            Ok(ft) if ft.is_symlink() => return None,
            Ok(ft) if ft.is_dir() => true,
            Ok(ft) if ft.is_file() => false,
            _ => {
                let meta = std::fs::symlink_metadata(entry.path()).ok()?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    return None;
                }
                if ft.is_dir() {
                    true
                } else if ft.is_file() {
                    false
                } else {
                    return None;
                }
            }
        };
        entries.push((name, is_dir));
    }
    entries.sort();
    Some(entries)
}

fn walk_boot_check_dir(
    project_dir: &Utf8Path,
    rel_dir: &str,
    is_db_tree: bool,
    snapshots: &mut Vec<DirSnapshot>,
    files: &mut BTreeSet<PathBuf>,
) -> Option<()> {
    let dir = project_dir.as_std_path().join(rel_dir);
    let entries = read_dir_snapshot_entries(&dir, is_db_tree)?;
    let subdirs: Vec<String> = entries
        .iter()
        .filter(|(_, is_dir)| *is_dir)
        .map(|(name, _)| format!("{rel_dir}/{name}"))
        .collect();
    for (name, is_dir) in &entries {
        if !*is_dir {
            files.insert(dir.join(name));
        }
    }
    snapshots.push(DirSnapshot {
        rel_path: rel_dir.to_owned(),
        exists: true,
        is_db_tree,
        entries,
    });
    for sub in subdirs {
        walk_boot_check_dir(project_dir, &sub, is_db_tree, snapshots, files)?;
    }
    Some(())
}

fn walk_boot_check_trees(project_dir: &Utf8Path) -> Option<(Vec<DirSnapshot>, BTreeSet<PathBuf>)> {
    let mut snapshots = Vec::new();
    let mut files = BTreeSet::new();
    for (rel, is_db_tree) in [("app", false), ("lib", false), ("db", true)] {
        let root = project_dir.join(rel);
        let root_p = root.as_std_path();
        match std::fs::symlink_metadata(root_p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshots.push(DirSnapshot {
                    rel_path: rel.to_owned(),
                    exists: false,
                    is_db_tree,
                    entries: Vec::new(),
                });
            }
            Ok(meta) if meta.file_type().is_dir() => {
                walk_boot_check_dir(project_dir, rel, is_db_tree, &mut snapshots, &mut files)?;
            }
            _ => return None,
        }
    }
    Some((snapshots, files))
}

fn verify_relocatable_gem_dirs_parallel(
    entries: &[RelocatableGemDir],
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    written_at_sec: i64,
) -> Option<bool> {
    let mut relocated = false;
    let mut need_hash: Vec<(PathBuf, &str)> = Vec::new();
    for entry in entries {
        let resolved = entry.path.resolve(project_dir, repo_root);
        let st = stat_fingerprint(&resolved)?;
        let same_origin = !entry.origin_path.is_empty()
            && resolved.to_string_lossy().as_ref() == entry.origin_path;
        if !same_origin {
            relocated = true;
        }
        if same_origin && st == entry.stat && !is_stat_racy(&st, written_at_sec) {
            continue;
        }
        if !entry.path.is_in_repo() {
            if st != entry.stat {
                return None;
            }
            continue;
        }
        let expected_digest = entry.dir_digest.as_deref()?;
        need_hash.push((resolved, expected_digest));
    }
    if need_hash.is_empty() {
        return Some(relocated);
    }
    if need_hash.len() == 1 {
        let (resolved, expected) = &need_hash[0];
        return (hash_dir_immediate_entries(resolved).as_deref() == Some(*expected))
            .then_some(relocated);
    }
    let jobs = if need_hash.len() < 8 {
        1
    } else {
        cached_available_parallelism().clamp(1, need_hash.len())
    };
    if jobs <= 1 {
        for (resolved, expected) in &need_hash {
            if hash_dir_immediate_entries(resolved).as_deref() != Some(*expected) {
                return None;
            }
        }
        return Some(relocated);
    }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some((resolved, expected)) = need_hash.get(idx) else {
                        return;
                    };
                    if hash_dir_immediate_entries(resolved).as_deref() != Some(*expected) {
                        failed.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            });
        }
    });
    (!failed.load(Ordering::Relaxed)).then_some(relocated)
}

fn refresh_relocatable_tracked_file(
    f: &mut RelocatableTrackedFile,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    let resolved = f.path.resolve(project_dir, repo_root);
    let Some(st) = stat_fingerprint(&resolved) else {
        return false;
    };
    f.origin_path = resolved.to_string_lossy().into_owned();
    f.stat = st;
    true
}

fn read_boot_check_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
) -> bool {
    let Some(mut entry) = read_checked_cache::<RailsBootCheckCacheEntry>(dirs, key) else {
        return false;
    };
    for snap in &entry.dir_snapshots {
        let p = project_dir.as_std_path().join(&snap.rel_path);
        if !snap.exists {
            match std::fs::symlink_metadata(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                _ => return false,
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            return false;
        };
        if !meta.file_type().is_dir() {
            return false;
        }
        let Some(entries) = read_dir_snapshot_entries(&p, snap.is_db_tree) else {
            return false;
        };
        if entries != snap.entries {
            return false;
        }
    }
    for (rpath, expected) in &entry.zoneinfo_files {
        if expected.is_none() && rpath.resolve(project_dir, repo_root).exists() {
            return false;
        }
    }
    let digest_dirs = inode_sha256_cache_dirs(dirs);
    let mut all_files: Vec<(&RelocatableTrackedFile, bool)> = Vec::with_capacity(
        entry.tracked_files.len() + entry.spec_and_ext_files.len() + entry.zoneinfo_files.len(),
    );
    for f in &entry.tracked_files {
        all_files.push((f, f.path.is_in_repo()));
    }
    for f in &entry.spec_and_ext_files {
        all_files.push((f, false));
    }
    for (_, expected) in &entry.zoneinfo_files {
        if let Some(tracked) = expected {
            all_files.push((tracked, false));
        }
    }
    let Some(files_relocated) = verify_relocatable_tracked_files_parallel(
        &all_files,
        project_dir,
        repo_root,
        entry.written_at_sec,
        &digest_dirs,
    ) else {
        return false;
    };
    let Some(gems_relocated) = verify_relocatable_gem_dirs_parallel(
        &entry.gem_paths,
        project_dir,
        repo_root,
        entry.written_at_sec,
    ) else {
        return false;
    };
    let relocated = files_relocated || gems_relocated;
    if relocated && !dirs.is_empty() {
        let mut ok = true;
        entry.written_at_sec = current_unix_secs();
        for f in &mut entry.tracked_files {
            if !refresh_relocatable_tracked_file(f, project_dir, repo_root) {
                ok = false;
                break;
            }
        }
        if ok {
            for gd in &mut entry.gem_paths {
                let resolved = gd.path.resolve(project_dir, repo_root);
                if let Some(st) = stat_fingerprint(&resolved) {
                    gd.origin_path = resolved.to_string_lossy().into_owned();
                    gd.stat = st;
                } else {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for f in &mut entry.spec_and_ext_files {
                if !refresh_relocatable_tracked_file(f, project_dir, repo_root) {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            for (_, expected) in &mut entry.zoneinfo_files {
                if let Some(tracked) = expected
                    && !refresh_relocatable_tracked_file(tracked, project_dir, repo_root)
                {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            write_rails_checked_cache(dirs, key, &entry);
        }
    }
    true
}

fn write_boot_check_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    repo_root: &Utf8Path,
    collector: Option<&Utf8Path>,
    deps: &RailsBootDeps,
) {
    if deps.has_path_gem {
        return;
    }
    let written_at_sec = current_unix_secs();
    let Some((dir_snapshots, mut file_paths)) = walk_boot_check_trees(project_dir) else {
        return;
    };
    let collector_canon = collector.and_then(|c| canonicalize_path_cached(c.as_std_path()).ok());
    for p in &deps.loaded_files {
        let pb = PathBuf::from(p);
        if let Some(cc) = collector_canon.as_deref()
            && (pb.as_path() == cc || canonicalize_path_cached(&pb).ok().as_deref() == Some(cc))
        {
            continue;
        }
        file_paths.insert(pb);
    }
    let roots = RelocatableRoots::new(project_dir, repo_root);
    let digest_dirs = inode_sha256_cache_dirs(dirs);
    let mut tracked_items: Vec<(&Path, bool, Option<&str>)> = Vec::with_capacity(file_paths.len());
    for p in &file_paths {
        let Some(rpath) = RelocatablePath::from_path_with_roots(p, &roots) else {
            return;
        };
        tracked_items.push((p.as_path(), rpath.is_in_repo(), None));
    }
    let Some(tracked_files) = collect_relocatable_tracked_files_parallel_with_roots(
        &tracked_items,
        &roots,
        written_at_sec,
        &digest_dirs,
        None,
    ) else {
        return;
    };

    let collect_gem_dir = |p: &String| -> Option<RelocatableGemDir> {
        let path = Path::new(p);
        let rpath = RelocatablePath::from_path_with_roots(path, &roots)?;
        let st = stat_fingerprint(path)?;
        let dir_digest = if rpath.is_in_repo() {
            Some(hash_dir_immediate_entries(path)?)
        } else {
            None
        };
        Some(RelocatableGemDir {
            path: rpath,
            origin_path: p.clone(),
            stat: st,
            dir_digest,
        })
    };
    let gem_jobs = if deps.gem_paths.len() < 16 {
        1
    } else {
        cached_available_parallelism().clamp(1, deps.gem_paths.len())
    };
    let gem_paths = if gem_jobs <= 1 {
        let mut out = Vec::with_capacity(deps.gem_paths.len());
        for p in &deps.gem_paths {
            let Some(gd) = collect_gem_dir(p) else {
                return;
            };
            out.push(gd);
        }
        out
    } else {
        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let mut slots: Vec<Option<RelocatableGemDir>> =
            (0..deps.gem_paths.len()).map(|_| None).collect();
        std::thread::scope(|s| {
            let workers: Vec<_> = (0..gem_jobs)
                .map(|_| {
                    s.spawn(|| {
                        let mut done = Vec::new();
                        loop {
                            if failed.load(Ordering::Relaxed) {
                                return done;
                            }
                            let idx = next.fetch_add(1, Ordering::Relaxed);
                            let Some(p) = deps.gem_paths.get(idx) else {
                                return done;
                            };
                            match collect_gem_dir(p) {
                                Some(gd) => done.push((idx, gd)),
                                None => {
                                    failed.store(true, Ordering::Relaxed);
                                    return done;
                                }
                            }
                        }
                    })
                })
                .collect();
            for w in workers {
                if let Ok(done) = w.join() {
                    for (idx, gd) in done {
                        slots[idx] = Some(gd);
                    }
                }
            }
        });
        if failed.load(Ordering::Relaxed) {
            return;
        }
        let mut out = Vec::with_capacity(deps.gem_paths.len());
        for slot in slots {
            let Some(gd) = slot else {
                return;
            };
            out.push(gd);
        }
        out
    };

    let mut spec_and_ext_set = BTreeSet::new();
    for p in deps.spec_files.iter().chain(deps.ext_files.iter()) {
        spec_and_ext_set.insert(p.clone());
    }
    let spec_ext_items: Vec<(&Path, bool, Option<&str>)> = spec_and_ext_set
        .iter()
        .map(|p| (Path::new(p.as_str()), false, None))
        .collect();
    let Some(spec_and_ext_files) = collect_relocatable_tracked_files_parallel_with_roots(
        &spec_ext_items,
        &roots,
        written_at_sec,
        &digest_dirs,
        None,
    ) else {
        return;
    };

    let mut zoneinfo_files = Vec::with_capacity(deps.zoneinfo_files.len());
    for p in &deps.zoneinfo_files {
        let path = Path::new(p);
        let Some(rpath) = RelocatablePath::from_path_with_roots(path, &roots) else {
            return;
        };
        match std::fs::metadata(path) {
            Ok(_) => {
                let Some(tracked) = collect_relocatable_tracked_file_at(
                    path,
                    project_dir,
                    repo_root,
                    false,
                    written_at_sec,
                ) else {
                    return;
                };
                zoneinfo_files.push((rpath, Some(tracked)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                zoneinfo_files.push((rpath, None));
            }
            Err(_) => return,
        }
    }

    let entry = RailsBootCheckCacheEntry {
        written_at_sec,
        dir_snapshots,
        tracked_files,
        gem_paths,
        spec_and_ext_files,
        zoneinfo_files,
    };
    write_rails_checked_cache(dirs, key, &entry);
}

#[cfg(test)]
fn minitest_walk_disk_counts() -> &'static std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()))
}

#[cfg(test)]
fn minitest_walk_disk_count(project_dir: &Utf8Path) -> usize {
    minitest_walk_disk_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(project_dir)
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
fn rspec_walk_disk_counts() -> &'static std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()))
}

#[cfg(test)]
fn rspec_walk_disk_count(project_dir: &Utf8Path) -> usize {
    rspec_walk_disk_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(project_dir)
        .copied()
        .unwrap_or(0)
}

#[derive(Clone)]
struct CachedMinitestWalk {
    dir_stats: Vec<(Utf8PathBuf, StatFingerprint)>,
    files: Vec<ListedFile>,
}

fn minitest_walk_cache() -> &'static std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedMinitestWalk>> {
    static CACHE: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedMinitestWalk>>> =
        OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// Coalesce concurrent `find_git_repo_from_canonical` calls for the same
/// canonical parent directory (e.g. sibling `demo/rails-app` and
/// `demo/rspec-app` both starting at `demo/`) without caching across
/// non-concurrent calls so sequential `.git` mutations always observe fresh
/// disk state, while avoiding root `readlink` canonicalization walks.
fn find_git_repo_from_canonical_shared(canonical_start: &Utf8Path) -> Option<GitRepo> {
    type FlightSlot = Arc<(
        std::sync::Mutex<Option<Option<GitRepo>>>,
        std::sync::Condvar,
    )>;
    static INFLIGHT: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, FlightSlot>>> =
        OnceLock::new();
    static SNAPSHOT: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, Option<GitRepo>>>> =
        OnceLock::new();

    if rails_readonly_plan_snapshot_mode()
        && let Some(hit) = SNAPSHOT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(canonical_start)
            .cloned()
    {
        return hit;
    }

    struct Cleanup {
        key: Utf8PathBuf,
        slot: FlightSlot,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(map) = INFLIGHT.get() {
                let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
                if g.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
                    g.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
            if res.is_none() {
                *res = Some(None);
            }
            cv.notify_all();
        }
    }

    let key = canonical_start.to_owned();
    let (slot, is_owner) = {
        let mut map = INFLIGHT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let fresh = Arc::new((std::sync::Mutex::new(None), std::sync::Condvar::new()));
            map.insert(key.clone(), Arc::clone(&fresh));
            (fresh, true)
        }
    };

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        while res.is_none() {
            res = cv.wait(res).unwrap_or_else(|e| e.into_inner());
        }
        return res.clone().unwrap_or(None);
    }

    let cleanup = Cleanup {
        key: key.clone(),
        slot: Arc::clone(&slot),
    };
    let computed = {
        let mut cur = Some(canonical_start);
        let mut found = None;
        while let Some(d) = cur {
            let git_path = d.join(".git");
            match warm_lstat_shared(git_path.as_std_path()) {
                WarmLstatResult::Absent => {
                    cur = d.parent();
                }
                WarmLstatResult::Dir(_) => {
                    let commondir = git_path.join("commondir");
                    if matches!(
                        warm_lstat_shared(commondir.as_std_path()),
                        WarmLstatResult::Absent
                    ) {
                        found = Some(GitRepo {
                            root: d.to_owned(),
                            raw_root: d.to_owned(),
                            common_dir: git_path,
                        });
                    } else {
                        found = find_git_repo_from_canonical(d);
                    }
                    break;
                }
                WarmLstatResult::RegularFile(_) | WarmLstatResult::Other => {
                    found = find_git_repo_from_canonical(d);
                    break;
                }
            }
        }
        found
    };
    if rails_readonly_plan_snapshot_mode() {
        let mut snap = SNAPSHOT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if snap.len() >= 128 && !snap.contains_key(&key) {
            snap.clear();
        }
        snap.insert(key, computed.clone());
    }
    {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        *res = Some(computed.clone());
        cv.notify_all();
    }
    drop(cleanup);
    computed
}

/// Coalesce concurrent `find_git_repo_with_raw_root` calls for the same parent
/// directory (e.g. sibling `demo/rails-app` and `demo/rspec-app` both starting
/// at `demo/`) without caching across non-concurrent calls so sequential
/// `.git` mutations in tests always observe fresh disk state.
fn find_git_repo_with_raw_root_shared(start: &Utf8Path) -> (Option<GitRepo>, Option<Utf8PathBuf>) {
    type GitRootResult = (Option<GitRepo>, Option<Utf8PathBuf>);
    type FlightSlot = Arc<(std::sync::Mutex<Option<GitRootResult>>, std::sync::Condvar)>;
    static INFLIGHT: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, FlightSlot>>> =
        OnceLock::new();
    static SNAPSHOT: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, GitRootResult>>> =
        OnceLock::new();

    if rails_readonly_plan_snapshot_mode()
        && let Some(hit) = SNAPSHOT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(start)
            .cloned()
    {
        return hit;
    }

    struct Cleanup {
        key: Utf8PathBuf,
        slot: FlightSlot,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(map) = INFLIGHT.get() {
                let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
                if g.get(&self.key).is_some_and(|s| Arc::ptr_eq(s, &self.slot)) {
                    g.remove(&self.key);
                }
            }
            let (lock, cv) = &*self.slot;
            let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
            if res.is_none() {
                *res = Some((None, None));
            }
            cv.notify_all();
        }
    }

    let key = start.to_owned();
    let (slot, is_owner) = {
        let mut map = INFLIGHT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key) {
            (Arc::clone(existing), false)
        } else {
            let fresh = Arc::new((std::sync::Mutex::new(None), std::sync::Condvar::new()));
            map.insert(key.clone(), Arc::clone(&fresh));
            (fresh, true)
        }
    };

    if !is_owner {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        while res.is_none() {
            res = cv.wait(res).unwrap_or_else(|e| e.into_inner());
        }
        return res.clone().unwrap_or((None, None));
    }

    let cleanup = Cleanup {
        key: key.clone(),
        slot: Arc::clone(&slot),
    };
    let computed = find_git_repo_with_raw_root(start);
    if rails_readonly_plan_snapshot_mode() {
        let mut snap = SNAPSHOT
            .get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if snap.len() >= 128 && !snap.contains_key(&key) {
            snap.clear();
        }
        snap.insert(key, computed.clone());
    }
    {
        let (lock, cv) = &*slot;
        let mut res = lock.lock().unwrap_or_else(|e| e.into_inner());
        *res = Some(computed.clone());
        cv.notify_all();
    }
    drop(cleanup);
    computed
}

const RAILS_WALK_CACHE_BUCKET: &str = "rails-walk-v1";
const RAILS_WALK_CACHE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct MinitestWalkXdgEntry {
    schema: u32,
    written_at_sec: i64,
    project_dir: String,
    dir_stats: Vec<(String, StatFingerprint)>,
    files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_dir_stat: Option<StatFingerprint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    project_entries: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RspecWalkXdgEntry {
    schema: u32,
    written_at_sec: i64,
    project_dir: String,
    rspec_opt_stat: Option<StatFingerprint>,
    helper_stat: Option<StatFingerprint>,
    dir_stats: Vec<(String, StatFingerprint)>,
    files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_dir_stat: Option<StatFingerprint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    project_entries: Vec<String>,
}

type ProjectDirWalkSnapshot = (StatFingerprint, Vec<String>);
type SeededProjectDirEntries = (StatFingerprint, Arc<BTreeSet<OsString>>);

fn validate_walk_project_dir_seed(
    project_dir: &Utf8Path,
    project_dir_stat: Option<StatFingerprint>,
    project_entries: Vec<String>,
    written_at_sec: i64,
    now: i64,
) -> Option<SeededProjectDirEntries> {
    let st = project_dir_stat?;
    if project_entries.is_empty()
        || st.ino == 0
        || is_stat_racy(&st, written_at_sec)
        || is_stat_racy(&st, now)
    {
        return None;
    }
    if !matches!(
        warm_lstat_shared(project_dir.as_std_path()),
        WarmLstatResult::Dir(ref got) if got == &st
    ) {
        return None;
    }
    let set: BTreeSet<OsString> = project_entries.into_iter().map(OsString::from).collect();
    Some((st, Arc::new(set)))
}

fn minitest_walk_cache_key(project_dir: &Utf8Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-walk-v1\0");
    h.update(RAILS_WALK_CACHE_SCHEMA_VERSION.to_le_bytes());
    h.update(b"minitest\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0excl:system,dummy,fixtures\0pat:*_test.rb\0");
    hex::encode(h.finalize())
}

fn rspec_walk_cache_key(project_dir: &Utf8Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-rails-walk-v1\0");
    h.update(RAILS_WALK_CACHE_SCHEMA_VERSION.to_le_bytes());
    h.update(b"rspec\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0root:spec\0pat:*_spec.rb\0");
    hex::encode(h.finalize())
}

#[cfg(test)]
fn minitest_walk_xdg_hit_counts() -> &'static std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()))
}

#[cfg(test)]
fn rspec_walk_xdg_hit_counts() -> &'static std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>> {
    static COUNTS: OnceLock<std::sync::Mutex<FxHashMap<Utf8PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| std::sync::Mutex::new(FxHashMap::default()))
}

fn read_minitest_walk_xdg_cache_with_seed(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    now: i64,
) -> Option<(CachedMinitestWalk, Option<SeededProjectDirEntries>)> {
    let entry: MinitestWalkXdgEntry = read_rails_checked_cache_no_stat(dirs, key)?;
    if entry.schema != RAILS_WALK_CACHE_SCHEMA_VERSION
        || entry.project_dir != project_dir.as_str()
        || entry.dir_stats.is_empty()
    {
        return None;
    }
    let mut dir_stats = Vec::with_capacity(entry.dir_stats.len());
    for (dir, st) in entry.dir_stats {
        let p = Utf8PathBuf::from(dir);
        if !p.starts_with(project_dir) || st.ino == 0 || is_stat_racy(&st, entry.written_at_sec) {
            return None;
        }
        dir_stats.push((p, st));
    }
    if !verify_walk_dir_stats(&dir_stats, now) {
        return None;
    }
    let mut files = Vec::with_capacity(entry.files.len());
    for f in entry.files {
        let abs = Utf8PathBuf::from(f);
        if !abs.starts_with(project_dir) {
            return None;
        }
        files.push(ListedFile {
            abs,
            project: String::new(),
        });
    }
    let seed = validate_walk_project_dir_seed(
        project_dir,
        entry.project_dir_stat,
        entry.project_entries,
        entry.written_at_sec,
        now,
    );
    Some((CachedMinitestWalk { dir_stats, files }, seed))
}

fn read_minitest_walk_xdg_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    now: i64,
) -> Option<CachedMinitestWalk> {
    read_minitest_walk_xdg_cache_with_seed(dirs, key, project_dir, now).map(|(w, _)| w)
}

fn read_rspec_walk_xdg_cache_with_seed(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    project_entries: Option<&BTreeSet<OsString>>,
    now: i64,
) -> Option<(CachedRspecWalk, Option<SeededProjectDirEntries>)> {
    let entry: RspecWalkXdgEntry = read_rails_checked_cache_no_stat(dirs, key)?;
    if entry.schema != RAILS_WALK_CACHE_SCHEMA_VERSION
        || entry.project_dir != project_dir.as_str()
        || entry.dir_stats.is_empty()
    {
        return None;
    }
    if let Some(ref st) = entry.rspec_opt_stat
        && (st.ino == 0 || is_stat_racy(st, entry.written_at_sec))
    {
        return None;
    }
    if let Some(ref st) = entry.helper_stat
        && (st.ino == 0 || is_stat_racy(st, entry.written_at_sec))
    {
        return None;
    }
    let mut dir_stats = Vec::with_capacity(entry.dir_stats.len());
    for (dir, st) in entry.dir_stats {
        let p = Utf8PathBuf::from(dir);
        if !p.starts_with(project_dir) || st.ino == 0 || is_stat_racy(&st, entry.written_at_sec) {
            return None;
        }
        dir_stats.push((p, st));
    }
    let mut files = Vec::with_capacity(entry.files.len());
    for f in entry.files {
        let abs = Utf8PathBuf::from(f);
        if !abs.starts_with(project_dir) {
            return None;
        }
        files.push(ListedFile {
            abs,
            project: String::new(),
        });
    }
    let seed = validate_walk_project_dir_seed(
        project_dir,
        entry.project_dir_stat,
        entry.project_entries,
        entry.written_at_sec,
        now,
    );
    let effective_entries = project_entries.or_else(|| seed.as_ref().map(|(_, s)| s.as_ref()));
    let cached = CachedRspecWalk {
        rspec_opt_stat: entry.rspec_opt_stat,
        helper_stat: entry.helper_stat,
        dir_stats,
        files,
    };
    verify_cached_rspec_walk(project_dir, &cached, effective_entries, now).then_some((cached, seed))
}

fn read_rspec_walk_xdg_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    project_entries: Option<&BTreeSet<OsString>>,
    now: i64,
) -> Option<CachedRspecWalk> {
    read_rspec_walk_xdg_cache_with_seed(dirs, key, project_dir, project_entries, now)
        .map(|(w, _)| w)
}

fn verify_walk_dir_stats(dir_stats: &[(Utf8PathBuf, StatFingerprint)], now: i64) -> bool {
    let active_ref = active_rails_warm_stat_wave();
    let fallback_wave;
    let active_wave: &RailsWarmStatWave = match active_ref.as_deref() {
        Some(w) => w,
        None => {
            fallback_wave = RailsWarmStatWave::new(false);
            &fallback_wave
        }
    };
    if let Some((first_dir, _)) = dir_stats.first()
        && let Some(project_dir) = first_dir.as_std_path().parent()
        && let Some(project_parent) = project_dir.parent()
    {
        active_wave.register_parent_root(project_parent);
    }
    let paths: Vec<PathBuf> = dir_stats
        .iter()
        .map(|(d, _)| d.as_std_path().to_path_buf())
        .collect();
    let results = active_wave.lstat_batch(&paths);
    if results.len() != dir_stats.len() {
        return false;
    }
    for ((_, expected), res) in dir_stats.iter().zip(&results) {
        let WarmLstatResult::Dir(st) = res else {
            return false;
        };
        if st != expected || is_stat_racy(st, now) {
            return false;
        }
    }
    true
}

/// Test files `bin/rails test` runs by default: `test/**/*_test.rb` without
/// `test/{system,dummy,fixtures}/**` (Rails' `DEFAULT_TEST` /
/// `DEFAULT_TEST_EXCLUDE`; system tests drive a browser and are run by
/// `bin/rails test:system`, never by vci). Like `Dir.glob`, `**` does not
/// follow symlinked directories or enter dot directories.
#[cfg_attr(not(test), allow(dead_code))]
fn list_minitest(project_dir: &Utf8Path) -> Result<Vec<ListedFile>, AdapterError> {
    list_minitest_with_cache(project_dir, &None, None, None, None)
}

#[cfg_attr(not(test), allow(dead_code))]
fn list_minitest_with_cache(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
) -> Result<Vec<ListedFile>, AdapterError> {
    list_minitest_with_snapshot(
        project_dir,
        env,
        project_entries,
        None,
        cache_roots,
        bg_writer,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn list_minitest_with_snapshot(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    project_dir_fd: Option<&std::fs::File>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
    project_dir_snapshot: Option<ProjectDirWalkSnapshot>,
) -> Result<Vec<ListedFile>, AdapterError> {
    list_minitest_with_snapshot_skip(
        project_dir,
        env,
        project_entries,
        project_dir_fd,
        cache_roots,
        bg_writer,
        project_dir_snapshot,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn list_minitest_with_snapshot_skip(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    project_dir_fd: Option<&std::fs::File>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
    project_dir_snapshot: Option<ProjectDirWalkSnapshot>,
    skip_xdg_dir: Option<&Utf8Path>,
) -> Result<Vec<ListedFile>, AdapterError> {
    if project_entries.is_some_and(|e| !e.contains(OsStr::new("test"))) {
        return Ok(Vec::new());
    }
    let now = current_unix_secs();
    let recheck = plan_recheck_enabled(env);
    let cache_disabled = probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE");
    if !recheck
        && let Some(hit) = minitest_walk_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(project_dir)
            .cloned()
        && verify_walk_dir_stats(&hit.dir_stats, now)
    {
        return Ok(hit.files);
    }

    let xdg_key = (!recheck && !cache_disabled).then(|| minitest_walk_cache_key(project_dir));
    if let Some(ref key) = xdg_key {
        let read_filtered = |dirs: &[Utf8PathBuf]| {
            if let Some(skip) = skip_xdg_dir {
                let rem: Vec<Utf8PathBuf> = dirs
                    .iter()
                    .filter(|d| d.as_path() != skip)
                    .cloned()
                    .collect();
                if rem.is_empty() {
                    return None;
                }
                read_minitest_walk_xdg_cache(&rem, key, project_dir, now)
            } else {
                read_minitest_walk_xdg_cache(dirs, key, project_dir, now)
            }
        };
        let xdg_hit = if let Some(roots) = cache_roots {
            roots.read_bucket_with_lazy_fallback(RAILS_WALK_CACHE_BUCKET, read_filtered)
        } else {
            let dirs = rails_xdg_cache_dirs(project_dir, project_dir, env, RAILS_WALK_CACHE_BUCKET);
            read_filtered(&dirs)
        };
        if let Some(hit) = xdg_hit {
            #[cfg(test)]
            {
                *minitest_walk_xdg_hit_counts()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(project_dir.to_owned())
                    .or_insert(0) += 1;
            }
            let files = hit.files.clone();
            let mut cache = minitest_walk_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.len() >= 64 && !cache.contains_key(project_dir) {
                cache.clear();
            }
            cache.insert(project_dir.to_owned(), hit);
            return Ok(files);
        }
    }

    #[cfg(test)]
    {
        *minitest_walk_disk_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(project_dir.to_owned())
            .or_insert(0) += 1;
    }

    let test = project_dir.join("test");
    let mut out = Vec::new();
    let mut dir_stats: Vec<(Utf8PathBuf, StatFingerprint)> = Vec::new();
    let mut cacheable = !recheck && (!cache_disabled || !rails_readonly_plan_snapshot_mode());
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        type WalkStackEntry = (Utf8PathBuf, Option<(Arc<std::fs::File>, OsString)>);
        let mut stack: Vec<WalkStackEntry> = vec![(test.clone(), None)];
        while let Some((d, parent)) = stack.pop() {
            let parent_arg: Option<(libc::c_int, &OsStr)> = match &parent {
                Some((pfd, name)) => Some((pfd.as_raw_fd(), name.as_os_str())),
                None if d == test => {
                    project_dir_fd.map(|pfd| (pfd.as_raw_fd(), OsStr::new("test")))
                }
                None => None,
            };
            let stat_mode = if cacheable {
                OpenDirStatMode::NeedStat
            } else {
                OpenDirStatMode::KindsOnly
            };
            let (entries, dir_fd) = match open_dir_and_read_at_shared_arc(
                parent_arg,
                d.as_std_path(),
                true,
                stat_mode,
                true,
            ) {
                (OpenedDirShared::Ok { stat, entries }, fd) => {
                    if cacheable {
                        if stat.ino == 0 || is_stat_racy(&stat, now) {
                            cacheable = false;
                        } else {
                            dir_stats.push((d.clone(), stat));
                        }
                    }
                    (entries, fd)
                }
                (OpenedDirShared::NotFound | OpenedDirShared::NotADirectory, _) if d == test => {
                    return Ok(out);
                }
                (OpenedDirShared::Symlink, _) => {
                    cacheable = false;
                    match open_dir_and_read_at_shared_arc(
                        parent_arg,
                        d.as_std_path(),
                        false,
                        OpenDirStatMode::KindsOnly,
                        true,
                    ) {
                        (OpenedDirShared::Ok { entries, .. }, fd) => (entries, fd),
                        (OpenedDirShared::NotFound | OpenedDirShared::NotADirectory, _)
                            if d == test =>
                        {
                            return Ok(out);
                        }
                        (OpenedDirShared::Err(e), _) => return Err(e.into()),
                        _ => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                format!("unable to read directory {d}"),
                            )
                            .into());
                        }
                    }
                }
                (OpenedDirShared::Err(e), _) => return Err(e.into()),
                (OpenedDirShared::NotFound, _) => {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
                }
                (OpenedDirShared::NotADirectory, _) => {
                    return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory).into());
                }
            };
            drop(parent);
            let mut dir_fd = dir_fd;
            let mut dir_arc: Option<Arc<std::fs::File>> = None;
            for (raw_name, raw_kind) in entries.iter() {
                let Some(name) = raw_name.to_str() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "non-UTF-8 entry in test directory",
                    )
                    .into());
                };
                if name.starts_with('.') {
                    continue;
                }
                let child = d.join(name);
                let kind = if *raw_kind == DirentKind::Unknown {
                    let ft = std::fs::symlink_metadata(child.as_std_path())?.file_type();
                    if ft.is_symlink() {
                        DirentKind::Symlink
                    } else if ft.is_dir() {
                        DirentKind::Dir
                    } else if ft.is_file() {
                        DirentKind::File
                    } else {
                        DirentKind::Other
                    }
                } else {
                    *raw_kind
                };
                if kind == DirentKind::Symlink {
                    cacheable = false;
                }
                if kind == DirentKind::Dir {
                    if d == test && matches!(name, "system" | "dummy" | "fixtures") {
                        continue;
                    }
                    if dir_arc.is_none()
                        && let Some(fd) = dir_fd.take()
                    {
                        dir_arc = Some(Arc::new(fd));
                    }
                    stack.push((
                        child,
                        dir_arc
                            .as_ref()
                            .map(|a| (Arc::clone(a), OsString::from(name))),
                    ));
                } else if name.ends_with("_test.rb")
                    && (kind == DirentKind::File || child.is_file())
                {
                    out.push(ListedFile {
                        abs: child,
                        project: String::new(),
                    });
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(test.as_std_path()) {
            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
                let st = stat_fingerprint_from_meta(&m);
                if st.ino == 0 || is_stat_racy(&st, now) {
                    cacheable = false;
                } else {
                    dir_stats.push((test.clone(), st));
                }
            }
            _ => cacheable = false,
        }
        let first_rd = match test.read_dir_utf8() {
            Ok(rd) => rd,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(out);
            }
            Err(e) => return Err(e.into()),
        };
        let mut stack: Vec<(Utf8PathBuf, Option<camino::ReadDirUtf8>)> =
            vec![(test.clone(), Some(first_rd))];
        while let Some((d, pre_rd)) = stack.pop() {
            let rd = match pre_rd {
                Some(r) => r,
                None => {
                    if cacheable {
                        match std::fs::symlink_metadata(d.as_std_path()) {
                            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
                                let st = stat_fingerprint_from_meta(&m);
                                if st.ino == 0 || is_stat_racy(&st, now) {
                                    cacheable = false;
                                } else {
                                    dir_stats.push((d.clone(), st));
                                }
                            }
                            _ => cacheable = false,
                        }
                    }
                    d.read_dir_utf8()?
                }
            };
            for ent in rd {
                let ent = ent?;
                let name = ent.file_name();
                let ft = ent.file_type()?;
                if name.starts_with('.') {
                    continue;
                }
                if ft.is_symlink() {
                    cacheable = false;
                }
                if ft.is_dir() {
                    let rel = ent.path().strip_prefix(&test).map(|r| r.as_str());
                    if d == test && matches!(rel, Ok("system" | "dummy" | "fixtures")) {
                        continue;
                    }
                    stack.push((ent.path().to_owned(), None));
                } else if name.ends_with("_test.rb") && (ft.is_file() || ent.path().is_file()) {
                    out.push(ListedFile {
                        abs: ent.path().to_owned(),
                        project: String::new(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.abs.cmp(&b.abs));
    if cacheable && !dir_stats.is_empty() {
        if let Some(key) = xdg_key {
            let write_dirs = if let Some(roots) = cache_roots {
                roots.write_dirs(RAILS_WALK_CACHE_BUCKET)
            } else {
                rails_xdg_cache_dirs(project_dir, project_dir, env, RAILS_WALK_CACHE_BUCKET)
            };
            if !write_dirs.is_empty() {
                let (project_dir_stat, project_entries) = match project_dir_snapshot {
                    Some((st, entries)) if st.ino != 0 && !is_stat_racy(&st, now) => {
                        (Some(st), entries)
                    }
                    _ => (None, Vec::new()),
                };
                let entry = MinitestWalkXdgEntry {
                    schema: RAILS_WALK_CACHE_SCHEMA_VERSION,
                    written_at_sec: now,
                    project_dir: project_dir.to_string(),
                    dir_stats: dir_stats
                        .iter()
                        .map(|(p, st)| (p.to_string(), st.clone()))
                        .collect(),
                    files: out.iter().map(|f| f.abs.to_string()).collect(),
                    project_dir_stat,
                    project_entries,
                };
                if let Some(spawn) = bg_writer {
                    spawn(Box::new(move || {
                        write_rails_checked_cache(&write_dirs, &key, &entry);
                    }));
                } else {
                    write_rails_checked_cache(&write_dirs, &key, &entry);
                }
            }
        }
        let mut cache = minitest_walk_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 64 && !cache.contains_key(project_dir) {
            cache.clear();
        }
        cache.insert(
            project_dir.to_owned(),
            CachedMinitestWalk {
                dir_stats,
                files: out.clone(),
            },
        );
    }
    Ok(out)
}

#[derive(Clone)]
struct CachedRspecWalk {
    rspec_opt_stat: Option<StatFingerprint>,
    helper_stat: Option<StatFingerprint>,
    dir_stats: Vec<(Utf8PathBuf, StatFingerprint)>,
    files: Vec<ListedFile>,
}

fn rspec_walk_cache() -> &'static std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedRspecWalk>> {
    static CACHE: OnceLock<std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedRspecWalk>>> =
        OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

fn verify_cached_rspec_walk(
    project_dir: &Utf8Path,
    hit: &CachedRspecWalk,
    project_entries: Option<&BTreeSet<OsString>>,
    now: i64,
) -> bool {
    let options = project_dir.join(".rspec");
    let mut paths: Vec<PathBuf> = Vec::with_capacity(2 + hit.dir_stats.len());
    let opt_idx = match &hit.rspec_opt_stat {
        Some(_) => {
            if project_entries.is_some_and(|e| !e.contains(OsStr::new(".rspec"))) {
                return false;
            }
            let idx = paths.len();
            paths.push(options.as_std_path().to_path_buf());
            Some((idx, true))
        }
        None => {
            if project_entries.is_none_or(|e| e.contains(OsStr::new(".rspec"))) {
                let idx = paths.len();
                paths.push(options.as_std_path().to_path_buf());
                Some((idx, false))
            } else {
                None
            }
        }
    };
    let helper_idx = hit.helper_stat.as_ref().map(|_| {
        let idx = paths.len();
        paths.push(project_dir.join("spec/spec_helper.rb").into_std_path_buf());
        idx
    });
    let dir_start = paths.len();
    for (d, _) in &hit.dir_stats {
        paths.push(d.as_std_path().to_path_buf());
    }
    let active_ref = active_rails_warm_stat_wave();
    let fallback_wave;
    let active_wave: &RailsWarmStatWave = match active_ref.as_deref() {
        Some(w) => w,
        None => {
            fallback_wave = RailsWarmStatWave::new(false);
            &fallback_wave
        }
    };
    if let Some(project_parent) = project_dir.as_std_path().parent() {
        active_wave.register_parent_root(project_parent);
    }
    let results = active_wave.lstat_batch(&paths);
    if results.len() != paths.len() {
        return false;
    }
    if let Some((idx, expect_present)) = opt_idx {
        if expect_present {
            let expected = hit.rspec_opt_stat.as_ref().unwrap();
            let WarmLstatResult::RegularFile(st) = &results[idx] else {
                return false;
            };
            if st != expected || is_stat_racy(st, now) {
                return false;
            }
        } else if !matches!(results[idx], WarmLstatResult::Absent) {
            return false;
        }
    }
    if let Some(idx) = helper_idx {
        let expected = hit.helper_stat.as_ref().unwrap();
        let WarmLstatResult::RegularFile(st) = &results[idx] else {
            return false;
        };
        if st != expected || is_stat_racy(st, now) {
            return false;
        }
    }
    for ((_, expected), res) in hit.dir_stats.iter().zip(&results[dir_start..]) {
        let WarmLstatResult::Dir(st) = res else {
            return false;
        };
        if st != expected || is_stat_racy(st, now) {
            return false;
        }
    }
    true
}

/// The files RSpec runs by default, when that set is knowable without
/// loading RSpec. `None` means the Ruby listing has to decide.
///
/// RSpec's default is `spec` and `**{,/*/**}/*_spec.rb`, with an empty
/// exclude pattern. `.rspec` may only require `spec_helper`, and that
/// helper may not load another file or name `pattern`, `exclude_pattern`,
/// `default_path`, or the file list. A symlink or a dot entry under
/// `spec` falls back, because the walk and RSpec's glob can disagree
/// there. `SPEC_OPTS` falls back: it can change the same options as
/// `.rspec`.
#[cfg_attr(not(test), allow(dead_code))]
fn default_rspec_files(project_dir: &Utf8Path, env: &ChildEnv) -> Option<Vec<ListedFile>> {
    default_rspec_files_with_entries(project_dir, env, None)
}

#[cfg_attr(not(test), allow(dead_code))]
fn default_rspec_files_with_entries(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
) -> Option<Vec<ListedFile>> {
    default_rspec_files_with_cache(project_dir, env, project_entries, None, None)
}

#[cfg_attr(not(test), allow(dead_code))]
fn default_rspec_files_with_cache(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
) -> Option<Vec<ListedFile>> {
    default_rspec_files_with_snapshot(
        project_dir,
        env,
        project_entries,
        None,
        cache_roots,
        bg_writer,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn default_rspec_files_with_snapshot(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    project_dir_fd: Option<&std::fs::File>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
    project_dir_snapshot: Option<ProjectDirWalkSnapshot>,
) -> Option<Vec<ListedFile>> {
    default_rspec_files_with_snapshot_skip(
        project_dir,
        env,
        project_entries,
        project_dir_fd,
        cache_roots,
        bg_writer,
        project_dir_snapshot,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn default_rspec_files_with_snapshot_skip(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    project_entries: Option<&BTreeSet<OsString>>,
    project_dir_fd: Option<&std::fs::File>,
    cache_roots: Option<&RailsExternalCacheRoots>,
    bg_writer: Option<WalkCacheWriter<'_>>,
    project_dir_snapshot: Option<ProjectDirWalkSnapshot>,
    skip_xdg_dir: Option<&Utf8Path>,
) -> Option<Vec<ListedFile>> {
    if child_env_set(env, "SPEC_OPTS") {
        return None;
    }
    if project_entries.is_some_and(|e| !e.contains(OsStr::new("spec"))) {
        return None;
    }
    let now = current_unix_secs();
    let recheck = plan_recheck_enabled(env);
    let cache_disabled = probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE");
    if !recheck
        && let Some(hit) = rspec_walk_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(project_dir)
            .cloned()
        && verify_cached_rspec_walk(project_dir, &hit, project_entries, now)
    {
        return Some(hit.files);
    }

    let xdg_key = (!recheck && !cache_disabled).then(|| rspec_walk_cache_key(project_dir));
    if let Some(ref key) = xdg_key {
        let read_filtered = |dirs: &[Utf8PathBuf]| {
            if let Some(skip) = skip_xdg_dir {
                let rem: Vec<Utf8PathBuf> = dirs
                    .iter()
                    .filter(|d| d.as_path() != skip)
                    .cloned()
                    .collect();
                if rem.is_empty() {
                    return None;
                }
                read_rspec_walk_xdg_cache(&rem, key, project_dir, project_entries, now)
            } else {
                read_rspec_walk_xdg_cache(dirs, key, project_dir, project_entries, now)
            }
        };
        let xdg_hit = if let Some(roots) = cache_roots {
            roots.read_bucket_with_lazy_fallback(RAILS_WALK_CACHE_BUCKET, read_filtered)
        } else {
            let dirs = rails_xdg_cache_dirs(project_dir, project_dir, env, RAILS_WALK_CACHE_BUCKET);
            read_filtered(&dirs)
        };
        if let Some(hit) = xdg_hit {
            #[cfg(test)]
            {
                *rspec_walk_xdg_hit_counts()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(project_dir.to_owned())
                    .or_insert(0) += 1;
            }
            let files = hit.files.clone();
            let mut cache = rspec_walk_cache().lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() >= 64 && !cache.contains_key(project_dir) {
                cache.clear();
            }
            cache.insert(project_dir.to_owned(), hit);
            return Some(files);
        }
    }

    #[cfg(test)]
    {
        *rspec_walk_disk_counts()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(project_dir.to_owned())
            .or_insert(0) += 1;
    }

    let mut cacheable = !recheck && (!cache_disabled || !rails_readonly_plan_snapshot_mode());
    let mut rspec_opt_stat: Option<StatFingerprint> = None;
    let mut requires_helper = false;
    if project_entries.is_none_or(|e| e.contains(OsStr::new(".rspec"))) {
        let options = project_dir.join(".rspec");
        if cacheable {
            #[cfg(unix)]
            let opt_read = match project_dir_fd {
                Some(pfd) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_with_stat_or_missing_nonsymlink(
                        pfd.as_raw_fd(),
                        OsStr::new(".rspec"),
                        options.as_std_path(),
                    )
                }
                None => read_regular_file_with_stat_or_missing_nonsymlink(options.as_std_path()),
            };
            #[cfg(not(unix))]
            let opt_read = read_regular_file_with_stat_or_missing_nonsymlink(options.as_std_path());
            match opt_read {
                Some(Some((st, bytes, is_non_symlink))) => {
                    if !is_non_symlink || st.ino == 0 || is_stat_racy(&st, now) {
                        cacheable = false;
                    } else {
                        rspec_opt_stat = Some(st);
                    }
                    let text = std::str::from_utf8(&bytes).ok()?;
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        if line == "--require spec_helper" || line == "-r spec_helper" {
                            requires_helper = true;
                            continue;
                        }
                        return None;
                    }
                }
                Some(None) => {}
                None => {
                    // Preserve directory-as-absent parity with `read_to_string`'s `IsADirectory`.
                    if std::fs::metadata(options.as_std_path()).is_ok_and(|m| m.is_dir()) {
                        cacheable = false;
                    } else {
                        return None;
                    }
                }
            }
        } else {
            #[cfg(unix)]
            let opt_read = match project_dir_fd {
                Some(pfd) => {
                    use std::os::fd::AsRawFd;
                    read_regular_file_at_fd_bytes_follow_or_missing_no_stat(
                        pfd.as_raw_fd(),
                        OsStr::new(".rspec"),
                    )
                }
                None => read_regular_file_bytes_follow_or_missing_no_stat(options.as_std_path()),
            };
            #[cfg(not(unix))]
            let opt_read = read_regular_file_bytes_follow_or_missing_no_stat(options.as_std_path());
            match opt_read {
                Some(Some(bytes)) => {
                    let text = std::str::from_utf8(&bytes).ok()?;
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        if line == "--require spec_helper" || line == "-r spec_helper" {
                            requires_helper = true;
                            continue;
                        }
                        return None;
                    }
                }
                Some(None) => {}
                None => {
                    if !std::fs::metadata(options.as_std_path()).is_ok_and(|m| m.is_dir()) {
                        return None;
                    }
                }
            }
        }
    }
    if project_entries.is_some_and(|e| !e.contains(OsStr::new("spec"))) {
        return None;
    }
    let mut helper_stat: Option<StatFingerprint> = None;
    let spec = project_dir.join("spec");
    let mut dir_stats: Vec<(Utf8PathBuf, StatFingerprint)> = Vec::new();
    let mut out = Vec::new();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        type WalkStackEntry = (Utf8PathBuf, Option<(Arc<std::fs::File>, OsString)>);
        let mut stack: Vec<WalkStackEntry> = vec![(spec.clone(), None)];
        while let Some((dir, parent)) = stack.pop() {
            let parent_arg: Option<(libc::c_int, &OsStr)> = match &parent {
                Some((pfd, name)) => Some((pfd.as_raw_fd(), name.as_os_str())),
                None if dir == spec => {
                    project_dir_fd.map(|pfd| (pfd.as_raw_fd(), OsStr::new("spec")))
                }
                None => None,
            };
            let stat_mode = if cacheable {
                OpenDirStatMode::NeedStat
            } else {
                OpenDirStatMode::KindsOnly
            };
            let (entries, dir_fd) = match open_dir_and_read_at_shared_arc(
                parent_arg,
                dir.as_std_path(),
                true,
                stat_mode,
                true,
            ) {
                (OpenedDirShared::Ok { stat, entries }, fd) => {
                    if cacheable {
                        if stat.ino == 0 || is_stat_racy(&stat, now) {
                            cacheable = false;
                        } else {
                            dir_stats.push((dir.clone(), stat));
                        }
                    }
                    (entries, fd)
                }
                (OpenedDirShared::Symlink, _) => {
                    // For `spec` itself being a symlink, preserve exact fallback
                    // semantics (`spec` symlink sets `cacheable = false` if
                    // readable; any child symlink returns `None`).
                    if dir != spec {
                        return None;
                    }
                    cacheable = false;
                    match open_dir_and_read_at_shared_arc(
                        parent_arg,
                        dir.as_std_path(),
                        false,
                        OpenDirStatMode::KindsOnly,
                        true,
                    ) {
                        (OpenedDirShared::Ok { entries, .. }, fd) => (entries, fd),
                        _ => return None,
                    }
                }
                _ => return None,
            };
            drop(parent);
            if dir == spec && requires_helper {
                // Absent-file short-circuit: `spec`'s directory listing already
                // tells us whether `spec_helper.rb` exists without an ENOENT
                // `openat`, and when present we open it directly via `spec`'s fd.
                if !entries
                    .iter()
                    .any(|(n, _)| n.as_os_str() == OsStr::new("spec_helper.rb"))
                {
                    return None;
                }
                let helper = spec.join("spec_helper.rb");
                let bytes = if cacheable {
                    let (st, bytes, is_non_symlink) = match dir_fd.as_ref() {
                        Some(sfd) => read_regular_file_at_fd_with_stat_nonsymlink(
                            sfd.as_raw_fd(),
                            OsStr::new("spec_helper.rb"),
                            helper.as_std_path(),
                        )?,
                        None => read_regular_file_with_stat_nonsymlink_pub(helper.as_std_path())?,
                    };
                    if !is_non_symlink || st.ino == 0 || is_stat_racy(&st, now) {
                        cacheable = false;
                    } else {
                        helper_stat = Some(st);
                    }
                    bytes
                } else {
                    match dir_fd.as_ref() {
                        Some(sfd) => read_regular_file_at_fd_bytes_follow_or_missing_no_stat(
                            sfd.as_raw_fd(),
                            OsStr::new("spec_helper.rb"),
                        )??,
                        None => read_regular_file_bytes_follow_no_stat(helper.as_std_path())?,
                    }
                };
                let text = std::str::from_utf8(&bytes).ok()?;
                if !spec_helper_keeps_default_files(text) {
                    return None;
                }
            }
            let mut dir_fd = dir_fd;
            let mut dir_arc: Option<Arc<std::fs::File>> = None;
            for (raw_name, raw_kind) in entries.iter() {
                let name = raw_name.to_str()?;
                if name.starts_with('.') {
                    return None;
                }
                let child = dir.join(name);
                let kind = if *raw_kind == DirentKind::Unknown {
                    let ft = std::fs::symlink_metadata(child.as_std_path())
                        .ok()?
                        .file_type();
                    if ft.is_symlink() {
                        DirentKind::Symlink
                    } else if ft.is_dir() {
                        DirentKind::Dir
                    } else if ft.is_file() {
                        DirentKind::File
                    } else {
                        DirentKind::Other
                    }
                } else {
                    *raw_kind
                };
                if kind == DirentKind::Symlink {
                    return None;
                }
                if kind == DirentKind::Dir {
                    if dir_arc.is_none()
                        && let Some(fd) = dir_fd.take()
                    {
                        dir_arc = Some(Arc::new(fd));
                    }
                    stack.push((
                        child,
                        dir_arc
                            .as_ref()
                            .map(|a| (Arc::clone(a), OsString::from(&name))),
                    ));
                } else if kind == DirentKind::File && name.ends_with("_spec.rb") {
                    out.push(ListedFile {
                        abs: child,
                        project: String::new(),
                    });
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        if requires_helper {
            let helper = project_dir.join("spec/spec_helper.rb");
            let (st, bytes, is_non_symlink) =
                read_regular_file_with_stat_nonsymlink_pub(helper.as_std_path())?;
            if !is_non_symlink || st.ino == 0 || is_stat_racy(&st, now) {
                cacheable = false;
            } else {
                helper_stat = Some(st);
            }
            let text = std::str::from_utf8(&bytes).ok()?;
            if !spec_helper_keeps_default_files(text) {
                return None;
            }
        }
        let _ = project_dir_fd;
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(spec.as_std_path()) {
            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
                let st = stat_fingerprint_from_meta(&m);
                if st.ino == 0 || is_stat_racy(&st, now) {
                    cacheable = false;
                } else {
                    dir_stats.push((spec.clone(), st));
                }
            }
            _ => cacheable = false,
        }
        let first_rd = spec.read_dir_utf8().ok()?;
        let mut stack: Vec<(Utf8PathBuf, Option<camino::ReadDirUtf8>)> =
            vec![(spec, Some(first_rd))];
        while let Some((dir, pre_rd)) = stack.pop() {
            let rd = match pre_rd {
                Some(r) => r,
                None => {
                    if cacheable {
                        match std::fs::symlink_metadata(dir.as_std_path()) {
                            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {
                                let st = stat_fingerprint_from_meta(&m);
                                if st.ino == 0 || is_stat_racy(&st, now) {
                                    cacheable = false;
                                } else {
                                    dir_stats.push((dir.clone(), st));
                                }
                            }
                            _ => cacheable = false,
                        }
                    }
                    dir.read_dir_utf8().ok()?
                }
            };
            for ent in rd {
                let ent = ent.ok()?;
                let name = ent.file_name();
                if name.starts_with('.') {
                    return None;
                }
                let ft = ent.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                if ft.is_dir() {
                    stack.push((ent.path().to_owned(), None));
                } else if ft.is_file() && name.ends_with("_spec.rb") {
                    out.push(ListedFile {
                        abs: ent.path().to_owned(),
                        project: String::new(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.abs.cmp(&b.abs));
    if cacheable && !dir_stats.is_empty() {
        if let Some(key) = xdg_key {
            let write_dirs = if let Some(roots) = cache_roots {
                roots.write_dirs(RAILS_WALK_CACHE_BUCKET)
            } else {
                rails_xdg_cache_dirs(project_dir, project_dir, env, RAILS_WALK_CACHE_BUCKET)
            };
            if !write_dirs.is_empty() {
                let (project_dir_stat, project_entries) = match project_dir_snapshot {
                    Some((st, entries)) if st.ino != 0 && !is_stat_racy(&st, now) => {
                        (Some(st), entries)
                    }
                    _ => (None, Vec::new()),
                };
                let entry = RspecWalkXdgEntry {
                    schema: RAILS_WALK_CACHE_SCHEMA_VERSION,
                    written_at_sec: now,
                    project_dir: project_dir.to_string(),
                    rspec_opt_stat: rspec_opt_stat.clone(),
                    helper_stat: helper_stat.clone(),
                    dir_stats: dir_stats
                        .iter()
                        .map(|(p, st)| (p.to_string(), st.clone()))
                        .collect(),
                    files: out.iter().map(|f| f.abs.to_string()).collect(),
                    project_dir_stat,
                    project_entries,
                };
                if let Some(spawn) = bg_writer {
                    spawn(Box::new(move || {
                        write_rails_checked_cache(&write_dirs, &key, &entry);
                    }));
                } else {
                    write_rails_checked_cache(&write_dirs, &key, &entry);
                }
            }
        }
        let mut cache = rspec_walk_cache().lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= 64 && !cache.contains_key(project_dir) {
            cache.clear();
        }
        cache.insert(
            project_dir.to_owned(),
            CachedRspecWalk {
                rspec_opt_stat,
                helper_stat,
                dir_stats,
                files: out.clone(),
            },
        );
    }
    Some(out)
}

fn child_env_set(env: &ChildEnv, key: &str) -> bool {
    match env {
        Some(vars) => vars.iter().any(|(k, v)| k == key && !v.is_empty()),
        None => std::env::var_os(key).is_some_and(|v| !v.is_empty()),
    }
}

fn spec_helper_keeps_default_files(text: &str) -> bool {
    const BLOCKS: &[&str] = &[
        "pattern",
        "exclude_pattern",
        "default_path",
        "files_or_directories_to_run",
        "requires",
    ];
    if BLOCKS.iter().any(|word| text.contains(word)) {
        return false;
    }
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with("require ")
            || line.starts_with("require(")
            || line.starts_with("load ")
            || line.starts_with("autoload ")
        {
            return false;
        }
    }
    true
}

/// Is a project-relative path one `bin/rails test` runs by default
/// ([`list_minitest`]'s rule: `test/**/*_test.rb` outside
/// `test/{system,dummy,fixtures}` and dot directories)?
fn is_minitest_path(rel: &str) -> bool {
    let comps: Vec<&str> = rel.split('/').collect();
    comps.len() >= 2
        && comps[0] == "test"
        && !matches!(comps[1], "system" | "dummy" | "fixtures")
        && comps.iter().all(|c| !c.is_empty() && !c.starts_with('.'))
        && comps.last().is_some_and(|f| f.ends_with("_test.rb"))
}

/// Files named like RSpec files (`spec/**/*_spec.rb`), counted for the
/// message when the project runs Minitest only.
fn rspec_files(project_dir: &Utf8Path) -> usize {
    let spec = project_dir.join("spec");
    let mut n = 0;
    let mut stack = vec![spec];
    while let Some(d) = stack.pop() {
        let Ok(rd) = d.read_dir_utf8() else { continue };
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_dir() && !ent.file_name().starts_with('.') {
                stack.push(ent.path().to_owned());
            } else if ent.file_name().ends_with("_spec.rb") {
                n += 1;
            }
        }
    }
    n
}

impl RailsAdapter {
    /// RSpec files in a project that runs Minitest only (the `runner =
    /// "minitest"` setting, or RSpec is not in the lockfile): a project
    /// whose only tests are RSpec files is an error (so `vci ci` fails
    /// instead of running no test); beside Minitest files they are reported
    /// and left to the user.
    fn check_rspec(&self, minitest_files: usize) -> Result<Option<String>, AdapterError> {
        let entries = self.project_dir_entries();
        self.check_rspec_with_entries(minitest_files, entries.as_deref())
    }

    fn check_rspec_with_entries(
        &self,
        minitest_files: usize,
        entries: Option<&BTreeSet<OsString>>,
    ) -> Result<Option<String>, AdapterError> {
        if let Some(entries) = entries
            && !entries.contains(OsStr::new("spec"))
        {
            return Ok(None);
        }
        let n = rspec_files(&self.project_dir);
        if n == 0 {
            return Ok(None);
        }
        let why = if self.runner == Some(RailsRunner::Minitest) {
            "the project's runner is \"minitest\" in vci.toml (set runner = \"rspec\", or remove the setting to run both)"
        } else {
            "rspec-core is not in Gemfile.lock, so vci does not run RSpec (add rspec-rails or rspec-core to the Gemfile)"
        };
        let msg = format!(
            "{n} RSpec file(s) in spec/ are not run by vci: {why}; run `bundle exec rspec` yourself"
        );
        if minitest_files == 0 {
            return Err(AdapterError::NotFound(msg));
        }
        Ok(Some(msg))
    }

    fn require_bin_rails_with_entries(
        &self,
        entries: Option<&BTreeSet<OsString>>,
    ) -> Result<(), AdapterError> {
        let has_bin = entries.is_none_or(|e| e.contains(OsStr::new("bin")));
        let has_bin_rails = has_bin
            && match warm_lstat_kind_shared(self.project_dir.join("bin/rails").as_std_path()) {
                WarmLstatKind::RegularFile => true,
                WarmLstatKind::Absent | WarmLstatKind::Dir => false,
                WarmLstatKind::Other => self.project_dir.join("bin/rails").is_file(),
            };
        if !has_bin_rails {
            return Err(AdapterError::NotFound(format!(
                "{} has no bin/rails: the rails adapter's project dir must be the Rails application root",
                self.project_dir
            )));
        }
        Ok(())
    }

    /// The files `rspec` (no file arguments) would run, as RSpec's own
    /// configuration lists them: `.rspec` (only that options file, as in
    /// every run) and `SPEC_OPTS` decide `default_path`, `pattern` and
    /// `exclude_pattern`; files `.rspec` requires are loaded.
    ///
    fn project_dir_walk_snapshot(&self) -> Option<ProjectDirWalkSnapshot> {
        let (st, entries) = self.cached_project_dir_entries_and_stat()?;
        let mut names = Vec::with_capacity(entries.len());
        for n in entries.iter() {
            names.push(n.to_str()?.to_owned());
        }
        names.sort();
        Some((st, names))
    }

    fn list_minitest_cached(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        self.list_minitest_cached_skip(env, entries, project_dir_fd, None)
    }

    fn list_minitest_cached_skip(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
        skip_xdg_dir: Option<&Utf8Path>,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        let roots = self.external_cache_roots(env, entries);
        let _flush_guard = enter_rails_async_flush_scope(&self.pending_cache_writes);
        list_minitest_with_snapshot_skip(
            &self.project_dir,
            env,
            entries,
            project_dir_fd,
            roots.as_deref(),
            None,
            self.project_dir_walk_snapshot(),
            skip_xdg_dir,
        )
    }

    /// When `.rspec` only requires `spec_helper`, that helper cannot change
    /// the file set, and `SPEC_OPTS` is unset, the default pattern is a
    /// walk of `spec/**/*_spec.rb`. That walk is the same list RSpec
    /// prints, without starting Ruby beside the blob fetch. Anything else
    /// still asks RSpec.
    fn list_rspec_with_entries(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        self.list_rspec_with_entries_skip(env, entries, project_dir_fd, None)
    }

    fn list_rspec_with_entries_skip(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
        skip_xdg_dir: Option<&Utf8Path>,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        let roots = self.external_cache_roots(env, entries);
        let _flush_guard = enter_rails_async_flush_scope(&self.pending_cache_writes);
        if let Some(files) = default_rspec_files_with_snapshot_skip(
            &self.project_dir,
            env,
            entries,
            project_dir_fd,
            roots.as_deref(),
            None,
            self.project_dir_walk_snapshot(),
            skip_xdg_dir,
        ) {
            return Ok(files);
        }
        let collector = self.collector_file()?;
        let listing = collector.with_file_name(RSPEC_LIST_FILE);
        let loaded = if listing.is_file() {
            listing
        } else {
            collector
        };
        let dirs = RunDirs::new()?;
        let mut cmd = self.ruby_cmd_for(env, "plain", &dirs, &loaded, RailsRunner::Rspec);
        script_args(&mut cmd, &dirs, "vci-rspec-list.rb", RSPEC_LIST_SCRIPT);
        cmd.args(RSPEC_ARGS);
        let _s = vci_core::span!(info, "vci.adapter.tool", tool = "ruby rspec list");
        let out = cmd.output().map_err(|e| self.not_installed(e))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let fail = |detail: String| AdapterError::Command {
            cmd: describe(&cmd),
            status: out.status.to_string(),
            stderr: detail,
        };
        if !out.status.success() {
            return Err(fail(
                format!("{stdout}{}", String::from_utf8_lossy(&out.stderr))
                    .trim_end()
                    .to_owned(),
            ));
        }
        let line = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-RSPEC-LIST "))
            .ok_or_else(|| {
                fail(format!(
                    "no VCI-RSPEC-LIST line in {stdout:?} (stderr: {})",
                    String::from_utf8_lossy(&out.stderr)
                ))
            })?;
        parse_rspec_list(line, &self.project_dir)
    }

    /// Minitest and RSpec files of a project that runs both: every listed
    /// file must belong to exactly one runner.
    fn list_both(
        &self,
        env: &ChildEnv,
        entries: Option<&BTreeSet<OsString>>,
        project_dir_fd: Option<&std::fs::File>,
    ) -> Result<Vec<ListedFile>, AdapterError> {
        let mut files = self.list_minitest_cached(env, entries, project_dir_fd)?;
        let rspec = self.list_rspec_with_entries(env, entries, project_dir_fd)?;
        let clash: Vec<String> = rspec
            .iter()
            .filter_map(|f| f.abs.strip_prefix(&self.project_dir).ok())
            .filter(|r| is_minitest_path(r.as_str()))
            .map(|r| r.to_string())
            .collect();
        if !clash.is_empty() {
            return Err(AdapterError::NotFound(format!(
                "this project has Minitest files (test/**/*_test.rb) and RSpec files, and RSpec's file pattern also lists Minitest files ({}): set runner = \"minitest\" or runner = \"rspec\" for it in vci.toml",
                clash.join(", ")
            )));
        }
        files.extend(rspec);
        files.sort_by(|a, b| a.abs.cmp(&b.abs));
        Ok(files)
    }
}

/// Parse the `VCI-RSPEC-LIST` line: every file must be inside the project.
fn parse_rspec_list(line: &str, project_dir: &Utf8Path) -> Result<Vec<ListedFile>, AdapterError> {
    let bad = |d: String| AdapterError::Parse {
        what: "RSpec file list".into(),
        detail: d,
    };
    let v: Value = serde_json::from_str(line).map_err(|e| bad(e.to_string()))?;
    let files = v
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| bad(format!("no files in {line}")))?;
    let mut out = Vec::new();
    for f in files {
        let p = f
            .as_str()
            .ok_or_else(|| bad(format!("bad file entry {f}")))?;
        let abs = Utf8PathBuf::from(p);
        let abs = canonicalize_utf8_cached(&abs).unwrap_or(abs);
        if !abs.is_absolute() || !abs.starts_with(project_dir) {
            return Err(bad(format!(
                "RSpec lists {p}, outside the project dir {project_dir} (check pattern and default_path in .rspec)"
            )));
        }
        out.push(ListedFile {
            abs,
            project: String::new(),
        });
    }
    out.sort_by(|a, b| a.abs.cmp(&b.abs));
    out.dedup_by(|a, b| a.abs == b.abs);
    Ok(out)
}

impl Adapter for RailsAdapter {
    fn name(&self) -> &'static str {
        "rails"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let _warm_wave = enter_rails_warm_stat_wave(env);
        if let Some(project_parent) = self.project_dir.as_std_path().parent() {
            register_warm_parent_root_if_plan_wave(project_parent);
        }
        let mut checked_minitest_fast_dir: Option<Utf8PathBuf> = None;
        let mut checked_rspec_fast_dir: Option<Utf8PathBuf> = None;
        if !plan_recheck_enabled(env)
            && !probe_cache_disabled(env, "VCI_RAILS_PROBE_CACHE")
            && let Some(fast_dir) = fast_rails_xdg_bucket_dir(
                env,
                RAILS_WALK_CACHE_BUCKET,
                &self.project_dir,
                &self.raw_project_dir,
                None,
            )
        {
            let now = current_unix_secs();
            if self.runner == Some(RailsRunner::Rspec) && !child_env_set(env, "SPEC_OPTS") {
                let key = rspec_walk_cache_key(&self.project_dir);
                if let Some((hit, seed)) = read_rspec_walk_xdg_cache_with_seed(
                    std::slice::from_ref(&fast_dir),
                    &key,
                    &self.project_dir,
                    None,
                    now,
                ) {
                    #[cfg(test)]
                    {
                        *rspec_walk_xdg_hit_counts()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .entry(self.project_dir.clone())
                            .or_insert(0) += 1;
                    }
                    if let Some((st, entries)) = seed {
                        self.seed_project_dir_entries(st, entries);
                    }
                    let _ = self.mode.set(Ok(Mode::Rspec));
                    let files = hit.files.clone();
                    let mut cache = rspec_walk_cache().lock().unwrap_or_else(|e| e.into_inner());
                    if cache.len() >= 64 && !cache.contains_key(&self.project_dir) {
                        cache.clear();
                    }
                    cache.insert(self.project_dir.clone(), hit);
                    return Ok(files);
                }
                checked_rspec_fast_dir = Some(fast_dir);
            } else if self.runner != Some(RailsRunner::Rspec) {
                let key = minitest_walk_cache_key(&self.project_dir);
                if let Some((hit, seed)) = read_minitest_walk_xdg_cache_with_seed(
                    std::slice::from_ref(&fast_dir),
                    &key,
                    &self.project_dir,
                    now,
                ) {
                    let entries = match seed {
                        Some((st, entries)) => {
                            self.seed_project_dir_entries(st, Arc::clone(&entries));
                            Some(entries)
                        }
                        None => self.project_dir_entries_with_fd().0,
                    };
                    if self.runner == Some(RailsRunner::Minitest)
                        || entries.as_deref().is_some_and(|e| {
                            !e.contains(OsStr::new("spec")) && !e.contains(OsStr::new(".rspec"))
                        })
                    {
                        #[cfg(test)]
                        {
                            *minitest_walk_xdg_hit_counts()
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .entry(self.project_dir.clone())
                                .or_insert(0) += 1;
                        }
                        let _ = self.mode.set(Ok(Mode::Minitest));
                        let files = hit.files.clone();
                        let mut cache = minitest_walk_cache()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if cache.len() >= 64 && !cache.contains_key(&self.project_dir) {
                            cache.clear();
                        }
                        cache.insert(self.project_dir.clone(), hit);
                        self.require_bin_rails_with_entries(entries.as_deref())?;
                        self.check_rspec_with_entries(files.len(), entries.as_deref())?;
                        return Ok(files);
                    }
                }
                checked_minitest_fast_dir = Some(fast_dir);
            }
        }
        let (entries, project_dir_fd) = self.project_dir_entries_with_fd();
        match self.mode_with_entries(env, entries.as_deref())? {
            Mode::Minitest => {
                self.require_bin_rails_with_entries(entries.as_deref())?;
                let files = self.list_minitest_cached_skip(
                    env,
                    entries.as_deref(),
                    project_dir_fd.as_deref(),
                    checked_minitest_fast_dir.as_deref(),
                )?;
                self.check_rspec_with_entries(files.len(), entries.as_deref())?;
                Ok(files)
            }
            Mode::Rspec => self.list_rspec_with_entries_skip(
                env,
                entries.as_deref(),
                project_dir_fd.as_deref(),
                checked_rspec_fast_dir.as_deref(),
            ),
            Mode::Both => {
                self.require_bin_rails_with_entries(entries.as_deref())?;
                self.list_both(env, entries.as_deref(), project_dir_fd.as_deref())
            }
        }
    }

    fn warnings(&self, env: &ChildEnv) -> Vec<String> {
        let _warm_wave = enter_rails_warm_stat_wave(env);
        let (entries, project_dir_fd) = self.project_dir_entries_with_fd();
        match self.mode_with_entries(env, entries.as_deref()) {
            Ok(Mode::Minitest) => {
                if entries
                    .as_deref()
                    .is_some_and(|e| !e.contains(OsStr::new("spec")))
                {
                    return vec![];
                }
                let minitest = self
                    .list_minitest_cached(env, entries.as_deref(), project_dir_fd.as_deref())
                    .map(|f| f.len())
                    .unwrap_or(0);
                match self.check_rspec_with_entries(minitest, entries.as_deref()) {
                    Ok(Some(w)) => vec![w],
                    Ok(None) => vec![],
                    Err(e) => vec![e.to_string()],
                }
            }
            Ok(Mode::Rspec) => {
                if entries
                    .as_deref()
                    .is_some_and(|e| !e.contains(OsStr::new("test")))
                {
                    return vec![];
                }
                let minitest = self
                    .list_minitest_cached(env, entries.as_deref(), project_dir_fd.as_deref())
                    .map(|f| f.len())
                    .unwrap_or(0);
                if minitest > 0 {
                    vec![format!(
                        "{minitest} Minitest file(s) in test/ are not run by vci: the project's runner is \"rspec\" in vci.toml (remove the setting to run both)"
                    )]
                } else {
                    vec![]
                }
            }
            _ => vec![],
        }
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    /// Read without booting the application ([`RailsAdapter::light_probe`]),
    /// in `vci plan` and in what `vci run` records alike.
    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        Ok(self.light_probe(env)?.versions)
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        RAILS_IGNORE
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        RAILS_HASH
    }

    fn loose_hash(&self) -> &'static [&'static str] {
        RAILS_LOOSE_HASH
    }

    /// The gems of the bundle Bundler resolves (without booting).
    fn installed_externals(
        &self,
        env: &ChildEnv,
    ) -> Result<Option<InstalledExternals>, AdapterError> {
        Ok(Some(self.light_probe(env)?.gems))
    }

    /// The native libraries the booted application opened through FFI (a
    /// project without Rails: what `require "bundler/setup"` opened).
    fn start_native_externals(&self, env: &ChildEnv) {
        self.start_boot_probe(env);
    }

    fn native_externals(&self, env: &ChildEnv) -> Result<Option<InstalledExternals>, AdapterError> {
        let p = if self.plain_ruby() {
            self.light_probe(env)?
        } else {
            self.probe(env)?
        };
        Ok(Some(p.natives))
    }

    /// Non-boot preflight for `vci run`: verify the light probe succeeds
    /// (already cached by `tool_versions_with_env`). If reading
    /// `config/database.yml` already forced a full boot inside `light_probe`,
    /// check that boot now; otherwise the booted-application check is fused
    /// into [`RailsAdapter::run_collect_timed`] so `vci run` boots Rails only
    /// once per project.
    fn check_run_environment(&self, env: &ChildEnv) -> Result<(), AdapterError> {
        if self.plain_ruby() {
            // Probed the same way either way.
            return Ok(());
        }
        let _light = self.light_probe(env)?;
        if self.probe.get().is_some() {
            let booted = self.probe(env);
            self.verify_booted_probe(env, booted)?;
        }
        Ok(())
    }

    /// Minitest: `rails test --root <dir> --seed 0 <file>`; RSpec: `rails
    /// rspec --root <dir> --options .rspec --default-seed 0 <file>`. A file
    /// whose runner cannot be decided gets an argv no attestation has.
    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        match self.runner_of(project_rel) {
            Some(RailsRunner::Minitest) => vec![
                "rails".into(),
                "test".into(),
                "--root".into(),
                project_dir_rel_to_repo.into(),
                "--seed".into(),
                RAILS_SEED.into(),
                project_rel.into(),
            ],
            Some(RailsRunner::Rspec) => {
                let mut v: Vec<String> = vec![
                    "rails".into(),
                    "rspec".into(),
                    "--root".into(),
                    project_dir_rel_to_repo.into(),
                ];
                v.extend(RSPEC_ARGS.iter().map(|s| s.to_string()));
                v.extend([
                    "--default-seed".into(),
                    RSPEC_DEFAULT_SEED.into(),
                    project_rel.into(),
                ]);
                v
            }
            None => vec![
                "rails".into(),
                "undecided-runner".into(),
                "--root".into(),
                project_dir_rel_to_repo.into(),
                project_rel.into(),
            ],
        }
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        self.config_candidates_minitest
            .get_or_init(|| {
                RAILS_GLOBAL_FILES
                    .iter()
                    .filter(|n| !RAILS_RUBY_VERSION_FILES.contains(n))
                    .map(|n| self.project_dir.join(n))
                    .collect()
            })
            .clone()
    }

    /// Minitest files: [`RAILS_GLOBAL_FILES`] (minus [`RAILS_RUBY_VERSION_FILES`],
    /// which the CLI's ancestor walk observes starting at `project_dir`).
    /// RSpec files: the same without `test/test_helper.rb`, plus
    /// [`RSPEC_GLOBAL_FILES`] (`.rspec`).
    fn config_candidates_for(&self, test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        if self.runner_of_abs(test_abs) == Some(RailsRunner::Rspec) {
            self.config_candidates_rspec
                .get_or_init(|| {
                    RAILS_GLOBAL_FILES
                        .iter()
                        .filter(|n| {
                            **n != "test/test_helper.rb" && !RAILS_RUBY_VERSION_FILES.contains(n)
                        })
                        .chain(RSPEC_GLOBAL_FILES)
                        .map(|n| self.project_dir.join(n))
                        .collect()
                })
                .clone()
        } else {
            self.config_candidates()
        }
    }

    fn snapshot_candidates(&self, _test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        vec![]
    }

    fn collector_dirs(&self) -> Vec<Utf8PathBuf> {
        self.collector_file()
            .ok()
            .and_then(|f| f.parent().map(Utf8Path::to_owned))
            .into_iter()
            .collect()
    }

    /// One file (or `VCI_RAILS_PER_FILE=1`): one process per file. Several:
    /// one batch per runner for all its files, booted once
    /// ([`RailsAdapter::run_batch`]); the files it could not run that way
    /// run again one process per file afterwards (and say so). The exit
    /// code: the first non-zero one of the files' own processes (`None`: one
    /// died from a signal), never that of a batch's own process.
    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        self.run_collect_timed(files, env, &crate::RunHints::default())
    }

    fn run_collect_timed(
        &self,
        files: &[String],
        env: &ChildEnv,
        hints: &crate::RunHints,
    ) -> Result<RunOutput, AdapterError> {
        AUTOLOAD_LOOKUPS.store(
            hints.rails_autoload_lookups,
            std::sync::atomic::Ordering::Relaxed,
        );
        PRELOAD_ROUTES.store(
            hints.rails_preload_routes,
            std::sync::atomic::Ordering::Relaxed,
        );
        ZYGOTE.store(
            match zygote_wanted(hints.rails_zygote) {
                crate::RailsZygote::Off => 0,
                crate::RailsZygote::Gems => 1,
                crate::RailsZygote::Common => 2,
            },
            std::sync::atomic::Ordering::Relaxed,
        );
        WORKER_FILES.store(
            worker_files(hints.rails_worker_files),
            std::sync::atomic::Ordering::Relaxed,
        );
        let last_ms = &hints.last_ms;
        let collector = self.collector_file()?;
        if files.len() < 2 || per_file_forced() {
            let out = per_file_jobs(files, self.jobs(), |f| self.run_one(&collector, f, env))?;
            self.finish_boot_check(env, out.exit_code, &out.files)?;
            return Ok(out);
        }
        let mut groups: Vec<(RailsRunner, Vec<&str>)> = Vec::new();
        for f in files {
            let runner = self.runner_for_run(f)?;
            match groups.iter_mut().find(|(r, _)| *r == runner) {
                Some((_, v)) => v.push(f.as_str()),
                None => groups.push((runner, vec![f.as_str()])),
            }
        }
        let mut exit = Some(0);
        let mut observed = Vec::new();
        let mut again: Vec<String> = Vec::new();
        let join = |exit: &mut Option<i32>, c: Option<i32>| match (*exit, c) {
            (Some(0), c) => *exit = c,
            (Some(_), None) => *exit = None,
            _ => {}
        };
        for (runner, group) in &groups {
            if group.len() < 2 {
                again.extend(group.iter().map(|f| f.to_string()));
                continue;
            }
            let shards = if *runner == RailsRunner::Minitest {
                shard_counts(group, last_ms, rails_slots().0)
            } else {
                BTreeMap::new()
            };
            let b = self.run_batch(&collector, *runner, group, env, &shards)?;
            {
                use std::io::Write as _;
                let _ = std::io::stderr().write_all(&b.log);
            }
            join(&mut exit, b.code);
            observed.extend(b.files);
            if !b.fallback.is_empty() {
                eprintln!(
                    "vci: {} of {} file(s) of the batch run again one process per file:",
                    b.fallback.len(),
                    group.len()
                );
                for (f, why) in b.fallback.iter().take(10) {
                    eprintln!("vci:   {f}: {why}");
                }
                if b.fallback.len() > 10 {
                    eprintln!("vci:   ... and {} more", b.fallback.len() - 10);
                }
                again.extend(b.fallback.into_iter().map(|(f, _)| f));
            }
        }
        if !again.is_empty() {
            let out = per_file_jobs(&again, self.jobs(), |f| self.run_one(&collector, f, env))?;
            join(&mut exit, out.exit_code);
            observed.extend(out.files);
        }
        self.finish_boot_check(env, exit, &observed)?;
        Ok(RunOutput {
            exit_code: exit,
            files: observed,
        })
    }

    /// With files: one process per runner for all of them (`bin/rails test
    /// <files> --seed 0`, `rspec --options .rspec <files>`), the engine's own
    /// way, with the run conditions the attestations were made with (no
    /// parallel workers, the fixed seed, RSpec's options from `.rspec`
    /// only). Without: the whole suite, one process per runner (`bin/rails
    /// test`, `rspec`).
    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        let collector = self.collector_file()?;
        if files.is_empty() {
            let mode = self.mode()?;
            let runners: &[RailsRunner] = match mode {
                Mode::Minitest => {
                    let (entries, project_dir_fd) = self.project_dir_entries_with_fd();
                    let n = self
                        .list_minitest_cached(env, entries.as_deref(), project_dir_fd.as_deref())?
                        .len();
                    if let Some(w) = self.check_rspec(n)? {
                        eprintln!("vci: warning: {w}");
                    }
                    &[RailsRunner::Minitest]
                }
                Mode::Rspec => &[RailsRunner::Rspec],
                Mode::Both => &[RailsRunner::Minitest, RailsRunner::Rspec],
            };
            let groups: Vec<(RailsRunner, Vec<&str>)> =
                runners.iter().map(|r| (*r, Vec::new())).collect();
            return self.run_plain_groups(&collector, &groups, env);
        }
        // The files of each runner, in the order given.
        let mut groups: Vec<(RailsRunner, Vec<&str>)> = Vec::new();
        for f in files {
            let runner = self.runner_for_run(f)?;
            match groups.iter_mut().find(|(r, _)| *r == runner) {
                Some((_, v)) => v.push(f.as_str()),
                None => groups.push((runner, vec![f.as_str()])),
            }
        }
        self.run_plain_groups(&collector, &groups, env)
    }

    /// An in-repository `vendor/bundle` (BUNDLE_PATH) holds installed gems,
    /// which are identified by name and version, never as paths.
    fn scratch_dirs(&self) -> Vec<Utf8PathBuf> {
        vec![self.project_dir.join("vendor/bundle")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file's process that runs past its time is stopped with its whole
    /// group: a process it started, holding its output open, does not keep
    /// vci reading until that process ends on its own.
    #[test]
    fn a_stopped_file_takes_what_it_started_with_it() {
        let t = tempfile::tempdir().unwrap();
        let pid_file = t.path().join("started.pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!(
            "sh -c 'echo $$ > {:?}; exec sleep 120'; echo done",
            pid_file.to_str().unwrap()
        ));
        let started = std::time::Instant::now();
        let (out, stopped) = output_within(&mut cmd, 1).unwrap();
        let took = started.elapsed();
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let pid = pid.trim();
        // Not left behind by this test either, if the group kill missed it.
        let _ = Command::new("kill")
            .args(["-KILL", pid])
            .stderr(Stdio::null())
            .status();
        assert!(stopped);
        assert!(!out.status.success());
        assert!(took < std::time::Duration::from_secs(60), "{took:?}");
    }

    #[test]
    fn output_within_returns_promptly_without_polling_delay() {
        let mut cmd = Command::new("true");
        let started = std::time::Instant::now();
        let (out, stopped) = output_within(&mut cmd, 10).unwrap();
        let took = started.elapsed();
        assert!(!stopped);
        assert!(out.status.success());
        // Previously slept 100 ms per try_wait poll; event-driven wait wakes immediately.
        assert!(took < std::time::Duration::from_millis(90), "{took:?}");
    }

    #[test]
    fn gem_verify_cache_dir_excludes_repo_and_respects_env() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let adapter = RailsAdapter::new(&repo);
        let dirs = RunDirs::new().unwrap();

        // Explicit XDG outside repo is selected.
        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.as_str().into())]);
        assert_eq!(
            adapter.gem_verify_cache_dir(&env, &dirs),
            Some(xdg.join("vci").join("gem-verify"))
        );

        // XDG inside repo is rejected (must never write inside working tree).
        let in_repo_xdg = repo.join("cache");
        std::fs::create_dir_all(&in_repo_xdg).unwrap();
        let env_in_repo: ChildEnv =
            Some(vec![("XDG_CACHE_HOME".into(), in_repo_xdg.as_str().into())]);
        if let Some(dir) = adapter.gem_verify_cache_dir(&env_in_repo, &dirs) {
            assert!(
                !dir.as_std_path().starts_with(repo.as_std_path()),
                "must not choose cache dir inside repo: {dir}"
            );
        }

        // Disable flag prevents passing VCI_RAILS_GEM_VERIFY_CACHE_DIR to Ruby.
        let collector = repo.join("vci_collector.rb");
        let env_disabled: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
            ("VCI_RAILS_GEM_VERIFY_CACHE".into(), "0".into()),
        ]);
        let cmd = adapter.ruby_cmd_for(
            &env_disabled,
            "collect",
            &dirs,
            &collector,
            RailsRunner::Minitest,
        );
        let has_var = cmd
            .get_envs()
            .any(|(k, v)| k == RAILS_GEM_VERIFY_CACHE_DIR_ENV && v.is_some());
        assert!(
            !has_var,
            "disable flag must omit VCI_RAILS_GEM_VERIFY_CACHE_DIR"
        );
    }

    /// A boot started ahead of time that no probe took is killed and reaped
    /// when it is dropped (the adapter going at the end of a plan that
    /// compared no native library): the drop does not wait for the boot,
    /// and no process is left behind.
    #[test]
    fn a_started_boot_nobody_took_is_killed_when_dropped() {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id().to_string();
        let started = StartedProbe {
            child: Some(child),
            describe: "sleep 30".into(),
            _dirs: RunDirs::new().unwrap(),
        };
        let t = std::time::Instant::now();
        drop(started);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!alive.success(), "the boot {pid} was left running");
    }

    #[test]
    fn argv_env_lists_and_globals() {
        let a = RailsAdapter::new(Utf8Path::new("/nonexistent/app"));
        assert_eq!(
            a.canonical_argv(".", "test/models/b_test.rb"),
            [
                "rails",
                "test",
                "--root",
                ".",
                "--seed",
                "0",
                "test/models/b_test.rb"
            ]
        );
        assert!(a.builtin_ignore().contains(&"GEM_HOME"));
        assert!(a.builtin_hash().contains(&"RUBYLIB"));
        // vci sets RUBYOPT, RAILS_ENV and RACK_ENV itself.
        for k in RAILS_RUN_VARS {
            assert!(!a.builtin_hash().contains(k), "{k}");
        }
        assert!(
            a.config_candidates()
                .iter()
                .any(|p| p.ends_with("Gemfile.lock"))
        );
        assert_eq!(file_arg("-x_test.rb"), "./-x_test.rb");
    }

    #[test]
    fn lists_like_rails_default_test_glob() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        for f in [
            "test/models/b_test.rb",
            "test/a_test.rb",
            "test/system/s_test.rb",
            "test/fixtures/f_test.rb",
            "test/dummy/x_test.rb",
            "test/models/helper.rb",
            "test/.hidden/h_test.rb",
            "test/lib/system/inner_test.rb",
        ] {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        }
        let got: Vec<String> = list_minitest(&d)
            .unwrap()
            .into_iter()
            .map(|f| f.abs.strip_prefix(&d).unwrap().to_string())
            .collect();
        assert_eq!(
            got,
            [
                "test/a_test.rb",
                "test/lib/system/inner_test.rb",
                "test/models/b_test.rb"
            ]
        );
    }

    /// RSpec files the adapter does not run (rspec-core is not in the
    /// lockfile): a project with only such files is an error (so `vci plan`
    /// runs everything and `vci ci` fails rather than running no test), and
    /// beside Minitest files they are a warning.
    #[test]
    fn rspec_only_projects_are_an_error() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("bin/rails"), "").unwrap();
        std::fs::create_dir_all(d.join("spec/models")).unwrap();
        std::fs::write(d.join("spec/models/b_spec.rb"), "").unwrap();
        let a = RailsAdapter::new(&d);
        let e = a.list_test_files(&None).unwrap_err().to_string();
        assert!(e.contains("rspec-core is not in Gemfile.lock"), "{e}");
        assert!(a.run_plain(&[], &None).is_err());
        std::fs::create_dir_all(d.join("test")).unwrap();
        std::fs::write(d.join("test/a_test.rb"), "").unwrap();
        assert_eq!(a.list_test_files(&None).unwrap().len(), 1);
        assert!(a.warnings(&None)[0].contains("1 RSpec file(s)"));
        // `runner = "minitest"` keeps RSpec files out even with rspec-core
        // in the lockfile.
        std::fs::write(d.join("Gemfile.lock"), LOCK_WITH_RSPEC).unwrap();
        let a = RailsAdapter::new(&d).with_runner(Some(RailsRunner::Minitest));
        assert_eq!(a.list_test_files(&None).unwrap().len(), 1);
        assert!(
            a.warnings(&None)[0].contains("runner is \"minitest\""),
            "{:?}",
            a.warnings(&None)
        );
    }

    const LOCK_WITH_RSPEC: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rspec-core (3.13.6)\n      rspec-support (~> 3.13.0)\n    rspec-support (3.13.7)\n\nPLATFORMS\n  ruby\n";

    /// The runner setting, else detection: RSpec when rspec-core is locked
    /// and spec/ (or .rspec) exists with no Minitest file; both when both
    /// are present (by path); Minitest otherwise.
    #[test]
    fn runner_detection_and_per_file_runner() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let mode = |r: Option<RailsRunner>| RailsAdapter::new(&d).with_runner(r).mode().unwrap();
        assert_eq!(mode(None), Mode::Minitest, "nothing at all");
        std::fs::create_dir_all(d.join("spec")).unwrap();
        assert_eq!(
            mode(None),
            Mode::Minitest,
            "spec/ without rspec-core locked"
        );
        std::fs::write(d.join("Gemfile.lock"), LOCK_WITH_RSPEC).unwrap();
        assert_eq!(mode(None), Mode::Rspec);
        assert_eq!(mode(Some(RailsRunner::Minitest)), Mode::Minitest);
        std::fs::create_dir_all(d.join("test/models")).unwrap();
        std::fs::write(d.join("test/models/b_test.rb"), "").unwrap();
        assert_eq!(mode(None), Mode::Both);
        assert_eq!(mode(Some(RailsRunner::Rspec)), Mode::Rspec);
        let a = RailsAdapter::new(&d);
        assert_eq!(
            a.runner_of("test/models/b_test.rb"),
            Some(RailsRunner::Minitest)
        );
        assert_eq!(
            a.runner_of("spec/models/b_spec.rb"),
            Some(RailsRunner::Rspec)
        );
        assert_eq!(
            a.runner_of("test/system/s_test.rb"),
            Some(RailsRunner::Rspec)
        );
        assert_eq!(
            a.canonical_argv(".", "test/models/b_test.rb"),
            [
                "rails",
                "test",
                "--root",
                ".",
                "--seed",
                "0",
                "test/models/b_test.rb"
            ]
        );
        assert_eq!(
            a.canonical_argv("app", "spec/models/b_spec.rb"),
            [
                "rails",
                "rspec",
                "--root",
                "app",
                "--options",
                ".rspec",
                "--default-seed",
                "0",
                "spec/models/b_spec.rb"
            ]
        );
        let g = a.config_candidates_for(&d.join("spec/models/b_spec.rb"));
        assert!(g.contains(&d.join(".rspec")), "{g:?}");
        assert!(!g.contains(&d.join("test/test_helper.rb")), "{g:?}");
        let g = a.config_candidates_for(&d.join("test/models/b_test.rb"));
        assert_eq!(g, a.config_candidates(), "Minitest files are unchanged");
        assert!(!g.contains(&d.join(".rspec")));
        for (p, want) in [
            ("test/a_test.rb", true),
            ("test/lib/system/x_test.rb", true),
            ("test/system/x_test.rb", false),
            ("test/fixtures/x_test.rb", false),
            ("test/.hidden/x_test.rb", false),
            ("test/a_spec.rb", false),
            ("spec/a_test.rb", false),
            ("a_test.rb", false),
        ] {
            assert_eq!(is_minitest_path(p), want, "{p}");
        }
    }

    #[test]
    fn rspec_list_parses_and_stays_in_the_project() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(d.join("spec")).unwrap();
        std::fs::write(d.join("spec/b_spec.rb"), "").unwrap();
        std::fs::write(d.join("spec/a_spec.rb"), "").unwrap();
        let line = format!(
            r#"{{"files":["{0}/spec/b_spec.rb","{0}/spec/a_spec.rb"],"defaultPath":"spec","pattern":"**{{,/*/**}}/*_spec.rb","excludePattern":""}}"#,
            d
        );
        let got: Vec<String> = parse_rspec_list(&line, &d)
            .unwrap()
            .into_iter()
            .map(|f| f.abs.strip_prefix(&d).unwrap().to_string())
            .collect();
        assert_eq!(got, ["spec/a_spec.rb", "spec/b_spec.rb"]);
        assert!(parse_rspec_list(r#"{"files":["/elsewhere/x_spec.rb"]}"#, &d).is_err());
        assert!(parse_rspec_list("nope", &d).is_err());
    }

    #[test]
    fn default_rspec_walk_matches_the_default_pattern_and_falls_back() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(d.join("spec/models")).unwrap();
        std::fs::write(d.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(
            d.join("spec/spec_helper.rb"),
            "RSpec.configure do |config|\n  config.order = :random\nend\n",
        )
        .unwrap();
        std::fs::write(d.join("spec/models/b_spec.rb"), "").unwrap();
        std::fs::write(d.join("spec/a_spec.rb"), "").unwrap();
        let got: Vec<String> = default_rspec_files(&d, &None)
            .unwrap()
            .into_iter()
            .map(|f| f.abs.strip_prefix(&d).unwrap().to_string())
            .collect();
        assert_eq!(got, ["spec/a_spec.rb", "spec/models/b_spec.rb"]);

        std::fs::write(d.join(".rspec"), "--pattern spec/**/*_spec.rb\n").unwrap();
        assert!(default_rspec_files(&d, &None).is_none());

        std::fs::write(d.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(
            d.join("spec/spec_helper.rb"),
            "RSpec.configure { |c| c.pattern = \"spec/**/*_spec.rb\" }\n",
        )
        .unwrap();
        assert!(default_rspec_files(&d, &None).is_none());

        std::fs::write(d.join("spec/spec_helper.rb"), "RSpec.configure {}\n").unwrap();
        let env = Some(vec![("SPEC_OPTS".into(), "--pattern foo".into())]);
        assert!(default_rspec_files(&d, &env).is_none());
    }

    #[test]
    fn a_pass_with_a_non_zero_exit_is_tainted() {
        let pass = |state: &str| Observed {
            shared_group: None,
            result: Some(vci_core::TestResult {
                state: state.into(),
                tests: 1,
                failed: 0,
                skipped: 0,
                duration_ms: 1,
            }),
            ..Default::default()
        };
        let mut files = vec![pass("passed"), pass("failed")];
        exit_code_must_agree(&mut files, Some(0));
        assert!(files.iter().all(|o| o.taints.is_empty()));
        exit_code_must_agree(&mut files, Some(2));
        assert!(files[0].taints[0].starts_with("vci:process-exit:2 (the process exited 2"));
        assert!(files[1].taints.is_empty(), "a failure is reported as such");
        let mut files = vec![pass("passed")];
        exit_code_must_agree(&mut files, None);
        assert!(files[0].taints[0].starts_with("vci:process-exit:signal"));
    }

    /// How many slots a batch runs, and what asked for them:
    /// VCI_RAILS_JOBS for any project; PARALLEL_WORKERS above 1 overrides
    /// the project's `workers:`, and 1 (or 0, or anything else) turns the
    /// slots off, as it turns Rails' workers off; else VCI_JOBS or the
    /// processor count.
    #[test]
    fn rails_slots_follow_the_environment() {
        let slots = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            rails_slots_from(
                |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()),
                || 14,
            )
        };
        assert_eq!(slots(&[]), (14, None));
        assert_eq!(slots(&[("VCI_JOBS", "6")]), (6, None));
        assert_eq!(slots(&[("PARALLEL_WORKERS", "1")]), (1, None));
        assert_eq!(slots(&[("PARALLEL_WORKERS", "0")]), (1, None));
        assert_eq!(
            slots(&[("PARALLEL_WORKERS", "x"), ("VCI_JOBS", "6")]),
            (1, None)
        );
        assert_eq!(slots(&[("PARALLEL_WORKERS", "4")]), (4, Some("workers")));
        assert_eq!(
            slots(&[("PARALLEL_WORKERS", "1"), ("VCI_RAILS_JOBS", "3")]),
            (3, Some("1"))
        );
        assert_eq!(slots(&[("VCI_RAILS_JOBS", "0")]), (14, None));
    }

    /// A batch run's output: each file's own output (written by its own
    /// process) with its own exit status: a pass whose process exited
    /// non-zero is tainted, a failure with exit 0 counts as exit 1, and the
    /// batch's exit code is the files'. A file the collector sends back,
    /// without a line, or without output falls back; no files.jsonl: every
    /// file falls back.
    #[test]
    fn batch_output_is_read_per_file() {
        use sha2::{Digest, Sha256};
        let t = tempfile::tempdir().unwrap();
        let out = Utf8PathBuf::from_path_buf(t.path().to_owned()).unwrap();
        std::fs::create_dir(out.join("batch")).unwrap();
        let name = |id: &str| format!("{}.jsonl", hex::encode(Sha256::digest(id.as_bytes())));
        let write = |path: Utf8PathBuf, lines: &[String]| {
            std::fs::write(path, lines.join("\n") + "\n").unwrap();
        };
        let meta =
            |id: &str| format!(r#"{{"v":1,"kind":"meta","testId":"{id}","adapter":"rails"}}"#);
        let read = |p: &str| format!(r#"{{"kind":"read","path":"/repo/{p}"}}"#);
        let result = |state: &str, failed: u32| {
            format!(
                r#"{{"kind":"result","state":"{state}","tests":1,"failed":{failed},"skipped":0}}"#
            )
        };
        let files = [
            "test/a_test.rb",
            "test/b_test.rb",
            "test/c_test.rb",
            "test/d_test.rb",
            "test/e_test.rb",
        ];
        write(
            out.join(name(files[0])),
            &[
                meta(files[0]),
                read("config/boot.rb"),
                read("test/fixtures/a.yml"),
                result("passed", 0),
            ],
        );
        write(
            out.join(name(files[1])),
            &[meta(files[1]), read("config/boot.rb"), result("passed", 0)],
        );
        write(
            out.join(name(files[2])),
            &[meta(files[2]), result("passed", 0)],
        );
        // files[3]: no output (its process died before writing it);
        // files[4]: no line (the boot died).
        let lines = [
            r#"{"id":"test/a_test.rb","exit":0}"#,
            r#"{"id":"test/b_test.rb","exit":1}"#,
            r#"{"id":"test/c_test.rb","why":"its first statement failed in the batch's boot"}"#,
            r#"{"id":"test/d_test.rb","exit":null}"#,
        ];
        write(
            out.join("batch/files.jsonl"),
            &lines.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
        );
        let reads =
            |o: &Observed| -> Vec<String> { o.reads.iter().map(|p| p.to_string()).collect() };
        let (obs, fallback, code, slots) = read_batch(&out, &files).unwrap();
        assert_eq!(slots.count, 0);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].test_id, files[0]);
        assert_eq!(
            reads(&obs[0]),
            ["/repo/config/boot.rb", "/repo/test/fixtures/a.yml"]
        );
        assert!(obs[0].taints.is_empty(), "{obs:?}");
        assert_eq!(obs[1].test_id, files[1]);
        assert_eq!(reads(&obs[1]), ["/repo/config/boot.rb"]);
        assert!(
            obs[1]
                .taints
                .iter()
                .any(|t| t.starts_with(RAILS_EXIT_TAINT)),
            "{obs:?}"
        );
        assert_eq!(code, Some(1));
        assert_eq!(
            fallback.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>(),
            [files[2], files[3], files[4]]
        );
        assert!(fallback[0].1.contains("first statement"));
        assert!(fallback[1].1.contains("no output (exit signal)"));
        assert!(fallback[2].1.contains("said nothing"));

        // A failure explains its own non-zero exit; one reported with exit 0
        // still fails the run.
        write(
            out.join(name(files[1])),
            &[meta(files[1]), result("failed", 1)],
        );
        let (obs, _, code, _) = read_batch(&out, &files).unwrap();
        assert!(obs.iter().all(|o| o.taints.is_empty()), "{obs:?}");
        assert_eq!(code, Some(1));
        let mut zero = lines;
        zero[1] = r#"{"id":"test/b_test.rb","exit":0}"#;
        write(
            out.join("batch/files.jsonl"),
            &zero.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
        );
        let (_, _, code, _) = read_batch(&out, &files).unwrap();
        assert_eq!(code, Some(1));
        write(
            out.join(name(files[1])),
            &[meta(files[1]), result("passed", 0)],
        );
        let (_, _, code, _) = read_batch(&out, &files).unwrap();
        assert_eq!(code, Some(0));

        // Slots: each line names the slot that ran the file; a slot's own
        // line (no id) is not a file's; a later why overrides an earlier
        // exit (the group found afterwards that the file's run cannot stand).
        // The routes drawn in the boot (2.11.0) are the group's, not a file's.
        let slotted = [
            r#"{"preload":{"what":"routes","ms":420,"records":268,"repo":200}}"#,
            r#"{"slot":0,"setup_ms":1500,"at":1500}"#,
            r#"{"slot":1,"setup_ms":900,"at":900}"#,
            r#"{"id":"test/a_test.rb","exit":0,"slot":0,"ms":2000,"at":3500}"#,
            r#"{"slot":2,"why":"slot 2's setup failed"}"#,
            r#"{"id":"test/b_test.rb","exit":0,"slot":1,"ms":3000,"at":3900}"#,
            r#"{"id":"test/d_test.rb","exit":1,"slot":1,"ms":10,"at":4000}"#,
            r#"{"id":"test/c_test.rb","exit":0,"slot":0}"#,
            r#"{"id":"test/c_test.rb","why":"a process of the batch changed x in vci's temp directory"}"#,
            r#"{"done":true}"#,
        ];
        write(
            out.join("batch/files.jsonl"),
            &slotted.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
        );
        write(
            out.join(name(files[3])),
            &[meta(files[3]), read("config/boot.rb"), result("failed", 1)],
        );
        let (obs, fallback, code, slots) = read_batch(&out, &files).unwrap();
        assert_eq!(slots.count, 2);
        assert_eq!(slots.preload_routes, [(420, 268, 200)]);
        assert_eq!(slots.setup_ms, 1500);
        assert_eq!(slots.file_ms, [2000, 3000, 10]);
        assert_eq!(slots.last_at, 4000);
        assert_eq!(
            slots.slot_ms.values().copied().collect::<Vec<_>>(),
            [2000, 3010]
        );
        // d failed in slot 1: it runs again on its own, and its failure
        // does not count (the retry's result will).
        assert_eq!(code, Some(0));
        assert_eq!(
            obs.iter().map(|o| o.test_id.as_str()).collect::<Vec<_>>(),
            [files[0], files[1]]
        );
        assert_eq!(
            fallback.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>(),
            [files[2], files[3], files[4]]
        );
        assert!(fallback[0].1.contains("temp directory"), "{fallback:?}");
        assert!(
            fallback[1].1.contains("failed in slot 1 (exit 1)"),
            "{fallback:?}"
        );

        std::fs::remove_file(out.join("batch/files.jsonl")).unwrap();
        let (obs, fallback, _, _) = read_batch(&out, &files).unwrap();
        assert!(obs.is_empty());
        assert_eq!(fallback.len(), 5);
        assert!(
            fallback[0].1.contains("said nothing of its files"),
            "{fallback:?}"
        );
    }

    /// A file's output that names the lines it shares with the other files
    /// of its boot is read with them, but those it drops: what its process
    /// writes when nothing is shared. A file whose shared lines cannot be
    /// read as named (another sha256, an index they do not have, a missing
    /// file, two names, a name outside `batch/`) falls back.
    #[test]
    fn batch_shared_output_is_merged() {
        use sha2::{Digest, Sha256};
        let t = tempfile::tempdir().unwrap();
        let out = Utf8PathBuf::from_path_buf(t.path().to_owned()).unwrap();
        std::fs::create_dir(out.join("batch")).unwrap();
        let name = |id: &str| format!("{}.jsonl", hex::encode(Sha256::digest(id.as_bytes())));
        let meta =
            |id: &str| format!(r#"{{"v":1,"kind":"meta","testId":"{id}","adapter":"rails"}}"#);
        let result = r#"{"kind":"result","state":"passed","tests":1,"failed":0,"skipped":0}"#;
        let shared = [
            r#"{"kind":"read","path":"/repo/config/boot.rb"}"#,
            r#"{"kind":"probe","path":"/repo/tmp/made.txt"}"#,
            r#"{"kind":"env","key":"HOST","where":"/repo/config/boot.rb"}"#,
            r#"{"kind":"external","name":"rack","version":"3.2.7","platform":"ruby"}"#,
        ];
        let text = shared.join("\n") + "\n";
        std::fs::write(out.join("batch/shared-7.jsonl"), &text).unwrap();
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        let reference = |base: &str, sha: &str, drop: &str| {
            format!(r#"{{"kind":"shared","base":"{base}","sha256":"{sha}","drop":[{drop}]}}"#)
        };
        let files = [
            "test/a_test.rb",
            "test/b_test.rb",
            "test/c_test.rb",
            "test/d_test.rb",
            "test/e_test.rb",
            "test/f_test.rb",
            "test/g_test.rb",
        ];
        let own = |id: &str, refs: &[String]| {
            let mut l = vec![meta(id)];
            l.extend(refs.iter().cloned());
            l.push(format!(r#"{{"kind":"write","path":"/repo/tmp/{id}"}}"#));
            l.push(r#"{"kind":"taint","reason":"its own"}"#.to_owned());
            l.push(result.to_owned());
            l.join("\n") + "\n"
        };
        let ok = reference("shared-7.jsonl", &sha, "1");
        let cases = [
            vec![ok.clone()],
            vec![reference("shared-7.jsonl", &"0".repeat(64), "1")],
            vec![reference("shared-7.jsonl", &sha, "1,4")],
            vec![reference("shared-8.jsonl", &sha, "")],
            vec![ok.clone(), ok.clone()],
            vec![reference("../shared-7.jsonl", &sha, "")],
            vec![],
        ];
        for (id, refs) in files.iter().zip(&cases) {
            std::fs::write(out.join(name(id)), own(id, refs)).unwrap();
        }
        let status: Vec<String> = files
            .iter()
            .map(|f| format!(r#"{{"id":"{f}","exit":0}}"#))
            .chain([r#"{"done":true}"#.to_owned()])
            .collect();
        std::fs::write(out.join("batch/files.jsonl"), status.join("\n") + "\n").unwrap();
        std::fs::write(
            out.join("batch/output.jsonl"),
            [
                r#"{"shared":"shared-7.jsonl","lines":4,"ms":2500}"#,
                r#"{"file":"test/a_test.rb","ms":120,"lines":9,"own":4,"drop":1}"#,
                r#"{"file":"test/g_test.rb","ms":300,"lines":5}"#,
            ]
            .join("\n"),
        )
        .unwrap();
        let (obs, fallback, code, stats) = read_batch(&out, &files).unwrap();
        assert_eq!(code, Some(0));
        assert_eq!(stats.output_ms, [120, 300]);
        assert_eq!(stats.shared_ms, [2500]);
        assert_eq!(
            obs.iter().map(|o| o.test_id.as_str()).collect::<Vec<_>>(),
            [files[0], files[6]]
        );
        // A: the shared lines but the probe, and its own.
        let whole = [
            meta(files[0]),
            shared[0].to_owned(),
            shared[2].to_owned(),
            shared[3].to_owned(),
            format!(r#"{{"kind":"write","path":"/repo/tmp/{}"}}"#, files[0]),
            r#"{"kind":"taint","reason":"its own"}"#.to_owned(),
            result.to_owned(),
        ]
        .join("\n");
        let mut want = parse_jsonl_text(&whole, &out.join(name(files[0])));
        // A shared its slot's lines: that file names its group.
        want.shared_group = Some("shared-7.jsonl".into());
        assert_eq!(obs[0], want, "{obs:?}");
        assert_eq!(obs[1].shared_group, None, "g shared nothing");
        assert!(obs[0].probes.is_empty());
        assert_eq!(obs[0].taints, ["its own"]);
        assert_eq!(obs[0].env_keys.len(), 1);
        assert_eq!(obs[0].externals.len(), 1);
        // G names nothing shared: read as it is.
        assert!(obs[1].reads.is_empty() && obs[1].env_keys.is_empty());
        let whys: BTreeMap<&str, &str> = fallback
            .iter()
            .map(|(f, w)| (f.as_str(), w.as_str()))
            .collect();
        assert_eq!(whys.len(), 5, "{fallback:?}");
        assert!(
            whys[files[1]].contains("does not have the sha256"),
            "{whys:?}"
        );
        assert!(whys[files[2]].contains("has no line 4"), "{whys:?}");
        assert!(whys[files[3]].contains("shared-8.jsonl"), "{whys:?}");
        assert!(whys[files[4]].contains("more than one line"), "{whys:?}");
        assert!(whys[files[5]].contains("a bad name"), "{whys:?}");
        assert!(
            whys.values()
                .all(|w| w.starts_with("its output names lines it shares")),
            "{whys:?}"
        );
    }

    #[test]
    fn merge_shared_empty_drop_fast_path_matches_full_shared_file() {
        use sha2::{Digest, Sha256};
        let t = tempfile::tempdir().unwrap();
        let out = Utf8PathBuf::from_path_buf(t.path().to_owned()).unwrap();
        std::fs::create_dir(out.join("batch")).unwrap();
        let shared = [
            r#"{"kind":"read","path":"/repo/config/boot.rb"}"#,
            r#"{"kind":"external","name":"rack","version":"3.2.7","platform":"ruby"}"#,
        ];
        // Also cover a shared file without a trailing newline.
        let text = shared.join("\n");
        std::fs::write(out.join("batch/shared-9.jsonl"), &text).unwrap();
        let sha = hex::encode(Sha256::digest(text.as_bytes()));
        let own = [
            r#"{"v":1,"kind":"meta","testId":"test/z_test.rb","adapter":"rails"}"#.to_owned(),
            format!(r#"{{"kind":"shared","base":"shared-9.jsonl","sha256":"{sha}","drop":[]}}"#),
            r#"{"kind":"result","state":"passed","tests":1,"failed":0,"skipped":0}"#.to_owned(),
        ]
        .join("\n")
            + "\n";
        let cache = std::sync::Mutex::new(SharedLines::default());
        let (group, merged) = merge_shared(&own, &out, &cache).unwrap().unwrap();
        assert_eq!(group, "shared-9.jsonl");
        let z_name = format!("{}.jsonl", hex::encode(Sha256::digest(b"test/z_test.rb")));
        let obs = parse_jsonl_text(&merged, &out.join(z_name));
        assert_eq!(obs.reads.len(), 1);
        assert_eq!(obs.externals.len(), 1);
        assert!(obs.taints.is_empty(), "unexpected taints: {:?}", obs.taints);
    }

    #[test]
    fn probe_output_parses_and_rejects_garbage() {
        let gf = Utf8Path::new("/app/Gemfile");
        let p = parse_probe(
            r#"{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3.1","bundler":"4.0.9","runner":"minitest 6.0.6","platform":"arm64-darwin25","libs":"sqlite=3.53.2;tz=tzinfo-data","db":"sqlite3","gems":[{"name":"rack","version":"3.2.7","platform":"ruby","source":""},{"name":"nokogiri","version":"1.19.4","platform":"arm64-darwin","source":""}],"gemfile":"/app/Gemfile","taints":[]}"#,
            gf,
            true,
        )
        .unwrap();
        assert_eq!(p.versions.ruby, "3.4.9p82");
        assert_eq!(p.versions.runner, "minitest 6.0.6");
        assert_eq!(p.versions.ruby_gems, ["nokogiri==1.19.4", "rack==3.2.7"]);
        assert_eq!(p.gems["rack"], ["3.2.7"]);
        assert!(parse_probe(r#"{"ruby":"3.4.9p82"}"#, gf, true).is_err());
        assert!(parse_probe("nope", gf, true).is_err());
        let other = r#"{"ruby":"3","engine":"r","rails":"8","bundler":"4","runner":"m","gems":[],"gemfile":"/elsewhere/Gemfile","taints":[]}"#;
        assert!(parse_probe(other, gf, true).is_err(), "another Gemfile");
        let tainted = r#"{"ruby":"3","engine":"r","rails":"8","bundler":"4","runner":"m","gems":[],"gemfile":"/app/Gemfile","taints":["ruby:iseq-cache"]}"#;
        assert!(parse_probe(tainted, gf, true).is_err());
        // A plain Ruby project (RSpec without Rails) has no Rails version.
        let plain = r#"{"ruby":"3","engine":"r","rails":"","bundler":"4","runner":"rspec-core 3.13.6","gems":[],"gemfile":"/app/Gemfile","taints":[]}"#;
        assert!(parse_probe(plain, gf, true).is_err());
        assert_eq!(parse_probe(plain, gf, false).unwrap().versions.rails, "");
        // Native libraries opened through FFI at boot are installed
        // externals (a file that loaded one is checked against them), not
        // part of the toolchain's bundle.
        let natives = r#"{"ruby":"3","engine":"r","rails":"8","bundler":"4","runner":"m","gems":[{"name":"ruby-vips","version":"2.3.0","platform":"ruby","source":""}],"gemfile":"/app/Gemfile","taints":[],"natives":[{"name":"native:libvips.42.dylib","version":"sha256:ab"}]}"#;
        let p = parse_probe(natives, gf, true).unwrap();
        assert_eq!(p.natives["native:libvips.42.dylib"], ["sha256:ab"]);
        assert!(!p.gems.contains_key("native:libvips.42.dylib"));
        assert_eq!(p.versions.ruby_gems, ["ruby-vips==2.3.0"]);
        assert_eq!(p.db_error, None);
        let bad = r#"{"ruby":"3","engine":"r","rails":"8","bundler":"4","runner":"m","gems":[],"gemfile":"/app/Gemfile","taints":[],"natives":[{"name":"rack","version":"1"}]}"#;
        assert!(
            parse_probe(bad, gf, true).is_err(),
            "a native entry must be native:"
        );
        // The probe without booting could not read config/database.yml.
        let unknown = r#"{"ruby":"3","engine":"r","rails":"8","bundler":"4","runner":"m","gems":[],"gemfile":"/app/Gemfile","taints":[],"db":null,"dbError":"NameError: uninitialized constant Rails"}"#;
        let p = parse_probe(unknown, gf, true).unwrap();
        assert_eq!(
            p.db_error.as_deref(),
            Some("NameError: uninitialized constant Rails")
        );
        assert_eq!(p.versions.ruby_db, "");
    }

    /// `vci run` refuses to attest when the booted application reports
    /// another toolchain than the one read without booting it.
    #[test]
    fn booted_and_boot_free_probes_are_compared_field_by_field() {
        let gf = Utf8Path::new("/app/Gemfile");
        let line = |libs: &str, db: &str, gems: &str| {
            format!(
                r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3.1","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"{libs}","db":"{db}","gems":[{gems}],"gemfile":"/app/Gemfile","taints":[]}}"#
            )
        };
        let rack = r#"{"name":"rack","version":"3.2.7","platform":"ruby","source":""}"#;
        let probe = |l: &str| parse_probe(l, gf, true).unwrap();
        let light = probe(&line("yaml=0.2.5;tz=tzinfo-data", "sqlite3", rack));
        assert!(probe_differences(&light, &light.clone()).is_empty());
        let booted = probe(&line(
            "sqlite=3.53.2;yaml=0.2.5;tz=tzinfo-data",
            "sqlite3",
            rack,
        ));
        let d = probe_differences(&light, &booted);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].starts_with("libraries: without booting "), "{d:?}");
        let booted = probe(&line("yaml=0.2.5;tz=tzinfo-data", "postgresql", ""));
        let d = probe_differences(&light, &booted);
        assert_eq!(d.len(), 2, "{d:?}");
        assert!(d[0].starts_with("database adapters"), "{d:?}");
        assert!(
            d[1].contains("without booting only [\"rack==3.2.7\"]"),
            "{d:?}"
        );
    }

    /// The light-probe helper reports `collector=` in `libs`. That string
    /// must stay the collector's VERSION, or a skip would compare two
    /// identities of the same collector.
    #[test]
    fn light_probe_helper_reports_the_collector_version() {
        let dir = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Utf8Path::parent)
            .unwrap()
            .join("ruby/vci-collector");
        let collector = std::fs::read_to_string(dir.join(COLLECTOR_FILE)).unwrap();
        let helper = std::fs::read_to_string(dir.join(RUBY_PROBE_FILE)).unwrap();
        let version = |src: &str| {
            src.lines()
                .find_map(|l| {
                    l.trim()
                        .strip_prefix("VERSION = ")
                        .map(|v| v.trim().trim_matches('"').to_owned())
                })
                .expect("VERSION")
        };
        assert_eq!(version(&helper), version(&collector));
        assert!(
            helper.contains("require \"rbconfig\""),
            "the helper loads before Bundler and must not require a gem"
        );
        assert!(
            !helper.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("require \"json\"") || t.starts_with("require 'json'")
            }),
            "activating Ruby's default json before Bundler refuses a Gemfile that pins another json"
        );
    }

    #[test]
    fn format_light_probe_encodes_fields_and_gems() {
        let gf = Utf8Path::new("/repo/Gemfile");
        let line = r#"{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{"name":"rack","version":"3.2.7"},{"name":"rails","version":"8.1.3"}],"gemfile":"/repo/Gemfile","taints":[]}"#;
        let light = parse_probe(line, gf, true).unwrap();
        let text = format_light_probe(&light, gf);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.contains(&"ruby\t3.4.9p82"), "{text}");
        assert!(lines.contains(&"engine\truby 3.4.9"), "{text}");
        assert!(lines.contains(&"rails\t8.1.3"), "{text}");
        assert!(lines.contains(&"bundler\t4.0.9"), "{text}");
        assert!(lines.contains(&"runner\tminitest 6.0.6"), "{text}");
        assert!(lines.contains(&"db\tsqlite3"), "{text}");
        assert!(lines.contains(&"gemfile\t/repo/Gemfile"), "{text}");
        assert!(lines.contains(&"gem\track==3.2.7"), "{text}");
        assert!(lines.contains(&"gem\trails==8.1.3"), "{text}");
    }

    #[test]
    fn gemfile_is_dynamic_detects_dynamic_ruby_and_allows_static_gemfiles() {
        let static_gf = r#"
source "https://rubygems.org"
# ENV comment should be ignored
ruby file: ".ruby-version"
gem "railties", "8.1.3.1"
gem "dotenv", "3.0.0"
gem "execjs", "2.9.1"
group :development, :test do
  gem "rspec-rails", "8.0.4"
end
"#;
        assert!(!gemfile_is_dynamic(static_gf));

        for dynamic in [
            "gem \"foo\" if ENV[\"EXTRA\"]\n",
            "eval_gemfile \"Gemfile.local\"\n",
            "gemspec\n",
            "ruby File.read(\".ruby-version\").strip\n",
            "require \"./helper\"\n",
            "gem \"foo\", path: \"#{bar}\"\n",
            "ruby file: \".custom-version\"\n",
            "ver = `ruby -v`\n",
        ] {
            assert!(
                gemfile_is_dynamic(dynamic),
                "expected dynamic Gemfile to bypass cache: {dynamic:?}"
            );
        }
    }

    #[test]
    fn rails_light_cache_key_invalidates_on_lockfile_config_env_and_bypasses_erb_or_script() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("app");
        std::fs::create_dir_all(proj.join("config")).unwrap();
        std::fs::write(
            proj.join("Gemfile"),
            "source \"https://rubygems.org\"\nruby file: \".ruby-version\"\ngem \"railties\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("Gemfile.lock"), "GEM\n  specs:\n").unwrap();
        std::fs::write(proj.join(".ruby-version"), "3.4.9\n").unwrap();
        std::fs::write(
            proj.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
        let probe_rb = base.join("vci_probe.rb");
        std::fs::write(&probe_rb, "# v1\n").unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut a = RailsAdapter::new(&proj);
        a.ruby = exe.into_os_string();

        let env0: ChildEnv = Some(vec![]);
        let k0 = a
            .light_probe_cache_key(&env0, true, &probe_rb)
            .expect("cacheable");

        // Opt-out disables cache.
        let off: ChildEnv = Some(vec![("VCI_RAILS_PROBE_CACHE".into(), "0".into())]);
        assert!(a.light_probe_cache_key(&off, true, &probe_rb).is_none());

        // Falling back to vci_collector.rb bypasses cache.
        let collector_rb = base.join("vci_collector.rb");
        std::fs::write(&collector_rb, "# collector\n").unwrap();
        assert!(
            a.light_probe_cache_key(&env0, true, &collector_rb)
                .is_none()
        );

        // Env changes invalidate key.
        for (k, v) in [
            ("DATABASE_URL", "postgres://localhost/db"),
            ("PRIMARY_DATABASE_URL", "postgres://localhost/db"),
            ("BUNDLE_WITHOUT", "production"),
            ("RAILS_GROUPS", "assets"),
            ("GEM_HOME", "/tmp/gems"),
        ] {
            let e: ChildEnv = Some(vec![(k.into(), v.into())]);
            assert_ne!(
                a.light_probe_cache_key(&e, true, &probe_rb).unwrap(),
                k0,
                "env var {k} must invalidate rails light cache key"
            );
        }

        // Lockfile change invalidates key.
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  specs:\n    rake (13.0)\n",
        )
        .unwrap();
        let k_lock = a.light_probe_cache_key(&env0, true, &probe_rb).unwrap();
        assert_ne!(k_lock, k0);

        // .ruby-version change invalidates key.
        std::fs::write(proj.join(".ruby-version"), "3.4.8\n").unwrap();
        let k_rv = a.light_probe_cache_key(&env0, true, &probe_rb).unwrap();
        assert_ne!(k_rv, k_lock);

        // vci_probe.rb change invalidates key.
        std::fs::write(&probe_rb, "# v2\n").unwrap();
        let k_probe = a.light_probe_cache_key(&env0, true, &probe_rb).unwrap();
        assert_ne!(k_probe, k_rv);

        // ERB in config/database.yml bypasses cache.
        std::fs::write(
            proj.join("config/database.yml"),
            "test:\n  adapter: <%= ENV.fetch('DB_ADAPTER', 'sqlite3') %>\n",
        )
        .unwrap();
        assert!(a.light_probe_cache_key(&env0, true, &probe_rb).is_none());

        // Restore static database.yml, then verify #! script ruby bypasses cache.
        std::fs::write(
            proj.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
        let shim = base.join("ruby-shim");
        std::fs::write(&shim, "#!/bin/sh\nexec ruby \"$@\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        a.ruby = shim.into_std_path_buf().into_os_string();
        assert!(a.light_probe_cache_key(&env0, true, &probe_rb).is_none());
    }

    #[test]
    fn rails_light_cache_entry_invalidates_on_gem_spec_ext_zoneinfo_or_tamper() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("cache");
        let dirs = vec![cache_dir.clone()];

        let gem_dir = base.join("gems/rack-3.2.7");
        std::fs::create_dir_all(&gem_dir).unwrap();
        let spec_file = base.join("specs/rack-3.2.7.gemspec");
        std::fs::create_dir_all(spec_file.parent().unwrap()).unwrap();
        std::fs::write(&spec_file, "spec v1").unwrap();
        let ext_file = base.join("psych.so");
        std::fs::write(&ext_file, b"so v1").unwrap();
        let tz_file = base.join("zoneinfo/+VERSION");
        std::fs::create_dir_all(tz_file.parent().unwrap()).unwrap();
        std::fs::write(&tz_file, "2026a\n").unwrap();

        let proj = base.join("repo");
        std::fs::create_dir_all(&proj).unwrap();
        let gf = proj.join("Gemfile");
        let line = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=zoneinfo 2026a;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{}","taints":[],"natives":[]}}"#,
            gf
        );
        let deps = RailsLightDeps {
            has_path_gem: false,
            gem_paths: vec![gem_dir.to_string()],
            spec_files: vec![spec_file.to_string()],
            ext_files: vec![ext_file.to_string()],
            zoneinfo_files: vec![tz_file.to_string()],
            ..Default::default()
        };

        write_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true, &line, &deps);
        let hit = read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).expect("cache hit");
        assert_eq!(hit.versions.ruby, "3.4.9p82");

        // Changing zoneinfo +VERSION invalidates cache.
        std::fs::write(&tz_file, "2026b\n").unwrap();
        assert!(read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).is_none());
        std::fs::write(&tz_file, "2026a\n").unwrap();
        assert!(read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).is_some());

        // Replacing ext_file invalidates cache (changes size/ctime/ino).
        std::fs::write(&ext_file, b"so v2 updated").unwrap();
        assert!(read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).is_none());

        // Re-write and verify tampering cache file invalidates cache.
        write_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true, &line, &deps);
        assert!(read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).is_some());
        let cache_file = cache_dir.join("rk1.json");
        let raw = std::fs::read_to_string(&cache_file).unwrap();
        std::fs::write(&cache_file, raw.replace("3.4.9p82", "3.4.8p0")).unwrap();
        assert!(read_rails_light_cache(&dirs, "rk1", &proj, &proj, &gf, true).is_none());

        // Path gems are never cached.
        let path_deps = RailsLightDeps {
            has_path_gem: true,
            ..deps
        };
        write_rails_light_cache(&dirs, "rk-path", &proj, &proj, &gf, true, &line, &path_deps);
        assert!(read_rails_light_cache(&dirs, "rk-path", &proj, &proj, &gf, true).is_none());
    }

    #[test]
    fn rails_light_cache_is_relocatable_across_fresh_clones_and_fails_closed() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("cache");
        let dirs = vec![cache_dir];
        let sys_so = base.join("sys-libruby.so");
        std::fs::write(&sys_so, b"libruby-v1").unwrap();

        let mk_clone = |name: &str| {
            let repo = base.join(name);
            let proj = repo.join("demo/rspec-app");
            let vb = proj.join("vendor/bundle/ruby/3.4.0");
            std::fs::create_dir_all(vb.join("gems/sqlite3-2.9.6/lib")).unwrap();
            std::fs::create_dir_all(vb.join("specifications")).unwrap();
            std::fs::write(proj.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
            std::fs::write(vb.join("specifications/sqlite3-2.9.6.gemspec"), "spec v1").unwrap();
            std::fs::write(vb.join("gems/sqlite3-2.9.6/lib/sqlite3.rb"), "rb v1").unwrap();
            std::fs::write(
                vb.join("gems/sqlite3-2.9.6/lib/sqlite3_native.so"),
                b"so v1",
            )
            .unwrap();
            (repo, proj, vb)
        };
        let (repo1, proj1, vb1) = mk_clone("clone1");
        let (repo2, proj2, vb2) = mk_clone("clone2");
        let gf1 = proj1.join("Gemfile");
        let gf2 = proj2.join("Gemfile");
        let line1 = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3","bundler":"4.0.9","runner":"rspec-core 3.13.6","libs":"sqlite=3.53.2;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"sqlite3","version":"2.9.6"}}],"gemfile":"{}","taints":[],"natives":[]}}"#,
            gf1
        );
        let deps1 = RailsLightDeps {
            has_path_gem: false,
            gem_paths: vec![vb1.join("gems/sqlite3-2.9.6").to_string()],
            spec_files: vec![vb1.join("specifications/sqlite3-2.9.6.gemspec").to_string()],
            ext_files: vec![
                sys_so.to_string(),
                vb1.join("gems/sqlite3-2.9.6/lib/sqlite3_native.so")
                    .to_string(),
            ],
            extra_verified_files: vec![
                vb1.join("specifications/sqlite3-2.9.6.gemspec").to_string(),
                vb1.join("gems/sqlite3-2.9.6/lib/sqlite3.rb").to_string(),
            ],
            ..Default::default()
        };

        // Direct-probe entry written from clone1 hits in clone2.
        write_rails_light_cache(&dirs, "rel1", &proj1, &repo1, &gf1, true, &line1, &deps1);
        let hit =
            read_rails_light_cache(&dirs, "rel1", &proj2, &repo2, &gf2, true).expect("clone2 hit");
        assert_eq!(hit.versions.ruby, "3.4.9p82");

        // Tampering sqlite3_native.so in clone2 fails closed.
        std::fs::write(
            vb2.join("gems/sqlite3-2.9.6/lib/sqlite3_native.so"),
            b"so v2",
        )
        .unwrap();
        assert!(read_rails_light_cache(&dirs, "rel1", &proj2, &repo2, &gf2, true).is_none());
        std::fs::write(
            vb2.join("gems/sqlite3-2.9.6/lib/sqlite3_native.so"),
            b"so v1",
        )
        .unwrap();
        assert!(read_rails_light_cache(&dirs, "rel1", &proj2, &repo2, &gf2, true).is_some());

        // Tampering sqlite3.rb in clone2 fails closed.
        std::fs::write(vb2.join("gems/sqlite3-2.9.6/lib/sqlite3.rb"), "rb v2").unwrap();
        assert!(read_rails_light_cache(&dirs, "rel1", &proj2, &repo2, &gf2, true).is_none());
        std::fs::write(vb2.join("gems/sqlite3-2.9.6/lib/sqlite3.rb"), "rb v1").unwrap();

        // Removing a gemspec in clone2 fails closed.
        std::fs::remove_file(vb2.join("specifications/sqlite3-2.9.6.gemspec")).unwrap();
        assert!(read_rails_light_cache(&dirs, "rel1", &proj2, &repo2, &gf2, true).is_none());
        std::fs::write(vb2.join("specifications/sqlite3-2.9.6.gemspec"), "spec v1").unwrap();

        // Non-direct-probe entries do not relocate across clones.
        write_rails_light_cache(
            &dirs,
            "rel-nodir",
            &proj1,
            &repo1,
            &gf1,
            false,
            &line1,
            &deps1,
        );
        assert!(read_rails_light_cache(&dirs, "rel-nodir", &proj1, &repo1, &gf1, true).is_some());
        assert!(read_rails_light_cache(&dirs, "rel-nodir", &proj2, &repo2, &gf2, true).is_none());
    }

    #[test]
    fn rails_boot_check_cache_key_invalidates_on_config_helper_lockfile_env_and_symlink() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("app");
        let collector_dir = base.join("collector");
        std::fs::create_dir_all(proj.join("config/initializers")).unwrap();
        std::fs::create_dir_all(proj.join("spec")).unwrap();
        std::fs::create_dir_all(proj.join("db")).unwrap();
        std::fs::create_dir_all(&collector_dir).unwrap();

        std::fs::write(
            proj.join("Gemfile"),
            "source \"https://rubygems.org\"\ngem \"railties\"\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  specs:\n    railties (8.1.3)\n",
        )
        .unwrap();
        std::fs::write(proj.join("config/environment.rb"), "# env\n").unwrap();
        std::fs::write(proj.join("config/application.rb"), "# app v1\n").unwrap();
        std::fs::write(
            proj.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
        std::fs::write(proj.join("spec/rails_helper.rb"), "require 'spec_helper'\n").unwrap();
        std::fs::write(proj.join("spec/spec_helper.rb"), "# spec helper\n").unwrap();
        std::fs::write(proj.join("db/schema.rb"), "# schema v1\n").unwrap();
        std::fs::write(collector_dir.join("vci_probe.rb"), "# probe v1\n").unwrap();
        std::fs::write(collector_dir.join("vci_collector.rb"), "# collector v1\n").unwrap();

        let native_bin = std::env::current_exe().unwrap();
        let mut a = RailsAdapter::new(&proj);
        a.ruby = native_bin.into_os_string();
        a.collector = Some(collector_dir.clone());

        let light = parse_probe(
            &format!(
                r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3","bundler":"4.0.9","runner":"rspec-core 3.13.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"railties","version":"8.1.3"}}],"gemfile":"{}","taints":[],"natives":[]}}"#,
                proj.join("Gemfile")
            ),
            &proj.join("Gemfile"),
            true,
        )
        .unwrap();

        let env0: ChildEnv = Some(vec![("HOME".into(), base.as_str().into())]);
        let k0 = a
            .boot_check_cache_key(&env0, &light)
            .expect("valid boot check cache key");

        // Disabled via either env var.
        for var in [
            RAILS_BOOT_CHECK_CACHE_ENV,
            "VCI_RAILS_PROBE_CACHE",
            "VCI_PROBE_CACHE",
        ] {
            let env_off: ChildEnv = Some(vec![
                ("HOME".into(), base.as_str().into()),
                (var.into(), "0".into()),
            ]);
            assert!(
                a.boot_check_cache_key(&env_off, &light).is_none(),
                "expected {var}=0 to disable boot check cache"
            );
        }

        // Ignored VCI/OTel env vars do not perturb key.
        let env_ign: ChildEnv = Some(vec![
            ("HOME".into(), base.as_str().into()),
            ("VCI_SIGNING_KEY".into(), "/tmp/other.key".into()),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT".into(),
                "http://127.0.0.1:4318".into(),
            ),
            ("VCI_RAILS_BATCH".into(), "/tmp/batch".into()),
        ]);
        assert_eq!(a.boot_check_cache_key(&env_ign, &light).unwrap(), k0);

        // Arbitrary app env var invalidates key.
        let env_custom: ChildEnv = Some(vec![
            ("HOME".into(), base.as_str().into()),
            ("MY_APP_BOOT_MODE".into(), "custom".into()),
        ]);
        assert_ne!(a.boot_check_cache_key(&env_custom, &light).unwrap(), k0);

        // Editing config/application.rb invalidates key.
        std::fs::write(proj.join("config/application.rb"), "# app v2\n").unwrap();
        let k_app = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_app, k0);

        // Adding a new initializer under config/initializers invalidates key.
        std::fs::write(proj.join("config/initializers/new.rb"), "# init\n").unwrap();
        let k_init = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_init, k_app);

        // Editing spec/rails_helper.rb invalidates key.
        std::fs::write(
            proj.join("spec/rails_helper.rb"),
            "require 'spec_helper'\n# v2\n",
        )
        .unwrap();
        let k_rh = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_rh, k_init);

        // Editing spec/spec_helper.rb invalidates key.
        std::fs::write(proj.join("spec/spec_helper.rb"), "# spec helper v2\n").unwrap();
        let k_sh = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_sh, k_rh);

        // Editing db/schema.rb invalidates key.
        std::fs::write(proj.join("db/schema.rb"), "# schema v2\n").unwrap();
        let k_schema = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_schema, k_sh);

        // Editing Gemfile.lock invalidates key.
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  specs:\n    railties (8.1.4)\n",
        )
        .unwrap();
        let k_lock = a.boot_check_cache_key(&env0, &light).unwrap();
        assert_ne!(k_lock, k_schema);

        // Symlink inside config/ fails closed.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                proj.join("config/application.rb"),
                proj.join("config/initializers/link.rb"),
            )
            .unwrap();
            assert!(a.boot_check_cache_key(&env0, &light).is_none());
        }
    }

    #[test]
    fn rails_boot_check_cache_entry_hit_invalidation_racy_clean_and_tamper() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("proj");
        let cache_dir = base.join("cache");
        let dirs = vec![cache_dir.clone()];

        std::fs::create_dir_all(proj.join("app/models")).unwrap();
        std::fs::create_dir_all(proj.join("db")).unwrap();
        let user_rb = proj.join("app/models/user.rb");
        std::fs::write(&user_rb, "class User; end #1\n").unwrap();
        std::fs::write(proj.join("db/schema.rb"), "# schema\n").unwrap();

        let extra_loaded = base.join("vendor_extra.rb");
        std::fs::write(&extra_loaded, "EXTRA = 1\n").unwrap();
        let gem_dir = base.join("gems/rack-3.2.7");
        std::fs::create_dir_all(&gem_dir).unwrap();
        let spec_file = base.join("specs/rack-3.2.7.gemspec");
        std::fs::create_dir_all(spec_file.parent().unwrap()).unwrap();
        std::fs::write(&spec_file, "spec v1").unwrap();
        let ext_file = base.join("psych.so");
        std::fs::write(&ext_file, b"so v1").unwrap();
        let tz_file = base.join("zoneinfo/+VERSION");
        std::fs::create_dir_all(tz_file.parent().unwrap()).unwrap();
        std::fs::write(&tz_file, "2026a\n").unwrap();

        let deps = RailsBootDeps {
            has_path_gem: false,
            loaded_files: vec![extra_loaded.to_string()],
            gem_paths: vec![gem_dir.to_string()],
            spec_files: vec![spec_file.to_string()],
            ext_files: vec![ext_file.to_string()],
            zoneinfo_files: vec![tz_file.to_string()],
        };

        write_boot_check_cache(&dirs, "bc1", &proj, &base, None, &deps);
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Runtime SQLite test database files under db/ do not invalidate cache.
        std::fs::write(proj.join("db/test.sqlite3"), b"sqlite-bytes").unwrap();
        std::fs::write(proj.join("db/test.sqlite3-wal"), b"wal-bytes").unwrap();
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Same-size / same-second (racy-clean) edit under app/ invalidates immediately.
        std::fs::write(&user_rb, "class User; end #2\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::write(&user_rb, "class User; end #1\n").unwrap();
        write_boot_check_cache(&dirs, "bc1", &proj, &base, None, &deps);
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Adding a new file under app/models invalidates via dir_snapshots.
        let new_model = proj.join("app/models/post.rb");
        std::fs::write(&new_model, "class Post; end\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::remove_file(&new_model).unwrap();
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Creating previously absent lib/ directory invalidates.
        std::fs::create_dir_all(proj.join("lib")).unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::remove_dir(proj.join("lib")).unwrap();
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Editing an extra loaded file invalidates.
        std::fs::write(&extra_loaded, "EXTRA = 2\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::write(&extra_loaded, "EXTRA = 1\n").unwrap();
        write_boot_check_cache(&dirs, "bc1", &proj, &base, None, &deps);
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Editing ext_file invalidates.
        std::fs::write(&ext_file, b"so v2").unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::write(&ext_file, b"so v1").unwrap();
        write_boot_check_cache(&dirs, "bc1", &proj, &base, None, &deps);
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Changing zoneinfo invalidates.
        std::fs::write(&tz_file, "2026b\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));
        std::fs::write(&tz_file, "2026a\n").unwrap();
        write_boot_check_cache(&dirs, "bc1", &proj, &base, None, &deps);
        assert!(read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Tampering with cache file fails closed (CheckedCacheEnvelope SHA-256).
        let cache_file = cache_dir.join("bc1.json");
        let raw = std::fs::read_to_string(&cache_file).unwrap();
        let tampered = raw.replacen("written_at_sec", "written_at_seX", 1);
        assert_ne!(tampered, raw);
        std::fs::write(&cache_file, tampered).unwrap();
        assert!(!read_boot_check_cache(&dirs, "bc1", &proj, &base));

        // Path gems are never cached.
        let path_deps = RailsBootDeps {
            has_path_gem: true,
            ..deps
        };
        write_boot_check_cache(&dirs, "bc-path", &proj, &base, None, &path_deps);
        assert!(!read_boot_check_cache(&dirs, "bc-path", &proj, &base));
    }

    #[test]
    fn rails_boot_check_cache_skips_live_boot_on_spec_helper_demo() {
        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let proj = repo_root.join("demo/rspec-app");
        if !proj.join("Gemfile.lock").is_file() {
            return;
        }
        let xdg = tempfile::tempdir().unwrap();
        let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                !matches!(
                    k.to_str(),
                    Some(
                        "XDG_CACHE_HOME"
                            | "VCI_PROBE_CACHE"
                            | "VCI_RAILS_PROBE_CACHE"
                            | "VCI_RAILS_BOOT_CHECK_CACHE"
                    )
                )
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.path().as_os_str().to_owned()));
        let env: ChildEnv = Some(vars);

        let a1 = RailsAdapter::new(&proj);
        if a1.tool_versions_with_env(&env).is_err() {
            // Ruby or demo bundle not installed in this environment.
            return;
        }
        // Cold run: populates rails-boot-check-v1 under XDG_CACHE_HOME.
        a1.finish_boot_check(&env, Some(0), &[])
            .expect("cold finish_boot_check succeeds");
        assert!(a1.probe.get().is_some(), "cold run booted Rails live");

        let bucket_dir = xdg.path().join("vci").join(RAILS_BOOT_CHECK_CACHE_BUCKET);
        let cache_files: Vec<PathBuf> = std::fs::read_dir(&bucket_dir)
            .expect("boot-check cache dir created under XDG_CACHE_HOME")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        assert_eq!(cache_files.len(), 1, "expected 1 boot-check cache entry");

        // Warm run on a fresh adapter: hits cache without booting Rails.
        let a2 = RailsAdapter::new(&proj);
        a2.finish_boot_check(&env, Some(0), &[])
            .expect("warm finish_boot_check hits cache");
        assert!(
            a2.probe.get().is_none(),
            "warm finish_boot_check must skip live Rails boot"
        );

        // Tamper the cache file -> try_cached_boot_check fails closed.
        let raw = std::fs::read_to_string(&cache_files[0]).unwrap();
        std::fs::write(&cache_files[0], format!("{raw}tampered")).unwrap();
        let a3 = RailsAdapter::new(&proj);
        assert!(
            !a3.try_cached_boot_check(&env),
            "tampered cache file must fail closed"
        );
    }

    #[test]
    fn rails_boot_check_cache_is_relocatable_across_fresh_clones_and_invalidates_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("xdg-cache");
        let collector_dir = base.join("collector");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&collector_dir).unwrap();
        std::fs::write(collector_dir.join("vci_probe.rb"), "# probe\n").unwrap();
        std::fs::write(collector_dir.join("vci_collector.rb"), "# collector\n").unwrap();
        let ext_tz = base.join("zoneinfo/+VERSION");
        std::fs::create_dir_all(ext_tz.parent().unwrap()).unwrap();
        std::fs::write(&ext_tz, "2026a\n").unwrap();

        let make_clone = |name: &str| -> (Utf8PathBuf, Utf8PathBuf, RailsBootDeps) {
            let repo = base.join(name);
            let proj = repo.join("demo/rspec-app");
            std::fs::create_dir_all(proj.join("app/models")).unwrap();
            std::fs::create_dir_all(proj.join("config/initializers")).unwrap();
            std::fs::create_dir_all(proj.join("spec")).unwrap();
            std::fs::create_dir_all(proj.join("db")).unwrap();
            let gem_dir = proj.join("vendor/bundle/ruby/3.4.0/gems/rack-3.2.7");
            let spec_file = proj.join("vendor/bundle/ruby/3.4.0/specifications/rack-3.2.7.gemspec");
            let ext_file = proj.join(
                "vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/json-3.0.2/parser.so",
            );
            std::fs::create_dir_all(&gem_dir).unwrap();
            std::fs::create_dir_all(spec_file.parent().unwrap()).unwrap();
            std::fs::create_dir_all(ext_file.parent().unwrap()).unwrap();

            std::fs::write(
                proj.join("Gemfile"),
                "source \"https://rubygems.org\"\ngem \"railties\"\n",
            )
            .unwrap();
            std::fs::write(
                proj.join("Gemfile.lock"),
                "GEM\n  specs:\n    railties (8.1.3)\n",
            )
            .unwrap();
            std::fs::write(proj.join("config/application.rb"), "# app\n").unwrap();
            std::fs::write(
                proj.join("config/database.yml"),
                "test:\n  adapter: sqlite3\n",
            )
            .unwrap();
            std::fs::write(proj.join("spec/rails_helper.rb"), "require 'spec_helper'\n").unwrap();
            std::fs::write(proj.join("spec/spec_helper.rb"), "# spec helper\n").unwrap();
            std::fs::write(proj.join("app/models/user.rb"), "class User; end\n").unwrap();
            std::fs::write(proj.join("db/schema.rb"), "# schema\n").unwrap();
            std::fs::write(gem_dir.join("README.md"), "rack\n").unwrap();
            std::fs::write(
                &spec_file,
                "Gem::Specification.new { |s| s.name = 'rack' }\n",
            )
            .unwrap();
            std::fs::write(&ext_file, b"so-v1").unwrap();

            let deps = RailsBootDeps {
                has_path_gem: false,
                loaded_files: vec![proj.join("app/models/user.rb").to_string()],
                gem_paths: vec![gem_dir.to_string()],
                spec_files: vec![spec_file.to_string()],
                ext_files: vec![ext_file.to_string()],
                zoneinfo_files: vec![ext_tz.to_string()],
            };
            (repo, proj, deps)
        };

        let (repo_a, proj_a, deps_a) = make_clone("clone-a");
        let (repo_b, proj_b, _deps_b) = make_clone("clone-b-different-path");
        let native_bin = std::env::current_exe().unwrap();

        let make_adapter = |proj: &Utf8Path| -> (RailsAdapter, Probe) {
            let mut a = RailsAdapter::new(proj);
            a.ruby = native_bin.clone().into_os_string();
            a.collector = Some(collector_dir.clone());
            let light = parse_probe(
                &format!(
                    r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.3","bundler":"4.0.9","runner":"rspec-core 3.13.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"railties","version":"8.1.3"}}],"gemfile":"{}","taints":[],"natives":[]}}"#,
                    proj.join("Gemfile")
                ),
                &proj.join("Gemfile"),
                true,
            )
            .unwrap();
            (a, light)
        };

        let (a_a, light_a) = make_adapter(&proj_a);
        let (a_b, light_b) = make_adapter(&proj_b);
        let env_a: ChildEnv = Some(vec![
            ("HOME".into(), base.as_str().into()),
            ("XDG_CACHE_HOME".into(), cache_dir.as_str().into()),
        ]);
        let env_b: ChildEnv = Some(vec![
            ("HOME".into(), base.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                base.join("other-xdg").as_str().into(),
            ),
        ]);

        let key_a = a_a.boot_check_cache_key(&env_a, &light_a).expect("key A");
        let key_b = a_b.boot_check_cache_key(&env_b, &light_b).expect("key B");
        assert_eq!(
            key_a, key_b,
            "boot_check_cache_key must match across clones and XDG paths"
        );

        let dirs = vec![cache_dir.clone()];
        write_boot_check_cache(&dirs, &key_a, &proj_a, &repo_a, None, &deps_a);
        assert!(
            read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b),
            "fresh clone B with warm XDG must hit boot_check_cache written by clone A"
        );

        // Editing an app file in clone B invalidates (even same length).
        std::fs::write(proj_b.join("app/models/user.rb"), "class UseR; end\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));
        std::fs::write(proj_b.join("app/models/user.rb"), "class User; end\n").unwrap();
        assert!(read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));

        // Adding a file inside a vendor/bundle gem directory invalidates.
        let stray = proj_b.join("vendor/bundle/ruby/3.4.0/gems/rack-3.2.7/extra.rb");
        std::fs::write(&stray, "# stray\n").unwrap();
        assert!(!read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));
        std::fs::remove_file(&stray).unwrap();
        assert!(read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));

        // Editing a vendor/bundle gemspec or .so extension invalidates.
        let ext_b = proj_b
            .join("vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/json-3.0.2/parser.so");
        std::fs::write(&ext_b, b"so-v2").unwrap();
        assert!(!read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));
        std::fs::write(&ext_b, b"so-v1").unwrap();
        assert!(read_boot_check_cache(&dirs, &key_b, &proj_b, &repo_b));

        // Changing Gemfile.lock in clone B rotates boot_check_cache_key -> miss.
        std::fs::write(
            proj_b.join("Gemfile.lock"),
            "GEM\n  specs:\n    railties (8.1.4)\n",
        )
        .unwrap();
        let key_b_lock = a_b
            .boot_check_cache_key(&env_b, &light_b)
            .expect("key B lock");
        assert_ne!(key_b_lock, key_a);
        assert!(!read_boot_check_cache(&dirs, &key_b_lock, &proj_b, &repo_b));
    }

    #[test]
    fn rails_boot_check_cache_skips_live_boot_across_fresh_clone_demo() {
        fn copy_dir_recursive(src: &Path, dst: &Path) {
            std::fs::create_dir_all(dst).unwrap();
            for entry in std::fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == "tmp" || name == "log" || name == "storage" {
                    continue;
                }
                let sp = entry.path();
                let dp = dst.join(&name);
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    copy_dir_recursive(&sp, &dp);
                } else if ft.is_file() {
                    std::fs::copy(&sp, &dp).unwrap();
                }
            }
        }

        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let src_proj = repo_root.join("demo/rspec-app");
        if !src_proj.join("Gemfile.lock").is_file() || !src_proj.join("vendor/bundle").is_dir() {
            return;
        }
        let xdg = tempfile::tempdir().unwrap();
        let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                !matches!(
                    k.to_str(),
                    Some(
                        "XDG_CACHE_HOME"
                            | "VCI_PROBE_CACHE"
                            | "VCI_RAILS_PROBE_CACHE"
                            | "VCI_RAILS_BOOT_CHECK_CACHE"
                    )
                )
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.path().as_os_str().to_owned()));
        let env: ChildEnv = Some(vars);

        let a1 = RailsAdapter::new(&src_proj);
        if a1.tool_versions_with_env(&env).is_err() {
            return;
        }
        a1.finish_boot_check(&env, Some(0), &[])
            .expect("cold finish_boot_check succeeds");
        assert!(a1.probe.get().is_some(), "cold run booted Rails live");

        // Fresh clone directory at a completely different path with new inodes/mtimes.
        let clone_tmp = tempfile::tempdir().unwrap();
        let clone_root =
            Utf8PathBuf::from_path_buf(clone_tmp.path().canonicalize().unwrap()).unwrap();
        let clone_proj = clone_root.join("demo/rspec-app");
        copy_dir_recursive(src_proj.as_std_path(), clone_proj.as_std_path());
        std::fs::create_dir_all(clone_proj.join("tmp")).unwrap();
        std::fs::create_dir_all(clone_proj.join("log")).unwrap();
        std::fs::create_dir_all(clone_proj.join("storage")).unwrap();
        // Mark clone_root as a git root so repo_root() resolves to clone_root.
        std::fs::create_dir_all(clone_root.join(".git")).unwrap();

        let a_clone = RailsAdapter::new(&clone_proj);
        let l1 = a1.light_probe(&env).unwrap();
        let l2 = a_clone.light_probe(&env).unwrap();
        let k1 = a1.boot_check_cache_key(&env, &l1);
        let k2 = a_clone.boot_check_cache_key(&env, &l2);
        assert_eq!(k1, k2, "boot_check_cache_key must match across fresh clone");
        a_clone
            .finish_boot_check(&env, Some(0), &[])
            .expect("fresh clone finish_boot_check hits warm XDG cache");
        assert!(
            a_clone.probe.get().is_none(),
            "fresh clone with warm XDG must skip live ruby probe boot=True"
        );
    }

    #[test]
    fn read_rails_light_cache_parallel_so_cross_clone_and_tamper_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let dirs = vec![base.join("xdg/vci/rails-light-v3")];

        let make_clone = |name: &str| {
            let repo = base.join(name);
            let proj = repo.join("demo/rspec-app");
            let gem_dir = proj.join("vendor/bundle/ruby/3.4.0/gems/sqlite3-2.9.6");
            let spec_dir = proj.join("vendor/bundle/ruby/3.4.0/specifications");
            let ext_dir = proj.join("vendor/bundle/ruby/3.4.0/extensions");
            std::fs::create_dir_all(&gem_dir).unwrap();
            std::fs::create_dir_all(&spec_dir).unwrap();
            std::fs::create_dir_all(&ext_dir).unwrap();
            let gemfile = proj.join("Gemfile");
            std::fs::write(&gemfile, "source 'https://rubygems.org'\n").unwrap();
            let spec_file = spec_dir.join("sqlite3-2.9.6.gemspec");
            std::fs::write(
                &spec_file,
                "Gem::Specification.new { |s| s.name = 'sqlite3' }\n",
            )
            .unwrap();
            let extra_rb = gem_dir.join("sqlite3.rb");
            std::fs::write(&extra_rb, "module SQLite3; end\n").unwrap();
            let mut exts = Vec::new();
            for i in 0..24u8 {
                let mut payload = vec![i.wrapping_add(11); 70_000];
                payload[123] = i;
                let p = ext_dir.join(format!("native_{i:02}.so"));
                std::fs::write(&p, &payload).unwrap();
                exts.push(p.to_string());
            }
            (repo, proj, gemfile, gem_dir, spec_file, extra_rb, exts)
        };

        let (repo_a, proj_a, gemfile_a, gem_dir_a, spec_a, extra_a, exts_a) = make_clone("clone-a");
        let (repo_b, proj_b, gemfile_b, _gem_dir_b, _spec_b, extra_b, exts_b) =
            make_clone("clone-b");

        let probe_line = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.1.4","bundler":"4.0.9","runner":"rspec-core 3.13.6","libs":"yaml=0.2.5;tz=tzinfo-data 1.2026.5;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"sqlite3","version":"2.9.6"}}],"gemfile":"{}","taints":[],"natives":[]}}"#,
            gemfile_a
        );
        let deps_a = RailsLightDeps {
            gem_paths: vec![gem_dir_a.to_string()],
            spec_files: vec![spec_a.to_string()],
            ext_files: exts_a,
            extra_verified_files: vec![extra_a.to_string()],
            zoneinfo_files: Vec::new(),
            has_path_gem: false,
            gem_path_stats: BTreeMap::new(),
            spec_file_stats: BTreeMap::new(),
            precomputed_sha256s: BTreeMap::new(),
            precomputed_stats: BTreeMap::new(),
            ext_files_canonical: false,
            ..Default::default()
        };
        let key = "parallel-so-test-key";
        write_rails_light_cache(
            &dirs,
            key,
            &proj_a,
            &repo_a,
            &gemfile_a,
            true,
            &probe_line,
            &deps_a,
        );

        // Cross-clone read hits and yields identical Probe.
        let hit_a = read_rails_light_cache(&dirs, key, &proj_a, &repo_a, &gemfile_a, true)
            .expect("same-clone hit");
        let hit_b = read_rails_light_cache(&dirs, key, &proj_b, &repo_b, &gemfile_b, true)
            .expect("cross-clone parallel .so hit");
        assert_eq!(hit_a.versions.ruby, hit_b.versions.ruby);
        assert_eq!(hit_a.versions.rails, hit_b.versions.rails);

        // Same-size 1-byte tamper of any .so in clone B must fail closed.
        let so_target = Path::new(&exts_b[11]);
        let mut bytes = std::fs::read(so_target).unwrap();
        bytes[999] ^= 0x01;
        std::fs::write(so_target, &bytes).unwrap();
        assert!(
            read_rails_light_cache(&dirs, key, &proj_b, &repo_b, &gemfile_b, true).is_none(),
            "same-size .so tamper must invalidate read_rails_light_cache"
        );
        bytes[999] ^= 0x01;
        std::fs::write(so_target, &bytes).unwrap();
        assert!(read_rails_light_cache(&dirs, key, &proj_b, &repo_b, &gemfile_b, true).is_some());

        // Same-size 1-byte tamper of an extra verified gem file (sqlite3.rb) must fail closed.
        std::fs::write(&extra_b, "module SQLiteX; end\n").unwrap();
        assert!(
            read_rails_light_cache(&dirs, key, &proj_b, &repo_b, &gemfile_b, true).is_none(),
            "same-size gem .rb tamper must invalidate read_rails_light_cache"
        );
        std::fs::write(&extra_b, "module SQLite3; end\n").unwrap();
        assert!(read_rails_light_cache(&dirs, key, &proj_b, &repo_b, &gemfile_b, true).is_some());
    }

    #[test]
    fn off_critical_path_cache_writes_flush_on_drop_without_temp_leaks() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("app");
        std::fs::create_dir_all(&proj).unwrap();
        let marker_a = base.join("marker-a");
        let marker_b = base.join("marker-b");

        // 1. Explicit `flush_pending_cache_writes` joins background tasks deterministically.
        let adapter = RailsAdapter::new(&proj);
        let ma = marker_a.clone();
        adapter.spawn_cache_write(move || {
            std::fs::write(&ma, b"flushed").unwrap();
        });
        adapter.flush_pending_cache_writes();
        assert_eq!(std::fs::read(&marker_a).unwrap(), b"flushed");

        // 2. Dropping `RailsAdapter` joins remaining background cache writes cleanly.
        {
            let adapter2 = RailsAdapter::new(&proj);
            let mb = marker_b.clone();
            adapter2.spawn_cache_write(move || {
                std::fs::write(&mb, b"dropped").unwrap();
            });
        }
        assert_eq!(std::fs::read(&marker_b).unwrap(), b"dropped");

        // 3. When demo/rails-app is bundled, cold `light_probe` + Drop persists
        //    `rails-light-v3` cleanly with zero `.tmp` leaks and warm hit parity.
        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let demo_rails = repo_root.join("demo/rails-app");
        if demo_rails.join("vendor/bundle").is_dir() {
            let xdg = base.join("xdg");
            std::fs::create_dir_all(&xdg).unwrap();
            let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
                .filter(|(k, _)| {
                    !matches!(
                        k.to_string_lossy().as_ref(),
                        "XDG_CACHE_HOME"
                            | "VCI_RAILS_PROBE_CACHE"
                            | "LD_PRELOAD"
                            | "LD_LIBRARY_PATH"
                            | "LD_AUDIT"
                            | "LD_DYNAMIC_WEAK"
                            | "LD_ORIGIN_PATH"
                            | "LD_USE_LOAD_BIAS"
                    )
                })
                .collect();
            vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
            let env: ChildEnv = Some(vars);

            let cold = {
                let a = RailsAdapter::new(&demo_rails);
                a.light_probe(&env).expect("cold light_probe")
                // Dropping `a` joins the background cache write cleanly.
            };
            let light_dir = xdg.join("vci").join(RAILS_LIGHT_CACHE_BUCKET);
            assert!(light_dir.is_dir(), "expected {light_dir} to be written");
            let entries: Vec<String> = std::fs::read_dir(&light_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(!entries.is_empty(), "expected cached light entry");
            assert!(
                entries.iter().all(|n| !n.contains(".tmp")),
                "no temp-file leaks allowed: {entries:?}"
            );

            let warm_adapter = RailsAdapter::new(&demo_rails);
            let warm = warm_adapter.light_probe(&env).expect("warm light_probe");
            assert_eq!(warm.versions, cold.versions);
            assert_eq!(warm.gems, cold.gems);
        }
    }

    #[test]
    fn config_candidates_excludes_ruby_version_files_and_memoizes() {
        let tmp = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(d.join("spec/models")).unwrap();
        std::fs::create_dir_all(d.join("test/models")).unwrap();
        std::fs::write(
            d.join("Gemfile.lock"),
            "GEM\n  specs:\n    rspec-core (3.13.0)\n",
        )
        .unwrap();
        std::fs::write(d.join(".rspec"), "--format doc\n").unwrap();
        std::fs::write(d.join("test/models/a_test.rb"), "").unwrap();
        std::fs::write(d.join("spec/models/b_spec.rb"), "").unwrap();

        let adapter = RailsAdapter::new(&d);
        let mt = adapter.config_candidates();
        let rs = adapter.config_candidates_for(&d.join("spec/models/b_spec.rb"));
        for rv in RAILS_RUBY_VERSION_FILES {
            assert!(
                !mt.contains(&d.join(rv)),
                "minitest candidates must not duplicate {rv}"
            );
            assert!(
                !rs.contains(&d.join(rv)),
                "rspec candidates must not duplicate {rv}"
            );
        }
        assert!(mt.contains(&d.join("Gemfile.lock")));
        assert!(mt.contains(&d.join("test/test_helper.rb")));
        assert!(rs.contains(&d.join(".rspec")));
        assert!(!rs.contains(&d.join("test/test_helper.rb")));
        assert_eq!(mt, adapter.config_candidates());
        assert_eq!(
            rs,
            adapter.config_candidates_for(&d.join("spec/models/b_spec.rb"))
        );
    }

    #[test]
    fn project_dir_entries_and_optional_file_cache_invalidate_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let rv = d.join(".ruby-version");
        let adapter = RailsAdapter::new(&d);

        // Initially absent.
        let e0 = adapter.project_dir_entries().expect("dir entries");
        assert!(!e0.contains(OsStr::new(".ruby-version")));
        assert_eq!(
            adapter.read_optional_file_cached(rv.as_std_path()).unwrap(),
            None
        );

        // Same-second file creation must be observed immediately (fail-closed racy guard).
        std::fs::write(&rv, b"3.4.9\n").unwrap();
        let e1 = adapter.project_dir_entries().expect("dir entries");
        assert!(e1.contains(OsStr::new(".ruby-version")));
        assert_eq!(
            adapter
                .read_optional_file_cached(rv.as_std_path())
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"3.4.9\n".as_slice())
        );

        // Same-second content modification (even same length) must be observed.
        std::fs::write(&rv, b"3.4.8\n").unwrap();
        assert_eq!(
            adapter
                .read_optional_file_cached(rv.as_std_path())
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"3.4.8\n".as_slice())
        );

        // Deletion must invalidate both dir entries and file cache.
        std::fs::remove_file(&rv).unwrap();
        let e2 = adapter.project_dir_entries().expect("dir entries");
        assert!(!e2.contains(OsStr::new(".ruby-version")));
        assert_eq!(
            adapter.read_optional_file_cached(rv.as_std_path()).unwrap(),
            None
        );

        // Directory at optional file path must fail closed with an I/O error.
        let dir_path = d.join(".tool-versions");
        std::fs::create_dir(&dir_path).unwrap();
        assert!(
            adapter
                .read_optional_file_cached(dir_path.as_std_path())
                .is_err()
        );
    }

    #[test]
    fn spec_dir_entries_and_warnings_invalidate_immediately_and_reject_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(d.join("test/models")).unwrap();
        std::fs::write(d.join("test/models/a_test.rb"), "").unwrap();
        std::fs::write(d.join("Gemfile.lock"), "GEM\n  specs:\n").unwrap();

        let adapter = RailsAdapter::new(&d);
        assert!(adapter.spec_dir_entries().is_none());
        assert!(adapter.warnings(&None).is_empty());

        // Creating `spec/` + a spec file in the same second must be observed
        // immediately by both `spec_dir_entries()` and `warnings()`.
        std::fs::create_dir_all(d.join("spec/models")).unwrap();
        std::fs::write(d.join("spec/spec_helper.rb"), "# helper\n").unwrap();
        std::fs::write(d.join("spec/models/b_spec.rb"), "").unwrap();
        let se = adapter.spec_dir_entries().expect("spec entries");
        assert!(se.contains(OsStr::new("spec_helper.rb")));
        assert!(!se.contains(OsStr::new("rails_helper.rb")));
        assert_eq!(adapter.warnings(&None).len(), 1);

        // Creating `spec/rails_helper.rb` and then removing `spec_helper.rb`
        // must invalidate immediately.
        std::fs::write(d.join("spec/rails_helper.rb"), "# rails\n").unwrap();
        std::fs::remove_file(d.join("spec/spec_helper.rb")).unwrap();
        let se2 = adapter.spec_dir_entries().expect("spec entries updated");
        assert!(se2.contains(OsStr::new("rails_helper.rb")));
        assert!(!se2.contains(OsStr::new("spec_helper.rb")));

        // Replacing `spec` with a symlink must fail closed (`None`).
        #[cfg(unix)]
        {
            std::fs::remove_dir_all(d.join("spec")).unwrap();
            std::fs::create_dir(d.join("real_spec")).unwrap();
            std::os::unix::fs::symlink(d.join("real_spec"), d.join("spec")).unwrap();
            assert!(adapter.spec_dir_entries().is_none());
        }
    }

    #[test]
    fn read_dir_snapshot_and_hash_dir_recursive_reject_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::create_dir(dir.join("models")).unwrap();
        std::fs::write(dir.join("models/a.rb"), b"class A; end\n").unwrap();
        std::fs::write(dir.join("app.rb"), b"# app\n").unwrap();
        std::fs::write(dir.join("test.sqlite3"), b"ignored-in-db").unwrap();

        let snap = read_dir_snapshot_entries(dir, true).expect("db snapshot");
        assert_eq!(
            snap,
            vec![("app.rb".to_owned(), false), ("models".to_owned(), true)]
        );
        let mut h = Sha256::new();
        assert!(hash_dir_recursive(&mut h, dir).is_some());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("app.rb", dir.join("link.rb")).unwrap();
            assert!(read_dir_snapshot_entries(dir, false).is_none());
            let mut h2 = Sha256::new();
            assert!(hash_dir_recursive(&mut h2, dir).is_none());
        }
    }

    #[test]
    fn direct_probe_data_matches_parse_probe_roundtrip() {
        let gemfile = Utf8Path::new("/repo/Gemfile");
        let data = crate::rails_probe::DirectProbeData {
            ruby: "3.4.9p0".to_owned(),
            engine: "ruby".to_owned(),
            rails: "8.1.3".to_owned(),
            bundler: "4.0.9".to_owned(),
            runner: "rails".to_owned(),
            platform: "x86_64-linux".to_owned(),
            libs: "libyaml=0.2.5;sqlite3=3.49.1".to_owned(),
            db: "sqlite3".to_owned(),
            gems: vec![
                ("zeta".to_owned(), "1.0.0".to_owned(), "ruby".to_owned()),
                (
                    "alpha".to_owned(),
                    "2.3.4".to_owned(),
                    "x86_64-linux".to_owned(),
                ),
                ("alpha".to_owned(), "2.3.4".to_owned(), "ruby".to_owned()),
            ],
            gemfile: gemfile.as_str().to_owned(),
        };
        let via_direct = probe_from_direct(&data, gemfile, true).expect("probe_from_direct");
        let line = data.to_probe_line().expect("to_probe_line");
        let via_json = parse_probe(&line, gemfile, true).expect("parse_probe");
        assert_eq!(via_direct.versions, via_json.versions);
        assert_eq!(via_direct.gems, via_json.gems);
        assert_eq!(via_direct.natives, via_json.natives);
        assert_eq!(via_direct.db_error, via_json.db_error);

        // Gemfile mismatch fails closed identically.
        let wrong = Utf8Path::new("/other/Gemfile");
        assert!(probe_from_direct(&data, wrong, true).is_err());
        assert!(parse_probe(&line, wrong, true).is_err());
    }

    #[test]
    fn find_ruby_collector_concurrent_singleflight_and_preloaded_light_key_parity() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(proj.join("config")).unwrap();
        std::fs::write(
            proj.join("Gemfile"),
            "source \"https://rubygems.org\"\ngem \"minitest\"\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    minitest (5.25.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  minitest\n\nBUNDLED WITH\n   2.5.0\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();

        // Concurrent default `find_ruby_collector` calls return the exact same canonical path.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let dirs: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    let b = std::sync::Arc::clone(&barrier);
                    let p = proj.clone();
                    s.spawn(move || {
                        b.wait();
                        find_ruby_collector(&p).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for d in &dirs[1..] {
            assert_eq!(d, &dirs[0]);
        }

        // Preloaded project files produce the exact same SHA-256 light-probe key as unpreloaded.
        let adapter = RailsAdapter::new(&proj);
        let (loaded, preloaded_probe) = adapter.light_probe_file_with_cached().unwrap();
        let entries = adapter.project_dir_entries();
        let repo_root = adapter.repo_root_with_entries(entries.as_deref());
        let gemfile = adapter.gemfile_with_entries(entries.as_deref());
        let env: ChildEnv = None;
        let preloaded_files = adapter.read_project_light_files(&gemfile);
        assert!(preloaded_files.is_some());

        let unpre = adapter.light_probe_cache_key_with_inputs_for(
            &env,
            true,
            &loaded,
            preloaded_probe.clone(),
            &repo_root,
            &gemfile,
            entries.as_deref(),
            None,
            None,
        );
        let pre = adapter.light_probe_cache_key_with_inputs_for(
            &env,
            true,
            &loaded,
            preloaded_probe,
            &repo_root,
            &gemfile,
            entries.as_deref(),
            preloaded_files,
            None,
        );
        assert_eq!(
            unpre.as_ref().map(|(k, _)| k.as_str()),
            pre.as_ref().map(|(k, _)| k.as_str())
        );
    }

    #[test]
    fn repo_root_uses_cache_util_and_rspec_entries_fast_paths_match() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let root = canonicalize_utf8_cached(&root).unwrap_or(root);
        std::fs::create_dir_all(root.join(".git")).unwrap();
        let proj = root.join("demo/rspec-app");
        std::fs::create_dir_all(proj.join("spec/models")).unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  specs:\n    rspec-core (3.13.0)\n",
        )
        .unwrap();
        std::fs::write(proj.join("spec/models/a_spec.rb"), "RSpec.describe {}\n").unwrap();

        let adapter = RailsAdapter::new(&proj);
        let entries = adapter.project_dir_entries();
        assert_eq!(adapter.repo_root_with_entries(entries.as_deref()), root);
        assert_eq!(adapter.detect_mode(), Mode::Rspec);
        assert!(adapter.rspec_set_up_with_entries(entries.as_deref()));

        let with_entries =
            default_rspec_files_with_entries(&adapter.project_dir, &None, entries.as_deref())
                .expect("default rspec walk with entries");
        let without_entries =
            default_rspec_files(&adapter.project_dir, &None).expect("default rspec walk");
        assert_eq!(
            with_entries.iter().map(|f| &f.abs).collect::<Vec<_>>(),
            without_entries.iter().map(|f| &f.abs).collect::<Vec<_>>()
        );

        // Missing `spec` entry in snapshot fails closed (returns None) without opening `spec`.
        let empty_entries: BTreeSet<OsString> = BTreeSet::new();
        assert!(
            default_rspec_files_with_entries(&adapter.project_dir, &None, Some(&empty_entries))
                .is_none()
        );
    }

    #[test]
    fn rspec_and_minitest_dir_walks_memoize_and_invalidate_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let proj = canonicalize_utf8_cached(&proj).unwrap_or(proj);
        std::fs::create_dir_all(proj.join("spec/models")).unwrap();
        std::fs::create_dir_all(proj.join("spec/support")).unwrap();
        std::fs::create_dir_all(proj.join("spec/factories")).unwrap();
        std::fs::create_dir_all(proj.join("test/models")).unwrap();
        std::fs::write(proj.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(
            proj.join("spec/spec_helper.rb"),
            "RSpec.configure { |c| c.order = :random }\n",
        )
        .unwrap();
        std::fs::write(proj.join("spec/models/a_spec.rb"), "RSpec.describe {}\n").unwrap();
        std::fs::write(proj.join("spec/support/helper.rb"), "module H; end\n").unwrap();
        std::fs::write(proj.join("spec/factories/users.rb"), "module F; end\n").unwrap();
        std::fs::write(proj.join("test/models/a_test.rb"), "class ATest; end\n").unwrap();

        // Wait >1s so directory & file mtimes/ctimes are strictly non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // 1) RSpec walk memoizes on second call (disk walk count stays at 1).
        let r_before = rspec_walk_disk_count(&proj);
        let first = default_rspec_files(&proj, &None).expect("first rspec walk");
        let second = default_rspec_files(&proj, &None).expect("memoized rspec walk");
        assert_eq!(first.len(), 1);
        assert_eq!(
            first.iter().map(|f| &f.abs).collect::<Vec<_>>(),
            second.iter().map(|f| &f.abs).collect::<Vec<_>>()
        );
        assert_eq!(
            rspec_walk_disk_count(&proj),
            r_before + 1,
            "second default_rspec_files call must hit stat-validated walk cache"
        );

        // 2) Adding a new spec file invalidates the walk cache fail-closed.
        std::fs::write(proj.join("spec/models/b_spec.rb"), "RSpec.describe {}\n").unwrap();
        let third = default_rspec_files(&proj, &None).expect("re-walk after adding spec");
        assert_eq!(third.len(), 2);
        assert_eq!(rspec_walk_disk_count(&proj), r_before + 2);

        // 3) Editing `.rspec` to set a custom pattern invalidates and returns None fail-closed.
        std::fs::write(proj.join(".rspec"), "--pattern spec/custom/*_spec.rb\n").unwrap();
        assert!(default_rspec_files(&proj, &None).is_none());

        // 4) Restoring `.rspec` and adding `exclude_pattern` to `spec_helper.rb` fails closed.
        std::fs::write(proj.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(
            proj.join("spec/spec_helper.rb"),
            "RSpec.configure { |c| c.exclude_pattern = 'foo' }\n",
        )
        .unwrap();
        assert!(default_rspec_files(&proj, &None).is_none());

        // 5) Minitest walk memoizes on second call and invalidates on new test file.
        let m_before = minitest_walk_disk_count(&proj);
        let m1 = list_minitest(&proj).expect("first minitest walk");
        let m2 = list_minitest(&proj).expect("memoized minitest walk");
        assert_eq!(m1.len(), 1);
        assert_eq!(
            m1.iter().map(|f| &f.abs).collect::<Vec<_>>(),
            m2.iter().map(|f| &f.abs).collect::<Vec<_>>()
        );
        assert_eq!(
            minitest_walk_disk_count(&proj),
            m_before + 1,
            "second list_minitest call must hit stat-validated walk cache"
        );
        std::fs::write(proj.join("test/models/b_test.rb"), "class BTest; end\n").unwrap();
        let m3 = list_minitest(&proj).expect("re-walk after adding test");
        assert_eq!(m3.len(), 2);
        assert_eq!(minitest_walk_disk_count(&proj), m_before + 2);
    }

    #[test]
    fn shared_git_root_coalesces_concurrent_siblings_and_reflects_sequential_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let demo = root.join("demo");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(&demo).unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let d = &demo;
                    s.spawn(move || {
                        b.wait();
                        find_git_repo_with_raw_root_shared(d)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        for (repo, raw) in &results {
            assert_eq!(raw.as_deref(), Some(root.as_path()));
            assert_eq!(
                repo.as_ref().map(|r| r.root.as_path()),
                Some(root.as_path())
            );
        }

        // Sequential removal of `.git` must be observed immediately (no stale cache).
        std::fs::remove_dir_all(root.join(".git")).unwrap();
        let (after_repo, after_raw) = find_git_repo_with_raw_root_shared(&demo);
        assert!(after_repo.is_none());
        assert!(after_raw.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn open_dir_and_read_handles_edge_cases_and_large_dirs() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&t).unwrap();
        let dir = root.join("d");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.rb"), b"").unwrap();
        std::fs::write(dir.join(".hidden"), b"").unwrap();
        symlink(dir.join("a.rb"), dir.join("link_file")).unwrap();
        symlink(&dir, root.join("dir_link")).unwrap();

        // 1) Normal directory skips `.` and `..`, preserves `.hidden`, classifies kinds.
        let OpenedDir::Ok { stat, entries } = open_dir_and_read(dir.as_std_path(), true) else {
            panic!("expected OpenedDir::Ok for real dir");
        };
        assert_ne!(stat.ino, 0);
        let map: FxHashMap<String, DirentKind> = entries
            .into_iter()
            .map(|(n, k)| (n.to_string_lossy().into_owned(), k))
            .collect();
        assert!(!map.contains_key("."));
        assert!(!map.contains_key(".."));
        assert_eq!(map.get("sub").copied(), Some(DirentKind::Dir));
        assert_eq!(map.get("a.rb").copied(), Some(DirentKind::File));
        assert_eq!(map.get(".hidden").copied(), Some(DirentKind::File));
        assert_eq!(map.get("link_file").copied(), Some(DirentKind::Symlink));

        // 2) `nofollow = true` returns Symlink; `nofollow = false` follows symlinked dir.
        assert!(matches!(
            open_dir_and_read(root.join("dir_link").as_std_path(), true),
            OpenedDir::Symlink
        ));
        let OpenedDir::Ok { entries, .. } =
            open_dir_and_read(root.join("dir_link").as_std_path(), false)
        else {
            panic!("expected OpenedDir::Ok when following dir symlink");
        };
        assert_eq!(entries.len(), 4);

        // 3) Missing path and non-directory file map to NotFound / NotADirectory.
        assert!(matches!(
            open_dir_and_read(root.join("missing").as_std_path(), true),
            OpenedDir::NotFound
        ));
        assert!(matches!(
            open_dir_and_read(dir.join("a.rb").as_std_path(), true),
            OpenedDir::NotADirectory
        ));

        // 4) Large directory (> 500 entries, spanning multiple getdents64 buffers).
        let big = root.join("big");
        std::fs::create_dir_all(&big).unwrap();
        let mut expected = Vec::with_capacity(550);
        for i in 0..550 {
            let name = format!("entry_{i:04}_long_filename_padding_for_buffer_wrap.rb");
            std::fs::write(big.join(&name), b"").unwrap();
            expected.push(name);
        }
        expected.sort();
        let OpenedDir::Ok { entries, .. } = open_dir_and_read(big.as_std_path(), true) else {
            panic!("expected OpenedDir::Ok for large dir");
        };
        let mut got: Vec<String> = entries
            .into_iter()
            .map(|(n, _)| n.to_string_lossy().into_owned())
            .collect();
        got.sort();
        assert_eq!(got, expected);
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_utf8_with_known_ancestor_resolves_clean_and_symlink_paths() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&t).unwrap();
        let proj = root.join("demo/rails-app");
        let collector = root.join("ruby/vci-collector");
        let real_target = root.join("real-target");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&collector).unwrap();
        std::fs::create_dir_all(&real_target).unwrap();
        let link_dir = root.join("ruby/linked-collector");
        symlink(&real_target, &link_dir).unwrap();

        let got_clean =
            canonicalize_utf8_with_known_canonical_ancestor(&collector, Some(proj.as_path()))
                .unwrap();
        assert_eq!(got_clean, collector);

        // Symlink suffix must fall back and resolve the true canonical target.
        let got_link =
            canonicalize_utf8_with_known_canonical_ancestor(&link_dir, Some(proj.as_path()))
                .unwrap();
        assert_eq!(got_link, real_target);
    }

    #[cfg(unix)]
    #[test]
    fn rails_light_cache_external_bundle_path_direct_probe_verifies_and_invalidates() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("demo/rails-app");
        let ext_vb = base.join("shared-vb/ruby/3.4.0");
        let cache_dir = base.join("cache");
        let dirs = vec![cache_dir];
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(ext_vb.join("gems")).unwrap();
        std::fs::create_dir_all(ext_vb.join("specifications")).unwrap();
        let gf = proj.join("Gemfile");
        std::fs::write(&gf, "source 'https://rubygems.org'\n").unwrap();

        let mut gem_paths = Vec::new();
        let mut spec_files = Vec::new();
        let mut non_symlink = FxHashSet::default();
        for i in 0..8 {
            let gdir = ext_vb.join(format!("gems/gem{i}-1.0.0"));
            let sfile = ext_vb.join(format!("specifications/gem{i}-1.0.0.gemspec"));
            std::fs::create_dir_all(&gdir).unwrap();
            std::fs::write(&sfile, format!("# spec {i}\n")).unwrap();
            gem_paths.push(gdir.to_string());
            spec_files.push(sfile.to_string());
            non_symlink.insert(gdir.to_string());
            non_symlink.insert(sfile.to_string());
        }
        // Add a tracked `extra_verified_files` entry (like `tzinfo-data/lib/tzinfo/data.rb`).
        let data_rb = ext_vb.join("gems/gem0-1.0.0/lib/tzinfo/data.rb");
        std::fs::create_dir_all(data_rb.parent().unwrap()).unwrap();
        std::fs::write(&data_rb, b"module TZInfo; end\n").unwrap();
        non_symlink.insert(data_rb.to_string());

        // Add a symlinked external gem that retains a precomputed StatFingerprint.
        let sym_target = base.join("sym-target");
        std::fs::create_dir_all(&sym_target).unwrap();
        let sym_spec_target = base.join("sym-target.gemspec");
        std::fs::write(&sym_spec_target, b"# sym spec v1\n").unwrap();
        let sym_gem = ext_vb.join("gems/symgem-1.0.0");
        let sym_spec = ext_vb.join("specifications/symgem-1.0.0.gemspec");
        symlink(sym_target.as_std_path(), sym_gem.as_std_path()).unwrap();
        symlink(sym_spec_target.as_std_path(), sym_spec.as_std_path()).unwrap();
        gem_paths.push(sym_gem.to_string());
        spec_files.push(sym_spec.to_string());
        let mut gem_path_stats = BTreeMap::new();
        let mut spec_file_stats = BTreeMap::new();
        gem_path_stats.insert(
            sym_gem.to_string(),
            stat_fingerprint(sym_gem.as_std_path()).unwrap(),
        );
        spec_file_stats.insert(
            sym_spec.to_string(),
            stat_fingerprint(sym_spec.as_std_path()).unwrap(),
        );

        let line = serde_json::json!({
            "ruby": "3.4.9p82",
            "engine": "ruby 3.4.9",
            "rails": "8.1.3.1",
            "bundler": "4.0.9",
            "runner": "minitest 5.25.0",
            "libs": "tz=tzinfo-data",
            "db": "sqlite3",
            "gems": [{"name": "gem0", "version": "1.0.0"}],
            "gemfile": gf.as_str(),
            "taints": [],
            "natives": [],
        })
        .to_string();

        let deps = RailsLightDeps {
            has_path_gem: false,
            gem_paths: gem_paths.clone(),
            spec_files: spec_files.clone(),
            extra_verified_files: vec![data_rb.to_string()],
            gem_path_stats,
            spec_file_stats,
            non_symlink_gem_and_spec_paths: non_symlink,
            project_dir_canonical: true,
            ..Default::default()
        };

        // 1) Direct-probe cache hits for external `BUNDLE_PATH` without per-gem statx.
        write_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true, &line, &deps);
        let hit = read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true)
            .expect("external direct-probe cache hit");
        assert_eq!(hit.versions.ruby, "3.4.9p82");

        // 2) Deleting a single external gem dir invalidates immediately.
        let gem3_dir = ext_vb.join("gems/gem3-1.0.0");
        std::fs::remove_dir(&gem3_dir).unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_none());

        // 3) Replacing a gem dir with a regular file invalidates immediately (wrong kind).
        std::fs::write(&gem3_dir, b"not a dir").unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_none());
        std::fs::remove_file(&gem3_dir).unwrap();
        std::fs::create_dir(&gem3_dir).unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_some());

        // 4) Mutating `extra_verified_files` (`data.rb`) invalidates immediately.
        std::fs::write(&data_rb, b"module TZInfo; VERSION = '2'; end\n").unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_none());
        std::fs::write(&data_rb, b"module TZInfo; end\n").unwrap();
        write_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true, &line, &deps);
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_some());

        // 5) Mutating the symlinked external gemspec invalidates immediately (retains StatFingerprint).
        std::fs::write(&sym_spec_target, b"# sym spec v2 mutated size\n").unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-dp", &proj, &repo, &gf, true).is_none());

        // 6) Non-direct-probe (`from_direct_probe == false`) STILL enforces full
        //    `StatFingerprint` on every external gemspec.
        let live_deps = RailsLightDeps {
            gem_paths,
            spec_files,
            ..Default::default()
        };
        write_rails_light_cache(
            &dirs, "ext-live", &proj, &repo, &gf, false, &line, &live_deps,
        );
        assert!(read_rails_light_cache(&dirs, "ext-live", &proj, &repo, &gf, false).is_some());
        std::fs::write(
            ext_vb.join("specifications/gem1-1.0.0.gemspec"),
            b"# spec 1 mutated content\n",
        )
        .unwrap();
        assert!(read_rails_light_cache(&dirs, "ext-live", &proj, &repo, &gf, false).is_none());
    }

    #[test]
    fn bundled_collector_candidates_bounds_depth_skips_root_and_temp_dir_and_preserves_precedence()
    {
        let temp_dir = Utf8Path::new("/tmp");
        let exe = Utf8Path::new("/tmp/vci-bench/a/b/c/d/target/release/vci");
        let manifest_dir = Utf8Path::new("/workspace/repo/crates/vci-adapter");
        let cands = bundled_collector_candidates(Some(exe), Some(temp_dir), Some(manifest_dir));

        // Precedence: depth-0 exe parent `ruby/vci-collector` and `share/vci/ruby-collector` first,
        // depth-1 allows `share/vci/ruby-collector`, depths 2..=4 allow only `ruby/vci-collector`,
        // depth > 4 is bounded off, exact `/tmp` and `/` are never probed, and
        // `CARGO_MANIFEST_DIR/../..` comes last.
        assert_eq!(
            cands[0],
            Utf8PathBuf::from("/tmp/vci-bench/a/b/c/d/target/release/ruby/vci-collector")
        );
        assert_eq!(
            cands[1],
            Utf8PathBuf::from("/tmp/vci-bench/a/b/c/d/target/release/share/vci/ruby-collector")
        );
        assert!(
            cands.contains(&Utf8PathBuf::from(
                "/tmp/vci-bench/a/b/c/d/target/share/vci/ruby-collector"
            )),
            "depth 1 must still check share/vci/ruby-collector (Homebrew bin/../share layout)"
        );
        assert!(
            !cands.contains(&Utf8PathBuf::from(
                "/tmp/vci-bench/a/b/c/d/share/vci/ruby-collector"
            )),
            "depth >= 2 must not emit ENOENT share/vci/ruby-collector probes"
        );
        assert!(
            cands.contains(&Utf8PathBuf::from(
                "/tmp/vci-bench/a/b/c/d/ruby/vci-collector"
            )),
            "depth 2 (<repo>/target/release/vci) must check ruby/vci-collector"
        );
        assert!(
            !cands.contains(&Utf8PathBuf::from("/tmp/ruby/vci-collector"))
                && !cands.contains(&Utf8PathBuf::from("/ruby/vci-collector"))
                && !cands.contains(&Utf8PathBuf::from("/share/vci/ruby-collector")),
            "exact temp_dir and filesystem root must never be probed: {cands:?}"
        );
        assert_eq!(
            cands.last(),
            Some(&Utf8PathBuf::from("/workspace/repo/ruby/vci-collector")),
            "CARGO_MANIFEST_DIR/../.. fallback must preserve precedence after exe ancestors"
        );

        // Subdirectories under temp_dir ARE still checked when exe lives directly under them.
        let tmp_sub_exe = Utf8Path::new("/tmp/vci-sub/bin/vci");
        let sub_cands =
            bundled_collector_candidates(Some(tmp_sub_exe), Some(temp_dir), Some(manifest_dir));
        assert!(sub_cands.contains(&Utf8PathBuf::from("/tmp/vci-sub/share/vci/ruby-collector")));
        assert!(!sub_cands.contains(&Utf8PathBuf::from("/tmp/ruby/vci-collector")));

        // `with_collector` still overrides the process-wide bundled collector cache fail-closed.
        let td = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(std::fs::canonicalize(td.path()).unwrap()).unwrap();
        let override_dir = proj.join("custom-collector");
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(override_dir.join("vci_collector.rb"), "# custom\n").unwrap();
        std::fs::write(override_dir.join("vci_probe.rb"), "# custom probe\n").unwrap();
        let adapter = RailsAdapter::new(&proj).with_collector(override_dir.clone());
        assert_eq!(
            adapter.collector_file().unwrap(),
            override_dir.join("vci_collector.rb")
        );
    }

    #[test]
    fn project_dir_entries_singleflight_coalesces_concurrent_and_invalidates_on_mutation() {
        let td = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(std::fs::canonicalize(td.path()).unwrap()).unwrap();
        std::fs::create_dir_all(proj.join("spec")).unwrap();
        std::fs::create_dir_all(proj.join("config")).unwrap();
        std::fs::write(proj.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();

        let adapter = RailsAdapter::new(&proj);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let b = std::sync::Arc::clone(&barrier);
                    let a = &adapter;
                    s.spawn(move || {
                        b.wait();
                        a.project_dir_entries().expect("dir entries")
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for entries in &results {
            assert!(entries.contains(OsStr::new("spec")));
            assert!(entries.contains(OsStr::new("Gemfile")));
            assert!(!entries.contains(OsStr::new("added_later.txt")));
        }

        // Adding a new entry in the project dir must invalidate fail-closed on the next call.
        std::fs::write(proj.join("added_later.txt"), "hi\n").unwrap();
        let after = adapter.project_dir_entries().expect("refreshed entries");
        assert!(
            after.contains(OsStr::new("added_later.txt")),
            "sequential project_dir_entries() must observe directory mutations fail-closed"
        );

        // Single-snapshot `warnings()` must succeed and stay consistent with mode detection.
        let _ = adapter.warnings(&ChildEnv::default());
    }

    #[test]
    fn xdg_walk_cache_hit_invalidation_symlink_corrupt_and_recheck() {
        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(td.path()).unwrap()).unwrap();
        let proj = root.join("app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(proj.join("test/models")).unwrap();
        std::fs::create_dir_all(proj.join("test/system")).unwrap();
        std::fs::create_dir_all(proj.join("spec/models")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(proj.join("test/models/a_test.rb"), "class ATest; end\n").unwrap();
        std::fs::write(
            proj.join("test/system/browser_test.rb"),
            "class BrowserTest; end\n",
        )
        .unwrap();
        std::fs::write(proj.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(
            proj.join("spec/spec_helper.rb"),
            "RSpec.configure { |c| c.order = :random }\n",
        )
        .unwrap();
        std::fs::write(proj.join("spec/models/a_spec.rb"), "RSpec.describe {}\n").unwrap();

        let env: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(xdg.as_str()),
        )]);
        let recheck_env: ChildEnv = Some(vec![
            (
                OsString::from("XDG_CACHE_HOME"),
                OsString::from(xdg.as_str()),
            ),
            (OsString::from("VCI_PLAN_RECHECK"), OsString::from("1")),
        ]);

        // Wait >1s so all dir/file mtimes and ctimes are strictly non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let m_disk_0 = minitest_walk_disk_count(&proj);
        let r_disk_0 = rspec_walk_disk_count(&proj);
        let m_xdg_0 = minitest_walk_xdg_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);
        let r_xdg_0 = rspec_walk_xdg_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);

        // 1) Cold walk populates XDG `rails-walk-v1` for both Minitest and RSpec.
        let m1 = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
        let r1 = default_rspec_files_with_cache(&proj, &env, None, None, None).unwrap();
        assert_eq!(m1.len(), 1);
        assert_eq!(r1.len(), 1);
        assert_eq!(minitest_walk_disk_count(&proj), m_disk_0 + 1);
        assert_eq!(rspec_walk_disk_count(&proj), r_disk_0 + 1);

        let walk_dirs = rails_xdg_cache_dirs(&proj, &proj, &env, RAILS_WALK_CACHE_BUCKET);
        let m_key = minitest_walk_cache_key(&proj);
        let r_key = rspec_walk_cache_key(&proj);
        let m_cache_file = walk_dirs[0].join(format!("{m_key}.json"));
        let r_cache_file = walk_dirs[0].join(format!("{r_key}.json"));
        assert!(m_cache_file.is_file(), "minitest XDG walk cache must exist");
        assert!(r_cache_file.is_file(), "rspec XDG walk cache must exist");

        // 2) Simulate a new process by evicting in-process caches: XDG cache MUST hit!
        minitest_walk_cache().lock().unwrap().remove(&proj);
        rspec_walk_cache().lock().unwrap().remove(&proj);
        let m2 = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
        let r2 = default_rspec_files_with_cache(&proj, &env, None, None, None).unwrap();
        assert_eq!(
            m1.iter().map(|f| &f.abs).collect::<Vec<_>>(),
            m2.iter().map(|f| &f.abs).collect::<Vec<_>>()
        );
        assert_eq!(
            r1.iter().map(|f| &f.abs).collect::<Vec<_>>(),
            r2.iter().map(|f| &f.abs).collect::<Vec<_>>()
        );
        assert_eq!(
            minitest_walk_disk_count(&proj),
            m_disk_0 + 1,
            "XDG minitest hit must not re-walk disk"
        );
        assert_eq!(
            rspec_walk_disk_count(&proj),
            r_disk_0 + 1,
            "XDG rspec hit must not re-walk disk"
        );
        assert_eq!(
            minitest_walk_xdg_hit_counts()
                .lock()
                .unwrap()
                .get(&proj)
                .copied(),
            Some(m_xdg_0 + 1)
        );
        assert_eq!(
            rspec_walk_xdg_hit_counts()
                .lock()
                .unwrap()
                .get(&proj)
                .copied(),
            Some(r_xdg_0 + 1)
        );

        // 3) VCI_PLAN_RECHECK=1 must bypass both in-process and XDG caches.
        let m_re = list_minitest_with_cache(&proj, &recheck_env, None, None, None).unwrap();
        let r_re = default_rspec_files_with_cache(&proj, &recheck_env, None, None, None).unwrap();
        assert_eq!(m_re.len(), 1);
        assert_eq!(r_re.len(), 1);
        assert_eq!(minitest_walk_disk_count(&proj), m_disk_0 + 2);
        assert_eq!(rspec_walk_disk_count(&proj), r_disk_0 + 2);

        // 4) Corrupt / truncated / wrong-schema XDG cache files fall back cleanly to live walk.
        for bad_bytes in [
            b"{truncated".as_slice(),
            b"not json at all\n".as_slice(),
            b"{\"sha256\":\"0000\",\"payload\":\"{}\"}\n".as_slice(),
        ] {
            minitest_walk_cache().lock().unwrap().remove(&proj);
            rspec_walk_cache().lock().unwrap().remove(&proj);
            std::fs::write(&m_cache_file, bad_bytes).unwrap();
            std::fs::write(&r_cache_file, bad_bytes).unwrap();
            let mc = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
            let rc = default_rspec_files_with_cache(&proj, &env, None, None, None).unwrap();
            assert_eq!(mc.len(), 1);
            assert_eq!(rc.len(), 1);
        }
        // Wrong schema version inside valid checked envelope must also be rejected.
        {
            minitest_walk_cache().lock().unwrap().remove(&proj);
            rspec_walk_cache().lock().unwrap().remove(&proj);
            let bad_m = MinitestWalkXdgEntry {
                schema: 999,
                written_at_sec: current_unix_secs() - 10,
                project_dir: proj.to_string(),
                dir_stats: vec![],
                files: vec![],
                project_dir_stat: None,
                project_entries: vec![],
            };
            write_rails_checked_cache(&walk_dirs, &m_key, &bad_m);
            let mc = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
            assert_eq!(mc.len(), 1);
        }

        // 5) Directory add, rename, and delete invalidate XDG cache immediately.
        std::fs::write(proj.join("test/models/b_test.rb"), "class BTest; end\n").unwrap();
        std::fs::write(proj.join("spec/models/b_spec.rb"), "RSpec.describe {}\n").unwrap();
        minitest_walk_cache().lock().unwrap().remove(&proj);
        rspec_walk_cache().lock().unwrap().remove(&proj);
        assert_eq!(
            list_minitest_with_cache(&proj, &env, None, None, None)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            default_rspec_files_with_cache(&proj, &env, None, None, None)
                .unwrap()
                .len(),
            2
        );

        std::fs::rename(
            proj.join("test/models/b_test.rb"),
            proj.join("test/models/c_test.rb"),
        )
        .unwrap();
        std::fs::rename(
            proj.join("spec/models/b_spec.rb"),
            proj.join("spec/models/c_spec.rb"),
        )
        .unwrap();
        minitest_walk_cache().lock().unwrap().remove(&proj);
        rspec_walk_cache().lock().unwrap().remove(&proj);
        let m_ren = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
        let r_ren = default_rspec_files_with_cache(&proj, &env, None, None, None).unwrap();
        assert!(m_ren.iter().any(|f| f.abs.file_name() == Some("c_test.rb")));
        assert!(!m_ren.iter().any(|f| f.abs.file_name() == Some("b_test.rb")));
        assert!(r_ren.iter().any(|f| f.abs.file_name() == Some("c_spec.rb")));
        assert!(!r_ren.iter().any(|f| f.abs.file_name() == Some("b_spec.rb")));

        std::fs::remove_file(proj.join("test/models/c_test.rb")).unwrap();
        std::fs::remove_file(proj.join("spec/models/c_spec.rb")).unwrap();
        minitest_walk_cache().lock().unwrap().remove(&proj);
        rspec_walk_cache().lock().unwrap().remove(&proj);
        assert_eq!(
            list_minitest_with_cache(&proj, &env, None, None, None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            default_rspec_files_with_cache(&proj, &env, None, None, None)
                .unwrap()
                .len(),
            1
        );

        // 6) Symlink handling: symlink appearing inside tree or replacing watched dir fails closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Symlink inside `spec/` causes `default_rspec_files` to return None.
            symlink(
                proj.join("spec/models/a_spec.rb"),
                proj.join("spec/models/link_spec.rb"),
            )
            .unwrap();
            minitest_walk_cache().lock().unwrap().remove(&proj);
            rspec_walk_cache().lock().unwrap().remove(&proj);
            assert!(default_rspec_files_with_cache(&proj, &env, None, None, None).is_none());
            std::fs::remove_file(proj.join("spec/models/link_spec.rb")).unwrap();

            // Replacing `.rspec` with a symlink must not hit a cached regular-file stat.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let _ = default_rspec_files_with_cache(&proj, &env, None, None, None).unwrap();
            let ext_rspec = root.join("external_rspec");
            std::fs::write(&ext_rspec, "--require spec_helper\n").unwrap();
            std::fs::remove_file(proj.join(".rspec")).unwrap();
            symlink(&ext_rspec, proj.join(".rspec")).unwrap();
            rspec_walk_cache().lock().unwrap().remove(&proj);
            let before_sym = rspec_walk_disk_count(&proj);
            assert!(default_rspec_files_with_cache(&proj, &env, None, None, None).is_some());
            assert_eq!(
                rspec_walk_disk_count(&proj),
                before_sym + 1,
                "symlinked .rspec must bypass cached regular-file walk entry"
            );

            // Replacing watched `test/` directory with a symlink must invalidate XDG cache.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            let _ = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
            let real_test = root.join("real_test");
            std::fs::rename(proj.join("test"), &real_test).unwrap();
            symlink(&real_test, proj.join("test")).unwrap();
            minitest_walk_cache().lock().unwrap().remove(&proj);
            let m_before_sym = minitest_walk_disk_count(&proj);
            let m_after = list_minitest_with_cache(&proj, &env, None, None, None).unwrap();
            assert_eq!(m_after.len(), 1);
            assert_eq!(
                minitest_walk_disk_count(&proj),
                m_before_sym + 1,
                "symlinked test/ directory must fail closed and re-walk"
            );
        }

        // 7) VCI_PLAN_RECHECK=1 helper check.
        assert!(plan_recheck_enabled(&Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )])));
        assert!(!plan_recheck_enabled(&Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("0"),
        )])));
    }

    #[cfg(unix)]
    #[test]
    fn rails_light_warm_envelope_hits_invalidates_and_fails_closed_on_symlinks_and_tamper() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let td = tempfile::tempdir().unwrap();
        let root = canonicalize_utf8_cached(Utf8Path::from_path(td.path()).unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("demo/rails-app");
        let home = root.join("home");
        let xdg = root.join("xdg");
        let bin_dir = root.join("bin");
        let earlier_bin = root.join("earlier_bin");
        for d in [
            repo.join(".git"),
            proj.join("config"),
            proj.join(".bundle"),
            proj.join("vendor/bundle/ruby/3.4.0/gems/rack-3.2.7/lib"),
            proj.join("vendor/bundle/ruby/3.4.0/specifications"),
            proj.join("vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/sqlite3-2.9.6"),
            home.join(".bundle"),
            xdg.clone(),
            bin_dir.clone(),
            earlier_bin.clone(),
        ] {
            std::fs::create_dir_all(&d).unwrap();
        }

        let fake_ruby = bin_dir.join("ruby");
        std::fs::write(&fake_ruby, b"\x7fELF-fake-ruby-binary-bytes").unwrap();
        std::fs::set_permissions(&fake_ruby, std::fs::Permissions::from_mode(0o755)).unwrap();

        let probe_script = root.join("vci_probe.rb");
        std::fs::write(&probe_script, "# vci probe\n").unwrap();

        let gemfile = proj.join("Gemfile");
        let lockfile = proj.join("Gemfile.lock");
        let db_yml = proj.join("config/database.yml");
        let env_rb = proj.join("config/environment.rb");
        let ruby_ver = proj.join(".ruby-version");
        let proj_bundle_cfg = proj.join(".bundle/config");
        let repo_bundle_cfg = repo.join(".bundle/config");
        let home_bundle_cfg = home.join(".bundle/config");
        let home_gemrc = home.join(".gemrc");
        let rack_dir = proj.join("vendor/bundle/ruby/3.4.0/gems/rack-3.2.7");
        let rack_spec = proj.join("vendor/bundle/ruby/3.4.0/specifications/rack-3.2.7.gemspec");
        let sqlite_so = proj.join(
            "vendor/bundle/ruby/3.4.0/extensions/x86_64-linux/3.4.0/sqlite3-2.9.6/sqlite3_native.so",
        );
        let ext_so = root.join("libsystem_ruby.so");

        std::fs::write(&gemfile, "source 'https://rubygems.org'\ngem 'rack'\n").unwrap();
        std::fs::write(
            &lockfile,
            "GEM\n  specs:\n    rack (3.2.7)\n\nPLATFORMS\n  ruby\n",
        )
        .unwrap();
        std::fs::write(&db_yml, "test:\n  adapter: sqlite3\n").unwrap();
        std::fs::write(&env_rb, "# env\n").unwrap();
        std::fs::write(&ruby_ver, "3.4.9\n").unwrap();
        std::fs::write(&proj_bundle_cfg, "---\nBUNDLE_PATH: \"vendor/bundle\"\n").unwrap();
        std::fs::write(&rack_spec, "Gem::Specification.new {}\n").unwrap();
        std::fs::write(&sqlite_so, b"\x7fELF-sqlite-ext").unwrap();
        std::fs::write(&ext_so, b"\x7fELF-sys-ruby").unwrap();

        let probe_line = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gemfile}","taints":[]}}"#
        );

        let make_env = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars = vec![
                (
                    OsString::from("XDG_CACHE_HOME"),
                    OsString::from(xdg.as_str()),
                ),
                (OsString::from("HOME"), OsString::from(home.as_str())),
                (
                    OsString::from("PATH"),
                    OsString::from(format!("{earlier_bin}:{bin_dir}")),
                ),
            ];
            for (k, v) in extra {
                vars.push((OsString::from(*k), OsString::from(*v)));
            }
            Some(vars)
        };

        // Ensure all fixture stats are non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let build_fresh_envelope = |env: &ChildEnv,
                                    write_to_disk: bool,
                                    at_now: i64|
         -> Option<(String, RailsLightWarmEnvelope)> {
            let adapter = RailsAdapter::new(&proj).with_collector(root.as_str());
            let entries = adapter.project_dir_entries().unwrap();
            let (proj_st, entries_arc) = adapter
                .cached_project_dir_entries_and_stat()
                .unwrap_or_else(|| {
                    (
                        stat_fingerprint(proj.as_std_path()).unwrap(),
                        entries.clone(),
                    )
                });
            let ruby_st = stat_fingerprint(fake_ruby.as_std_path()).unwrap();
            let bin_st = stat_fingerprint(bin_dir.as_std_path()).unwrap();
            let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();
            let ruby_witness = RubyExecWarmWitness {
                program: "ruby".into(),
                resolved_path: fake_ruby.to_string(),
                canonical_path: fake_ruby.to_string(),
                stat: ruby_st,
                resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                earlier_dirs: vec![earlier_bin.to_string()],
            };

            let mut warm_local = WarmLocalInputs {
                local_files: Vec::new(),
                shared_checks: Vec::new(),
                warm_ok: true,
            };
            for f in [&gemfile, &lockfile, &db_yml, &ruby_ver, &proj_bundle_cfg] {
                if let WarmLstatResult::RegularFile(st) = warm_lstat_live(f.as_std_path()) {
                    warm_local.local_files.push((f.clone(), st));
                } else {
                    warm_local.warm_ok = false;
                }
            }
            record_optional_file_warm_watch(
                repo_bundle_cfg.as_std_path(),
                !matches!(
                    warm_lstat_live(repo_bundle_cfg.as_std_path()),
                    WarmLstatResult::Absent
                ),
                true,
                None,
                &mut warm_local,
            );
            record_optional_file_warm_watch(
                home_bundle_cfg.as_std_path(),
                !matches!(
                    warm_lstat_live(home_bundle_cfg.as_std_path()),
                    WarmLstatResult::Absent
                ),
                true,
                None,
                &mut warm_local,
            );
            record_optional_file_warm_watch(
                home_gemrc.as_std_path(),
                !matches!(
                    warm_lstat_live(home_gemrc.as_std_path()),
                    WarmLstatResult::Absent
                ),
                false,
                None,
                &mut warm_local,
            );
            if !warm_local.warm_ok {
                return None;
            }

            let mut deps = RailsLightDeps {
                has_path_gem: false,
                gem_paths: vec![rack_dir.to_string()],
                spec_files: vec![rack_spec.to_string()],
                ext_files: vec![sqlite_so.to_string(), ext_so.to_string()],
                zoneinfo_files: vec![root.join("absent_tz").to_string()],
                extra_verified_files: vec![],
                project_dir_canonical: true,
                ..Default::default()
            };
            deps.gem_path_stats.clear();
            let warm_dir = xdg.join("vci").join(RAILS_LIGHT_WARM_CACHE_BUCKET);
            let light_entry = build_rails_light_cache_entry(
                std::slice::from_ref(&warm_dir),
                &proj,
                &repo,
                &gemfile,
                true,
                &probe_line,
                &deps,
            )?;
            let warm_key = rails_light_warm_cache_key(
                &proj,
                &proj,
                OsStr::new("ruby"),
                None,
                Some(root.as_path()),
                env,
            );
            let ctx = WarmEnvelopeBuildCtx {
                dirs: vec![warm_dir.clone()],
                key: warm_key.clone(),
                project_dir: proj.clone(),
                repo_root: repo.clone(),
                rails_app: true,
                project_dir_stat: proj_st,
                project_entries: entries_arc,
                ruby_witness,
                probe_script_path: probe_script.clone(),
                probe_script_stat: probe_st,
                has_explicit_collector: true,
                warm_local,
            };
            let _ = entries;
            let envelope = build_rails_light_warm_envelope_at(&ctx, &light_entry, None, at_now)?;
            if write_to_disk {
                write_rails_checked_cache(std::slice::from_ref(&warm_dir), &warm_key, &envelope);
            }
            Some((warm_key, envelope))
        };

        let env = make_env(&[]);
        let warm_dir = xdg.join("vci").join(RAILS_LIGHT_WARM_CACHE_BUCKET);
        let (key, envelope) =
            build_fresh_envelope(&env, true, current_unix_secs()).expect("initial warm envelope");

        // 1) Racy same-second timestamp fails closed; non-racy warm hit succeeds and seeds entries.
        let future_now = || current_unix_secs().saturating_add(10);
        let hit_before = *rails_light_warm_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .unwrap_or(&0);
        let adapter = RailsAdapter::new(&proj).with_collector(root.as_str());
        assert!(adapter.cached_project_dir_entries_and_stat().is_none());
        assert!(
            adapter
                .try_read_rails_light_warm_envelope(
                    std::slice::from_ref(&warm_dir),
                    &key,
                    envelope.project_dir_stat.mtime_sec,
                )
                .is_none(),
            "same-second racy check must fail closed"
        );
        let got = adapter
            .try_read_rails_light_warm_envelope(
                std::slice::from_ref(&warm_dir),
                &key,
                current_unix_secs(),
            )
            .expect("warm envelope must hit when unchanged and non-racy");
        assert_eq!(got.versions.ruby, "3.4.9p82");
        assert_eq!(got.versions.ruby_bundler, "4.0.9");
        assert_eq!(got.versions.ruby_db, "sqlite3");
        assert!(
            adapter.cached_project_dir_entries_and_stat().is_some(),
            "warm hit must seed project_dir_entries_cache"
        );
        assert_eq!(
            *rails_light_warm_hit_counts()
                .lock()
                .unwrap()
                .get(&proj)
                .unwrap(),
            hit_before + 1
        );

        // 2) Env var changes produce distinct warm cache keys.
        for (k, v) in [
            ("DATABASE_URL", "postgres://db/test"),
            ("BUNDLE_PATH", "/other/bundle"),
            ("RAILS_MASTER_KEY", "secret"),
            ("TZ", "America/New_York"),
            ("PATH", bin_dir.as_str()),
        ] {
            let env2 = make_env(&[(k, v)]);
            let key2 = rails_light_warm_cache_key(
                &proj,
                &proj,
                OsStr::new("ruby"),
                None,
                Some(root.as_path()),
                &env2,
            );
            assert_ne!(key2, key, "changing {k} must change warm cache key");
        }
        assert!(plan_recheck_enabled(&make_env(&[(
            "VCI_PLAN_RECHECK",
            "1"
        )])));
        assert!(plan_recheck_enabled(&make_env(&[(
            "VCI_PLAN_RECHECK",
            "true"
        )])));
        assert!(!plan_recheck_enabled(&make_env(&[(
            "VCI_PLAN_RECHECK",
            "0"
        )])));

        // 3) Modifying each watched file invalidates immediately.
        let assert_invalidated = |env_obj: &RailsLightWarmEnvelope, desc: &str| {
            assert!(
                verify_rails_light_warm_envelope(env_obj, &proj, future_now()).is_none(),
                "{desc} must invalidate rails-light-warm-v1"
            );
        };

        // Gemfile (also verifies fresh same-second build refuses to cache racy file)
        let orig_gemfile = std::fs::read(&gemfile).unwrap();
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\ngem 'rack'\n# edit\n",
        )
        .unwrap();
        assert_invalidated(&envelope, "editing Gemfile");
        assert!(
            build_fresh_envelope(&env, false, current_unix_secs()).is_none(),
            "freshly edited same-second Gemfile must refuse warm envelope caching"
        );
        std::fs::write(&gemfile, &orig_gemfile).unwrap();

        // Gemfile.lock
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        assert!(verify_rails_light_warm_envelope(&envelope, &proj, future_now()).is_some());
        let orig_lock = std::fs::read(&lockfile).unwrap();
        std::fs::write(&lockfile, "GEM\n  specs:\n    rack (3.2.8)\n").unwrap();
        assert_invalidated(&envelope, "editing Gemfile.lock");
        std::fs::write(&lockfile, &orig_lock).unwrap();

        // config/database.yml
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&db_yml, "test:\n  adapter: postgresql\n").unwrap();
        assert_invalidated(&envelope, "editing config/database.yml");
        std::fs::write(&db_yml, "test:\n  adapter: sqlite3\n").unwrap();

        // .ruby-version
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&ruby_ver, "3.4.10\n").unwrap();
        assert_invalidated(&envelope, "editing .ruby-version");
        std::fs::write(&ruby_ver, "3.4.9\n").unwrap();

        // .bundle/config
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&proj_bundle_cfg, "---\nBUNDLE_WITHOUT: \"doc\"\n").unwrap();
        assert_invalidated(&envelope, "editing .bundle/config");
        std::fs::write(&proj_bundle_cfg, "---\nBUNDLE_PATH: \"vendor/bundle\"\n").unwrap();

        // Creating previously-absent repo/.bundle/config, HOME/.bundle/config, HOME/.gemrc
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::create_dir_all(repo.join(".bundle")).unwrap();
        std::fs::write(&repo_bundle_cfg, "---\nBUNDLE_FROZEN: \"true\"\n").unwrap();
        assert_invalidated(&envelope, "creating repo/.bundle/config");
        std::fs::remove_dir_all(repo.join(".bundle")).unwrap();

        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&home_bundle_cfg, "---\nBUNDLE_JOBS: \"4\"\n").unwrap();
        assert_invalidated(&envelope, "creating ~/.bundle/config");
        std::fs::remove_file(&home_bundle_cfg).unwrap();

        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&home_gemrc, "gem: --no-document\n").unwrap();
        assert_invalidated(&envelope, "creating ~/.gemrc");
        std::fs::remove_file(&home_gemrc).unwrap();

        // 4) Adding an entry to vendor/bundle/{gems,specifications} and modifying .so invalidates.
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        let extra_gem = proj.join("vendor/bundle/ruby/3.4.0/gems/extra-1.0.0");
        std::fs::create_dir_all(&extra_gem).unwrap();
        assert_invalidated(&envelope, "adding gem dir under vendor/bundle/.../gems");
        std::fs::remove_dir_all(&extra_gem).unwrap();

        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        let extra_spec = proj.join("vendor/bundle/ruby/3.4.0/specifications/extra-1.0.0.gemspec");
        std::fs::write(&extra_spec, "Gem::Specification.new {}\n").unwrap();
        assert_invalidated(
            &envelope,
            "adding gemspec under vendor/bundle/.../specifications",
        );
        std::fs::remove_file(&extra_spec).unwrap();

        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        std::fs::write(&sqlite_so, b"\x7fELF-sqlite-ext-updated").unwrap();
        assert_invalidated(&envelope, "updating native extension .so");

        // 5) Symlinks on watched local files or vendor/bundle dirs invalidate & refuse warm caching.
        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        let ext_rv = root.join("ext_ruby_version");
        std::fs::write(&ext_rv, "3.4.9\n").unwrap();
        std::fs::remove_file(&ruby_ver).unwrap();
        symlink(&ext_rv, &ruby_ver).unwrap();
        assert_invalidated(&envelope, "replacing .ruby-version with symlink");
        assert!(
            build_fresh_envelope(&env, false, future_now()).is_none(),
            "symlinked .ruby-version must refuse warm envelope caching"
        );
        std::fs::remove_file(&ruby_ver).unwrap();
        std::fs::write(&ruby_ver, "3.4.9\n").unwrap();

        let (_, envelope) = build_fresh_envelope(&env, false, future_now()).unwrap();
        let moved_gems = root.join("moved_gems");
        std::fs::rename(proj.join("vendor/bundle/ruby/3.4.0/gems"), &moved_gems).unwrap();
        symlink(&moved_gems, proj.join("vendor/bundle/ruby/3.4.0/gems")).unwrap();
        assert_invalidated(&envelope, "symlinked vendor/bundle/.../gems");
        assert!(
            build_fresh_envelope(&env, false, future_now()).is_none(),
            "symlinked vendor/bundle/.../gems must refuse warm envelope caching"
        );
        std::fs::remove_file(proj.join("vendor/bundle/ruby/3.4.0/gems")).unwrap();
        std::fs::rename(&moved_gems, proj.join("vendor/bundle/ruby/3.4.0/gems")).unwrap();

        // 6) Corrupt / wrong-schema warm envelope fails closed.
        let warm_file = warm_dir.join(format!("{key}.json"));
        std::fs::write(&warm_file, b"{corrupt").unwrap();
        assert!(
            adapter
                .try_read_rails_light_warm_envelope(
                    std::slice::from_ref(&warm_dir),
                    &key,
                    future_now()
                )
                .is_none()
        );
        let (key3, mut bad_schema) = build_fresh_envelope(&env, false, future_now()).unwrap();
        bad_schema.schema = 999;
        write_rails_checked_cache(std::slice::from_ref(&warm_dir), &key3, &bad_schema);
        assert!(
            adapter
                .try_read_rails_light_warm_envelope(
                    std::slice::from_ref(&warm_dir),
                    &key3,
                    future_now()
                )
                .is_none()
        );
    }

    #[test]
    fn list_test_files_fast_xdg_walk_seeds_project_entries_and_invalidates_on_mode_change() {
        let td = tempfile::tempdir().unwrap();
        let root = canonicalize_utf8_cached(Utf8Path::from_path(td.path()).unwrap()).unwrap();
        let proj = root.join("app");
        let xdg = root.join("xdg");
        std::fs::create_dir_all(proj.join("bin")).unwrap();
        std::fs::create_dir_all(proj.join("test/models")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::write(proj.join("bin/rails"), "#!/usr/bin/env ruby\n").unwrap();
        std::fs::write(proj.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
        std::fs::write(proj.join("Gemfile.lock"), "GEM\n  specs:\n").unwrap();
        std::fs::write(proj.join("test/models/a_test.rb"), "class ATest; end\n").unwrap();
        let env: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(xdg.as_str()),
        )]);

        std::thread::sleep(std::time::Duration::from_millis(1100));
        minitest_walk_cache().lock().unwrap().remove(&proj);

        // Cold list_test_files writes rails-walk-v1 with project_dir_stat + project_entries.
        let a1 = RailsAdapter::new(&proj);
        let f1 = a1.list_test_files(&env).unwrap();
        a1.flush_pending_cache_writes();
        assert_eq!(f1.len(), 1);

        // Fresh adapter with cleared in-memory walk cache hits fast XDG path & seeds entries.
        minitest_walk_cache().lock().unwrap().remove(&proj);
        let xdg_hits_before = minitest_walk_xdg_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);
        let disk_before = minitest_walk_disk_count(&proj);
        let a2 = RailsAdapter::new(&proj);
        let f2 = a2.list_test_files(&env).unwrap();
        assert_eq!(f2.len(), 1);
        assert_eq!(
            minitest_walk_xdg_hit_counts()
                .lock()
                .unwrap()
                .get(&proj)
                .copied()
                .unwrap_or(0),
            xdg_hits_before + 1
        );
        assert_eq!(minitest_walk_disk_count(&proj), disk_before);
        assert!(
            a2.cached_project_dir_entries_and_stat().is_some(),
            "fast walk hit must seed project_dir_entries_cache"
        );

        // VCI_PLAN_RECHECK=1 bypasses fast XDG path.
        minitest_walk_cache().lock().unwrap().remove(&proj);
        let recheck_env: ChildEnv = Some(vec![
            (
                OsString::from("XDG_CACHE_HOME"),
                OsString::from(xdg.as_str()),
            ),
            (OsString::from("VCI_PLAN_RECHECK"), OsString::from("1")),
        ]);
        let a3 = RailsAdapter::new(&proj);
        let f3 = a3.list_test_files(&recheck_env).unwrap();
        assert_eq!(f3.len(), 1);
        assert_eq!(minitest_walk_disk_count(&proj), disk_before + 1);

        // Adding a `spec/` dir mutates `project_dir_stat`, invalidating the seeded fast path.
        minitest_walk_cache().lock().unwrap().remove(&proj);
        std::fs::create_dir_all(proj.join("spec/models")).unwrap();
        std::fs::write(proj.join("spec/models/b_spec.rb"), "RSpec.describe {}\n").unwrap();
        std::fs::write(
            proj.join("Gemfile.lock"),
            "GEM\n  specs:\n    rspec-core (3.13.0)\n",
        )
        .unwrap();
        let a4 = RailsAdapter::new(&proj);
        let f4 = a4.list_test_files(&env).unwrap();
        assert_eq!(
            f4.len(),
            2,
            "adding spec/ + rspec-core must invalidate fast Minitest walk and list both runners"
        );
    }

    #[test]
    fn rails_light_warm_envelope_live_demo_parity_invalidation_and_recheck() {
        let repo_root = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let demo_rails = repo_root.join("demo/rails-app");
        if !demo_rails.join("vendor/bundle").is_dir() {
            return;
        }
        let td = tempfile::tempdir().unwrap();
        let xdg = Utf8PathBuf::from_path_buf(td.path().join("xdg")).unwrap();
        let home = Utf8PathBuf::from_path_buf(td.path().join("home")).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let path_val = std::env::var_os("PATH").unwrap_or_default();
        let make_env = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars = vec![
                (
                    OsString::from("XDG_CACHE_HOME"),
                    OsString::from(xdg.as_str()),
                ),
                (OsString::from("HOME"), OsString::from(home.as_str())),
                (OsString::from("PATH"), path_val.clone()),
            ];
            for (k, v) in extra {
                vars.push((OsString::from(*k), OsString::from(*v)));
            }
            Some(vars)
        };

        let env = make_env(&[]);
        // Wait so fresh home dir stat is non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // Cold run writes both rails-light-v3 and rails-light-warm-v1.
        let a_cold = RailsAdapter::new(&demo_rails);
        let p_cold = a_cold.run_light(&env).expect("cold run_light");
        a_cold.flush_pending_cache_writes();

        // Warm run hits rails-light-warm-v1 with exact ToolVersions parity.
        let hits0 = *rails_light_warm_hit_counts()
            .lock()
            .unwrap()
            .get(&demo_rails)
            .unwrap_or(&0);
        let a_warm = RailsAdapter::new(&demo_rails);
        let p_warm = a_warm.run_light(&env).expect("warm run_light");
        assert_eq!(p_warm.versions, p_cold.versions);
        assert_eq!(
            *rails_light_warm_hit_counts()
                .lock()
                .unwrap()
                .get(&demo_rails)
                .unwrap_or(&0),
            hits0 + 1,
            "second run_light must hit rails-light-warm-v1"
        );

        // VCI_PLAN_RECHECK=1 must NOT hit rails-light-warm-v1.
        let a_recheck = RailsAdapter::new(&demo_rails);
        let p_recheck = a_recheck
            .run_light(&make_env(&[("VCI_PLAN_RECHECK", "1")]))
            .expect("recheck run_light");
        assert_eq!(p_recheck.versions, p_cold.versions);
        assert_eq!(
            *rails_light_warm_hit_counts()
                .lock()
                .unwrap()
                .get(&demo_rails)
                .unwrap_or(&0),
            hits0 + 1,
            "VCI_PLAN_RECHECK=1 must bypass rails-light-warm-v1"
        );

        // Creating ~/.gemrc must invalidate rails-light-warm-v1 (miss, not hit).
        std::fs::write(home.join(".gemrc"), "gem: --no-document\n").unwrap();
        let a_gemrc = RailsAdapter::new(&demo_rails);
        let p_gemrc = a_gemrc.run_light(&env).expect("gemrc run_light");
        assert_eq!(p_gemrc.versions, p_cold.versions);
        assert_eq!(
            *rails_light_warm_hit_counts()
                .lock()
                .unwrap()
                .get(&demo_rails)
                .unwrap_or(&0),
            hits0 + 1,
            "creating ~/.gemrc must invalidate rails-light-warm-v1"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_dir_and_read_fstat_parity_and_symlink_fail_closed() {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let dir = td.path().join("sample_dir");
        let sub = dir.join("nested");
        let file = dir.join("example.rb");
        let outside_file = td.path().join("plain.txt");
        let sym_to_dir = td.path().join("sym_dir");
        let missing = td.path().join("does_not_exist");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(&file, b"puts 1\n").unwrap();
        std::fs::write(&outside_file, b"hello\n").unwrap();
        symlink(&dir, &sym_to_dir).unwrap();

        let expected_stat = stat_fingerprint_from_meta(&std::fs::metadata(&dir).unwrap());
        match open_dir_and_read(&dir, true) {
            OpenedDir::Ok { stat, mut entries } => {
                assert_eq!(
                    stat, expected_stat,
                    "fstat(fd) StatFingerprint must match metadata() bit-for-bit"
                );
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                assert_eq!(
                    entries,
                    vec![
                        (OsString::from("example.rb"), DirentKind::File),
                        (OsString::from("nested"), DirentKind::Dir),
                    ]
                );
            }
            _ => panic!("expected OpenedDir::Ok"),
        }

        // Symlink fail-closed with nofollow=true, followed with nofollow=false.
        assert!(matches!(
            open_dir_and_read(&sym_to_dir, true),
            OpenedDir::Symlink
        ));
        match open_dir_and_read(&sym_to_dir, false) {
            OpenedDir::Ok { stat, .. } => assert_eq!(stat, expected_stat),
            _ => panic!("expected OpenedDir::Ok for followed symlink"),
        }

        // Non-directory and missing paths.
        assert!(matches!(
            open_dir_and_read(&outside_file, true),
            OpenedDir::NotADirectory
        ));
        assert!(matches!(
            open_dir_and_read(&missing, true),
            OpenedDir::NotFound
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rails_light_warm_envelope_sibling_wave_coalesces_shared_runtime_and_recheck_bypasses() {
        use std::os::unix::fs::PermissionsExt as _;

        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().to_path_buf()).unwrap();
        let bin_dir = root.join("ruby_bin");
        let fake_ruby = bin_dir.join("ruby");
        let fake_libruby = bin_dir.join("libruby.so.3.4.9");
        let probe_script = root.join("vci_ruby_collector.rb");
        let repo_git = root.join("repo/.git");
        let app_a = root.join("repo/rails_app");
        let app_b = root.join("repo/rspec_app");
        let absent_gemrc = root.join("home/.gemrc");
        let absent_zone = root.join("zoneinfo/UTC");

        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&repo_git).unwrap();
        std::fs::create_dir_all(&app_a).unwrap();
        std::fs::create_dir_all(&app_b).unwrap();
        std::fs::write(&fake_ruby, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_ruby, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&fake_libruby, b"\x7fELF-fake-libruby-never-opened").unwrap();
        std::fs::write(&probe_script, b"# collector\n").unwrap();
        let gemfile_a = app_a.join("Gemfile");
        let gemfile_b = app_b.join("Gemfile");
        std::fs::write(&gemfile_a, b"source 'https://rubygems.org'\n").unwrap();
        std::fs::write(&gemfile_b, b"source 'https://rubygems.org'\ngem 'rspec'\n").unwrap();

        // Wait >1s so mtime and ctime of all fixture paths are strictly older
        // than `written_at` and `now` (non-racy).
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let now = current_unix_secs();
        let written_at = now;
        let ruby_st = stat_fingerprint(fake_ruby.as_std_path()).unwrap();
        let bin_st = stat_fingerprint(bin_dir.as_std_path()).unwrap();
        let libruby_st = stat_fingerprint(fake_libruby.as_std_path()).unwrap();
        let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();

        let make_envelope = |proj: &Utf8Path, gemfile: &Utf8Path, rails_app: bool| {
            let proj_st = stat_fingerprint(proj.as_std_path()).unwrap();
            let gf_st = stat_fingerprint(gemfile.as_std_path()).unwrap();
            let probe_line = format!(
                r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gemfile}","taints":[]}}"#
            );
            RailsLightWarmEnvelope {
                schema: RAILS_LIGHT_WARM_SCHEMA,
                written_at_sec: written_at,
                project_dir: proj.to_string(),
                origin_gemfile: gemfile.to_string(),
                rails_app,
                probe_line,
                project_dir_stat: proj_st,
                project_entries: vec!["Gemfile".to_owned()],
                ruby_check: RubyExecWarmWitness {
                    program: "ruby".to_owned(),
                    resolved_path: fake_ruby.to_string(),
                    canonical_path: fake_ruby.to_string(),
                    stat: ruby_st.clone(),
                    resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                    earlier_dirs: vec![],
                },
                probe_script_path: probe_script.to_string(),
                probe_script_stat: probe_st.clone(),
                local_checks: vec![WarmStatCheck::RegularFile(gemfile.to_string(), gf_st)],
                folded_local_dirs: vec![],
                shared_checks: vec![
                    WarmStatCheck::ExistsNonSymlink(repo_git.to_string()),
                    WarmStatCheck::Absent(absent_gemrc.to_string()),
                ],
                folded_shared_dirs: vec![],
                folded_toolchain_dirs: vec![],
                tracked_external_stats: vec![WarmExternalStat {
                    p: fake_libruby.to_string(),
                    s: libruby_st.clone(),
                }],
                folded_external_dirs: vec![],
                ruby_folded_under_ext_dir: false,
                absent_zoneinfo: vec![absent_zone.to_string()],
            }
        };

        let env_a = make_envelope(&app_a, &gemfile_a, true);
        let env_b = make_envelope(&app_b, &gemfile_b, false);

        // Shared wave coalesces every overlapping Ruby-runtime / shared check
        // across sibling `rails` + `rspec` envelopes.
        let wave = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&wave)).is_some()
        );
        let lstat_after_a = wave.lstat_live_calls();
        let stat_after_a = wave.stat_live_calls();
        assert_eq!(
            stat_after_a, 0,
            "non-symlink external libruby verifies via merged lstat_batch with 0 warm_stat_live_at calls"
        );

        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_b, &app_b, now, Some(&wave)).is_some()
        );
        let lstat_after_b = wave.lstat_live_calls();
        let stat_after_b = wave.stat_live_calls();
        assert_eq!(
            lstat_after_b - lstat_after_a,
            2,
            "second sibling must only lstat its own project_dir + Gemfile, coalescing all shared Ruby/collector/repo checks"
        );
        assert_eq!(
            stat_after_b, stat_after_a,
            "second sibling must coalesce shared external libruby stat"
        );

        // VCI_PLAN_RECHECK=1 wave strictly bypasses coalescing.
        let recheck_env: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);
        let recheck_wave = RailsWarmStatWave::for_env(&recheck_env);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&recheck_wave))
                .is_some()
        );
        let rl_a = recheck_wave.lstat_live_calls();
        let rs_a = recheck_wave.stat_live_calls();
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_b, &app_b, now, Some(&recheck_wave))
                .is_some()
        );
        assert_eq!(
            recheck_wave.lstat_live_calls(),
            rl_a * 2,
            "VCI_PLAN_RECHECK=1 must re-lstat every shared path"
        );
        assert_eq!(
            recheck_wave.stat_live_calls(),
            rs_a * 2,
            "VCI_PLAN_RECHECK=1 must re-stat every external path"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rails_light_warm_parent_dir_folding_dedup_and_recheck_bypass() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let app_a = repo.join("rails-app");
        let app_b = repo.join("rspec-app");
        let bin_dir = root.join("bin");
        let exe_dir = root.join("vci-bin");
        let sys_lib = root.join("sys-lib");
        let other_lib = root.join("other-lib");
        for d in [
            &app_a,
            &app_b,
            &bin_dir,
            &exe_dir,
            &sys_lib,
            &other_lib,
            &repo.join(".git"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let fake_ruby = bin_dir.join("ruby");
        let probe_script = root.join("vci_probe.rb");
        let gemfile_a = app_a.join("Gemfile");
        let gemfile_b = app_b.join("Gemfile");
        let lib_a = sys_lib.join("libc.so.6");
        let lib_b = sys_lib.join("libm.so.6");
        let lib_c = sys_lib.join("libz.so.1.3");
        let lib_sym_target = other_lib.join("real_target.so");
        let lib_sym = sys_lib.join("symlinked.so");
        for (p, content) in [
            (&fake_ruby, "#!/bin/sh\n"),
            (&probe_script, "# probe\n"),
            (&gemfile_a, "source 'https://rubygems.org'\n"),
            (&gemfile_b, "source 'https://rubygems.org'\n"),
            (&lib_a, "elf-a"),
            (&lib_b, "elf-b"),
            (&lib_c, "elf-c"),
            (&lib_sym_target, "elf-target"),
        ] {
            std::fs::write(p, content).unwrap();
        }
        std::fs::set_permissions(&fake_ruby, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&lib_sym_target, &lib_sym).unwrap();

        // Wait >1s so mtime and ctime of all fixture paths are strictly older
        // than wall-clock `current_unix_secs()` (non-racy for wave retention).
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let now = current_unix_secs();
        let written_at = now;
        let check_stat = |st: &StatFingerprint| -> bool {
            st.ino != 0 && !is_stat_racy(st, written_at) && !is_stat_racy(st, now)
        };

        // Production predicate must reject user-owned tempdir paths fail-closed.
        let sys_lib_st = stat_fingerprint(sys_lib.as_std_path()).unwrap();
        assert!(
            !is_foldable_readonly_external_dir(sys_lib.as_std_path(), &sys_lib_st),
            "user-owned tempdir must never pass readonly system dir predicate"
        );

        // Folding moves the 3 direct non-symlink files into 1 FoldedExternalDir
        // and leaves the symlinked entry in tracked_external_stats fail-closed.
        let raw_ext = vec![
            WarmExternalStat {
                p: lib_a.to_string(),
                s: stat_fingerprint(lib_a.as_std_path()).unwrap(),
            },
            WarmExternalStat {
                p: lib_b.to_string(),
                s: stat_fingerprint(lib_b.as_std_path()).unwrap(),
            },
            WarmExternalStat {
                p: lib_c.to_string(),
                s: stat_fingerprint(lib_c.as_std_path()).unwrap(),
            },
            WarmExternalStat {
                p: lib_sym.to_string(),
                s: stat_fingerprint(lib_sym.as_std_path()).unwrap(),
            },
        ];
        let (remaining_ext, folded_ext) =
            fold_external_stats_into_dirs(raw_ext, None, &check_stat, |_, _| true);
        assert_eq!(
            remaining_ext.len(),
            1,
            "symlinked external file must not be folded into parent dir"
        );
        assert_eq!(remaining_ext[0].p, lib_sym.as_str());
        assert_eq!(folded_ext.len(), 1);
        assert_eq!(folded_ext[0].d, sys_lib.as_str());
        assert_eq!(folded_ext[0].members.len(), 3);

        // Shared checks sharing <repo> and <exe_dir> fold into 2 parent dirs.
        let raw_shared = vec![
            WarmStatCheck::ExistsNonSymlink(repo.join(".git").to_string()),
            WarmStatCheck::Absent(repo.join(".bundle").to_string()),
            WarmStatCheck::Absent(
                exe_dir
                    .join("ruby/vci-collector/vci_collector.rb")
                    .to_string(),
            ),
            WarmStatCheck::Absent(
                exe_dir
                    .join("share/vci/ruby-collector/vci_collector.rb")
                    .to_string(),
            ),
        ];
        let (remaining_shared, folded_shared) =
            fold_shared_checks_into_dirs(raw_shared, &check_stat);
        assert!(remaining_shared.is_empty());
        assert_eq!(folded_shared.len(), 2);

        let ruby_st = stat_fingerprint(fake_ruby.as_std_path()).unwrap();
        let bin_st = stat_fingerprint(bin_dir.as_std_path()).unwrap();
        let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();
        let make_env = |proj: &Utf8Path, gf: &Utf8Path, rails_app: bool| {
            let proj_st = stat_fingerprint(proj.as_std_path()).unwrap();
            let gf_st = stat_fingerprint(gf.as_std_path()).unwrap();
            let probe_line = format!(
                r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gf}","taints":[]}}"#
            );
            RailsLightWarmEnvelope {
                schema: RAILS_LIGHT_WARM_SCHEMA,
                written_at_sec: written_at,
                project_dir: proj.to_string(),
                origin_gemfile: gf.to_string(),
                rails_app,
                probe_line,
                project_dir_stat: proj_st,
                project_entries: vec!["Gemfile".to_owned()],
                ruby_check: RubyExecWarmWitness {
                    program: "ruby".to_owned(),
                    resolved_path: fake_ruby.to_string(),
                    canonical_path: fake_ruby.to_string(),
                    stat: ruby_st.clone(),
                    resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                    earlier_dirs: vec![],
                },
                probe_script_path: probe_script.to_string(),
                probe_script_stat: probe_st.clone(),
                local_checks: vec![WarmStatCheck::RegularFile(gf.to_string(), gf_st)],
                folded_local_dirs: vec![],
                shared_checks: remaining_shared.clone(),
                folded_shared_dirs: folded_shared.clone(),
                folded_toolchain_dirs: vec![],
                tracked_external_stats: remaining_ext.clone(),
                folded_external_dirs: folded_ext.clone(),
                ruby_folded_under_ext_dir: false,
                absent_zoneinfo: vec![],
            }
        };

        let env_a = make_env(&app_a, &gemfile_a, true);
        let env_b = make_env(&app_b, &gemfile_b, false);

        // 1. With snapshot wave (VCI_PLAN_RECHECK unset): folded dirs replace
        //    per-file stats AND sibling b coalesces all shared checks.
        let wave = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&wave)).is_some()
        );
        let lstat_a = wave.lstat_live_calls();
        let stat_a = wave.stat_live_calls();
        assert_eq!(
            stat_a, 1,
            "only the unfolded symlinked external file should fall back to stat()"
        );
        assert_eq!(
            lstat_a, 9,
            "2 local (Gemfile + app_a) + 2 ruby (ruby + bin) + 1 probe + 2 folded_shared + 1 folded_ext + 1 merged external lstat"
        );

        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_b, &app_b, now, Some(&wave)).is_some()
        );
        assert_eq!(
            wave.lstat_live_calls() - lstat_a,
            2,
            "sibling b must only lstat its own Gemfile + app_b"
        );
        assert_eq!(
            wave.stat_live_calls(),
            stat_a,
            "sibling b must coalesce unfolded external stat too"
        );

        // 2. Under VCI_PLAN_RECHECK=1: folding and coalescing are strictly
        //    bypassed so every individual check & folded member is re-statted.
        let recheck_env: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);
        let recheck_wave = RailsWarmStatWave::for_env(&recheck_env);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&recheck_wave))
                .is_some()
        );
        assert_eq!(
            recheck_wave.stat_live_calls(),
            1,
            "VCI_PLAN_RECHECK=1 falls back to stat() only for the 1 symlinked external member"
        );
        assert_eq!(
            recheck_wave.lstat_live_calls(),
            16,
            "VCI_PLAN_RECHECK=1 must re-lstat all 4 folded shared checks + all 3 folded external members + 1 unfolded external entry individually"
        );

        // 3. In-place edit to a folded external file (does not touch sys_lib
        //    mtime) MUST be caught under VCI_PLAN_RECHECK=1 and wave=None.
        std::fs::write(&lib_a, "elf-a-modified-longer").unwrap();
        let recheck_wave2 = RailsWarmStatWave::for_env(&recheck_env);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&recheck_wave2))
                .is_none(),
            "VCI_PLAN_RECHECK=1 must catch in-place edit of folded external member"
        );
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, None).is_none(),
            "wave=None must catch in-place edit of folded external member"
        );

        // 4. Creating repo/.bundle mutates repo dir mtime and invalidates even
        //    with parent-dir folding enabled.
        std::fs::create_dir(repo.join(".bundle")).unwrap();
        let wave2 = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_a, &app_a, now, Some(&wave2)).is_none(),
            "creating repo/.bundle must invalidate FoldedSharedDir immediately"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_dir_and_read_16kib_multi_pass_parity_and_wave_sharing() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("big_dir");
        std::fs::create_dir(&dir).unwrap();
        let sub = dir.join("subdir");
        std::fs::create_dir(&sub).unwrap();
        let mut expected_names = BTreeSet::new();
        expected_names.insert(OsString::from("subdir"));
        // 450 entries with ~48-byte names exceed 32 KiB of linux_dirent64
        // records, exercising multiple 16 KiB SYS_getdents64 buffer passes.
        for i in 0..450 {
            let name = format!("rails_gem_entry_with_long_name_for_16kib_test_{i:04}.rb");
            std::fs::write(dir.join(&name), b"").unwrap();
            expected_names.insert(OsString::from(name));
        }
        symlink(&sub, dir.join("sub_link")).unwrap();
        expected_names.insert(OsString::from("sub_link"));

        let OpenedDir::Ok { entries, .. } = open_dir_and_read(&dir, true) else {
            panic!("expected OpenedDir::Ok");
        };
        let got_names: BTreeSet<OsString> = entries.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(got_names, expected_names);
        assert!(
            entries
                .iter()
                .any(|(n, k)| n == OsStr::new("subdir") && *k == DirentKind::Dir)
        );
        assert!(
            entries
                .iter()
                .any(|(n, k)| n == OsStr::new("sub_link") && *k == DirentKind::Symlink)
        );
        assert!(matches!(
            open_dir_and_read(&dir.join("sub_link"), true),
            OpenedDir::Symlink
        ));

        // Wait >1s so `dir` is non-racy and retained wave sharing coalesces 8
        // concurrent threads + sequential calls to 1 live open.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let retained_wave = Arc::new(RailsOpenDirWave::new(false, true));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let w = Arc::clone(&retained_wave);
            let b = Arc::clone(&barrier);
            let p = dir.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                match w.open(&p, true) {
                    OpenedDir::Ok { entries, .. } => entries.len(),
                    _ => 0,
                }
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), expected_names.len());
        }
        assert_eq!(
            retained_wave.live_opens(),
            1,
            "8 concurrent threads on non-racy dir must coalesce into 1 live open"
        );
        assert!(matches!(
            retained_wave.open(&dir, true),
            OpenedDir::Ok { .. }
        ));
        assert_eq!(
            retained_wave.live_opens(),
            1,
            "retained wave must serve sequential non-racy open from cache"
        );

        // Fresh same-second dir is racy -> RailsOpenDirWave must NOT retain across
        // sequential calls.
        let racy_dir = tmp.path().join("racy_dir");
        std::fs::create_dir(&racy_dir).unwrap();
        let racy_wave = RailsOpenDirWave::new(false, true);
        let racy_st = stat_fingerprint(&racy_dir).unwrap();
        if is_stat_racy(&racy_st, current_unix_secs()) {
            assert!(matches!(
                racy_wave.open(&racy_dir, true),
                OpenedDir::Ok { .. }
            ));
            assert!(matches!(
                racy_wave.open(&racy_dir, true),
                OpenedDir::Ok { .. }
            ));
            assert_eq!(
                racy_wave.live_opens(),
                2,
                "racy same-second directory must not be retained across calls"
            );
        }

        // VCI_PLAN_RECHECK=1 strictly bypasses wave sharing and observes mutations.
        let recheck_env: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);
        let recheck_bypass = plan_recheck_enabled(&recheck_env);
        let recheck_wave = RailsOpenDirWave::new(recheck_bypass, !recheck_bypass);
        assert!(matches!(
            recheck_wave.open(&dir, true),
            OpenedDir::Ok { .. }
        ));
        std::fs::write(dir.join("added_after_recheck.rb"), b"").unwrap();
        let OpenedDir::Ok { entries, .. } = recheck_wave.open(&dir, true) else {
            panic!("expected OpenedDir::Ok");
        };
        assert_eq!(recheck_wave.live_opens(), 2);
        assert!(
            entries
                .iter()
                .any(|(n, _)| n == OsStr::new("added_after_recheck.rb")),
            "VCI_PLAN_RECHECK=1 must observe newly added entry immediately"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rails_open_dir_and_dir_read_wave_bidirectional_sharing_and_recheck_bypass() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("app");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("widget.rb"), b"class Widget; end\n").unwrap();
        std::fs::create_dir(dir.join("models")).unwrap();
        // Wait >1s so `dir` mtime is non-racy.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // 1) `nofollow = true` in `RailsOpenDirWave` satisfies both `nofollow = true`
        //    and `nofollow = false` with 1 live open.
        let wave = RailsOpenDirWave::new(false, true);
        let OpenedDir::Ok {
            entries: e_nf,
            stat: dir_st,
        } = wave.open(&dir, true)
        else {
            panic!("expected OpenedDir::Ok");
        };
        assert_eq!(wave.live_opens(), 1);
        let OpenedDir::Ok {
            entries: e_follow,
            stat: dir_st2,
        } = wave.open(&dir, false)
        else {
            panic!("expected OpenedDir::Ok via nofollow reuse");
        };
        assert_eq!(
            wave.live_opens(),
            1,
            "nofollow=true completion must satisfy nofollow=false with zero extra opens"
        );
        assert_eq!(e_nf, e_follow);
        assert_eq!(dir_st, dir_st2);

        // 2) `RailsDirReadWave` seeding + `nofollow = true` -> `nofollow = false` reuse,
        //    plus `VCI_PLAN_RECHECK=1` bypass.
        let dir_wave = crate::rails_probe::RailsWarmStatWave::new(false);
        dir_wave.record_verified_dir_fp(&dir, &dir_st);
        assert!(dir_wave.is_verified_dir_fp(&dir, &dir_st));
        assert_eq!(dir_wave.get_verified_dir_fp(&dir), Some(dir_st.clone()));
        assert!(dir_wave.has_verified_parent_dir(&dir.join("widget.rb"), (&dir, &dir_st)));

        let recheck_stat_wave = crate::rails_probe::RailsWarmStatWave::new(true);
        recheck_stat_wave.record_verified_dir_fp(&dir, &dir_st);
        assert!(!recheck_stat_wave.is_verified_dir_fp(&dir, &dir_st));
        assert!(recheck_stat_wave.get_verified_dir_fp(&dir).is_none());
        assert!(
            !recheck_stat_wave.has_verified_parent_dir(&dir.join("widget.rb"), (&dir, &dir_st))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rails_warm_toolchain_root_folding_and_invalidation() {
        use std::os::unix::fs::PermissionsExt as _;

        // 1) `readonly_toolchain_fold_root` parses `/opt/hostedtoolcache/<tool>/<ver>/<arch>/<subpath>`
        //    and rejects shallow or non-toolcache paths.
        assert_eq!(
            readonly_toolchain_fold_root(Path::new(
                "/opt/hostedtoolcache/Ruby/3.4.9/x64/lib/libruby.so.3.4.9"
            )),
            Some(PathBuf::from("/opt/hostedtoolcache/Ruby/3.4.9/x64"))
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/opt/hostedtoolcache/Ruby/3.4.9/x64")),
            None
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6")),
            None
        );

        // 2) Build a synthetic toolchain tree (`root/{bin/ruby, lib/libruby.so, lib/ruby/psych.so}`)
        //    with non-racy timestamps and verify Pass 2 folding + ruby witness folding.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Ruby/3.4.9/x64");
        let bin_dir = root.join("bin");
        let lib_dir = root.join("lib");
        let ext_dir = lib_dir.join("ruby/3.4.0/x86_64-linux");
        let earlier_dir = tmp.path().join("earlier_path");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::create_dir_all(&earlier_dir).unwrap();

        let ruby_bin = bin_dir.join("ruby");
        let libruby = lib_dir.join("libruby.so.3.4.9");
        let psych = ext_dir.join("psych.so");
        std::fs::write(&ruby_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&ruby_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&libruby, b"libruby").unwrap();
        std::fs::write(&psych, b"psych").unwrap();

        let now = current_unix_secs() + 10;
        let check_stat = |st: &StatFingerprint| st.ino != 0 && !is_stat_racy(st, now);
        let lstat_allow = |d: &Path| {
            let WarmLstatResult::Dir(st) = warm_lstat_live(d) else {
                return None;
            };
            Some((st, true))
        };
        let root_clone = root.clone();
        let tc_root = move |p: &Path| {
            if p.starts_with(&root_clone) && p != root_clone {
                Some(root_clone.clone())
            } else {
                None
            }
        };

        let WarmLstatResult::RegularFile(libruby_st) = warm_lstat_live(&libruby) else {
            panic!("libruby stat");
        };
        let WarmLstatResult::RegularFile(psych_st) = warm_lstat_live(&psych) else {
            panic!("psych stat");
        };
        let WarmLstatResult::RegularFile(ruby_st) = warm_lstat_live(&ruby_bin) else {
            panic!("ruby stat");
        };
        let WarmLstatResult::Dir(bin_st) = warm_lstat_live(&bin_dir) else {
            panic!("bin stat");
        };

        let raw_ext = vec![
            WarmExternalStat {
                p: libruby.to_string_lossy().into_owned(),
                s: libruby_st,
            },
            WarmExternalStat {
                p: psych.to_string_lossy().into_owned(),
                s: psych_st,
            },
        ];
        let (remaining, folded) = fold_external_stats_into_dirs_with_toolchain_root(
            raw_ext.clone(),
            None,
            &check_stat,
            &lstat_allow,
            tc_root.clone(),
        );
        assert!(
            remaining.is_empty(),
            "dispersed toolchain files should fold"
        );
        assert_eq!(folded.len(), 1);
        assert_eq!(Path::new(&folded[0].d), root.as_path());
        assert_eq!(folded[0].members.len(), 2);

        let witness = RubyExecWarmWitness {
            program: "ruby".to_owned(),
            resolved_path: ruby_bin.to_string_lossy().into_owned(),
            canonical_path: ruby_bin.to_string_lossy().into_owned(),
            stat: ruby_st,
            resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
            earlier_dirs: vec![earlier_dir.to_string_lossy().into_owned()],
        };
        assert!(can_fold_ruby_under_ext_dirs(
            &witness,
            &folded,
            &check_stat,
            &lstat_allow,
        ));

        // Folded batch checks ONLY `earlier_dirs` (`-2 statx` vs unfolded).
        let mut folded_paths = Vec::new();
        assert!(ruby_exec_warm_witness_batch_lstat_paths_folded(
            &witness,
            true,
            &mut folded_paths,
        ));
        assert_eq!(folded_paths, vec![earlier_dir.join("ruby")]);
        let folded_lstats: Vec<_> = folded_paths.iter().map(|p| warm_lstat_live(p)).collect();
        assert!(verify_ruby_exec_warm_witness_with_lstats_folded(
            &witness,
            now - 5,
            now,
            true,
            &folded_lstats,
        ));

        // Shadowing `ruby` in an earlier PATH dir invalidates even when folded!
        std::fs::write(earlier_dir.join("ruby"), b"#!/bin/sh\n").unwrap();
        let shadow_lstats: Vec<_> = folded_paths.iter().map(|p| warm_lstat_live(p)).collect();
        assert!(
            !verify_ruby_exec_warm_witness_with_lstats_folded(
                &witness,
                now - 5,
                now,
                true,
                &shadow_lstats,
            ),
            "shadowing earlier PATH ruby must invalidate folded witness"
        );
        std::fs::remove_file(earlier_dir.join("ruby")).unwrap();

        // Fail-closed when intermediate directory fails `lstat_dir` (e.g. writable)
        // or is replaced with a symlink.
        let lstat_deny_ext = |d: &Path| {
            let WarmLstatResult::Dir(st) = warm_lstat_live(d) else {
                return None;
            };
            Some((st, d != ext_dir))
        };
        let (rem_denied, folded_denied) = fold_external_stats_into_dirs_with_toolchain_root(
            raw_ext,
            None,
            &check_stat,
            &lstat_deny_ext,
            tc_root,
        );
        assert_eq!(
            rem_denied.len(),
            2,
            "writable intermediate dir must fail closed and refuse folding"
        );
        assert!(folded_denied.is_empty());

        // Symlinked `bin` dir fails `can_fold_ruby_under_ext_dirs` closed.
        let real_bin = root.join("bin_real");
        std::fs::rename(&bin_dir, &real_bin).unwrap();
        std::os::unix::fs::symlink(&real_bin, &bin_dir).unwrap();
        assert!(
            !can_fold_ruby_under_ext_dirs(&witness, &folded, &check_stat, &lstat_allow),
            "symlinked intermediate dir must refuse ruby folding"
        );
    }

    #[cfg(unix)]
    #[test]
    fn local_checks_wave_dedup_and_direct_child_folding_invalidation() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let bin_dir = root.join("bin");
        let app = root.join("app");
        let cfg_dir = app.join("config");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let fake_ruby = bin_dir.join("ruby");
        std::fs::write(&fake_ruby, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_ruby, std::fs::Permissions::from_mode(0o755)).unwrap();
        let probe_script = root.join("vci_probe.rb");
        std::fs::write(&probe_script, b"# probe\n").unwrap();

        let gemfile = app.join("Gemfile");
        let db_yml = cfg_dir.join("database.yml");
        let bin_rails = app.join("bin_rails_marker");
        let absent_ruby_ver = app.join(".ruby-version");
        let absent_env_rb = cfg_dir.join("environment.rb");
        std::fs::write(&gemfile, b"source 'https://rubygems.org'\n").unwrap();
        std::fs::write(&db_yml, b"test:\n  adapter: sqlite3\n").unwrap();
        std::fs::write(&bin_rails, b"#!/usr/bin/env ruby\n").unwrap();

        let now = current_unix_secs() + 10;
        let written_at = now - 5;
        let check_stat = |st: &StatFingerprint| st.ino != 0 && !is_stat_racy(st, now);

        let proj_st = stat_fingerprint(app.as_std_path()).unwrap();
        let cfg_st = stat_fingerprint(cfg_dir.as_std_path()).unwrap();
        let gf_st = stat_fingerprint(gemfile.as_std_path()).unwrap();
        let db_st = stat_fingerprint(db_yml.as_std_path()).unwrap();
        let ruby_st = stat_fingerprint(fake_ruby.as_std_path()).unwrap();
        let bin_st = stat_fingerprint(bin_dir.as_std_path()).unwrap();
        let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();

        // `fold_local_checks_into_dirs` must fold `Absent` + `ExistsNonSymlink`
        // direct children under already-verified `project_dir` & `config/` dirs,
        // and MUST NEVER fold mutable `RegularFile` (`Gemfile`, `database.yml`)
        // or `Dir` (`config/`) entries.
        let raw_local = vec![
            WarmStatCheck::RegularFile(gemfile.to_string(), gf_st.clone()),
            WarmStatCheck::RegularFile(db_yml.to_string(), db_st.clone()),
            WarmStatCheck::Dir(cfg_dir.to_string(), cfg_st.clone()),
            WarmStatCheck::Absent(absent_ruby_ver.to_string()),
            WarmStatCheck::ExistsNonSymlink(bin_rails.to_string()),
            WarmStatCheck::Absent(absent_env_rb.to_string()),
        ];
        let (rem_local, folded_local) =
            fold_local_checks_into_dirs(raw_local, app.as_std_path(), &proj_st, &check_stat);
        assert_eq!(
            rem_local.len(),
            3,
            "Gemfile, database.yml, and config/ Dir must remain unfolded"
        );
        assert_eq!(
            folded_local.len(),
            2,
            "project_dir and config/ should hold the folded Absent/ExistsNonSymlink checks"
        );
        assert!(
            folded_local
                .iter()
                .all(|fd| fd.checks.iter().all(|c| matches!(
                    c,
                    WarmStatCheck::Absent(_) | WarmStatCheck::ExistsNonSymlink(_)
                ))),
            "RegularFile/Dir must never be folded into folded_local_dirs"
        );

        let probe_line = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gemfile}","taints":[]}}"#
        );
        let make_env = |local_checks: Vec<WarmStatCheck>,
                        folded_local_dirs: Vec<FoldedSharedDir>,
                        written_at_sec: i64| RailsLightWarmEnvelope {
            schema: RAILS_LIGHT_WARM_SCHEMA,
            written_at_sec,
            project_dir: app.to_string(),
            origin_gemfile: gemfile.to_string(),
            rails_app: true,
            probe_line: probe_line.clone(),
            project_dir_stat: proj_st.clone(),
            project_entries: vec!["Gemfile".to_owned(), "config".to_owned()],
            ruby_check: RubyExecWarmWitness {
                program: "ruby".to_owned(),
                resolved_path: fake_ruby.to_string(),
                canonical_path: fake_ruby.to_string(),
                stat: ruby_st.clone(),
                resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                earlier_dirs: vec![],
            },
            probe_script_path: probe_script.to_string(),
            probe_script_stat: probe_st.clone(),
            local_checks,
            folded_local_dirs,
            shared_checks: vec![],
            folded_shared_dirs: vec![],
            folded_toolchain_dirs: vec![],
            tracked_external_stats: vec![],
            folded_external_dirs: vec![],
            ruby_folded_under_ext_dir: false,
            absent_zoneinfo: vec![],
        };

        // 1) Duplicate paths in `local_checks` coalesce to 1 lstat in both
        //    `Some(&wave)` and `None` (call-scoped wave), and `folded_local_dirs`
        //    reuses `project_dir` & `config/` with 0 extra lstats!
        let mut dup_local = rem_local.clone();
        dup_local.push(WarmStatCheck::RegularFile(
            gemfile.to_string(),
            gf_st.clone(),
        ));
        dup_local.push(WarmStatCheck::Dir(cfg_dir.to_string(), cfg_st.clone()));
        let env_dup = make_env(dup_local, folded_local.clone(), written_at);

        let wave = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_dup, &app, now, Some(&wave)).is_some()
        );
        // Unique paths: Gemfile, database.yml, config/, app, bin_dir, ruby, probe_script = 7.
        // Duplicates + 3 folded local checks issue 0 extra lstats!
        assert_eq!(
            wave.lstat_live_calls(),
            7,
            "duplicate local_checks and folded_local_dirs must add 0 extra lstats"
        );
        // Call-scoped fallback (`wave == None`) also verifies cleanly (and re-checks
        // folded children because `allow_dir_fold == false`).
        assert!(verify_rails_light_warm_envelope_with_wave(&env_dup, &app, now, None).is_some());

        // 2) `VCI_PLAN_RECHECK=1` (`bypass == true`) strictly bypasses
        //    `folded_local_dirs` and re-verifies every folded child individually.
        let env_clean = make_env(rem_local.clone(), folded_local.clone(), written_at);
        let recheck_wave = RailsWarmStatWave::new(true);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env_clean, &app, now, Some(&recheck_wave))
                .is_some()
        );
        assert!(
            recheck_wave.lstat_live_calls() >= 7 + 3,
            "VCI_PLAN_RECHECK=1 must re-lstat every folded local child individually"
        );

        // 3) Racy parent directory timestamp fails closed immediately.
        let racy_env = make_env(rem_local.clone(), folded_local.clone(), proj_st.mtime_sec);
        let racy_wave = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &racy_env,
                &app,
                proj_st.mtime_sec,
                Some(&racy_wave),
            )
            .is_none(),
            "racy parent mtime must fail closed before issuing lstats"
        );
        assert_eq!(racy_wave.lstat_live_calls(), 0);

        // 4) Defense in depth: even a hand-crafted `folded_local_dirs` containing
        //    a `RegularFile` MUST still catch an in-place (`O_WRONLY|O_TRUNC`)
        //    mutation that leaves the parent directory's stat unchanged!
        let mut handcrafted_folded = folded_local.clone();
        handcrafted_folded[0]
            .checks
            .push(WarmStatCheck::RegularFile(
                gemfile.to_string(),
                gf_st.clone(),
            ));
        let env_handcrafted = make_env(
            vec![
                WarmStatCheck::RegularFile(db_yml.to_string(), db_st.clone()),
                WarmStatCheck::Dir(cfg_dir.to_string(), cfg_st.clone()),
            ],
            handcrafted_folded,
            written_at,
        );
        // Overwrite Gemfile in place (same inode/parent dir mtime unchanged).
        std::fs::write(&gemfile, b"source 'https://rubygems.org'\ngem 'rack'\n").unwrap();
        let inplace_wave = RailsWarmStatWave::new(false);
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &env_handcrafted,
                &app,
                now,
                Some(&inplace_wave),
            )
            .is_none(),
            "in-place RegularFile mutation must ALWAYS invalidate even if placed in folded_local_dirs"
        );
        // Restore Gemfile with a fresh stat for remaining checks.
        std::fs::write(&gemfile, b"source 'https://rubygems.org'\n").unwrap();
        let gf_st2 = stat_fingerprint(gemfile.as_std_path()).unwrap();
        let mut rem_local2 = rem_local.clone();
        rem_local2[0] = WarmStatCheck::RegularFile(gemfile.to_string(), gf_st2);
        let env_fresh = make_env(rem_local2, folded_local.clone(), written_at);
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &env_fresh,
                &app,
                now,
                Some(&RailsWarmStatWave::new(false)),
            )
            .is_some()
        );

        // 5) Direct-child creation under `config/` mutates `config/` dir stat
        //    and invalidates the folded `Absent(config/environment.rb)` check!
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&absent_env_rb, b"# created\n").unwrap();
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &env_fresh,
                &app,
                now,
                Some(&RailsWarmStatWave::new(false)),
            )
            .is_none(),
            "creating absent child in config/ must invalidate folded_local_dirs"
        );
        std::fs::remove_file(&absent_env_rb).unwrap();

        // 6) Replacing `bin_rails_marker` with a symlink mutates `project_dir`
        //    stat and invalidates the folded `ExistsNonSymlink` check!
        let target = root.join("symlink_target");
        std::fs::write(&target, b"#!/usr/bin/env ruby\n").unwrap();
        let cfg_st_now = stat_fingerprint(cfg_dir.as_std_path()).unwrap();
        let proj_st_now = stat_fingerprint(app.as_std_path()).unwrap();
        let mut env_sym = env_fresh;
        env_sym.project_dir_stat = proj_st_now.clone();
        for chk in &mut env_sym.local_checks {
            if let WarmStatCheck::Dir(p, st) = chk
                && p == cfg_dir.as_str()
            {
                *st = cfg_st_now.clone();
            }
        }
        for fd in &mut env_sym.folded_local_dirs {
            if fd.d == app.as_str() {
                fd.s = proj_st_now.clone();
            } else if fd.d == cfg_dir.as_str() {
                fd.s = cfg_st_now.clone();
            }
        }
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &env_sym,
                &app,
                now,
                Some(&RailsWarmStatWave::new(false)),
            )
            .is_some()
        );
        std::fs::remove_file(&bin_rails).unwrap();
        std::os::unix::fs::symlink(&target, &bin_rails).unwrap();
        assert!(
            verify_rails_light_warm_envelope_with_wave(
                &env_sym,
                &app,
                now,
                Some(&RailsWarmStatWave::new(false)),
            )
            .is_none(),
            "replacing ExistsNonSymlink child with a symlink must invalidate folded_local_dirs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn folded_toolchain_dirs_folding_invalidation_and_recheck_bypass() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let tc = root.join("Ruby/3.4.9/x64");
        let bin_dir = tc.join("bin");
        let gems_dir = tc.join("lib/ruby/gems/3.4.0/gems");
        let specs_dir = tc.join("lib/ruby/gems/3.4.0/specifications");
        let app = root.join("app");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&gems_dir).unwrap();
        std::fs::create_dir_all(&specs_dir).unwrap();
        std::fs::create_dir_all(&app).unwrap();

        let fake_ruby = bin_dir.join("ruby");
        std::fs::write(&fake_ruby, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake_ruby, std::fs::Permissions::from_mode(0o755)).unwrap();
        let probe_script = root.join("vci_probe.rb");
        std::fs::write(&probe_script, b"# probe\n").unwrap();
        let gemfile = app.join("Gemfile");
        std::fs::write(&gemfile, b"source 'https://rubygems.org'\n").unwrap();

        let now = current_unix_secs() + 10;
        let written_at = now - 5;
        let check_stat = |st: &StatFingerprint| st.ino != 0 && !is_stat_racy(st, now);
        let lstat_allow = |d: &Path| {
            let WarmLstatResult::Dir(st) = warm_lstat_live(d) else {
                return None;
            };
            Some((st, true))
        };

        let tc_st = stat_fingerprint(tc.as_std_path()).unwrap();
        let gems_st = stat_fingerprint(gems_dir.as_std_path()).unwrap();
        let specs_st = stat_fingerprint(specs_dir.as_std_path()).unwrap();
        let folded_ext = vec![FoldedExternalDir {
            d: tc.to_string(),
            s: tc_st.clone(),
            members: vec![],
        }];

        let raw_shared = vec![
            WarmStatCheck::Dir(gems_dir.to_string(), gems_st.clone()),
            WarmStatCheck::Dir(specs_dir.to_string(), specs_st.clone()),
        ];
        let (rem_shared, folded_tc_dirs) =
            fold_toolchain_dir_checks(raw_shared, &folded_ext, &check_stat, &lstat_allow);
        assert!(rem_shared.is_empty());
        assert_eq!(folded_tc_dirs.len(), 2);

        let proj_st = stat_fingerprint(app.as_std_path()).unwrap();
        let gf_st = stat_fingerprint(gemfile.as_std_path()).unwrap();
        let ruby_st = stat_fingerprint(fake_ruby.as_std_path()).unwrap();
        let bin_st = stat_fingerprint(bin_dir.as_std_path()).unwrap();
        let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();
        let probe_line = format!(
            r#"{{"ruby":"3.4.9p82","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gemfile}","taints":[]}}"#
        );
        let env = RailsLightWarmEnvelope {
            schema: RAILS_LIGHT_WARM_SCHEMA,
            written_at_sec: written_at,
            project_dir: app.to_string(),
            origin_gemfile: gemfile.to_string(),
            rails_app: true,
            probe_line,
            project_dir_stat: proj_st,
            project_entries: vec!["Gemfile".to_owned()],
            ruby_check: RubyExecWarmWitness {
                program: "ruby".to_owned(),
                resolved_path: fake_ruby.to_string(),
                canonical_path: fake_ruby.to_string(),
                stat: ruby_st,
                resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                earlier_dirs: vec![],
            },
            probe_script_path: probe_script.to_string(),
            probe_script_stat: probe_st,
            local_checks: vec![WarmStatCheck::RegularFile(gemfile.to_string(), gf_st)],
            folded_local_dirs: vec![],
            shared_checks: rem_shared,
            folded_shared_dirs: vec![],
            folded_toolchain_dirs: folded_tc_dirs,
            tracked_external_stats: vec![],
            folded_external_dirs: folded_ext,
            ruby_folded_under_ext_dir: true,
            absent_zoneinfo: vec![],
        };

        // Snapshot wave folds both toolchain dirs under `tc` (0 extra lstats for them).
        let wave = RailsWarmStatWave::new(false);
        assert!(verify_rails_light_warm_envelope_with_wave(&env, &app, now, Some(&wave)).is_some());
        // Gemfile, app, probe_script, tc_root = 4 lstats (gems_dir, specs_dir, ruby all folded!).
        assert_eq!(wave.lstat_live_calls(), 4);

        // `VCI_PLAN_RECHECK=1` (`bypass == true`) re-verifies both folded toolchain dirs
        // AND catches a mutation inside `gems_dir`!
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::create_dir(gems_dir.join("new_gem-1.0.0")).unwrap();
        let recheck_wave = RailsWarmStatWave::new(true);
        assert!(
            verify_rails_light_warm_envelope_with_wave(&env, &app, now, Some(&recheck_wave))
                .is_none(),
            "VCI_PLAN_RECHECK=1 must re-lstat folded_toolchain_dirs and detect mutation"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unified_open_dir_wave_lossless_parity_and_child_dir_proof() {
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let sub_dir = real_dir.join("sub");
        let link_dir = tmp.path().join("link_to_real");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::write(real_dir.join("a.rb"), b"").unwrap();
        std::os::unix::fs::symlink(real_dir.join("a.rb"), real_dir.join("a_link.rb")).unwrap();
        std::os::unix::fs::symlink(&sub_dir, real_dir.join("sub_link")).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        // Wait >1s so `real_dir` is non-racy and eligible for wave retention.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        // 1) `read_kinds(&real_dir, false)` uses `O_NOFOLLOW`-first on a real
        //    dir, seeding the lossless `open(&real_dir, true)` entry with 0
        //    extra syscalls while preserving exact `DirentKind::Symlink`!
        let wave = RailsOpenDirWave::new(false, true);
        let kinds = wave.read_kinds(&real_dir, false).expect("read_kinds ok");
        assert_eq!(wave.live_opens(), 1);
        assert_eq!(
            kinds.get(OsStr::new("a.rb")),
            Some(&crate::rails_probe::DirEntryKind::RegularFile)
        );
        assert_eq!(
            kinds.get(OsStr::new("sub")),
            Some(&crate::rails_probe::DirEntryKind::Directory)
        );
        assert_eq!(
            kinds.get(OsStr::new("a_link.rb")),
            Some(&crate::rails_probe::DirEntryKind::Other)
        );

        let OpenedDir::Ok { entries, .. } = wave.open(&real_dir, true) else {
            panic!("expected lossless cache hit for open(real_dir, true)");
        };
        assert_eq!(
            wave.live_opens(),
            1,
            "read_kinds(nofollow=false) on real dir must satisfy open(nofollow=true) with 0 extra opens"
        );
        let entry_map: BTreeMap<OsString, DirentKind> = entries.into_iter().collect();
        assert_eq!(entry_map.get(OsStr::new("a.rb")), Some(&DirentKind::File));
        assert_eq!(entry_map.get(OsStr::new("sub")), Some(&DirentKind::Dir));
        assert_eq!(
            entry_map.get(OsStr::new("a_link.rb")),
            Some(&DirentKind::Symlink),
            "unified wave must preserve lossless DirentKind::Symlink"
        );
        assert_eq!(
            entry_map.get(OsStr::new("sub_link")),
            Some(&DirentKind::Symlink)
        );

        // 2) Child non-symlink dir proof succeeds ONLY for `DT_DIR` entries.
        assert!(wave.is_proven_non_symlink_child_dir(&sub_dir));
        assert!(!wave.is_proven_non_symlink_child_dir(&real_dir.join("sub_link")));
        assert!(!wave.is_proven_non_symlink_child_dir(&real_dir.join("a.rb")));

        // 3) Symlinked directory: `read_kinds(&link_dir, false)` falls back to
        //    follow-symlink open and succeeds, while `open(&link_dir, true)`
        //    returns `OpenedDir::Symlink` and never conflates the two!
        let link_kinds = wave
            .read_kinds(&link_dir, false)
            .expect("follow-symlink read_kinds must succeed");
        assert_eq!(link_kinds.len(), kinds.len());
        assert!(matches!(wave.open(&link_dir, true), OpenedDir::Symlink));
    }

    #[cfg(unix)]
    #[test]
    fn project_light_files_dir_fd_absent_short_circuit_and_in_place_truncate_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let gemfile = root.join("Gemfile");
        let lockfile = root.join("Gemfile.lock");
        std::fs::write(&gemfile, "source 'https://rubygems.org'\ngem 'rails'\n").unwrap();
        std::fs::write(&lockfile, LOCK_WITH_RSPEC).unwrap();

        let adapter = RailsAdapter::new(&root);

        // `config/` is absent from `root`: `read_project_light_files_with_dir_fd`
        // short-circuits `config/database.yml` from `project_entries` while
        // reading `Gemfile` + `Gemfile.lock` via `openat(project_dir_fd, ...)`.
        let (entries, fd) = adapter.project_dir_entries_with_fd();
        let preloaded = adapter
            .read_project_light_files_with_dir_fd(&gemfile, entries.as_deref(), fd.as_deref(), true)
            .expect("preloaded light files");
        assert_eq!(
            preloaded.gemfile_bytes,
            b"source 'https://rubygems.org'\ngem 'rails'\n"
        );
        assert_eq!(
            preloaded.lockfile_bytes.as_slice(),
            LOCK_WITH_RSPEC.as_bytes()
        );
        assert!(preloaded.db_yml_bytes.is_none());
        assert!(preloaded.db_yml_stat.is_none());

        // Create `config/database.yml` and mutate `Gemfile` in place (`O_WRONLY|O_TRUNC`):
        // subsequent read observes both immediately (fail-closed warm safety).
        std::fs::create_dir_all(root.join("config")).unwrap();
        std::fs::write(
            root.join("config/database.yml"),
            "test:\n  adapter: sqlite3\n",
        )
        .unwrap();
        std::fs::write(
            &gemfile,
            "source 'https://rubygems.org'\ngem 'rspec-rails'\n",
        )
        .unwrap();
        let (entries2, fd2) = adapter.project_dir_entries_with_fd();
        let updated = adapter
            .read_project_light_files_with_dir_fd(
                &gemfile,
                entries2.as_deref(),
                fd2.as_deref(),
                true,
            )
            .expect("updated light files");
        assert_eq!(
            updated.gemfile_bytes,
            b"source 'https://rubygems.org'\ngem 'rspec-rails'\n"
        );
        assert_eq!(
            updated.db_yml_bytes.as_deref(),
            Some(b"test:\n  adapter: sqlite3\n".as_slice())
        );
    }

    #[cfg(unix)]
    #[test]
    fn rspec_parent_fd_walk_absent_spec_helper_and_symlink_dir_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let spec_dir = root.join("spec");
        let models_dir = spec_dir.join("models");
        std::fs::create_dir_all(&models_dir).unwrap();
        std::fs::write(root.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(models_dir.join("widget_spec.rb"), "RSpec.describe 'w' {}\n").unwrap();

        let adapter = RailsAdapter::new(&root);
        let env: ChildEnv = None;

        // 1) `spec_helper.rb` is absent from `spec/`: short-circuited from
        //    `spec`'s directory listing fail-closed (`None`) without an ENOENT open.
        let (entries, fd) = adapter.project_dir_entries_with_fd();
        assert!(
            default_rspec_files_with_snapshot(
                &root,
                &env,
                entries.as_deref(),
                fd.as_deref(),
                None,
                None,
                None,
            )
            .is_none(),
            "missing required spec_helper.rb must fail-closed to None"
        );

        // 2) Add safe `spec/spec_helper.rb`: opened via `openat(spec_fd, "spec_helper.rb")`
        //    and discovers `spec/models/widget_spec.rb` via parent_fd.
        std::fs::write(spec_dir.join("spec_helper.rb"), "RSpec.configure {}\n").unwrap();
        let (entries2, fd2) = adapter.project_dir_entries_with_fd();
        let files_present = default_rspec_files_with_snapshot(
            &root,
            &env,
            entries2.as_deref(),
            fd2.as_deref(),
            None,
            None,
            None,
        )
        .expect("walk with spec_helper");
        let rels_present: Vec<&str> = files_present
            .iter()
            .map(|f| f.abs.strip_prefix(&root).unwrap().as_str())
            .collect();
        assert_eq!(rels_present, vec!["spec/models/widget_spec.rb"]);

        // 3) Symlink subdirectory under `spec/` is rejected fail-closed (`None`)
        //    by parent-fd `openat(O_NOFOLLOW | O_DIRECTORY)`.
        let outside = tmp.path().join("outside_specs");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("leak_spec.rb"), "RSpec.describe 'x' {}\n").unwrap();
        std::os::unix::fs::symlink(&outside, spec_dir.join("linked")).unwrap();
        let (entries3, fd3) = adapter.project_dir_entries_with_fd();
        assert!(
            default_rspec_files_with_snapshot(
                &root,
                &env,
                entries3.as_deref(),
                fd3.as_deref(),
                None,
                None,
                None,
            )
            .is_none(),
            "parent-fd openat(O_NOFOLLOW|O_DIRECTORY) must reject symlink subdirs fail-closed"
        );
    }

    #[test]
    fn readonly_toolchain_fold_root_covers_hostedtoolcache_and_system_ruby_trees() {
        assert_eq!(
            readonly_toolchain_fold_root(Path::new(
                "/opt/hostedtoolcache/Ruby/3.4.9/x64/lib/ruby/3.4.0/rbconfig.rb"
            )),
            Some(PathBuf::from("/opt/hostedtoolcache/Ruby/3.4.9/x64"))
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new(
                "/usr/lib/ruby/gems/3.4.0/specifications/sqlite3.gemspec"
            )),
            Some(PathBuf::from("/usr/lib/ruby"))
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/usr/lib64/ruby/3.4.0/psych.so")),
            Some(PathBuf::from("/usr/lib64/ruby"))
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/usr/local/lib/ruby/3.4.0/psych.so")),
            Some(PathBuf::from("/usr/local/lib/ruby"))
        );
        // Exact root without child and user-writable paths must never fold.
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/usr/lib/ruby")),
            None
        );
        assert_eq!(
            readonly_toolchain_fold_root(Path::new("/tmp/ruby/3.4.0/psych.so")),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn rspec_walk_recheck_mode_uses_stat_free_reads_and_matches_normal_walk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().join("rspec-app")).unwrap();
        let spec_dir = root.join("spec");
        std::fs::create_dir_all(spec_dir.join("models")).unwrap();
        std::fs::create_dir_all(spec_dir.join("support")).unwrap();
        std::fs::write(root.join(".rspec"), "--require spec_helper\n").unwrap();
        std::fs::write(spec_dir.join("spec_helper.rb"), "RSpec.configure {}\n").unwrap();
        std::fs::write(
            spec_dir.join("models/user_spec.rb"),
            "RSpec.describe 'User' {}\n",
        )
        .unwrap();

        let adapter = RailsAdapter::new(&root);
        let env_normal: ChildEnv = Some(Vec::new());
        let env_recheck: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);
        let (entries, fd) = adapter.project_dir_entries_with_fd();
        let files_normal = default_rspec_files_with_snapshot(
            &root,
            &env_normal,
            entries.as_deref(),
            fd.as_deref(),
            None,
            None,
            None,
        )
        .expect("normal rspec walk");
        let files_recheck = default_rspec_files_with_snapshot(
            &root,
            &env_recheck,
            entries.as_deref(),
            fd.as_deref(),
            None,
            None,
            None,
        )
        .expect("recheck rspec walk");
        assert_eq!(files_normal, files_recheck);
    }

    #[cfg(unix)]
    #[test]
    fn project_light_files_need_stat_false_matches_need_stat_true_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().join("rails-app")).unwrap();
        std::fs::create_dir_all(root.join("config")).unwrap();
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(root.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
        std::fs::write(root.join("Gemfile.lock"), "GEM\n  specs:\n").unwrap();
        std::fs::write(
            root.join("config/database.yml"),
            "default:\n  adapter: sqlite3\n",
        )
        .unwrap();
        std::fs::write(root.join(".ruby-version"), "3.4.9\n").unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_PATH: vendor/bundle\n",
        )
        .unwrap();

        let adapter = RailsAdapter::new(&root);
        let (entries, fd) = adapter.project_dir_entries_with_fd();
        let gemfile = root.join("Gemfile");

        let with_stat = adapter
            .read_project_light_files_with_dir_fd(&gemfile, entries.as_deref(), fd.as_deref(), true)
            .expect("need_stat=true");
        let stat_free = adapter
            .read_project_light_files_with_dir_fd(
                &gemfile,
                entries.as_deref(),
                fd.as_deref(),
                false,
            )
            .expect("need_stat=false");

        assert_eq!(stat_free.gemfile_bytes, with_stat.gemfile_bytes);
        assert_eq!(stat_free.lockfile, with_stat.lockfile);
        assert_eq!(stat_free.lockfile_bytes, with_stat.lockfile_bytes);
        assert_eq!(stat_free.db_yml_bytes, with_stat.db_yml_bytes);
        assert!(with_stat.gemfile_stat.is_some());
        assert!(with_stat.lockfile_stat.is_some());
        assert!(with_stat.db_yml_stat.is_some());
        assert!(stat_free.gemfile_stat.is_none());
        assert!(stat_free.lockfile_stat.is_none());
        assert!(stat_free.db_yml_stat.is_none());

        // Replacing `config/database.yml` with a symlink must read identically
        // across `need_stat = true` and `need_stat = false` and mark `is_non_symlink = false`.
        let external = tmp.path().join("ext_db.yml");
        std::fs::write(&external, "default:\n  adapter: sqlite3\n").unwrap();
        std::fs::remove_file(root.join("config/database.yml")).unwrap();
        std::os::unix::fs::symlink(&external, root.join("config/database.yml")).unwrap();

        let (entries2, fd2) = adapter.project_dir_entries_with_fd();
        let sym_with_stat = adapter
            .read_project_light_files_with_dir_fd(
                &gemfile,
                entries2.as_deref(),
                fd2.as_deref(),
                true,
            )
            .expect("symlink need_stat=true");
        let sym_stat_free = adapter
            .read_project_light_files_with_dir_fd(
                &gemfile,
                entries2.as_deref(),
                fd2.as_deref(),
                false,
            )
            .expect("symlink need_stat=false");
        assert_eq!(sym_stat_free.db_yml_bytes, sym_with_stat.db_yml_bytes);
        assert_eq!(
            sym_with_stat.db_yml_stat.as_ref().map(|(_, ns)| *ns),
            Some(false)
        );
        assert!(sym_stat_free.db_yml_stat.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn list_test_files_minitest_walk_cache_hit_without_project_dir_stat_avoids_double_read() {
        let tmp = tempfile::tempdir().unwrap();
        let canon_tmp = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let proj = canon_tmp.join("rails-app");
        let xdg = canon_tmp.join("xdg");
        std::fs::create_dir_all(proj.join("bin")).unwrap();
        std::fs::create_dir_all(proj.join("test/models")).unwrap();
        std::fs::write(proj.join("bin/rails"), "#!/usr/bin/env ruby\n").unwrap();
        let test_file = proj.join("test/models/user_test.rb");
        std::fs::write(&test_file, "class UserTest; end\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let test_dir = proj.join("test");
        let models_dir = proj.join("test/models");
        let now = current_unix_secs();
        let entry = MinitestWalkXdgEntry {
            schema: RAILS_WALK_CACHE_SCHEMA_VERSION,
            project_dir: proj.to_string(),
            written_at_sec: now,
            dir_stats: vec![
                (
                    test_dir.to_string(),
                    stat_fingerprint(test_dir.as_std_path()).unwrap(),
                ),
                (
                    models_dir.to_string(),
                    stat_fingerprint(models_dir.as_std_path()).unwrap(),
                ),
            ],
            files: vec![test_file.to_string()],
            project_dir_stat: None,
            project_entries: Vec::new(),
        };
        let bucket_dir = xdg.join("vci").join(RAILS_WALK_CACHE_BUCKET);
        let key = minitest_walk_cache_key(&proj);
        write_rails_checked_cache(std::slice::from_ref(&bucket_dir), &key, &entry);

        // Clear any in-process memory cache for this path and reset test counters.
        minitest_walk_cache().lock().unwrap().remove(&proj);
        let before_xdg = minitest_walk_xdg_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);
        let before_disk = minitest_walk_disk_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);

        let env: ChildEnv = Some(vec![(
            OsString::from("XDG_CACHE_HOME"),
            OsString::from(xdg.as_str()),
        )]);
        let adapter = RailsAdapter::new(&proj);
        let listed = adapter.list_test_files(&env).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].abs, test_file);

        let after_xdg = minitest_walk_xdg_hit_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);
        let after_disk = minitest_walk_disk_counts()
            .lock()
            .unwrap()
            .get(&proj)
            .copied()
            .unwrap_or(0);
        assert_eq!(
            after_xdg - before_xdg,
            1,
            "walk cache entry with project_dir_stat=None must hit on first read without re-reading"
        );
        assert_eq!(after_disk - before_disk, 0);
    }

    #[test]
    fn inline_cache_write_runs_on_caller_thread_isolates_panic_and_preserves_wave() {
        let td = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(td.path().to_path_buf()).unwrap();
        let adapter = RailsAdapter::new(&proj);

        let _wave_guard = enter_rails_warm_stat_wave(&None);
        let wave_before = active_rails_warm_stat_wave().expect("wave active before inline write");
        let caller_tid = std::thread::current().id();
        let ran_tid = std::sync::Arc::new(std::sync::Mutex::new(None));
        let ran_tid_clone = std::sync::Arc::clone(&ran_tid);

        adapter.spawn_cache_write(move || {
            *ran_tid_clone.lock().unwrap() = Some(std::thread::current().id());
        });
        assert_eq!(
            *ran_tid.lock().unwrap(),
            Some(caller_tid),
            "spawn_cache_write must execute inline on the calling thread without spawning"
        );

        // Panicking cache write must be isolated via `catch_unwind` without unwinding.
        adapter.spawn_cache_write(|| {
            panic!("simulated inline cache write panic");
        });

        let wave_after =
            active_rails_warm_stat_wave().expect("wave still active after inline write");
        assert!(
            std::ptr::eq(&*wave_before, &*wave_after),
            "inline cache write must preserve the active thread-local RailsWarmStatWave"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fold_external_stats_registers_toolchain_root_and_shares_parent_fd_lstats() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("ruby-3.4.9");
        let specs = root.join("lib/ruby/gems/3.4.0/specifications");
        let gems = root.join("lib/ruby/gems/3.4.0/gems/bundler-4.0.9");
        std::fs::create_dir_all(&specs).unwrap();
        std::fs::create_dir_all(&gems).unwrap();
        let gemspec = specs.join("bundler-4.0.9.gemspec");
        let gem_rb = gems.join("bundler.rb");
        std::fs::write(&gemspec, b"spec").unwrap();
        std::fs::write(&gem_rb, b"rb").unwrap();

        // Wait past the same-second racy window so all toolchain dir/file stats are non-racy.
        std::thread::sleep(std::time::Duration::from_millis(2100));

        let make_stats = || {
            vec![
                WarmExternalStat {
                    p: gemspec.to_string_lossy().into_owned(),
                    s: stat_fingerprint(&gemspec).unwrap(),
                },
                WarmExternalStat {
                    p: gem_rb.to_string_lossy().into_owned(),
                    s: stat_fingerprint(&gem_rb).unwrap(),
                },
            ]
        };

        let _wave_guard = enter_rails_warm_stat_wave(&None);
        let _wave = active_rails_warm_stat_wave().expect("wave active");

        let before_parent_hits = rails_warm_wave_thread_parent_fd_lstat_hits();
        let (rem1, dirs1) = fold_external_stats_into_dirs_with_toolchain_root(
            make_stats(),
            None,
            &|_| true,
            &|p| match warm_lstat_shared(p) {
                WarmLstatResult::Dir(st) => Some((st, true)),
                _ => None,
            },
            |p| p.starts_with(&root).then(|| root.clone()),
        );
        assert!(rem1.is_empty());
        assert_eq!(dirs1.len(), 1);
        assert_eq!(dirs1[0].d, root.to_string_lossy());
        assert!(
            rails_warm_wave_thread_parent_fd_lstat_hits() > before_parent_hits,
            "toolchain root must register in canonical dir-fd table and serve ancestor lstats via parent fd"
        );

        // Second sibling project (`rspec`) sharing the same wave must incur 0 extra live lstats.
        let before_lstat = rails_warm_wave_thread_lstat_live_calls();
        let (rem2, dirs2) = fold_external_stats_into_dirs_with_toolchain_root(
            make_stats(),
            None,
            &|_| true,
            &|p| match warm_lstat_shared(p) {
                WarmLstatResult::Dir(st) => Some((st, true)),
                _ => None,
            },
            |p| p.starts_with(&root).then(|| root.clone()),
        );
        assert!(rem2.is_empty());
        assert_eq!(dirs2.len(), 1);
        assert_eq!(
            rails_warm_wave_thread_lstat_live_calls(),
            before_lstat,
            "sibling project sharing wave must reuse all prewarmed toolchain ancestor lstats with 0 live syscalls"
        );
    }

    #[test]
    fn fold_shared_checks_skips_unshared_absent_parent_lstat_while_preserving_folds() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().canonicalize().unwrap();
        let solo_dir = root.join("solo_parent");
        let pair_dir = root.join("pair_parent");
        let watched_dir = root.join("watched_parent");
        std::fs::create_dir_all(&solo_dir).unwrap();
        std::fs::create_dir_all(&pair_dir).unwrap();
        std::fs::create_dir_all(&watched_dir).unwrap();
        let watched_st = stat_fingerprint(&watched_dir).unwrap();

        let _wave_guard = enter_rails_warm_stat_wave(&None);
        let _wave = active_rails_warm_stat_wave().expect("wave active");

        // 1. A singleton `Absent` check whose parent is neither watched nor shared
        //    must NOT issue a wasted live `lstat` on `solo_dir`.
        let before_solo = rails_warm_wave_thread_lstat_live_calls();
        let (rem_solo, folded_solo) = fold_shared_checks_into_dirs(
            vec![WarmStatCheck::Absent(
                solo_dir.join(".gemrc").to_string_lossy().into_owned(),
            )],
            &|_| true,
        );
        assert_eq!(
            rails_warm_wave_thread_lstat_live_calls(),
            before_solo,
            "singleton Absent check must not waste a live lstat on its parent dir"
        );
        assert_eq!(rem_solo.len(), 1);
        assert!(folded_solo.is_empty());

        // 2. Two sibling `Absent` checks under `pair_dir` AND one `Absent` check
        //    under `watched_dir` must still fold cleanly.
        let checks = vec![
            WarmStatCheck::Dir(
                watched_dir.to_string_lossy().into_owned(),
                watched_st.clone(),
            ),
            WarmStatCheck::Absent(watched_dir.join("missing_a").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(pair_dir.join("missing_1").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(pair_dir.join("missing_2").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(solo_dir.join(".gemrc").to_string_lossy().into_owned()),
        ];
        let (rem, folded) = fold_shared_checks_into_dirs(checks, &|_| true);
        assert_eq!(
            rem.len(),
            2,
            "Dir(watched_dir) and singleton solo_dir/.gemrc remain unfolded"
        );
        assert_eq!(folded.len(), 2, "watched_dir and pair_dir must both fold");
        assert!(
            folded
                .iter()
                .any(|f| f.d == pair_dir.to_string_lossy() && f.checks.len() == 2),
            "pair_dir must fold both sibling Absent checks"
        );
        assert!(
            folded
                .iter()
                .any(|f| f.d == watched_dir.to_string_lossy() && f.checks.len() == 1),
            "watched_dir must fold its child Absent check"
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_rails_light_warm_envelope_merges_external_lstats_with_symlink_fallback_and_recheck() {
        let td = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(td.path().canonicalize().unwrap()).unwrap();
        let proj = root.join("demo/rails-app");
        std::fs::create_dir_all(&proj).unwrap();
        let gemfile = proj.join("Gemfile");
        std::fs::write(&gemfile, "source 'https://rubygems.org'\n").unwrap();

        // Simulate a Ruby toolchain root (`.../Ruby/3.4.9/x64/{bin/ruby,lib/libruby.so}`)
        // plus an external symlinked DSO to exercise both the merged `lstat_batch`
        // regular-file path (0 `stat_batch` calls) and the `Other` -> `stat_batch`
        // symlink fallback.
        let tc_root = root.join("Ruby/3.4.9/x64");
        let tc_bin = tc_root.join("bin");
        let tc_lib = tc_root.join("lib");
        std::fs::create_dir_all(&tc_bin).unwrap();
        std::fs::create_dir_all(&tc_lib).unwrap();
        let ruby_bin = tc_bin.join("ruby");
        std::fs::write(&ruby_bin, b"#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&ruby_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let libruby = tc_lib.join("libruby.so.3.4.9");
        std::fs::write(&libruby, b"elf-libruby").unwrap();
        let real_dso = tc_lib.join("libyaml-0.so.2.0.9");
        std::fs::write(&real_dso, b"elf-yaml").unwrap();
        let sym_dso = tc_lib.join("libyaml-0.so.2");
        std::os::unix::fs::symlink(&real_dso, &sym_dso).unwrap();

        let probe_script = root.join("vci_probe.rb");
        std::fs::write(&probe_script, b"# probe\n").unwrap();

        // Wait past the same-second racy window so wave lstat/stat caches retain entries.
        std::thread::sleep(std::time::Duration::from_millis(2100));

        let ruby_st = stat_fingerprint(ruby_bin.as_std_path()).unwrap();
        let gemfile_st = stat_fingerprint(gemfile.as_std_path()).unwrap();
        let bin_st = stat_fingerprint(tc_bin.as_std_path()).unwrap();
        let libruby_st = stat_fingerprint(libruby.as_std_path()).unwrap();
        let real_dso_st = stat_fingerprint(real_dso.as_std_path()).unwrap();
        let probe_st = stat_fingerprint(probe_script.as_std_path()).unwrap();
        let proj_st = stat_fingerprint(proj.as_std_path()).unwrap();
        let written_at_sec = current_unix_secs();
        let future_now = written_at_sec + 10;

        let probe_line = format!(
            r#"{{"ruby":"3.4.9p0","engine":"ruby 3.4.9","rails":"8.0.0","bundler":"4.0.9","runner":"minitest 6.0.6","libs":"yaml=0.2.5;tz=tzinfo-data;encoding=UTF-8/UTF-8;collector=0.5.0","db":"sqlite3","gems":[{{"name":"rack","version":"3.2.7"}}],"gemfile":"{gemfile}","taints":[]}}"#
        );

        let make_envelope =
            |tracked_external_stats: Vec<WarmExternalStat>| RailsLightWarmEnvelope {
                schema: RAILS_LIGHT_WARM_SCHEMA,
                written_at_sec,
                project_dir: proj.to_string(),
                project_dir_stat: proj_st.clone(),
                project_entries: vec!["Gemfile".to_owned()],
                origin_gemfile: gemfile.to_string(),
                rails_app: true,
                probe_line: probe_line.clone(),
                probe_script_path: probe_script.to_string(),
                probe_script_stat: probe_st.clone(),
                ruby_check: RubyExecWarmWitness {
                    program: "ruby".to_owned(),
                    resolved_path: ruby_bin.to_string(),
                    canonical_path: ruby_bin.to_string(),
                    resolved_parent_dev_ino: Some((bin_st.dev, bin_st.ino)),
                    stat: ruby_st.clone(),
                    earlier_dirs: Vec::new(),
                },
                local_checks: vec![WarmStatCheck::RegularFile(
                    gemfile.to_string(),
                    gemfile_st.clone(),
                )],
                shared_checks: Vec::new(),
                absent_zoneinfo: Vec::new(),
                tracked_external_stats,
                folded_local_dirs: Vec::new(),
                folded_shared_dirs: Vec::new(),
                folded_external_dirs: Vec::new(),
                folded_toolchain_dirs: Vec::new(),
                ruby_folded_under_ext_dir: false,
            };

        // 1. Regular external file under toolchain root: verified via merged
        //    `lstat_batch` with shared `O_PATH` dir-fd and 0 `stat_live_calls`.
        let reg_env = make_envelope(vec![WarmExternalStat {
            p: libruby.to_string(),
            s: libruby_st.clone(),
        }]);
        {
            let _wg = enter_rails_warm_stat_wave(&None);
            let _wave = active_rails_warm_stat_wave().expect("wave active");
            let stat_before = rails_warm_wave_thread_stat_live_calls();
            let parent_hits_before = rails_warm_wave_thread_parent_fd_lstat_hits();
            assert!(verify_rails_light_warm_envelope(&reg_env, &proj, future_now).is_some());
            assert_eq!(
                rails_warm_wave_thread_stat_live_calls() - stat_before,
                0,
                "non-symlink tracked_external_stats must verify via merged lstat_batch with 0 warm_stat_live_at"
            );
            assert!(
                rails_warm_wave_thread_parent_fd_lstat_hits() > parent_hits_before,
                "Ruby toolchain root must be registered for relative O_PATH dir-fd lstats"
            );
            // Sibling wave hit reuses cached lstats with 0 additional live lstats.
            let before = rails_warm_wave_thread_lstat_live_calls();
            assert!(verify_rails_light_warm_envelope(&reg_env, &proj, future_now).is_some());
            assert_eq!(rails_warm_wave_thread_lstat_live_calls(), before);
        }

        // 2. Symlink external file falls back cleanly to `stat_batch` and fails
        //    closed when the symlink target is modified.
        let sym_env = make_envelope(vec![
            WarmExternalStat {
                p: libruby.to_string(),
                s: libruby_st,
            },
            WarmExternalStat {
                p: sym_dso.to_string(),
                s: real_dso_st,
            },
        ]);
        {
            let _wg = enter_rails_warm_stat_wave(&None);
            let _wave = active_rails_warm_stat_wave().expect("wave active");
            let stat_before = rails_warm_wave_thread_stat_live_calls();
            assert!(verify_rails_light_warm_envelope(&sym_env, &proj, future_now).is_some());
            assert_eq!(
                rails_warm_wave_thread_stat_live_calls() - stat_before,
                1,
                "only the symlink external entry should fall back to stat_batch"
            );
        }
        std::fs::write(&real_dso, b"elf-yaml-mutated-size").unwrap();
        {
            let _wg = enter_rails_warm_stat_wave(&None);
            assert!(
                verify_rails_light_warm_envelope(&sym_env, &proj, future_now).is_none(),
                "mutated symlink target must invalidate warm envelope fail-closed"
            );
        }

        // 3. Under `VCI_PLAN_RECHECK=1`, bypasses wave cache and still detects mutations.
        let recheck_env: ChildEnv = Some(vec![(
            OsString::from("VCI_PLAN_RECHECK"),
            OsString::from("1"),
        )]);
        {
            let _wg = enter_rails_warm_stat_wave(&recheck_env);
            assert!(active_rails_warm_stat_wave().is_none());
            assert!(verify_rails_light_warm_envelope(&reg_env, &proj, future_now).is_some());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fold_shared_checks_skips_dead_lstat_on_known_existing_project_ancestor() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().canonicalize().unwrap();
        let demo = repo.join("demo");
        let app = demo.join("rails-app");
        std::fs::create_dir_all(&app).unwrap();

        // Single absent `demo/.git` alongside 2 absent checks under `repo`:
        // `repo` has ancestor_count >= 2, but `demo` is a known-existing ancestor
        // of `app`, so `fold_shared_checks_into_dirs_with_known_existing` must
        // not waste a live `lstat` probing `demo`.
        let checks = vec![
            WarmStatCheck::Absent(demo.join(".git").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(repo.join(".bundle/config").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(repo.join(".gemrc").to_string_lossy().into_owned()),
        ];
        {
            let _wg = enter_rails_warm_stat_wave(&None);
            let before = rails_warm_wave_thread_lstat_live_calls();
            let (rem, folded) =
                fold_shared_checks_into_dirs_with_known_existing(checks, Some(&app), &|_| true);
            let calls = rails_warm_wave_thread_lstat_live_calls() - before;
            // Only `repo/.bundle` + `repo` are probed for the 2 foldable repo checks;
            // `demo` must never be lstat'd.
            let wave = active_rails_warm_stat_wave().unwrap();
            assert!(
                wave.get_verified_dir_fp(&demo).is_none(),
                "known-existing ancestor `demo` with only 1 absent child must not be lstat'd (calls={calls})"
            );
            assert_eq!(rem.len(), 1);
            assert_eq!(rem[0].path(), demo.join(".git").to_string_lossy());
            assert_eq!(folded.len(), 1);
            assert_eq!(folded[0].d, repo.to_string_lossy());
        }

        // When >= 2 absent checks share `demo`, they still fold into `demo`.
        let checks_pair = vec![
            WarmStatCheck::Absent(demo.join(".git").to_string_lossy().into_owned()),
            WarmStatCheck::Absent(demo.join(".bundle/config").to_string_lossy().into_owned()),
        ];
        let (rem_pair, folded_pair) =
            fold_shared_checks_into_dirs_with_known_existing(checks_pair, Some(&app), &|_| true);
        assert!(rem_pair.is_empty());
        assert_eq!(folded_pair.len(), 1);
        assert_eq!(folded_pair[0].d, demo.to_string_lossy());
    }
}
