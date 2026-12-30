//! `ci`, `verify`, `init`, `push`, `fetch`, `prune`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::json;
use vci_adapter::Adapter;
use vci_attest::{AllowedSigners, Envelope, FrameExt as _, verify_envelope};
use vci_git::{AttestStore, SETUP_FILE};
use vci_store::{
    AttestationStore, Exchange, Prefetch, PushMode, PushStatus, Record, StoreError, StoreStatus,
    StoredEnvelope, decode_record,
};

use crate::config::{ALLOWED_SIGNERS_FILE, CONFIG_FILE, template_for};
use crate::ctx::{VciPredicate, open_repo};
use crate::partition::{Partition, Share, Split};
use crate::plan::{PlanOptions, plan, print};
use crate::run::StoreMode;
use crate::util::{now_unix, parse_rfc3339, rfc3339};

pub const CI_SNIPPET: &str = include_str!("../../../examples/github-actions.yml");
pub const CI_SNIPPET_PYTEST: &str = include_str!("../../../examples/github-actions-pytest.yml");
pub const CI_SNIPPET_GO: &str = include_str!("../../../examples/github-actions-go.yml");
pub const CI_SNIPPET_CARGO: &str = include_str!("../../../examples/github-actions-cargo.yml");
pub const CI_SNIPPET_RAILS: &str = include_str!("../../../examples/github-actions-rails.yml");
pub const CI_SNIPPET_NODE_TEST: &str =
    include_str!("../../../examples/github-actions-node-test.yml");

/// `vci ci`'s options.
pub struct CiArgs {
    pub base_ref: Option<String>,
    pub audit_log: Option<Utf8PathBuf>,
    /// Attest what runs (as `vci run --key`).
    pub key: Option<Utf8PathBuf>,
    /// Attest what runs keylessly (as `vci run --oidc`), with this Sigstore
    /// instance.
    pub oidc: Option<String>,
    pub ttl: String,
    /// Publish the attestations afterwards (as `vci push`).
    pub push: bool,
    pub remote: Option<String>,
    /// Fetch attestations first (`--fetch [REMOTE]`; `Some(None)`: the
    /// default remote), while the projects are probed.
    pub fetch: Option<Option<String>>,
    /// `--project`: only these `[[projects]]` are planned and run (empty:
    /// every project).
    pub projects: Vec<String>,
    /// `--partition I/N`: run only this partition's share of the units the
    /// plan runs.
    pub partition: Option<Partition>,
}

pub fn ci(args: CiArgs) -> Result<i32> {
    let res = plan(&PlanOptions {
        base_ref: args.base_ref.clone(),
        only: None,
        fetch: args.fetch.clone(),
        projects: args.projects.clone(),
        early: false,
    })?;
    if let Some(w) = &res.fetch_failed {
        github_warning(w);
    }
    print(&res, "text")?;
    let (repo, root) = open_repo()?;
    let split = args
        .partition
        .map(|p| Split::new(&res, p, root.as_std_path()));
    if let Some(s) = &split {
        print_split(&res, s);
    }
    // `1/1` runs what `vci ci` without `--partition` runs, the same way.
    let run_split = split.as_ref().filter(|s| s.part.count > 1);
    let mut attested: Vec<crate::run::AttestedUnit> = Vec::new();
    let mut attest_errors: Vec<String> = Vec::new();
    // Why nothing was attested on purpose (and nothing is pushed).
    let mut not_attested: Option<String> = None;
    let how = match (&args.key, &args.oidc) {
        (Some(key), _) => Some(AttestWith::Key(key)),
        (None, Some(instance)) => Some(AttestWith::Oidc(instance)),
        (None, None) => None,
    };
    let attesting = how.is_some();
    // The publication gate: on a shared store, nothing is stored without
    // --push (docs/STORE-BACKENDS.md section 7).
    let store = crate::store::for_repo(&repo);
    let mode = store_mode(store.caps().shared_writes, args.push);
    let code = match how {
        None => run_plain(&res, &root, None, run_split)?,
        Some(how) => match run_attested(&res, how, &args.ttl, run_split, mode) {
            Ok(Attempt::Ran(mut out)) => {
                // Units the store could not take are reported as errors are.
                out.errors.append(&mut out.store_failures);
                for e in &out.errors {
                    github_warning(&format!("attesting: {e}"));
                }
                let mut code = out.exit;
                // Projects whose tests did not run with the collectors (no
                // verdict yet): run them, and only them, without attesting.
                // What already ran is neither run again nor forgotten.
                if !out.unrun.is_empty() {
                    let c = run_plain(&res, &root, Some(&out.unrun), run_split)?;
                    if code == 0 {
                        code = c;
                    }
                }
                attested = out.attested;
                attest_errors = out.errors;
                code
            }
            Ok(Attempt::NotAttested(why)) => {
                github_warning(&format!("not attesting: {why}"));
                not_attested = Some(why);
                run_plain(&res, &root, None, run_split)?
            }
            // Nothing has run yet (run_units reports what fails after a test
            // ran in RunOutcome::errors instead).
            Err(e) => {
                let msg = format!(
                    "could not run the tests with attestation ({e:#}); running them without attesting"
                );
                github_warning(&msg);
                attest_errors.push(format!("{e:#}"));
                not_attested = Some(msg);
                run_plain(&res, &root, None, run_split)?
            }
        },
    };
    let push_wanted = args.push && not_attested.is_none();
    if attesting {
        let kind = store.kind();
        let stored_where = if mode == StoreMode::SignOnly {
            format!(" (not stored: the {kind} store is shared and --push was not given)")
        } else if store.exchange().is_none() {
            format!(" (stored in the {kind} store)")
        } else {
            " (stored locally; publish with `vci push`)".to_owned()
        };
        eprintln!(
            "vci ci: {} unit(s) attested{}",
            attested.len(),
            if push_wanted {
                ""
            } else if args.push {
                " (nothing to push)"
            } else {
                &stored_where
            }
        );
    }
    let pushed = if push_wanted {
        // Best effort: CI's result is the tests', never the publication's.
        match push_with_repo(
            Some((&repo, &root)),
            &*store,
            args.remote.as_deref(),
            false,
            OnRemote::Ignore,
            args.base_ref.as_deref(),
        ) {
            Ok(_) => Some(true),
            Err(e) => {
                github_warning(&format!(
                    "could not push attestations{}: {e:#}",
                    args.remote
                        .as_deref()
                        .map(|r| format!(" to {}", redact_userinfo(r)))
                        .unwrap_or_default()
                ));
                Some(false)
            }
        }
    } else if attesting && mode == StoreMode::SignOnly {
        // Signed, and published nowhere.
        Some(false)
    } else {
        None
    };

    let now = now_unix();
    let log = json!({
        "time": rfc3339(now),
        "head": repo.head_commit().ok(),
        "baseRef": res.base_ref,
        "baseCommit": res.base_commit,
        "runAll": res.run_all,
        "warnings": res.warnings,
        "projects": res.projects,
        "skipped": res.skipped().map(|f| json!({
            "testId": f.test_id,
            "project": f.project,
            "reason": f.reason,
            "by": f.by,
        })).collect::<Vec<_>>(),
        "ran": res.files.iter().enumerate()
            .filter(|(k, f)| split.as_ref().map_or(!f.skip, |s| s.runs(*k)))
            .map(|(_, f)| json!({"testId": f.test_id, "project": f.project, "reason": f.reason})).collect::<Vec<_>>(),
        "partition": split.as_ref().map(|s| json!({
            "index": s.part.index,
            "count": s.part.count,
            "units": s.units(),
            "total": s.total(),
            "unlisted": res.projects.iter().zip(&s.shares)
                .filter(|(_, sh)| **sh == Share::Whole)
                .map(|(p, _)| job_label(p)).collect::<Vec<_>>(),
        })),
        "attested": attested.iter().map(|a| {
            let mut u = json!({"testId": a.test_id, "project": a.project});
            if !a.stored {
                u["stored"] = false.into();
            }
            u
        }).collect::<Vec<_>>(),
        "attestErrors": attest_errors,
        "notAttested": not_attested,
        "pushed": pushed,
        "exitCode": code,
    });
    let path = args
        .audit_log
        .unwrap_or_else(|| root.join(format!(".vci/out/audit-{now}.json")));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&log)?)?;
    eprintln!("vci ci: audit log written to {path}");
    Ok(code)
}

/// A warning for the log and, on GitHub Actions, an annotation (a workflow
/// command: one line, `%`, CR and LF escaped).
fn github_warning(msg: &str) {
    let escaped = msg
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A");
    println!("::warning title=vci::{escaped}");
}

/// `--partition`: what this partition runs, after the plan (stdout).
fn print_split(res: &crate::plan::PlanResult, s: &Split) {
    let part = s.part;
    println!(
        "partition {part}: {} of {} units to run",
        s.units(),
        s.total()
    );
    // Each job lists on its own and cannot know whether another one listed
    // what it could not: it runs that whole (fail open), so those tests may
    // run in more than one job but never in none.
    if res.projects.is_empty() {
        github_warning(&format!(
            "partition {part}: no project could be read: everything runs in this partition (as in every partition that cannot read one)"
        ));
    }
    for (p, share) in res.projects.iter().zip(&s.shares) {
        let label = if res.multi {
            job_label(p)
        } else {
            "the project".to_owned()
        };
        if *share == Share::Whole {
            github_warning(&format!(
                "partition {part}: {label} runs everything and its test files could not be listed: it runs whole in this partition (as in every partition that cannot list it)"
            ));
        }
    }
}

/// What `vci ci` runs of project `i` of the plan.
enum Work {
    /// Every test of the project (it runs everything).
    All,
    /// These units (indexes into the plan's files), of `.1` units the
    /// project runs over all partitions (without `--partition`: the same).
    Units(Vec<usize>, usize),
}

fn work(res: &crate::plan::PlanResult, i: usize, split: Option<&Split>) -> Work {
    match split.and_then(|s| s.shares.get(i)) {
        Some(Share::Whole) => Work::All,
        Some(Share::Units { mine, of }) => Work::Units(mine.clone(), *of),
        None if res.run_all.is_some() || res.projects[i].run_all.is_some() => Work::All,
        None => {
            let units: Vec<usize> = res
                .files
                .iter()
                .enumerate()
                .filter(|(_, f)| f.project_idx == i && !f.skip)
                .map(|(k, _)| k)
                .collect();
            let n = units.len();
            Work::Units(units, n)
        }
    }
}

/// `vci ci`'s line for a project with units to run (`what`: ` of <label>
/// (<adapter>)` or empty; `how`: e.g. `attesting`).
fn running_line(n: usize, of: usize, what: &str, split: Option<&Split>, how: &str) -> String {
    match split {
        None if how.is_empty() => format!("vci ci: running {n} test file(s){what}"),
        None => format!("vci ci: running {n} test file(s){what} ({how})"),
        Some(s) => format!(
            "vci ci: running {n} of {of} test file(s){what} (partition {}{})",
            s.part,
            if how.is_empty() {
                String::new()
            } else {
                format!(", {how}")
            }
        ),
    }
}

/// `vci ci`'s line for a project with no unit to run here.
fn nothing_line(of: usize, what: &str, split: Option<&Split>) -> String {
    match split {
        Some(s) if of > 0 => format!(
            "vci ci: none of the {of} test file(s){what} to run is in partition {}; nothing to run here",
            s.part
        ),
        _ => format!(
            "vci ci: every test file{what} is covered by a valid attestation; nothing to run"
        ),
    }
}

/// The label `vci ci` prints for a project of a multi-project plan.
fn job_label(p: &crate::plan::ProjectPlan) -> String {
    if p.name.is_empty() {
        p.path.clone()
    } else {
        p.name.clone()
    }
}

/// What [`run_attested`] did.
enum Attempt {
    /// The tests ran with the collectors (`RunOutcome::unrun`: those that
    /// could not).
    Ran(crate::run::RunOutcome),
    /// Nothing ran: attesting is not possible or not allowed here (why).
    NotAttested(String),
}

/// `vci ci --key`: run what the plan leaves through `vci run`'s code path
/// (collectors on, inputs recorded, attestations signed and stored). Every
/// unit of a project that runs everything (`run_all`) is attested: that is
/// the run the next commit's plan reuses. An `Err` means nothing ran.
/// How `vci ci` attests: `--key` or `--oidc`.
enum AttestWith<'a> {
    Key(&'a Utf8Path),
    /// The Sigstore instance.
    Oidc(&'a str),
}

fn run_attested(
    res: &crate::plan::PlanResult,
    how: AttestWith<'_>,
    ttl: &str,
    split: Option<&Split>,
    mode: StoreMode,
) -> Result<Attempt> {
    let Some(config) = res.config.clone().filter(|_| !res.projects.is_empty()) else {
        return Ok(Attempt::NotAttested("no project could be read".into()));
    };
    // A key that cannot be read (or a job without an OIDC token) fails
    // before anything runs.
    let keyless;
    let signing = match how {
        AttestWith::Key(key) => {
            let signing = crate::keys::load(key).with_context(|| format!("--key {key}"))?;
            if let Some(why) = attest_refusal(res, &signing.blob) {
                return Ok(Attempt::NotAttested(why));
            }
            crate::run::Signing::Key(Some(key))
        }
        AttestWith::Oidc(instance) => {
            keyless = crate::run::keyless_signer(instance)?;
            if let Some(why) = keyless_attest_refusal(res, keyless.identity()) {
                return Ok(Attempt::NotAttested(why));
            }
            crate::run::Signing::Oidc(&keyless)
        }
    };
    let multi = res.projects.len() > 1;
    let mut units: std::collections::BTreeMap<usize, Option<std::collections::BTreeSet<String>>> =
        Default::default();
    for (i, p) in res.projects.iter().enumerate() {
        let what = if multi {
            format!(" of {} ({})", job_label(p), p.adapter)
        } else {
            String::new()
        };
        let (ix, of) = match work(res, i, split) {
            Work::All => {
                eprintln!("vci ci: running all tests{what} (attesting)");
                units.insert(i, None);
                continue;
            }
            Work::Units(ix, of) => (ix, of),
        };
        let ids: std::collections::BTreeSet<String> =
            ix.iter().map(|&k| res.files[k].test_id.clone()).collect();
        if ids.is_empty() {
            eprintln!("{}", nothing_line(of, &what, split));
        } else {
            eprintln!("{}", running_line(ids.len(), of, &what, split, "attesting"));
            units.insert(i, Some(ids));
        }
    }
    if units.is_empty() {
        return Ok(Attempt::Ran(Default::default()));
    }
    let (repo, root) = open_repo()?;
    crate::run::run_units(
        repo,
        root,
        config,
        crate::run::Selection::Units(units),
        signing,
        ttl,
        None,
        mode,
    )
    .map(Attempt::Ran)
}

/// How `vci ci` uses the store: on a store whose writes every machine sees
/// at once ([`vci_store::Caps::shared_writes`]), it signs but stores
/// nothing unless `--push` was given, so that, as with git-meta, nothing
/// leaves a CI job without `--push` (docs/STORE-BACKENDS.md section 7).
pub(crate) fn store_mode(shared_writes: bool, push: bool) -> StoreMode {
    if shared_writes && !push {
        StoreMode::SignOnly
    } else {
        StoreMode::Write
    }
}

/// [`attest_refusal`] for `vci ci --oidc`: the job's identity signs as the
/// principals of the base identities.toml entries it matches. An identity
/// that matches none attests (nothing will trust it), with a warning.
fn keyless_attest_refusal(
    res: &crate::plan::PlanResult,
    identity: &vci_attest::keyless::CertIdentity,
) -> Option<String> {
    // The base commit's identities (as the plan read them).
    let principals = res
        .base_commit
        .as_deref()
        .and_then(|base| {
            let (repo, _) = open_repo().ok()?;
            let bytes = repo
                .show_file(base, vci_attest::keyless::IDENTITIES_FILE)
                .ok()??;
            vci_attest::keyless::Identities::parse(std::str::from_utf8(&bytes).ok()?).ok()
        })
        .map(|ids| ids.principals(identity));
    if principals.as_ref().is_some_and(Vec::is_empty) {
        github_warning(&format!(
            "this job's identity ({}) matches no [[identity]] in the base commit's {}: its attestations will not be trusted",
            identity.describe(),
            vci_attest::keyless::IDENTITIES_FILE
        ));
    }
    let off: Vec<&crate::plan::ProjectPlan> =
        res.projects.iter().filter(|p| !p.on_no_skip_ref).collect();
    if off.is_empty() {
        return None;
    }
    let Some(principals) = principals else {
        return Some(format!(
            "the current ref does not match policy.no_skip_refs and the base commit's {} could not be read, so whom this job signs as is unknown",
            vci_attest::keyless::IDENTITIES_FILE
        ));
    };
    for p in off {
        if let Some(principal) = principals
            .iter()
            .find(|pr| p.no_skip_refs_except.contains(pr) && !p.attest_on_any_ref.contains(pr))
        {
            return Some(format!(
                "this job's identity ({}) signs as {principal}, which policy.no_skip_refs_except{} lets skip on policy.no_skip_refs (e.g. main), but the current ref does not match policy.no_skip_refs: attestations made here would let main skip tests that never ran on main. Narrow that [[identity]] (ref, event) to main, or list {principal} in policy.attest_on_any_ref",
                identity.describe(),
                if res.multi {
                    format!(" of {}", job_label(p))
                } else {
                    String::new()
                }
            ));
        }
    }
    None
}

/// Why `vci ci --key` must not attest here, if it must not: the key signs as
/// a principal that `policy.no_skip_refs_except` lets skip on
/// `policy.no_skip_refs` (main), and the current ref does not match
/// `no_skip_refs` (a pull request, a feature branch). Such a run executes
/// code main never ran (the branch's tests, dependencies, workflow), and
/// main would skip those units after a merge on the strength of it. Also
/// refused off those refs when the base commit's allowed_signers cannot be
/// read (whom the key signs as is unknown).
///
/// `policy.attest_on_any_ref` names the principals this does not apply to:
/// a pull request's run then attests with them, and the protected refs
/// skip what it ran (the repository's own pull requests, a repository
/// secret forks never get, authors trusted with that).
///
/// This is a guard against a misconfigured workflow, not a security
/// boundary: a branch that can read the key can sign anything with it. The
/// boundary is not handing the key to such runs (a secret of a GitHub
/// Environment restricted to the default branch).
fn attest_refusal(res: &crate::plan::PlanResult, key_blob: &[u8]) -> Option<String> {
    let off: Vec<&crate::plan::ProjectPlan> =
        res.projects.iter().filter(|p| !p.on_no_skip_ref).collect();
    if off.is_empty() {
        return None;
    }
    let Some(allowed) = &res.allowed else {
        return Some(
            "the current ref does not match policy.no_skip_refs and the base commit's allowed_signers could not be read, so whom the key signs as is unknown".into(),
        );
    };
    let principals: Vec<&str> = allowed
        .entries()
        .iter()
        .filter(|e| !e.cert_authority && e.key.to_bytes().is_ok_and(|b| b == key_blob))
        .map(|e| e.principals.as_str())
        .collect();
    for p in off {
        if let Some(principal) = principals.iter().find(|pr| {
            p.no_skip_refs_except.iter().any(|x| x == *pr)
                && !p.attest_on_any_ref.iter().any(|x| x == *pr)
        }) {
            return Some(format!(
                "the key signs as {principal}, which policy.no_skip_refs_except{} lets skip on policy.no_skip_refs (e.g. main), but the current ref does not match policy.no_skip_refs: attestations made here would let main skip tests that never ran on main. Pass this key only to runs on main (a GitHub Environment secret restricted to the default branch), or give other refs a key whose principal is not in no_skip_refs_except",
                if res.multi {
                    format!(" of {}", job_label(p))
                } else {
                    String::new()
                }
            ));
        }
    }
    None
}

/// `vci ci` without `--key`: run what the plan leaves with the adapters'
/// plain runs (no collectors, nothing signed); with `only`, of those
/// projects only; with `split`, this partition's share. Returns the exit
/// code.
fn run_plain(
    res: &crate::plan::PlanResult,
    root: &Utf8Path,
    only: Option<&std::collections::BTreeSet<usize>>,
    split: Option<&Split>,
) -> Result<i32> {
    // What to run, per project. With no project information at all (the
    // repository layout could not be read), run the default project.
    // (label, adapter, child env, files to run; None = everything, of how
    // many over all partitions)
    type Job = (
        String,
        Box<dyn Adapter>,
        vci_adapter::ChildEnv,
        Option<(Vec<String>, usize)>,
    );
    let mut jobs: Vec<Job> = Vec::new();
    // (In every partition: none can know whether another read the layout.)
    if res.projects.is_empty() && only.is_none() {
        let adapter = vci_adapter::adapter_for("vitest", root)?;
        jobs.push(("default project".into(), adapter, None, None));
    }
    let multi = res.projects.len() > 1;
    for (i, p) in res.projects.iter().enumerate() {
        if only.is_some_and(|o| !o.contains(&i)) {
            continue;
        }
        let label = job_label(p);
        let files = match work(res, i, split) {
            Work::All => None,
            Work::Units(ix, of) => {
                let run: Vec<String> = ix.iter().map(|&k| res.files[k].file.clone()).collect();
                // node-test: when nothing of the project is skipped, its test
                // script runs as is (its own file set, `npm run test`); not
                // when a partition runs a share of it.
                if split.is_none()
                    && p.adapter == "node-test"
                    && !run.is_empty()
                    && !res.skipped().any(|f| f.project_idx == i)
                {
                    None
                } else {
                    Some((run, of))
                }
            }
        };
        let adapter = vci_adapter::adapter_for_with(&p.adapter, &p.dir, &p.adapter_options)?;
        let env = p.child_env.as_ref().and_then(|c| c.to_child_env());
        jobs.push((label, adapter, env, files));
    }
    let mut code: Option<i32> = Some(0);
    let multi = jobs.len() > 1 || multi;
    for (label, adapter, env, files) in &jobs {
        let what = if multi {
            format!(" of {label} ({})", adapter.name())
        } else {
            String::new()
        };
        let c = match files {
            None => {
                eprintln!("vci ci: running all tests{what}");
                adapter.run_plain(&[], env)?
            }
            Some((run, of)) if run.is_empty() => {
                eprintln!("{}", nothing_line(*of, &what, split));
                Some(0)
            }
            Some((run, of)) => {
                eprintln!("{}", running_line(run.len(), *of, &what, split, ""));
                adapter.run_plain(run, env)?
            }
        };
        match (code, c) {
            (Some(0), c) => code = c,
            (Some(_), None) => code = None,
            _ => {}
        }
    }
    Ok(code.unwrap_or(1))
}

/// `vci verify`: the envelope's signature against the trust root, its
/// predicate, expiry, and the input manifest it records: inline (before vci
/// 1.9.0) or the one it references, read from `--manifest FILE` or else
/// from the local git-meta store, whose recomputed root must be the signed
/// input root.
pub fn verify(
    envelope_path: &Utf8Path,
    trust: VerifyTrust<'_>,
    base_ref: Option<&str>,
    manifest_file: Option<&Utf8Path>,
    print_envelope: bool,
) -> Result<i32> {
    let _s = vci_core::span!(info, "vci.cmd.verify");
    let bytes = if envelope_path == "-" {
        let mut v = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut v)?;
        v
    } else {
        std::fs::read(envelope_path).with_context(|| format!("reading {envelope_path}"))?
    };
    // A format-3 record (the text frame a store holds since 2.9) is
    // verified through the DSSE envelope rebuilt from it: the statement
    // bytes exactly as signed and the signature re-armored, so that the
    // checks below see what they see for a stored envelope. Its
    // descriptor is kept for the manifest line. An envelope's bytes are
    // used as read, as before.
    let (bytes, descriptor) = match decode_record(&bytes) {
        Ok(Record::FormatThree(frame)) => (frame.to_stored_json(), Some(frame.descriptor)),
        // An envelope, or no record at all: the envelope parser says why.
        Ok(Record::FormatOne(_)) | Err(_) => (bytes, None),
    };
    if print_envelope {
        use std::io::Write as _;
        Envelope::from_json(&bytes).with_context(|| format!("{envelope_path} is not a record"))?;
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)?;
        if !bytes.ends_with(b"\n") {
            out.write_all(b"\n")?;
        }
        return Ok(0);
    }
    let now = now_unix();
    let mut note = None;
    let keyless = vci_attest::keyless::material_from_json(&bytes)?;
    if let Some((why, source)) = trust.unpinned(keyless.is_some()) {
        println!("INVALID: {why}");
        println!("  trust root: {source}");
        return Ok(1);
    }
    let (verified, source) = match keyless {
        Some(m) => {
            let env = Envelope::from_json(&bytes)?;
            let (ids, ids_source) = trust_file(
                trust.identities,
                vci_attest::keyless::IDENTITIES_FILE,
                base_ref,
            )?;
            let (root, root_source) = trust_file(
                trust.trusted_root,
                vci_attest::keyless::TRUSTED_ROOT_FILE,
                base_ref,
            )?;
            let ids = vci_attest::keyless::Identities::parse(&ids)
                .map_err(anyhow::Error::msg)
                .with_context(|| ids_source.clone())?;
            let root = vci_attest::keyless::TrustedRoot::parse(&root)
                .map_err(anyhow::Error::msg)
                .with_context(|| root_source.clone())?;
            let r = vci_attest::keyless::verify_keyless(&env, &m, &ids, &root, now).map(|k| {
                note = Some(format!(
                    "  keyless: signed at {} (timestamp by {}){}",
                    rfc3339(k.timestamp.time),
                    k.timestamp.authority,
                    k.identity
                        .run
                        .as_deref()
                        .map(|r| format!(", run {r}"))
                        .unwrap_or_default()
                ));
                k.verified
            });
            (r, format!("{ids_source}, {root_source}"))
        }
        None => verify_ssh(&bytes, trust.allowed_signers, base_ref, now)?,
    };
    match verified {
        Err(e) => {
            println!("INVALID: {e}");
            println!("  trust root: {source}");
            Ok(1)
        }
        Ok(v) => verified_details(v, &source, note, manifest_file, now, descriptor.as_deref()),
    }
}

/// Where `vci verify` reads trust from (default: the files at `--base-ref`,
/// or HEAD). Trust given on the command line is the only trust: once any of
/// these is given, an envelope whose kind needs a file that was not given is
/// INVALID instead of trusted on the repository's files.
pub struct VerifyTrust<'a> {
    pub allowed_signers: Option<&'a Utf8Path>,
    pub identities: Option<&'a Utf8Path>,
    pub trusted_root: Option<&'a Utf8Path>,
}

impl VerifyTrust<'_> {
    /// Why an envelope (keyless or SSH-signed) cannot be verified with the
    /// trust pinned on the command line, and the files that were given;
    /// `None` when the trust it needs was given, or none was (the
    /// repository's files are then used).
    fn unpinned(&self, keyless: bool) -> Option<(String, String)> {
        let given: Vec<String> = [
            ("--allowed-signers", self.allowed_signers),
            ("--identities", self.identities),
            ("--trusted-root", self.trusted_root),
        ]
        .into_iter()
        .filter_map(|(flag, p)| p.map(|p| format!("{flag} {p}")))
        .collect();
        if given.is_empty() {
            return None;
        }
        let missing: Vec<&str> = if keyless {
            [
                ("--identities", self.identities),
                ("--trusted-root", self.trusted_root),
            ]
            .into_iter()
            .filter(|(_, p)| p.is_none())
            .map(|(flag, _)| flag)
            .collect()
        } else if self.allowed_signers.is_none() {
            vec!["--allowed-signers"]
        } else {
            Vec::new()
        };
        if missing.is_empty() {
            return None;
        }
        let kind = if keyless {
            "signed keylessly (Sigstore), which --identities and --trusted-root trust"
        } else {
            "SSH-signed, which --allowed-signers trusts"
        };
        Some((
            format!(
                "the envelope is {kind}; trust was pinned on the command line without {} (the repository's files are not used then)",
                missing.join(" and ")
            ),
            given.join(", "),
        ))
    }
}

/// A trust file's text and a description of where it came from: `explicit`,
/// else `file` at `base_ref` (or HEAD).
fn trust_file(
    explicit: Option<&Utf8Path>,
    file: &str,
    base_ref: Option<&str>,
) -> Result<(String, String)> {
    match explicit {
        Some(p) => Ok((
            std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
            p.to_string(),
        )),
        None => {
            let (repo, _) = open_repo()?;
            let rev = base_ref.unwrap_or("HEAD");
            let sha = repo.resolve(rev)?;
            let b = repo
                .show_file(&sha, file)?
                .with_context(|| format!("{file} is missing at {rev}"))?;
            Ok((String::from_utf8(b)?, format!("{file} at {rev} ({sha})")))
        }
    }
}

/// A verification's result and where its trust came from.
type Checked = (
    Result<vci_attest::Verified, vci_attest::VerifyError>,
    String,
);

/// `vci verify` of an SSH-signed envelope.
fn verify_ssh(
    bytes: &[u8],
    allowed_signers: Option<&Utf8Path>,
    base_ref: Option<&str>,
    now: i64,
) -> Result<Checked> {
    let _s = vci_core::span!(info, "vci.verify.ssh", bytes = bytes.len());
    let (text, source) = match allowed_signers {
        Some(p) => (
            std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
            p.to_string(),
        ),
        None => {
            let (repo, _) = open_repo()?;
            let rev = base_ref.unwrap_or("HEAD");
            let sha = repo.resolve(rev)?;
            let b = repo
                .show_file(&sha, ALLOWED_SIGNERS_FILE)?
                .with_context(|| format!("{ALLOWED_SIGNERS_FILE} is missing at {rev}"))?;
            (
                String::from_utf8(b)?,
                format!("{ALLOWED_SIGNERS_FILE} at {rev} ({sha})"),
            )
        }
    };
    let allowed = AllowedSigners::parse(&text)?;
    let env = Envelope::from_json(bytes)?;
    Ok((verify_envelope(&env, &allowed, now), source))
}

/// `vci verify`'s report of a verified envelope; the exit code. A v2
/// predicate (a format-3 record, whose `descriptor` is the frame's) is
/// reported through the same lines, read from the resolved view over the
/// hdr and tables objects of the repository's store.
fn verified_details(
    v: vci_attest::Verified,
    source: &str,
    note: Option<String>,
    manifest_file: Option<&Utf8Path>,
    now: i64,
    descriptor: Option<&[u8]>,
) -> Result<i32> {
    println!("VALID signature by {} ({})", v.principal, v.fingerprint);
    println!("  trust root: {source}");
    if let Some(n) = note {
        println!("{n}");
    }
    println!("  predicateType: {}", v.statement.predicate_type);
    if v.statement.predicate_type == vci_core::PREDICATE_TYPE_V2 {
        return verified_details_v2(&v, manifest_file, now, descriptor);
    }
    match serde_json::from_value::<VciPredicate>(v.statement.predicate.clone()) {
        Ok(p) => {
            println!("  test: {}", p.core.test_id);
            println!("  repo id: {}", p.core.repo_id);
            println!("  commit: {} (dirty: {})", p.core.commit, p.core.tree_dirty);
            println!(
                "  result: {} ({} tests)",
                p.core.result.state, p.core.result.tests
            );
            println!("  input root: {}", p.core.input_root);
            let manifest_ok = match verify_manifest(&p, manifest_file) {
                Ok(line) => {
                    println!("  manifest: {line}");
                    true
                }
                Err(line) => {
                    println!("  manifest: INVALID: {line}");
                    false
                }
            };
            let expired = parse_rfc3339(&p.core.expires_at)
                .map(|e| e <= now)
                .unwrap_or(true);
            println!(
                "  issued {}, expires {}{}",
                p.core.issued_at,
                p.core.expires_at,
                if expired { " (EXPIRED)" } else { "" }
            );
            Ok(if expired || !manifest_ok { 1 } else { 0 })
        }
        Err(e) => {
            println!("  predicate is not a vci test predicate: {e}");
            Ok(1)
        }
    }
}

/// The run's hdr, tables and shape objects as `vci verify` needs them for
/// a v2 predicate, read from the repository's store (the shape is the
/// descriptor's, when a descriptor is at hand); or why they could not be.
struct RunObjects {
    hdr: Vec<u8>,
    tables: Vec<u8>,
    /// `None` without a descriptor; otherwise the shape's bytes, or why
    /// they could not be taken (missing, or not the id's bytes), which
    /// fails the manifest line alone: the hdr and tables still resolve.
    shape: Option<Result<Vec<u8>, String>>,
}

fn run_objects(
    p: &vci_core::VciPredicateV2,
    descriptor: Option<&[u8]>,
) -> Result<RunObjects, String> {
    let shape_id = descriptor
        .map(|d| {
            vci_core::Descriptor::shape_id(d)
                .map(|id| vci_core::objects::hex32(&id))
                .map_err(|e| format!("the record's descriptor: {e}"))
        })
        .transpose()?;
    let (repo, _) = open_repo().map_err(|e| {
        format!("the hdr and tables objects are in the repository's attestation store, and {e:#}")
    })?;
    let store = crate::store::for_repo(&repo);
    let mut ids: Vec<&str> = vec![&p.hdr, &p.tables];
    ids.extend(shape_id.as_deref());
    if store.caps().lazy_values {
        // Fetched lazily (see `vci fetch`); a failure reads as not fetched.
        let _ = store.prefetch(Prefetch::Objects { ids: &ids });
    }
    let got = store.get_objects(&ids).map_err(|e| {
        format!(
            "reading the run's objects from the {} store: {e}",
            store.kind()
        )
    })?;
    // Every object is taken by the id asked for, recomputed over the bytes
    // the store returned (docs/CONTRACTS.md: a reader recomputes the id of
    // every object it loads), never by the store's own id column alone:
    // the hdr and tables are checked again by `Context::decode`, the shape
    // nowhere else.
    let take = |id: &str, what: &str| {
        let o = got.iter().find(|o| o.id == id).ok_or_else(|| {
            format!(
                "the {what} object {id} is not in the {} store{}",
                store.kind(),
                if store.caps().lazy_values {
                    " (run `vci fetch`)"
                } else {
                    ""
                }
            )
        })?;
        let found = vci_core::objects::hex32(&vci_core::object_id(&o.bytes));
        if found != id {
            return Err(format!(
                "the {what} object {id} is corrupt (its BLAKE3 is {found})"
            ));
        }
        Ok(o.bytes.clone())
    };
    Ok(RunObjects {
        hdr: take(&p.hdr, "hdr")?,
        tables: take(&p.tables, "tables")?,
        shape: shape_id.as_deref().map(|id| take(id, "shape")),
    })
}

/// [`verified_details`] of a v2 predicate: the same lines, from the
/// resolved view over the run's objects; the manifest line from
/// `--manifest FILE` (the compact JSON of the resolved manifest with its
/// hashes, whose root must be the signed input root) or, without one,
/// the set the descriptor resolves to against the run's shape and tables
/// (the root is not recomputed then: the attested hashes are in no
/// signed object).
fn verified_details_v2(
    v: &vci_attest::Verified,
    manifest_file: Option<&Utf8Path>,
    now: i64,
    descriptor: Option<&[u8]>,
) -> Result<i32> {
    let p = match serde_json::from_value::<vci_core::VciPredicateV2>(v.statement.predicate.clone())
    {
        Ok(p) => p,
        Err(e) => {
            println!("  predicate is not a vci test predicate (v2): {e}");
            return Ok(1);
        }
    };
    let input_root = v
        .statement
        .subject
        .first()
        .and_then(|s| s.digest.get("blake3"))
        .cloned()
        .unwrap_or_default();
    println!("  test: {}", p.test_id);
    let objects = run_objects(&p, descriptor);
    let ctx = objects
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|o| vci_core::Context::decode(&p, &o.hdr, &o.tables).map_err(|e| e.to_string()));
    let resolved = ctx
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|c| c.resolve(&p, &input_root).map_err(|e| e.to_string()));
    match &resolved {
        Ok(r) => println!("  repo id: {}", r.repo_id()),
        Err(why) => println!("  repo id: (in the hdr object {}: {why})", p.hdr),
    }
    println!("  commit: {} (dirty: {})", p.commit, p.tree_dirty);
    println!("  result: {} ({} tests)", p.result.state, p.result.tests);
    println!("  input root: {input_root}");
    let manifest_ok =
        match verify_manifest_v2(&input_root, manifest_file, descriptor, &objects, &ctx) {
            Ok(line) => {
                println!("  manifest: {line}");
                true
            }
            Err(line) => {
                println!("  manifest: INVALID: {line}");
                false
            }
        };
    let expired = parse_rfc3339(&p.expires_at)
        .map(|e| e <= now)
        .unwrap_or(true);
    println!(
        "  issued {}, expires {}{}",
        p.issued_at,
        p.expires_at,
        if expired { " (EXPIRED)" } else { "" }
    );
    Ok(if expired || !manifest_ok || resolved.is_err() {
        1
    } else {
        0
    })
}

/// The manifest line of a v2 predicate ([`verified_details_v2`]).
fn verify_manifest_v2(
    input_root: &str,
    file: Option<&Utf8Path>,
    descriptor: Option<&[u8]>,
    objects: &Result<RunObjects, String>,
    ctx: &Result<vci_core::Context, String>,
) -> Result<String, String> {
    let _s = vci_core::span!(info, "vci.verify.manifest_v2");
    if let Some(f) = file {
        let bytes = std::fs::read(f).map_err(|e| format!("reading {f}: {e}"))?;
        let m = vci_core::InputManifest::from_compact(&bytes)
            .or_else(|e| serde_json::from_slice(&bytes).map_err(|_| e))
            .map_err(|e| format!("{f}: {e}"))?;
        let root = m.root();
        if root != input_root {
            return Err(format!(
                "{f}: its root {root} is not the signed input root {input_root}"
            ));
        }
        return Ok(format!(
            "{} entries, {} externals, {} env (root verified; {f})",
            m.entries.len(),
            m.externals.len(),
            m.env.len()
        ));
    }
    let Some(d) = descriptor else {
        return Err(
            "the envelope was given without its record's descriptor (pass the format-3 record, or --manifest FILE)"
                .to_owned(),
        );
    };
    let ctx = ctx.as_ref().map_err(Clone::clone)?;
    let shape_bytes = objects
        .as_ref()
        .map_err(Clone::clone)?
        .shape
        .as_ref()
        .ok_or_else(|| "the shape object could not be read".to_owned())?
        .as_deref()
        .map_err(Clone::clone)?;
    let shape = vci_core::Shape::decode(shape_bytes).map_err(|e| format!("shape object: {e}"))?;
    let descriptor =
        vci_core::Descriptor::decode(d, &ctx.tables).map_err(|e| format!("descriptor: {e}"))?;
    let m = descriptor
        .resolve(&shape, &ctx.tables)
        .map_err(|e| format!("descriptor: {e}"))?;
    Ok(format!(
        "{} entries, {} externals, {} env (set resolved from the run's shape object; root not recomputed: the attested hashes are in no signed object, pass --manifest FILE with the manifest)",
        m.set.len(),
        m.externals.len(),
        m.env.len()
    ))
}

/// `vci init --oidc`: `.vci/identities.toml` trusting this repository's
/// workflow runs on its default branch (pushes) as principal
/// `github-actions`, and the Sigstore trust root from `gh attestation
/// trusted-root`. An existing identities.toml is left alone; the trust root
/// is refreshed.
fn init_oidc(root: &Utf8Path) -> Result<()> {
    use vci_attest::keyless::{IDENTITIES_FILE, TRUSTED_ROOT_FILE};
    let ids = root.join(IDENTITIES_FILE);
    if ids.exists() {
        eprintln!("vci init: {ids} exists, leaving it alone");
    } else {
        let repository = git_out(root, &["remote", "get-url", "origin"])
            .as_deref()
            .and_then(github_repository)
            .context("vci init --oidc: origin is not a GitHub repository (owner/name could not be read from its URL)")?;
        let branch = git_out(
            root,
            &["symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD"],
        )
        .and_then(|b| b.strip_prefix("origin/").map(str::to_owned))
        .unwrap_or_else(|| "main".to_owned());
        let workflows: Vec<String> = std::fs::read_dir(root.join(".github/workflows"))
            .map(|d| {
                d.filter_map(|e| e.ok()?.file_name().into_string().ok())
                    .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
                    .collect()
            })
            .unwrap_or_default();
        let workflow = match workflows.as_slice() {
            [one] => format!(".github/workflows/{one}"),
            _ => ".github/workflows/*".to_owned(),
        };
        let text = format!(
            "# CI identities whose keyless attestations (vci ci --oidc) are trusted, read\n\
             # from the base commit like allowed_signers. Every field must match the\n\
             # certificate Fulcio issued for the job's OIDC token; workflow, ref, event,\n\
             # environment and runner_environment are globs. The principal is the name\n\
             # policy lists use (no_skip_refs_except, attest_on_any_ref).\n\
             [[identity]]\n\
             principal = \"github-actions\"\n\
             issuer = \"https://token.actions.githubusercontent.com\"\n\
             repository = {}\n\
             workflow = {}{}\n\
             ref = {}\n\
             event = \"push\"\n",
            toml_str(&repository),
            toml_str(&workflow),
            if workflows.len() == 1 {
                ""
            } else {
                "   # narrow this to the workflow that runs vci ci --oidc"
            },
            toml_str(&format!("refs/heads/{branch}")),
        );
        vci_attest::keyless::Identities::parse(&text).map_err(anyhow::Error::msg)?;
        std::fs::create_dir_all(ids.parent().expect("has parent"))?;
        std::fs::write(&ids, text)?;
        eprintln!(
            "vci init: wrote {ids} ({repository}, {workflow}, refs/heads/{branch}, principal github-actions)"
        );
    }
    let trust = root.join(TRUSTED_ROOT_FILE);
    match std::process::Command::new("gh")
        .args(["attestation", "trusted-root"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8(o.stdout).context("gh attestation trusted-root")?;
            vci_attest::keyless::TrustedRoot::parse(&text)
                .map_err(anyhow::Error::msg)
                .context("gh attestation trusted-root printed no usable trust root")?;
            std::fs::write(&trust, text)?;
            eprintln!("vci init: wrote {trust} (gh attestation trusted-root)");
        }
        r => {
            let why = match r {
                Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_owned(),
                Err(e) => e.to_string(),
            };
            eprintln!(
                "vci init: note: could not run `gh attestation trusted-root` ({why}); write {trust} with it before committing"
            );
        }
    }
    Ok(())
}

fn git_out(root: &Utf8Path, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new("git")
        .arg("-C")
        .arg(root.as_str())
        .args(args)
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    (o.status.success() && !s.is_empty()).then_some(s)
}

/// `owner/name` of a GitHub remote URL (`git@github.com:o/n.git`,
/// `https://github.com/o/n`, `ssh://git@github.com/o/n.git`).
fn github_repository(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("git@github.com:")
        .or_else(|| url.split_once("github.com/").map(|(_, r)| r))?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let mut parts = rest.split('/');
    let (o, n) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && !o.is_empty() && !n.is_empty()).then(|| format!("{o}/{n}"))
}

/// The input manifest of a verified predicate, as one line for `vci
/// verify`: what it holds and where it came from, or why it is not usable.
fn verify_manifest(p: &VciPredicate, file: Option<&Utf8Path>) -> Result<String, String> {
    let (m, source) = match (&p.core.manifest, &p.core.manifest_ref) {
        (Some(m), None) => (m.clone(), "inline".to_owned()),
        (None, Some(r)) if *r != p.core.input_root => {
            return Err(format!(
                "manifestRef {r} is not the input root {}",
                p.core.input_root
            ));
        }
        (None, Some(r)) => match file {
            Some(f) => {
                let bytes = std::fs::read(f).map_err(|e| format!("reading {f}: {e}"))?;
                // A file on top of a base (vci 2.1.8) reads the base from
                // the repository's store when there is one.
                let m = vci_core::InputManifest::from_compact_with(&bytes, |b| {
                    let (repo, _) = open_repo().map_err(|e| {
                        vci_core::ManifestError::Compact(format!("base manifest {b}: {e:#}"))
                    })?;
                    let store = crate::store::for_repo(&repo);
                    let _ = store.prefetch(Prefetch::Manifests { roots: &[b] });
                    match store.manifest(b) {
                        Ok(Some(s)) if s.error.is_none() => Ok(s.bytes),
                        _ => Err(vci_core::ManifestError::MissingBase(b.to_owned())),
                    }
                })
                .or_else(|e| serde_json::from_slice(&bytes).map_err(|_| e))
                .map_err(|e| format!("{f}: {e}"))?;
                (m, f.to_string())
            }
            None => {
                let (repo, _) = open_repo().map_err(|e| {
                    format!("manifest {r} is stored in the repository's git-meta store, and {e:#} (pass --manifest FILE)")
                })?;
                let store = crate::store::for_repo(&repo);
                // Fetched lazily (see `vci fetch`); a failure reads as not fetched.
                let _ = store.prefetch(Prefetch::Manifests {
                    roots: &[r.as_str()],
                });
                let stored = store.manifest(r);
                let m = crate::plan::load_manifest(&*store, r, stored, |b| store.manifest(b))
                    .map_err(|(what, actual)| format!("{what} ({actual})"))?;
                (
                    m,
                    format!("{} project {}", store.kind(), vci_store::manifest_key(r)),
                )
            }
        },
        (Some(_), Some(_)) => return Err("both manifest and manifestRef are set".to_owned()),
        (None, None) => return Err("neither manifest nor manifestRef is set".to_owned()),
    };
    let root = m.root();
    if root != p.core.input_root {
        return Err(format!(
            "{source}: its root {root} is not the signed input root {}",
            p.core.input_root
        ));
    }
    Ok(format!(
        "{} entries, {} externals, {} env (root verified; {source})",
        m.entries.len(),
        m.externals.len(),
        m.env.len()
    ))
}

pub fn init(
    key: Option<&Utf8Path>,
    principal: Option<String>,
    project: Option<String>,
    adapter_name: Option<String>,
    install: bool,
    meta_url: Option<String>,
    oidc: bool,
) -> Result<i32> {
    let (repo, root) = open_repo()?;
    let cfg_path = root.join(CONFIG_FILE);
    let adapter_name = adapter_name.unwrap_or_else(|| "vitest".into());
    if !vci_adapter::ADAPTERS.contains(&adapter_name.as_str()) {
        bail!("unsupported adapter {adapter_name:?}");
    }
    if cfg_path.exists() {
        eprintln!("vci init: {cfg_path} exists, leaving it alone");
    } else {
        let mut text = template_for(&adapter_name).to_owned();
        if let Some(p) = &project {
            text = text.replace("project = \".\"", &format!("project = {}", toml_str(p)));
        }
        crate::config::Config::parse(&text)?;
        std::fs::write(&cfg_path, text)?;
        eprintln!("vci init: wrote {cfg_path}");
    }
    let signers = root.join(ALLOWED_SIGNERS_FILE);
    std::fs::create_dir_all(signers.parent().expect("has parent"))?;
    let mut existing = std::fs::read_to_string(&signers).unwrap_or_default();
    if existing.is_empty() {
        existing.push_str("# principal namespaces=\"vci-attest\" key-type base64-key\n");
    }
    if let Some(k) = key {
        let sk = crate::keys::load(k)?;
        let principal = match principal {
            Some(p) => p,
            None => git_email(&root).unwrap_or_else(|| "vci@localhost".into()),
        };
        if principal.chars().any(char::is_whitespace) {
            bail!("principal must not contain whitespace");
        }
        if existing.contains(&sk.public) {
            eprintln!("vci init: key already in {signers}");
        } else {
            existing.push_str(&format!(
                "{principal} namespaces=\"vci-attest\" {}\n",
                sk.public
            ));
            eprintln!("vci init: added {principal} to {signers}");
        }
    }
    std::fs::write(&signers, existing)?;
    if crate::store::for_repo(&repo).kind() == "git-meta" {
        setup_git_meta(&repo, &root, meta_url.as_deref())?;
    }
    if oidc {
        init_oidc(&root)?;
    }

    let config = crate::ctx::working_tree_config(&root)?;
    let specs = config.project_specs();
    if specs.iter().any(|s| s.adapter == "pytest") {
        for s in specs.iter().filter(|s| s.adapter == "pytest") {
            let dir = root.join(&s.rel);
            if let Err(e) = vci_adapter::find_py_plugin(&dir) {
                eprintln!("vci init: note: {e}");
            }
        }
        if std::process::Command::new("uv")
            .arg("--version")
            .output()
            .map(|o| !o.status.success())
            .unwrap_or(true)
        {
            eprintln!(
                "vci init: note: the pytest adapter runs tests with `uv run --locked`; install uv"
            );
        }
    }
    if specs.iter().any(|s| s.adapter == "go")
        && std::process::Command::new(
            std::env::var_os(vci_adapter::GO_BIN_ENV)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "go".into()),
        )
        .arg("version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!(
            "vci init: note: the go adapter runs `go test`; install Go or set {} to the go binary",
            vci_adapter::GO_BIN_ENV
        );
    }
    if specs.iter().any(|s| s.adapter == "cargo")
        && std::process::Command::new(
            std::env::var_os(vci_adapter::CARGO_BIN_ENV)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "cargo".into()),
        )
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!(
            "vci init: note: the cargo adapter runs `cargo test`; install Rust or set {} to the cargo binary",
            vci_adapter::CARGO_BIN_ENV
        );
    }
    if specs.iter().any(|s| s.adapter == "rails") {
        for s in specs.iter().filter(|s| s.adapter == "rails") {
            let dir = root.join(&s.rel);
            if let Err(e) = vci_adapter::find_ruby_collector(&dir) {
                eprintln!("vci init: note: {e}");
            }
            if !dir.join("bin/rails").is_file() && !dir.join("spec").is_dir() {
                eprintln!(
                    "vci init: note: {} has no bin/rails; the rails adapter's project must be the Rails application root (or a Ruby project with RSpec and a spec/ directory)",
                    dir
                );
            }
            // Which runner: the setting, else detected (see the template).
            let opts = s.adapter_options();
            let adapter = vci_adapter::RailsAdapter::new(&dir).with_runner(opts.rails_runner);
            let has = |p: &str| adapter.runner_of(p);
            let runners = match (has("test/x_test.rb"), has("spec/x_spec.rb")) {
                (
                    Some(vci_adapter::RailsRunner::Minitest),
                    Some(vci_adapter::RailsRunner::Rspec),
                ) => "Minitest (test/**/*_test.rb) and RSpec (every other file RSpec lists)",
                (_, Some(vci_adapter::RailsRunner::Rspec)) => "RSpec",
                _ => "Minitest",
            };
            eprintln!(
                "vci init: {}: the rails adapter will run {runners} (set runner = \"minitest\" or \"rspec\" in vci.toml to choose)",
                s.rel
            );
        }
        if std::process::Command::new(
            std::env::var_os(vci_adapter::RUBY_BIN_ENV)
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "ruby".into()),
        )
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
        {
            eprintln!(
                "vci init: note: the rails adapter runs `ruby bin/rails test` and RSpec with Ruby; install the Ruby in .ruby-version or set {} to the ruby binary",
                vci_adapter::RUBY_BIN_ENV
            );
        }
    }
    for s in specs.iter().filter(|s| s.adapter == "node-test") {
        let dir = root.join(&s.rel);
        if let Err(e) = vci_adapter::find_node_test_collector(&dir) {
            eprintln!("vci init: note: {e} (needed by `vci run`, not by `vci ci`)");
        }
        let adapter = vci_adapter::NodeTestAdapter::new(&dir).with_options(s.node_test.clone());
        match adapter.invocation() {
            Ok(inv) => eprintln!(
                "vci init: {}: tests from {}: {}{}",
                s.rel,
                inv.source,
                inv.command_line(),
                if inv.patterns.is_empty() {
                    " (node:test's default patterns)"
                } else {
                    ""
                }
            ),
            Err(e) => eprintln!(
                "vci init: warning: {}: {e}; set test_script, or test_globs and node_args, in vci.toml",
                s.rel
            ),
        }
    }
    let vitest: Vec<_> = specs.iter().filter(|s| s.adapter == "vitest").collect();
    if vitest.is_empty() {
        let snippet = if specs.iter().all(|s| s.adapter == "node-test") {
            CI_SNIPPET_NODE_TEST
        } else if specs.iter().all(|s| s.adapter == "go") {
            CI_SNIPPET_GO
        } else if specs.iter().all(|s| s.adapter == "cargo") {
            CI_SNIPPET_CARGO
        } else if specs.iter().all(|s| s.adapter == "rails") {
            CI_SNIPPET_RAILS
        } else {
            CI_SNIPPET_PYTEST
        };
        println!("{COMMIT_HINT} GitHub Actions example:\n");
        println!("{snippet}");
        return Ok(0);
    }
    let project_dir = root.join(&vitest[0].rel);
    if install {
        let spec = std::env::var(vci_adapter::JS_PLUGIN_ENV)
            .ok()
            .filter(|s| !s.is_empty())
            .map(|p| format!("file:{p}"))
            .unwrap_or_else(|| "@vci/vitest".into());
        eprintln!("vci init: npm install --save-dev {spec} (in {project_dir})");
        match std::process::Command::new("npm")
            .args(["install", "--save-dev", &spec])
            .current_dir(&project_dir)
            .status()
        {
            Ok(s) if s.success() => {}
            Ok(s) => {
                eprintln!("vci init: warning: npm install failed ({s}); install {spec} yourself")
            }
            Err(e) => {
                eprintln!("vci init: warning: could not run npm ({e}); install {spec} yourself")
            }
        }
    }
    if vci_adapter::find_js_plugin(&project_dir).is_err() {
        eprintln!(
            "vci init: note: @vci/vitest not found; set {} or install it",
            vci_adapter::JS_PLUGIN_ENV
        );
    }
    println!("{COMMIT_HINT} GitHub Actions example:\n");
    println!("{CI_SNIPPET}");
    Ok(0)
}

const COMMIT_HINT: &str = "Commit vci.toml, .vci/allowed_signers and .git-meta.";

/// Point git-meta at the metadata remote: write `.git-meta` (the file
/// `git meta setup` reads) if there is none, and configure the local
/// metadata remote. Attestations are exchanged there on `refs/meta/main`.
fn setup_git_meta(repo: &vci_git::Repo, root: &Utf8Path, meta_url: Option<&str>) -> Result<()> {
    let file = root.join(SETUP_FILE);
    let existing = vci_git::meta::read_setup_url(&file)?;
    let origin = std::process::Command::new("git")
        .args(["-C", root.as_str(), "config", "--get", "remote.origin.url"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());
    match (
        &existing,
        meta_url.map(str::to_owned).or_else(|| origin.clone()),
    ) {
        (Some(u), _) => eprintln!("vci init: {file} exists (url: {u}), leaving it alone"),
        (None, Some(u)) => {
            std::fs::write(&file, format!("url: {u}\n"))?;
            eprintln!("vci init: wrote {file} (git-meta metadata remote: {u})");
        }
        (None, None) => {
            eprintln!(
                "vci init: note: no origin remote and no --meta-url; attestations stay local until a git-meta remote is configured (`git meta remote add <url>`)"
            );
            return Ok(());
        }
    }
    let store = AttestStore::new(repo);
    let before = store.remote_names().unwrap_or_default();
    match store.ensure_remote(meta_url) {
        Ok(name) => {
            eprintln!(
                "vci init: git-meta remote {name:?} configured; `vci push` / `vci fetch` (or `git meta push` / `git meta pull`) exchange attestations on refs/meta/main"
            );
            if !before.contains(&name)
                && let Some(note) = shared_config_note(repo, &name)
            {
                eprintln!("{note}");
            }
        }
        Err(e) => eprintln!("vci init: note: could not configure a git-meta remote: {e}"),
    }
    Ok(())
}

/// In a linked git worktree, a remote is written to the repository's shared
/// config (git keeps one `config` for all worktrees of a repository unless
/// `extensions.worktreeConfig` is used, and remotes are never per-worktree).
/// That is git's behaviour, but `vci init` run in a worktree then changes
/// the main checkout too: say so.
fn shared_config_note(repo: &vci_git::Repo, name: &str) -> Option<String> {
    let common = repo.linked_worktree_common_dir()?;
    Some(format!(
        "vci init: note: this is a linked git worktree: the remote {name:?} was added to the repository's shared config ({}), so every worktree of this repository (the main checkout included) now has it",
        common.join("config")
    ))
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn git_email(root: &Utf8Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["-C", root.as_str(), "config", "--get", "user.email"])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !s.is_empty()).then_some(s)
}

fn print_exchange_messages(warnings: &[String], notes: &[String]) {
    for n in notes {
        eprintln!("vci: note: {n}");
    }
    for w in warnings {
        eprintln!("vci: warning: {w}");
    }
}

/// Say which URL a metadata remote resolved without `--remote` points at:
/// it may come from `.git-meta` in the checkout.
fn print_default_remote(kind: &str, ex: &dyn Exchange, remote: Option<&str>, name: &str) {
    if remote.is_none()
        && let Some(location) = ex.remote_location(name)
    {
        eprintln!("vci: {kind} remote {name} is {location}");
    }
}

/// "local" or "shared", for the messages of a store without an exchange.
fn sharing(store: &dyn AttestationStore) -> &'static str {
    if store.caps().shared_writes {
        "shared"
    } else {
        "local"
    }
}

/// `scheme://user:secret@host/...` without the credentials.
pub(crate) fn redact_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let host_end = rest.find('/').unwrap_or(rest.len());
    match rest[..host_end].rfind('@') {
        Some(at) => format!("{scheme}://***@{}", &rest[at + 1..]),
        None => url.to_owned(),
    }
}

/// What `vci push` and `vci ci --push` do with `--remote` on a store that
/// has no remote ([`AttestationStore::exchange`] is `None`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnRemote {
    /// Refuse it (`vci push`, exit 2).
    Refuse,
    /// Warn and go on (`vci ci --push`: a workflow that changes store keeps
    /// working).
    Ignore,
}

pub fn push(remote: Option<&str>, rewrite_history: bool) -> Result<i32> {
    let (repo, root) = open_repo()?;
    let store = crate::store::for_repo(&repo);
    push_with_repo(
        Some((&repo, &root)),
        &*store,
        remote,
        rewrite_history,
        OnRemote::Refuse,
        None,
    )
}

/// `vci push`'s work (also `vci ci --push`): publish the store's local
/// writes through its exchange; a store without one says that there is
/// nothing to push.
#[cfg(test)]
fn push_with(
    store: &dyn AttestationStore,
    remote: Option<&str>,
    rewrite_history: bool,
    on_remote: OnRemote,
    base_ref: Option<&str>,
) -> Result<i32> {
    push_with_repo(None, store, remote, rewrite_history, on_remote, base_ref)
}

fn push_with_repo(
    repo_and_root: Option<(&vci_git::Repo, &Utf8Path)>,
    store: &dyn AttestationStore,
    remote: Option<&str>,
    rewrite_history: bool,
    on_remote: OnRemote,
    base_ref: Option<&str>,
) -> Result<i32> {
    let _s = vci_core::span!(info, "vci.cmd.push");
    let kind = store.kind();
    let Some(ex) = store.exchange() else {
        // A store that cannot be used (it could not be selected or opened,
        // or is unreachable) has not stored anything either: say so.
        store.status()?;
        if let Some(r) = remote {
            if on_remote == OnRemote::Refuse {
                return Err(StoreError::Unsupported {
                    backend: kind,
                    operation: "a remote",
                }
                .into());
            }
            eprintln!(
                "vci: warning: the {kind} store has no remote: --remote {} is ignored",
                redact_userinfo(r)
            );
        }
        if rewrite_history {
            return Err(StoreError::Unsupported {
                backend: kind,
                operation: "rewriting history",
            }
            .into());
        }
        eprintln!(
            "vci: nothing to push: the {kind} store is {}; attestations were stored when vci run made them",
            sharing(store)
        );
        return Ok(0);
    };
    drop_superseded(repo_and_root, store, base_ref);
    let auto = if rewrite_history {
        None
    } else {
        auto_rewrite(repo_and_root.map(|(r, _)| r), store)
    };
    let mode = match (rewrite_history, auto) {
        (true, _) => PushMode::RewriteHistory,
        (false, Some((threshold, _))) => PushMode::RewriteHistoryLongerThan(threshold),
        (false, None) => PushMode::Merge,
    };
    if let Some((threshold, commits)) = auto {
        eprintln!(
            "vci: the metadata history has {commits} commits, more than this job's limit of {threshold} ([store] history_max_commits and a share of half of it per job): publishing the store as one commit, unless another clone has since (VCI_STORE_AUTO_PRUNE=0 pushes on top)"
        );
        // The deletion records past their window go with it, as `vci prune`
        // drops them (published ones only).
        let owned_repo;
        let repo_ref = match repo_and_root {
            Some((r, _)) => Some(r),
            None => {
                owned_repo = open_repo().ok().map(|(r, _)| r);
                owned_repo.as_ref()
            }
        };
        if let Some(repo) = repo_ref
            && let Ok(d) = AttestStore::new(repo).drop_deletion_records()
            && d.dropped > 0
        {
            eprintln!(
                "vci: dropped {} of {} deletion record(s) older than {} hour(s) ([store] deletion_records_hours)",
                d.dropped,
                d.total,
                d.window_secs as f64 / 3600.0
            );
        }
    }
    let out = ex.push(remote, mode)?;
    if auto.is_some() {
        eprintln!(
            "vci: {}",
            if out.rewritten {
                "published the store as one commit"
            } else {
                "another clone had published the store as one commit since this one fetched: pushed on top of it"
            }
        );
    }
    let point = ex.exchange_point();
    print_default_remote(kind, ex, remote, &out.remote);
    print_exchange_messages(&out.warnings, &out.notes);
    match out.status {
        PushStatus::Pushed => {
            eprintln!("vci: pushed {kind} metadata ({point}) to {}", out.remote)
        }
        PushStatus::UpToDate => eprintln!(
            "vci: nothing to push: {}'s {point} already has every local attestation",
            out.remote
        ),
        PushStatus::NothingStored => eprintln!(
            "vci: nothing to push: no attestations are stored locally (run `vci run` first)"
        ),
        // The status is vci-store's, non-exhaustive: git-meta's push never
        // ends otherwise.
        _ => eprintln!("vci: push to {} finished", out.remote),
    }
    Ok(0)
}

/// How many of a unit's attestations by one signer a push keeps, the newest
/// first: `VCI_STORE_AUTO_PRUNE` (default 4; 0: every one, as before
/// 2.10.3).
fn auto_keep() -> usize {
    std::env::var("VCI_STORE_AUTO_PRUNE")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(AUTO_KEEP)
}
const AUTO_KEEP: usize = 4;

/// Check whether `path` exists (following symlinks, matching `Path::exists()`)
/// using `SYS_newfstatat` instead of `statx` on Linux x86_64/aarch64.
fn path_exists_no_statx(path: &std::path::Path) -> bool {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        match crate::externals::file_cache::lstat_nofollow_path(path) {
            Ok(st) if !st.is_symlink => true,
            Ok(_) => crate::externals::file_cache::stat_follow_path(path).is_ok(),
            Err(_) => false,
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        path.exists()
    }
}

/// What a push removes of the store before it publishes, so that the store
/// stays the size of what plans use with no `vci prune` run by hand or on a
/// schedule, all of it decided from keys and data already here (nothing is
/// fetched or read from the remote: a CI job's lazy clone does it in the
/// time it takes to list the keys). `VCI_STORE_AUTO_PRUNE=0` turns all of
/// it off. A failure is a warning: the store is no worse than before, and
/// the push goes on.
///
/// 1. (2.11) The attestations issued longer ago than the longest
///    `max_ttl` of `vci.toml` (the top-level one and every project's) in
///    the working tree, at the base commit (`base_ref`, as a plan resolves
///    it) and at every branch, remote-tracking branch and tag tip here,
///    from the key's issue time: under each of those policies each is
///    expired, or was signed for longer than it allows (refused); a plan
///    skips with neither. A branch's lower `max_ttl` does not shorten the
///    attestations its base or another branch here still accepts.
///    ([`expiry_cutoff`].)
/// 2. (2.10.3) Of each unit's attestations by one signer, the ones older
///    than the [`auto_keep`] newest, except one made on a tree some branch
///    or tag has at its tip, as `vci prune` keeps. A key that does not say
///    when it was issued (before vci 2.2) is left alone by both. vex, 8 to
///    12 November 2026: with the hourly job that ran `vci prune` switched
///    off, pull request jobs took the store from about 30,000 attestations
///    to 289,159 (125 of each Rails file), and a plan from 9 s to 400 s.
/// 3. (2.11) The format-3 objects no remaining record can name, the run
///    links of runs none of whose records remain, and the state objects of
///    runs issued longer ago than `[store] explain_hashes_days`
///    ([`AttestationStore::collect_objects`]; git-meta: `vci_git::gc`).
///    Before, only `vci prune` found such objects, by reading every
///    attestation, and its grace period counted from when a row was last
///    fetched, so a prune from a fresh clone removed none of them (vex, 14
///    November: 40,753 unreferenced objects, 39% of the store).
fn drop_superseded(
    repo_and_root: Option<(&vci_git::Repo, &Utf8Path)>,
    store: &dyn AttestationStore,
    base_ref: Option<&str>,
) {
    let keep = auto_keep();
    if keep == 0 {
        return;
    }
    let t = std::time::Instant::now();
    let owned;
    let (repo, root) = match repo_and_root {
        Some((r, p)) => (r, p),
        None => {
            let Ok(opened) = open_repo() else {
                return;
            };
            owned = opened;
            (&owned.0, owned.1.as_path())
        }
    };
    let all = match store.list_all() {
        Ok(a) => a,
        Err(e) => {
            eprintln!(
                "vci: warning: cannot list the store's attestations to remove superseded ones: {e}"
            );
            return;
        }
    };
    let total = all.len();
    let min_issued = all.iter().filter_map(|e| e.issued).min();
    // Fast path: without any issued attestation, nothing can expire or be
    // superseded, so skip both `expiry_cutoff` (reading `vci.toml` across
    // every ref tip) and `live_trees` (walking every ref tip commit).
    let mut expired: Vec<StoredEnvelope> = Vec::new();
    let mut doomed: Vec<StoredEnvelope> = Vec::new();
    let mut expiry: Option<(i64, String)> = None;
    if let Some(oldest_issued) = min_issued {
        let now = now_unix();
        // `expiry_cutoff` takes the longest `max_ttl` across the working tree,
        // base commit, and every ref tip, so `full_cutoff <= wt_cutoff` (or
        // `None`). If the working-tree `vci.toml` fails to parse (`None`), or
        // every attestation is newer than `wt_cutoff`, no attestation can
        // expire under any ref tip's policy.
        let wt_file = crate::config::read_working_tree_toml_bytes(root);
        if let Some(wt) = wt_file
            && let Some((wt_cutoff, _)) = expiry_cutoff_of(std::slice::from_ref(&wt), now)
            && oldest_issued < wt_cutoff
        {
            expiry = expiry_cutoff_with_wt(repo, base_ref, wt, now);
        }
        let mut groups: BTreeMap<(String, String), Vec<StoredEnvelope>> = BTreeMap::new();
        for e in all {
            match (e.issued, &expiry) {
                (Some(issued), Some((cutoff, _))) if issued < *cutoff => expired.push(e),
                (Some(_), _) => groups
                    .entry((e.test_key.clone(), e.signer.clone()))
                    .or_default()
                    .push(e),
                (None, _) => {}
            }
        }
        // Only compute `live_trees()` if at least one `(test_key, signer)`
        // group actually exceeds `keep`. Without live trees nothing is
        // removed: one of them may be the only attestation a branch's plan
        // skips with.
        let mut live: Option<BTreeSet<String>> = None;
        for (_, mut group) in groups {
            if group.len() <= keep {
                continue;
            }
            let live_set = match live.as_ref() {
                Some(s) => s,
                None => {
                    let Ok(trees) = repo.live_trees() else {
                        return;
                    };
                    live.insert(
                        trees
                            .into_iter()
                            .map(|t| t.chars().take(16).collect())
                            .collect(),
                    )
                }
            };
            group.sort_by(|a, b| b.issued.cmp(&a.issued).then_with(|| a.key.cmp(&b.key)));
            doomed.extend(
                group
                    .into_iter()
                    .skip(keep)
                    .filter(|e| !e.tree.as_deref().is_some_and(|t| live_set.contains(t))),
            );
        }
    }
    let expired_keys: BTreeSet<String> = expired.iter().map(|e| e.key.clone()).collect();
    doomed.extend(expired);
    let is_git_meta = store.exchange().is_some() && store.kind() == "git-meta";
    let gm_for_push = if is_git_meta {
        let gm = AttestStore::new(repo);
        gm.store_path()
            .ok()
            .is_some_and(|p| path_exists_no_statx(p.as_std_path()))
            .then_some(gm)
    } else {
        None
    };
    if !doomed.is_empty() {
        // Defer WAL checkpointing here: `ex.push()` runs immediately after
        // `drop_superseded`. `finish_without_checkpoint()` still commits and
        // `fdatasync`s the WAL so crash safety and `collect_objects`'s RO scan
        // are preserved.
        let remove_batch = gm_for_push.as_ref().and_then(|gm| gm.batch().ok());
        match store.remove(doomed) {
            Ok(removed) => {
                if let Some(b) = remove_batch {
                    let _ = b.finish_without_checkpoint();
                }
                let gone_expired = removed
                    .iter()
                    .filter(|e| expired_keys.contains(&e.key))
                    .count();
                let superseded = removed.len() - gone_expired;
                if gone_expired > 0
                    && let Some((_, ttl)) = &expiry
                {
                    eprintln!(
                        "vci: removed {gone_expired} of {total} attestation(s): issued more than {ttl} ago, the longest [policy] max_ttl of vci.toml here, at the base commit and at every branch and tag tip, so expired or refused by every plan (VCI_STORE_AUTO_PRUNE=0 keeps them)"
                    );
                }
                if superseded > 0 {
                    eprintln!(
                        "vci: removed {superseded} of {total} attestation(s): older than the {keep} newest of their unit and signer, on no tree a branch or tag has at its tip (VCI_STORE_AUTO_PRUNE=0 keeps them)"
                    );
                }
            }
            Err(e) => {
                if let Some(b) = remove_batch {
                    let _ = b.finish_without_checkpoint();
                }
                eprintln!("vci: warning: cannot remove superseded attestations: {e}");
            }
        }
    }
    crate::plan::timing("remove superseded attestations before the push", t);
    if store.caps().objects {
        let t = std::time::Instant::now();
        let days = crate::store::selection_of(repo)
            .map(|s| s.explain_hashes_days.value)
            .unwrap_or(vci_store::select::DEFAULT_EXPLAIN_HASHES_DAYS);
        let ttl = std::time::Duration::from_secs(u64::from(days) * 24 * 60 * 60);
        // Coalesce `collect_objects` and `prune_state_objects` into one
        // transaction and skip the blocking `wal_checkpoint(TRUNCATE)` right
        // before `ex.push()` (standalone `store.collect_objects()` still
        // checkpoints to 0 B WAL). `finish_without_checkpoint()` commits and
        // `fdatasync`s the WAL when dirty, and is a no-op when 0 rows changed.
        let gc_batch = gm_for_push.as_ref().and_then(|gm| gm.batch().ok());
        match store.collect_objects(ttl) {
            Ok(c) => {
                if c.objects + c.state + c.links > 0 {
                    eprintln!(
                        "vci: removed {} object(s) no remaining attestation names, {} state object(s) (unnamed, or of runs older than {days} day(s)) and {} link(s) of runs with no attestation left (from keys; VCI_STORE_AUTO_PRUNE=0 keeps them)",
                        c.objects, c.state, c.links
                    );
                }
                if c.legacy_unread > 0 {
                    eprintln!(
                        "vci: note: kept every hdr, tables and shape object: {} of the {} attestation(s) made before vci 2.11 have no value here and may name any of them (they go as they expire or are superseded; then the next push removes the objects nothing names)",
                        c.legacy_unread, c.legacy
                    );
                } else if c.blocked {
                    let why = if c.legacy > vci_git::gc::legacy_reads_max() {
                        format!(
                            "they are more than the {} a push reads",
                            vci_git::gc::legacy_reads_max()
                        )
                    } else {
                        "one of them cannot be read".to_owned()
                    };
                    eprintln!(
                        "vci: note: kept every hdr, tables and shape object: the {} attestation(s) made before vci 2.11 may name any of them and {why} (they go as they expire or are superseded; then the next push removes the objects nothing names)",
                        c.legacy
                    );
                }
                if c.deferred > 0 {
                    eprintln!(
                        "vci: note: left {} more object(s) and link(s) nothing names for the next push (at most {} a push)",
                        c.deferred,
                        vci_git::gc::removals_max()
                    );
                }
            }
            Err(e) => eprintln!("vci: warning: cannot remove unreferenced objects: {e}"),
        }
        // The state objects put here longer ago than the TTL (a store whose
        // runs wrote no links: before 2.11).
        if let Ok(n) = store.prune_state_objects(ttl)
            && n > 0
        {
            eprintln!("vci: removed {n} state object(s) older than {days} day(s)");
        }
        if let Some(b) = gc_batch
            && let Err(e) = b.finish_without_checkpoint()
        {
            eprintln!("vci: warning: cannot commit object removals before push: {e}");
        }
        crate::plan::timing("remove unreferenced objects before the push", t);
    }
}

/// Clock skew a key's issue time is allowed before [`expiry_cutoff`]
/// counts it (a writer whose clock is behind).
const EXPIRY_MARGIN_SECS: i64 = 60 * 60;

/// The issue time before which an attestation is expired or refused under
/// every `vci.toml` a plan may judge it by: `now` minus the longest
/// `max_ttl` (the top-level one and each project's) of the working tree's
/// file, the base commit's (`base_ref`, resolved as a plan resolves it)
/// and the file at every branch, remote-tracking branch and tag tip here,
/// minus [`EXPIRY_MARGIN_SECS`], with that `max_ttl` as written. A plan
/// judges an attestation by its base commit's policy, so the pushing
/// branch's own file alone would let a branch that lowers `max_ttl` (or a
/// typo, "1h") empty the shared store for every other branch. `None`
/// (nothing removed by age) when one of them cannot be read here (no base
/// commit, a partial clone without a tip's file) or a `max_ttl` does not
/// parse. A missing file is the defaults'.
fn expiry_cutoff_with_wt(
    repo: &vci_git::Repo,
    base_ref: Option<&str>,
    wt: Option<Vec<u8>>,
    now: i64,
) -> Option<(i64, String)> {
    let mut files: Vec<Option<Vec<u8>>> = vec![wt];
    let (_, base) = crate::plan::resolve_base(repo, base_ref).ok()?;
    files.push(repo.show_file(&base, CONFIG_FILE).ok()?);
    files.extend(repo.top_file_at_ref_tips(CONFIG_FILE).ok()?);
    expiry_cutoff_of(&files, now)
}

/// [`expiry_cutoff`] of these `vci.toml` contents (`None`: no file).
fn expiry_cutoff_of(files: &[Option<Vec<u8>>], now: i64) -> Option<(i64, String)> {
    let mut longest: Option<(i64, String)> = None;
    for f in files {
        let cfg = match f {
            Some(bytes) => crate::config::Config::parse(std::str::from_utf8(bytes).ok()?).ok()?,
            None => crate::config::Config::default(),
        };
        let mut ttls = vec![(cfg.policy.max_ttl_secs().ok()?, cfg.policy.max_ttl.clone())];
        for p in &cfg.projects {
            if let Some(v) = p.policy.as_ref().and_then(|o| o.max_ttl.as_ref()) {
                ttls.push((crate::util::parse_duration(v).ok()?, v.clone()));
            }
        }
        for t in ttls {
            if longest.as_ref().is_none_or(|l| t.0 > l.0) {
                longest = Some(t);
            }
        }
    }
    let (secs, written) = longest?;
    Some((
        now.saturating_sub(secs).saturating_sub(EXPIRY_MARGIN_SECS),
        written,
    ))
}

/// The push mode a CI push takes on its own (2.11): past `[store]
/// history_max_commits` (by a few hundred commits more, chosen per job,
/// [`rewrite_threshold`]) publish the store as one commit, as `vci prune`
/// does in CI, so that no prune has to run for the history to stay short.
/// Only in CI, on git-meta, with `VCI_STORE_AUTO_PRUNE` not 0; `None`
/// otherwise (a plain push).
fn auto_rewrite(repo: Option<&vci_git::Repo>, store: &dyn AttestationStore) -> Option<(u32, u64)> {
    if auto_keep() == 0
        || store.kind() != "git-meta"
        || store.exchange().is_none()
        || !is_ci(std::env::var_os("CI").as_deref())
    {
        return None;
    }
    let owned;
    let repo = match repo {
        Some(r) => r,
        None => {
            owned = open_repo().ok()?.0;
            &owned
        }
    };
    let max = crate::store::selection_of(repo)
        .map(|s| s.history_max_commits.value)
        .unwrap_or(vci_store::select::DEFAULT_HISTORY_MAX_COMMITS);
    if max == 0 {
        return None;
    }
    let threshold = rewrite_threshold(max, &job_identity());
    let commits = AttestStore::new(repo).history_commits().ok()??;
    (commits > u64::from(threshold)).then_some((threshold, commits))
}

/// What tells this job from others racing it: GitHub's run, attempt and
/// job, and the process id.
fn job_identity() -> String {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    format!(
        "{}:{}:{}:{}",
        var("GITHUB_RUN_ID"),
        var("GITHUB_RUN_ATTEMPT"),
        var("GITHUB_JOB"),
        std::process::id()
    )
}

/// The history length past which this job's push publishes the store as
/// one commit: `max` plus between 0 and `max / 2` commits, chosen from the
/// job's identity. Jobs that push at the same time cross their own
/// thresholds at different pushes, so that one of them rewrites and the
/// others, whose fetch then finds a short history, push on top of it
/// ([`PushMode::RewriteHistoryLongerThan`] counts again after each
/// attempt's fetch); before, every job past `max` would have fetched every
/// value to publish its own rewrite. The history is never longer than one
/// and a half times `max`, give or take the pushes of one rewrite.
fn rewrite_threshold(max: u32, identity: &str) -> u32 {
    let h = vci_core::test_key(identity);
    let n = u32::from_str_radix(&h[..8], 16).unwrap_or(0);
    max.saturating_add(n % (max / 2 + 1))
}

pub fn fetch(remote: Option<&str>) -> Result<i32> {
    let (repo, _) = open_repo()?;
    let store = crate::store::for_repo(&repo);
    for l in fetch_messages_ahead_with_repo(Some(&repo), &*store, remote, None)? {
        eprintln!("{l}");
    }
    Ok(0)
}

/// `vci fetch`'s work (also `vci plan --fetch` and `vci ci --fetch`): fetch
/// and materialize the remote's attestations beside a plan that tells `ahead`
/// what it reads first ([`vci_store::Exchange::fetch_ahead`]); returns what
/// `vci fetch` prints as lines for stderr. A store without an exchange has
/// nothing to fetch: it says so (a `--remote` is refused).
pub fn fetch_messages_ahead(
    store: &dyn AttestationStore,
    remote: Option<&str>,
    ahead: Option<&vci_store::ReadsAhead>,
) -> Result<Vec<String>> {
    fetch_messages_ahead_with_repo(None, store, remote, ahead)
}

fn fetch_messages_ahead_with_repo(
    repo: Option<&vci_git::Repo>,
    store: &dyn AttestationStore,
    remote: Option<&str>,
    ahead: Option<&vci_store::ReadsAhead>,
) -> Result<Vec<String>> {
    let _s = vci_core::span!(info, "vci.cmd.fetch");
    let kind = store.kind();
    let Some(ex) = store.exchange() else {
        store.status()?;
        if remote.is_some() {
            return Err(StoreError::Unsupported {
                backend: kind,
                operation: "a remote",
            }
            .into());
        }
        let n = store.count()?;
        return Ok(vec![format!(
            "vci: the {kind} store at {} is {}: nothing to fetch ({n} attestations stored)",
            store.location(),
            sharing(store)
        )]);
    };
    let (out, count) = match (repo, ahead) {
        (Some(repo), None) if kind == "git-meta" => {
            let (out, n) = vci_git::GitMetaStore::new(repo.clone()).fetch_with_count(remote)?;
            (out, Some(n))
        }
        (_, Some(a)) => (ex.fetch_ahead(remote, a)?, None),
        (_, None) => (ex.fetch(remote)?, None),
    };
    let mut lines = Vec::new();
    if remote.is_none()
        && let Some(location) = ex.remote_location(&out.remote)
    {
        lines.push(format!("vci: {kind} remote {} is {location}", out.remote));
    }
    lines.extend(out.notes.iter().map(|n| format!("vci: note: {n}")));
    lines.extend(out.warnings.iter().map(|w| format!("vci: warning: {w}")));
    let n = match count {
        Some(n) => n,
        None => store.count()?,
    };
    if out.found {
        lines.push(format!(
            "vci: fetched {kind} metadata from {} ({n} attestations stored locally)",
            out.remote
        ));
    } else {
        lines.push(format!(
            "vci: {} has no {kind} metadata yet ({}); {n} attestations stored locally",
            out.remote,
            ex.exchange_point()
        ));
    }
    Ok(lines)
}

/// Capacity for batched stdout output on multi-row commands (`prune`, `store info`).
const STDOUT_BUF_CAPACITY: usize = 64 * 1024;

fn ignore_broken_pipe(res: std::io::Result<()>) -> std::io::Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

fn with_buffered_writer<W: std::io::Write>(
    writer: W,
    f: impl FnOnce(&mut std::io::BufWriter<W>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut out = std::io::BufWriter::with_capacity(STDOUT_BUF_CAPACITY, writer);
    let res = f(&mut out).and_then(|()| out.flush());
    ignore_broken_pipe(res)
}

fn with_buffered_stdout(
    f: impl FnOnce(&mut std::io::BufWriter<std::io::StdoutLock<'_>>) -> std::io::Result<()>,
) -> Result<()> {
    with_buffered_writer(std::io::stdout().lock(), f)?;
    Ok(())
}

fn with_buffered_stderr(
    f: impl FnOnce(&mut std::io::BufWriter<std::io::StderrLock<'_>>) -> std::io::Result<()>,
) {
    use std::io::Write as _;

    let mut err = std::io::BufWriter::with_capacity(4 * 1024, std::io::stderr().lock());
    let _ = f(&mut err).and_then(|()| err.flush());
}

fn write_removal_lines<'a>(
    out: &mut impl std::io::Write,
    verb: &str,
    rows: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
) -> std::io::Result<()> {
    for (target, key, note) in rows {
        writeln!(out, "{verb} {target} {key}{note}")?;
    }
    Ok(())
}

fn write_manifest_removal_lines(
    out: &mut impl std::io::Write,
    verb: &str,
    roots: &[String],
) -> std::io::Result<()> {
    for root in roots {
        let key = vci_git::manifest_key(root);
        writeln!(out, "{verb} project {key} (unreferenced manifest)")?;
    }
    Ok(())
}

fn write_orphan_object_lines(
    out: &mut impl std::io::Write,
    verb: &str,
    ids: &[String],
) -> std::io::Result<()> {
    for id in ids {
        writeln!(out, "{verb} project object {id} (unreferenced object)")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_store_info_text(
    out: &mut impl std::io::Write,
    kind: &str,
    location: &str,
    settings: &[vci_store::select::SettingLine],
    caps: vci_store::Caps,
    exchange: Option<&str>,
    status: &Result<StoreStatus, StoreError>,
    count: Option<usize>,
) -> std::io::Result<()> {
    let yes = |b: bool| if b { "yes" } else { "no" };
    writeln!(out, "store: {kind}")?;
    writeln!(out, "location: {location}")?;
    if settings.is_empty() {
        writeln!(out, "settings: not resolved (see the error)")?;
    } else {
        writeln!(out, "settings:")?;
        for l in settings {
            writeln!(out, "  {}: {} ({})", l.name, l.value, l.source)?;
        }
    }
    writeln!(
        out,
        "capabilities: shared writes {}, lazy values {}, keeps hints {}",
        yes(caps.shared_writes),
        yes(caps.lazy_values),
        yes(caps.keeps_hints)
    )?;
    match exchange {
        Some(point) => writeln!(out, "exchange: vci fetch and vci push, on {point}")?,
        None => writeln!(
            out,
            "exchange: none (vci fetch and vci push have nothing to do)"
        )?,
    }
    match status {
        Ok(StoreStatus::Ready {
            schema_version: Some(v),
        }) => writeln!(out, "status: ready (schema version {v})")?,
        Ok(StoreStatus::Ready { .. }) => writeln!(out, "status: ready")?,
        Ok(StoreStatus::Absent { advice }) => {
            writeln!(out, "status: absent: nothing is stored yet ({advice})")?
        }
        Err(_) => writeln!(out, "status: unavailable")?,
    }
    if let Some(n) = count {
        writeln!(out, "attestations: {n}")?;
    }
    Ok(())
}

/// `vci store info`: which store this repository uses, each setting with
/// where it came from (secrets redacted), what the store can do, whether it
/// exists and how many attestations it holds, as text or JSON on stdout.
/// Exits 0 when the store can be read (also when nothing is stored yet);
/// otherwise prints what it knows and fails (exit 2) with the reason.
pub fn store_info(json_out: bool) -> Result<i32> {
    let (repo, _) = open_repo()?;
    let store = crate::store::for_repo(&repo);
    let sel = crate::store::selection_of(&repo);
    let settings = sel
        .as_ref()
        .map(vci_store::select::Selection::describe)
        .unwrap_or_default();
    let caps = store.caps();
    let exchange = store.exchange().map(|e| e.exchange_point().to_owned());
    let status = store.status();
    let (count, count_error) = match status.as_ref().map(|_| store.count()) {
        Ok(Ok(n)) => (Some(n), None),
        Ok(Err(e)) => (None, Some(e)),
        Err(_) => (None, None),
    };
    let error = status.as_ref().err().or(count_error.as_ref());
    if json_out {
        let (state, advice, version) = match &status {
            Ok(StoreStatus::Ready { schema_version }) => ("ready", None, *schema_version),
            Ok(StoreStatus::Absent { advice }) => ("absent", Some(advice.clone()), None),
            Err(_) => ("unavailable", None, None),
        };
        let doc = json!({
            "kind": store.kind(),
            "location": store.location(),
            "settings": settings.iter().map(|l| json!({
                "name": l.name,
                "value": l.value,
                "source": l.source.to_string(),
            })).collect::<Vec<_>>(),
            "caps": {
                "sharedWrites": caps.shared_writes,
                "lazyValues": caps.lazy_values,
                "keepsHints": caps.keeps_hints,
            },
            "exchange": exchange,
            "status": state,
            "advice": advice,
            "schemaVersion": version,
            "count": count,
            "error": error.map(|e| json!({
                "code": e.code(),
                "transient": e.is_transient(),
                "message": e.to_string(),
            })),
            "warnings": sel.as_ref().map(|s| s.warnings.clone()).unwrap_or_default(),
        });
        let rendered = serde_json::to_string_pretty(&doc)?;
        with_buffered_stdout(|out| {
            use std::io::Write as _;
            writeln!(out, "{rendered}")
        })?;
    } else {
        let location = store.location();
        with_buffered_stdout(|out| {
            write_store_info_text(
                out,
                store.kind(),
                &location,
                &settings,
                caps,
                exchange.as_deref(),
                &status,
                count,
            )
        })?;
    }
    match error {
        Some(e) => Err(anyhow::anyhow!("{e}")),
        None => Ok(0),
    }
}

/// `vci prune`'s options.
pub struct PruneArgs {
    pub dry_run: bool,
    pub superseded: bool,
    pub keep: usize,
    /// `--objects`: only the object passes, leaving every attestation and
    /// input manifest alone.
    pub objects_only: bool,
    /// `--older-than DAYS`: the state-object age for this run (default
    /// `[store] explain_hashes_days`).
    pub older_than: Option<u32>,
    /// `--max-age DAYS`: the age limit for this run (default `[store]
    /// max_age_days`; 0: none).
    pub max_age: Option<u32>,
}

/// Why the prune rules remove a current attestation ([`decide`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    /// Beyond the `keep` newest of its unit and signer, on no tree some
    /// ref has at its tip.
    Superseded,
    /// Issued more than `max_age_days` ago, and not its unit's newest by
    /// its signer.
    Aged,
    /// A format-1 record issued before its unit and signer's newest
    /// format-3 one.
    FormatOne,
}

impl Why {
    /// What `vci prune` prints after the key.
    fn note(self) -> &'static str {
        match self {
            Why::Superseded => " (superseded)",
            Why::Aged => " (older than max_age_days)",
            Why::FormatOne => " (format 1, older than its unit's newest format-3 attestation)",
        }
    }
}

/// What decides which of the current (unexpired) attestations a prune
/// keeps ([`decide`]).
#[derive(Debug, Default)]
struct Policy {
    /// How many of a unit's attestations by one signer to keep, newest
    /// first.
    keep: usize,
    /// The trees some branch, remote-tracking branch or tag has at its tip.
    live_trees: BTreeSet<String>,
    /// The attestations issued before this (unix seconds) are removed by
    /// age unless they are their unit's newest by their signer (`[store]
    /// max_age_days`; `None`: no limit).
    aged_before: Option<i64>,
    /// The keys of the attestations a plan of the checked-out commit's tree
    /// remembered passing ([`AttestationStore::passing_on`]): never
    /// removed by these rules (only by expiry).
    used: BTreeSet<String>,
    /// Remove the format-1 records of a unit and signer that has a
    /// format-3 one (off while `[store] record_format = 1`: the fleet still
    /// reads format 1).
    format_rule: bool,
}

/// One current attestation as the rules read it: its key, signed issue
/// time and tree, and its record format (1 or 3).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cand {
    key: String,
    issued: i64,
    tree: Option<String>,
    format: u8,
}

/// Which of one unit's current attestations by one signer the rules
/// remove, by index into `group`, and why. In order:
///
/// 1. one a plan of the checked-out commit used ([`Policy::used`]) stays;
/// 2. a format-1 record issued before the group's newest format-3 one
///    goes ([`Why::FormatOne`]): the signer has moved to format 3 since (a
///    newer format-1 record, from a writer still on `record_format = 1` or
///    on a vci 2.8, is ranked with the rest); unless it was made on a tree
///    some ref has at its tip and is within the age limit, as rules 4 and 5
///    spare any record (2.10: before, a branch whose plan skipped a unit
///    on such a record ran it after a prune elsewhere); a record spared so
///    does not count towards `keep`;
/// 3. of the rest, ranked newest first by signed issue time, the newest
///    stays: no rule but expiry empties a unit;
/// 4. one issued before [`Policy::aged_before`] goes ([`Why::Aged`]),
///    whatever tree it was made on;
/// 5. the `keep` newest and one made on a tree some ref has at its tip
///    stay, the others go ([`Why::Superseded`], 2.1.12's and 2.2's rule).
fn decide(group: &[Cand], p: &Policy) -> Vec<(usize, Why)> {
    let mut order: Vec<usize> = (0..group.len()).collect();
    order.sort_by(|&a, &b| (group[b].issued, &group[b].key).cmp(&(group[a].issued, &group[a].key)));
    // The newest format-3 record, in the same order.
    let three = group
        .iter()
        .filter(|c| p.format_rule && c.format == 3)
        .map(|c| (c.issued, &c.key))
        .max();
    let mut out = Vec::new();
    let mut rank = 0usize;
    for i in order {
        let c = &group[i];
        let used = p.used.contains(&c.key);
        let aged = p.aged_before.is_some_and(|t| c.issued < t);
        let live = c.tree.as_deref().is_some_and(|t| p.live_trees.contains(t));
        if c.format == 1 && !used && three.is_some_and(|t| (c.issued, &c.key) < t) {
            if live && !aged {
                continue;
            }
            out.push((i, Why::FormatOne));
            continue;
        }
        let r = rank;
        rank += 1;
        if used || r == 0 {
            continue;
        }
        if aged {
            out.push((i, Why::Aged));
            continue;
        }
        if r >= p.keep && !live {
            out.push((i, Why::Superseded));
        }
    }
    out
}

/// The format of a stored record by its first byte ([`decode_record`]):
/// 1, 3, or `None` when it is neither.
fn record_format(bytes: &[u8]) -> Option<u8> {
    match decode_record(bytes) {
        Ok(Record::FormatOne(_)) => Some(1),
        Ok(Record::FormatThree(_)) => Some(3),
        Err(_) => None,
    }
}

/// Object references collected during a full-store scan in [`prune_by_values`].
#[derive(Default)]
enum ScannedObjects {
    /// No full-store attestation scan ran (column store, `--objects`, or
    /// prefetch failed).
    #[default]
    NotScanned,
    /// Every attestation in the store was read: `Some(ids)` when every
    /// record's object references were known, `None` when any record was
    /// unreadable, unfetched, or had unknown object references (keep every
    /// object).
    Known(Option<BTreeSet<String>>),
}

/// What a prune of the attestations found and did.
#[derive(Default)]
struct Pruned {
    expired: usize,
    kept: usize,
    unreadable: usize,
    /// Candidates the columns or the key hints named whose signed
    /// statement did not confirm them (left alone; a store with columns
    /// only).
    unconfirmed: usize,
    /// Removed by each rule of [`decide`].
    older: usize,
    aged: usize,
    format_one: usize,
    /// The format-1 records left (kept, or unreadable ones that may be).
    format_one_left: usize,
    /// Manifests the remaining attestations reference; `None` once one of
    /// them cannot be read.
    referenced: Option<BTreeSet<String>>,
    /// Format-3 object ids referenced by the attestations that remain after
    /// `doomed` are removed (populated by [`prune_by_values`]).
    kept_objects: ScannedObjects,
    /// Same, for the `doomed` attestations (merged into `kept_objects` on
    /// `--dry-run`, where `doomed` stay in the store).
    doomed_objects: ScannedObjects,
    /// What to remove, in one batch at the end: the record and what to
    /// print after its key.
    doomed: Vec<(StoredEnvelope, &'static str)>,
}

impl Pruned {
    /// Count `e` as removed by `why` and queue it.
    fn doom(&mut self, e: StoredEnvelope, why: Why) {
        match why {
            Why::Superseded => self.older += 1,
            Why::Aged => self.aged += 1,
            Why::FormatOne => self.format_one += 1,
        }
        self.kept -= 1;
        self.doomed.push((e, why.note()));
    }

    /// Count `e` as expired and queue it.
    fn expire(&mut self, e: StoredEnvelope) {
        self.expired += 1;
        self.doomed.push((e, ""));
    }
}

/// `vci prune`: delete attestations that have expired (git-meta tombstones,
/// published by the next `vci push`). Only the claimed expiry is read; an
/// envelope that cannot be parsed is left alone. Then delete the stored input
/// manifests no remaining attestation references (`manifestRef`; one with
/// its manifest inline references none), unless an attestation's value, or
/// the `manifestRef` of one left alone, cannot be read (what it references
/// is then unknown).
///
/// Since 2.9 (store format 3): on a store that keeps listing columns
/// (SQLite, PostgreSQL, libSQL) the listing's columns and key hints say
/// which records are expired or beyond `--keep` without a value read, and
/// those candidates (and, for `--keep`, the rest of their unit's records)
/// alone are read, their signed statement deciding before a delete
/// ([`prune_by_columns`]); a format-1 row, or one without columns, is read
/// as before, and so is every row while the store holds an input manifest
/// (a vci 2.8 may have written a format-1 value under a frame's columns).
/// Then the objects no attestation references and the state objects older
/// than `explain_hashes_days` (or `--older-than`) go; `--objects` does
/// only that.
///
/// Since 2.10 the rules of [`decide`] also remove the attestations older
/// than `[store] max_age_days` (14) that are not their unit's newest, and
/// the format-1 records issued before their unit's newest format-3 one
/// (but one on a live tree within the age limit), and keep any a plan of
/// the checked-out commit used; the summary counts each rule.
/// On git-meta it then drops the deletion records older than `[store]
/// deletion_records_hours` (6), publishes the store as one commit once the
/// fetched history holds more than `[store] history_max_commits` (2000)
/// commits (in CI only; elsewhere it says how: [`rewrite_long_history`]),
/// and compacts the local store's file ([`AttestationStore::compact`],
/// which SQLite does too).
pub fn prune(args: PruneArgs) -> Result<i32> {
    let _s = vci_core::span!(info, "vci.cmd.prune");
    let PruneArgs {
        dry_run,
        superseded,
        keep,
        objects_only,
        older_than,
        max_age,
    } = args;
    let (repo, _) = open_repo()?;
    let store = crate::store::for_repo(&repo);
    // A store that cannot be used fails here, before anything is read.
    store.status()?;
    let selection = crate::store::selection_of(&repo);
    // What to say about a value the store does not hold here yet.
    let fetch_hint = if store.caps().lazy_values {
        " (run `vci fetch`)"
    } else {
        ""
    };
    let now = now_unix();
    // Of a unit's attestations by one signer, the `keep` issued last are
    // kept (`--superseded`: one), and any made on a tree some ref still has
    // at its tip (2.1.12); an older one vouches for inputs the tree no
    // longer has (or soon will not), and every stored attestation costs
    // each plan a download (vci 2.2: vex kept five per file).
    // `--superseded` keeps the documented meaning: only the newest, whatever
    // the branch or the plan; `--keep` also keeps one made on a tree some
    // ref still has at its tip, as `vci run`'s supersession does (2.1.12),
    // and (2.10) one a plan of the checked-out commit used.
    let keep = if superseded { 1 } else { keep.max(1) };
    let max_age_days = max_age.unwrap_or_else(|| {
        selection
            .as_ref()
            .map(|s| s.max_age_days.value)
            .unwrap_or(vci_store::select::DEFAULT_MAX_AGE_DAYS)
    });
    let policy = Policy {
        keep,
        live_trees: if superseded {
            BTreeSet::new()
        } else {
            repo.live_trees().unwrap_or_default()
        },
        aged_before: (max_age_days > 0).then(|| now - i64::from(max_age_days) * 24 * 60 * 60),
        used: if superseded {
            BTreeSet::new()
        } else {
            plan_used(&repo, &*store)
        },
        format_rule: selection
            .as_ref()
            .is_none_or(|s| s.record_format.value != 1),
    };
    let is_git_meta = store.exchange().is_some() && store.kind() == "git-meta";
    let mut removed = 0usize;
    let mut scanned_objects = ScannedObjects::NotScanned;
    let mut batch_deletion_result: Option<Result<vci_git::DeletionRecords, vci_git::GitError>> =
        None;
    let mut batch_compact: Option<vci_git::meta::BatchCompactOutcome> = None;
    if is_git_meta && !dry_run {
        let gm_store = vci_git::GitMetaStore::new(repo.clone());
        let days = older_than.unwrap_or_else(|| {
            selection
                .as_ref()
                .map(|s| s.explain_hashes_days.value)
                .unwrap_or(vci_store::select::DEFAULT_EXPLAIN_HASHES_DAYS)
        });
        let (pruned_att, doomed, planned_manifests) = if !objects_only {
            let mut p = if store.caps().columns {
                prune_by_columns(&*store, &policy, now)?
            } else {
                prune_by_values_with_repo(Some(&repo), &*store, &policy, now)?
            };
            let doomed = std::mem::take(&mut p.doomed);
            let planned_manifests =
                plan_manifest_removals(&*store, p.referenced.clone(), fetch_hint)?;
            scanned_objects = std::mem::replace(&mut p.kept_objects, ScannedObjects::NotScanned);
            (Some(p), doomed, planned_manifests)
        } else {
            (None, Vec::new(), None)
        };
        let (orphan_ids, orphan_keys) = if store.caps().objects {
            match scanned_objects {
                ScannedObjects::Known(None) => (Vec::new(), Vec::new()),
                ScannedObjects::Known(Some(ref referenced)) => {
                    gm_store.plan_orphan_object_keys_with_referenced(referenced)?
                }
                ScannedObjects::NotScanned => gm_store.plan_orphan_object_keys()?,
            }
        } else {
            (Vec::new(), Vec::new())
        };
        let has_manifest_writes = planned_manifests.as_ref().is_some_and(|u| !u.is_empty());
        let has_batch_writes = !doomed.is_empty() || has_manifest_writes || !orphan_keys.is_empty();
        let gm = AttestStore::new(&repo);
        let outer = if has_batch_writes {
            Some(gm.batch()?)
        } else {
            None
        };
        let att_labels: Vec<(String, String, &'static str)> = doomed
            .iter()
            .map(|(e, note)| (e.target.clone(), e.key.clone(), *note))
            .collect();
        if !doomed.is_empty() {
            let envs: Vec<StoredEnvelope> = doomed.into_iter().map(|(e, _)| e).collect();
            store.remove(envs)?;
        }
        let mut manifest_chunks: Vec<(&[String], usize)> = Vec::new();
        let mut manifests_removed = 0usize;
        if let Some(unreferenced) = planned_manifests.as_deref() {
            let _ms = vci_core::span!(info, "vci.prune.manifests");
            for chunk in unreferenced.chunks(MANIFEST_REMOVE_BATCH) {
                let root_refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
                let n = store.remove_manifests(&root_refs)?;
                manifests_removed += n;
                manifest_chunks.push((chunk, n));
            }
        }
        let (orphans_removed, state_removed) = if store.caps().objects {
            let _os = vci_core::span!(info, "vci.prune.objects");
            let orphans_removed = gm_store.remove_planned_object_keys(orphan_keys)?;
            let state_removed = store.prune_state_objects(std::time::Duration::from_secs(
                u64::from(days) * 24 * 60 * 60,
            ))?;
            (orphans_removed, state_removed)
        } else {
            (0, 0)
        };
        let mut pending_local_ref = None;
        if outer.is_some() {
            if !objects_only {
                let _ds = vci_core::span!(info, "vci.prune.deletion_records");
                match gm.drop_deletion_records_in_batch() {
                    Ok(Some((d, pending))) => {
                        pending_local_ref = pending;
                        batch_deletion_result = Some(Ok(d));
                    }
                    Ok(None) => {}
                    Err(e) => batch_deletion_result = Some(Err(e)),
                }
            }
            let _ = gm_store.compact_log_in_batch();
        }
        if let Some(batch) = outer {
            let (warnings, outcome) = batch.finish_and_compact()?;
            for w in warnings {
                eprintln!("vci prune: warning: {w}");
            }
            batch_compact = Some(outcome);
            if let Some(pending) = pending_local_ref
                && let Err(e) = pending.commit(&gm)
            {
                batch_deletion_result = Some(Err(e));
            }
        }
        if let Some(p) = pruned_att {
            if !att_labels.is_empty()
                || (planned_manifests.is_some() && !manifest_chunks.is_empty())
            {
                use std::io::Write as _;

                let mut out = std::io::BufWriter::with_capacity(
                    STDOUT_BUF_CAPACITY,
                    std::io::stdout().lock(),
                );
                let mut broken_pipe = false;
                if !att_labels.is_empty() {
                    match write_removal_lines(
                        &mut out,
                        "removed",
                        att_labels
                            .iter()
                            .map(|(target, key, note)| (target.as_str(), key.as_str(), *note)),
                    ) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => broken_pipe = true,
                        Err(e) => return Err(e.into()),
                    }
                }
                if planned_manifests.is_some() {
                    for (chunk, n) in manifest_chunks {
                        report_manifest_chunk_to(&*store, chunk, n, &mut out, &mut broken_pipe)?;
                    }
                }
                ignore_broken_pipe(out.flush())?;
            }
            if planned_manifests.is_none() {
                eprintln!(
                    "vci prune: an attestation could not be read{fetch_hint}, so no input manifest is removed"
                );
            }
            report_attestation_summary(
                &*store,
                &p,
                &policy,
                false,
                superseded,
                keep,
                max_age_days,
                manifests_removed,
            );
            removed += p.expired + p.older + p.aged + p.format_one + manifests_removed;
        }
        if store.caps().objects {
            if !orphan_ids.is_empty() {
                with_buffered_stdout(|out| write_orphan_object_lines(out, "removed", &orphan_ids))?;
            }
            with_buffered_stderr(|err| {
                use std::io::Write as _;
                writeln!(
                    err,
                    "vci prune: {orphans_removed} unreferenced object(s) removed"
                )?;
                writeln!(
                    err,
                    "vci prune: {state_removed} state object(s) older than {days} day(s) removed"
                )
            });
            removed += orphans_removed + state_removed;
        } else if objects_only {
            eprintln!(
                "vci prune: the {} store keeps no objects of store format 3; nothing to do",
                store.kind()
            );
        }
    } else {
        if !objects_only {
            let mut p = if store.caps().columns {
                prune_by_columns(&*store, &policy, now)?
            } else {
                prune_by_values_with_repo(Some(&repo), &*store, &policy, now)?
            };
            let doomed = std::mem::take(&mut p.doomed);
            apply_removals(&*store, dry_run, doomed)?;
            let manifests = prune_manifests(&*store, dry_run, p.referenced.clone(), fetch_hint)?;
            report_attestation_summary(
                &*store,
                &p,
                &policy,
                dry_run,
                superseded,
                keep,
                max_age_days,
                manifests,
            );
            removed += p.expired + p.older + p.aged + p.format_one + manifests;
            scanned_objects = if dry_run {
                match (p.kept_objects, p.doomed_objects) {
                    (
                        ScannedObjects::Known(Some(mut kept)),
                        ScannedObjects::Known(Some(doomed)),
                    ) => {
                        kept.extend(doomed);
                        ScannedObjects::Known(Some(kept))
                    }
                    (ScannedObjects::Known(_), ScannedObjects::Known(_)) => {
                        ScannedObjects::Known(None)
                    }
                    _ => ScannedObjects::NotScanned,
                }
            } else {
                p.kept_objects
            };
        }
        if store.caps().objects {
            let days = older_than.unwrap_or_else(|| {
                selection
                    .as_ref()
                    .map(|s| s.explain_hashes_days.value)
                    .unwrap_or(vci_store::select::DEFAULT_EXPLAIN_HASHES_DAYS)
            });
            removed += prune_objects(&repo, &*store, dry_run, days, scanned_objects)?;
        } else if objects_only {
            eprintln!(
                "vci prune: the {} store keeps no objects of store format 3; nothing to do",
                store.kind()
            );
        }
    }
    // git-meta: its deletion records and its history (2.10).
    let mut published = false;
    if is_git_meta && !objects_only {
        let gm = AttestStore::new(&repo);
        removed += match batch_deletion_result {
            Some(res) => report_dropped_deletion_records(res),
            None => prune_deletion_records(&gm, dry_run),
        };
        let history_max = selection
            .as_ref()
            .map(|s| s.history_max_commits.value)
            .unwrap_or(vci_store::select::DEFAULT_HISTORY_MAX_COMMITS);
        let ci = is_ci(std::env::var_os("CI").as_deref());
        published = rewrite_long_history(&gm, &*store, dry_run, history_max, ci);
    }
    if !dry_run {
        let compacted = match (batch_compact, published) {
            (Some(vci_git::meta::BatchCompactOutcome::Done(vacuumed)), false) => Ok(vacuumed),
            (Some(vci_git::meta::BatchCompactOutcome::NeedsStoreCompact(prior)), _) => {
                store.compact().map(|v| v.or(prior))
            }
            _ => store.compact(),
        };
        match compacted {
            Ok(Some((before, after))) => with_buffered_stderr(|err| {
                use std::io::Write as _;
                writeln!(
                    err,
                    "vci prune: compacted the {} store's file from {} to {}",
                    store.kind(),
                    megabytes(before),
                    megabytes(after)
                )
            }),
            Ok(None) => {}
            Err(e) => with_buffered_stderr(|err| {
                use std::io::Write as _;
                writeln!(
                    err,
                    "vci prune: warning: could not compact the {} store's file: {e}",
                    store.kind()
                )
            }),
        }
    }
    // A store with an exchange (git-meta) publishes its deletions on push;
    // SQLite, PostgreSQL and libSQL removed theirs at once, and their `vci
    // push` has nothing to do.
    if removed > 0 && !dry_run && !published && store.exchange().is_some() {
        eprintln!(
            "vci prune: run `vci push` to publish the deletions (`vci push --rewrite-history` also drops the deleted values from what a fetch downloads)"
        );
    }
    Ok(0)
}

/// `bytes` in MB with one decimal.
fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1_000_000.0)
}

/// The keys of the attestations a plan of the checked-out commit's tree
/// remembered passing (`vci plan` and `vci run` remember them in the store
/// for a week): what that commit's plan would use. Empty when HEAD has no
/// tree or nothing was remembered.
fn plan_used(repo: &vci_git::Repo, store: &dyn AttestationStore) -> BTreeSet<String> {
    let Ok(tree) = repo.head_tree() else {
        return BTreeSet::new();
    };
    let tree16: String = tree.chars().take(16).collect();
    store.passing_on(&tree16).into_values().collect()
}

/// Remove the doomed records in one batch (or say what would go on a dry
/// run), printing a line for each.
fn apply_removals(
    store: &dyn AttestationStore,
    dry_run: bool,
    doomed: Vec<(StoredEnvelope, &'static str)>,
) -> Result<()> {
    if dry_run {
        if !doomed.is_empty() {
            with_buffered_stdout(|out| {
                write_removal_lines(
                    out,
                    "would remove",
                    doomed
                        .iter()
                        .map(|(e, note)| (e.target.as_str(), e.key.as_str(), *note)),
                )
            })?;
        }
        return Ok(());
    }
    if doomed.is_empty() {
        return Ok(());
    }
    let labels: Vec<(String, String, &'static str)> = doomed
        .iter()
        .map(|(e, note)| (e.target.clone(), e.key.clone(), *note))
        .collect();
    let envs: Vec<StoredEnvelope> = doomed.into_iter().map(|(e, _)| e).collect();
    let batch = store.batch()?;
    store.remove(envs)?;
    let warnings = batch.finish()?;
    for w in warnings {
        eprintln!("vci prune: warning: {w}");
    }
    with_buffered_stdout(|out| {
        write_removal_lines(
            out,
            "removed",
            labels
                .iter()
                .map(|(target, key, note)| (target.as_str(), key.as_str(), *note)),
        )
    })?;
    Ok(())
}

/// git-meta: drop the deletion records older than `[store]
/// deletion_records_hours` whose deletion is published from the local
/// store and metadata tree (the next push publishes the drop), or count
/// them on a dry run. Returns how many went. A record whose deletion is not
/// published yet (this prune's own, a run's supersession nothing has
/// pushed) stays until a push has published it (dropped before, it left
/// the store unable to push, or the push put the value back). A failure is
/// a warning: the store is no worse than before.
fn report_dropped_deletion_records(
    res: Result<vci_git::DeletionRecords, vci_git::GitError>,
) -> usize {
    let waiting = |n: usize, what: &str| {
        if n == 0 {
            String::new()
        } else {
            format!("; {n} {what} kept until a `vci push` publishes their deletion")
        }
    };
    match res {
        Ok(d) => {
            let hours = d.window_secs as f64 / 3600.0;
            with_buffered_stderr(|err| {
                use std::io::Write as _;
                writeln!(
                    err,
                    "vci prune: {} of {} deletion record(s) older than {hours} hour(s) dropped ([store] deletion_records_hours){}",
                    d.dropped,
                    d.total,
                    waiting(d.unpublished, "more past the window")
                )
            });
            d.dropped
        }
        Err(e) => {
            with_buffered_stderr(|err| {
                use std::io::Write as _;
                writeln!(
                    err,
                    "vci prune: warning: could not drop the old deletion records: {e}"
                )
            });
            0
        }
    }
}

fn prune_deletion_records(gm: &AttestStore<'_>, dry_run: bool) -> usize {
    let _s = vci_core::span!(info, "vci.prune.deletion_records");
    let waiting = |n: usize, what: &str| {
        if n == 0 {
            String::new()
        } else {
            format!("; {n} {what} kept until a `vci push` publishes their deletion")
        }
    };
    if dry_run {
        let counts = match gm.deletion_record_counts() {
            Ok(c) => c,
            Err(e) => {
                with_buffered_stderr(|err| {
                    use std::io::Write as _;
                    writeln!(
                        err,
                        "vci prune: warning: could not count the deletion records: {e}"
                    )
                });
                return 0;
            }
        };
        let hours = counts.window_secs as f64 / 3600.0;
        with_buffered_stderr(|err| {
            use std::io::Write as _;
            writeln!(
                err,
                "vci prune: {} of {} deletion record(s) are older than {hours} hour(s) ([store] deletion_records_hours): dropped on a run without --dry-run{}",
                counts.old - counts.unpublished,
                counts.total,
                waiting(counts.unpublished, "more past the window would be")
            )
        });
        return 0;
    }
    report_dropped_deletion_records(gm.drop_deletion_records())
}

/// Whether `CI` (its value here) says this runs in CI: set, and neither
/// empty, `false` nor `0` (GitHub Actions and most CI services set
/// `CI=true`).
fn is_ci(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|v| {
        let v = v.to_string_lossy();
        let v = v.trim();
        !v.is_empty() && !v.eq_ignore_ascii_case("false") && v != "0"
    })
}

/// git-meta: once the metadata history fetched from the remote holds more
/// than `max` commits (`[store] history_max_commits`; 0: never), publish
/// the store as one commit without parents (`vci push --rewrite-history`),
/// so that a fetch downloads the current tree rather than every version
/// ever published (vex, November 2026: 7,426 commits whose trees are 21
/// million objects, more than 3 GB). Returns whether it published.
///
/// Only in CI (`ci`, see [`is_ci`]): elsewhere (a laptop) a prune
/// publishes nothing by itself, and says how to rewrite the history
/// instead. The count read here (the history as this clone last fetched
/// it) only decides whether to try: the push counts again after its own
/// fetch, on every attempt, and pushes on top of the remote's history
/// when another clone has rewritten it since
/// ([`PushMode::RewriteHistoryLongerThan`]): before, a clone that last
/// fetched before another one's rewrite rewrote the history again,
/// dropping that rewrite and what was pushed on it. A failure is a
/// warning: the prune stands, and a later one publishes.
fn rewrite_long_history(
    gm: &AttestStore<'_>,
    store: &dyn AttestationStore,
    dry_run: bool,
    max: u32,
    ci: bool,
) -> bool {
    if max == 0 {
        return false;
    }
    let commits = match gm.history_commits() {
        Ok(Some(n)) => n,
        Ok(None) => return false,
        Err(e) => {
            eprintln!("vci prune: warning: could not count the metadata history: {e}");
            return false;
        }
    };
    if commits <= u64::from(max) {
        return false;
    }
    let what = format!(
        "the metadata history has {commits} commits, more than [store] history_max_commits = {max}"
    );
    if !ci {
        eprintln!(
            "vci prune: note: {what}: `vci push --rewrite-history` publishes the store as one commit (`vci prune` does that itself only in CI, where CI is set)"
        );
        return false;
    }
    if dry_run {
        eprintln!(
            "vci prune: {what}: a run without --dry-run publishes the store as one commit (`vci push --rewrite-history`), unless another clone has since"
        );
        return false;
    }
    let Some(exchange) = store.exchange() else {
        return false;
    };
    eprintln!(
        "vci prune: {what}: publishing the store as one commit (`vci push --rewrite-history`), unless another clone has since"
    );
    match exchange.push(None, PushMode::RewriteHistoryLongerThan(max)) {
        Ok(out) => {
            for n in &out.notes {
                eprintln!("vci prune: note: {n}");
            }
            for w in &out.warnings {
                eprintln!("vci prune: warning: {w}");
            }
            if out.rewritten {
                eprintln!(
                    "vci prune: published the store to {}'s {} as one commit{}",
                    out.remote,
                    exchange.exchange_point(),
                    if out.status == PushStatus::UpToDate {
                        " (nothing new to send)"
                    } else {
                        ""
                    }
                );
            } else {
                eprintln!(
                    "vci prune: {}'s {} was published as one commit since this clone last fetched it: {}",
                    out.remote,
                    exchange.exchange_point(),
                    if out.status == PushStatus::Pushed {
                        "published the store on top of it"
                    } else {
                        "nothing to publish on top of it"
                    }
                );
            }
            true
        }
        Err(e) => {
            eprintln!(
                "vci prune: warning: publishing the store as one commit failed (a later prune tries again; `vci push` publishes the deletions): {e}"
            );
            false
        }
    }
}

fn record_object_ref(
    target: &mut Option<BTreeSet<String>>,
    has_error: bool,
    refs: vci_store::key::ObjectRefs,
) {
    let Some(set) = target.as_mut() else {
        return;
    };
    if has_error {
        *target = None;
        return;
    }
    match refs {
        vci_store::key::ObjectRefs::Named(ids) => set.extend(ids),
        vci_store::key::ObjectRefs::FormatOne => {}
        vci_store::key::ObjectRefs::Unknown => *target = None,
    }
}

struct PruneDecoded {
    has_error: bool,
    info: Option<(EnvelopeMeta, u8)>,
    obj_refs: vci_store::key::ObjectRefs,
    unreadable_manifest_ref: Option<String>,
}

fn decode_for_prune(scratch: &mut Vec<u8>, e: &StoredEnvelope, bytes: &[u8]) -> PruneDecoded {
    let has_error = e.error.is_some() || e.not_fetched();
    if has_error {
        return PruneDecoded {
            has_error: true,
            info: None,
            obj_refs: vci_store::key::ObjectRefs::Unknown,
            unreadable_manifest_ref: None,
        };
    }
    let (info, obj_refs) = prune_record_info_with_buf(bytes, scratch);
    let unreadable_manifest_ref = if info.is_none() {
        unreadable_manifest_ref(bytes)
    } else {
        None
    };
    PruneDecoded {
        has_error: false,
        info,
        obj_refs,
        unreadable_manifest_ref,
    }
}

/// Cached metadata fields `(test_id, issued_at, expires_at, tree, manifest_ref, format)`.
type PruneCacheInfo = (String, i64, i64, Option<String>, Option<String>, u8);

/// Compact content-addressed cache payload stored in `vci_blob_ref` under
/// `kind = "prune_v1"` for immutable git blobs decoded by
/// [`prune_by_values_with_repo`].
#[derive(serde::Serialize, serde::Deserialize)]
struct PruneCacheEntry {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    i: Option<PruneCacheInfo>,
    /// `0` = FormatOne, `1` = Unknown, `2` = Named(ids)
    r: u8,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    o: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    u: Option<String>,
}

fn encode_prune_cache(d: &PruneDecoded) -> Option<String> {
    if d.has_error {
        return None;
    }
    let (r, o) = match &d.obj_refs {
        vci_store::key::ObjectRefs::FormatOne => (0, Vec::new()),
        vci_store::key::ObjectRefs::Unknown => (1, Vec::new()),
        vci_store::key::ObjectRefs::Named(ids) => (2, ids.clone()),
    };
    let entry = PruneCacheEntry {
        i: d.info.as_ref().map(|(m, fmt)| {
            (
                m.test_id.clone(),
                m.issued_at,
                m.expires_at,
                m.tree.clone(),
                m.manifest_ref.clone(),
                *fmt,
            )
        }),
        r,
        o,
        u: d.unreadable_manifest_ref.clone(),
    };
    serde_json::to_string(&entry).ok()
}

fn decode_prune_cache(s: &str) -> Option<PruneDecoded> {
    let entry: PruneCacheEntry = serde_json::from_str(s).ok()?;
    let obj_refs = match entry.r {
        0 => vci_store::key::ObjectRefs::FormatOne,
        1 => vci_store::key::ObjectRefs::Unknown,
        2 => vci_store::key::ObjectRefs::Named(entry.o),
        _ => return None,
    };
    let info = entry.i.map(
        |(test_id, issued_at, expires_at, tree, manifest_ref, fmt)| {
            (
                EnvelopeMeta {
                    test_id,
                    issued_at,
                    expires_at,
                    commit: String::new(),
                    os: String::new(),
                    arch: String::new(),
                    manifest_ref,
                    duration_ms: None,
                    tree,
                },
                fmt,
            )
        },
    );
    Some(PruneDecoded {
        has_error: false,
        info,
        obj_refs,
        unreadable_manifest_ref: entry.u,
    })
}

/// The attestations pass over every value (a store without listing
/// columns, git-meta): every value is read once, collecting both manifest
/// references and format-3 object references so [`prune_objects`] does not
/// re-scan the entire store.
#[cfg(test)]
fn prune_by_values(store: &dyn AttestationStore, policy: &Policy, now: i64) -> Result<Pruned> {
    prune_by_values_with_repo(None, store, policy, now)
}

fn prune_by_values_with_repo(
    repo: Option<&vci_git::Repo>,
    store: &dyn AttestationStore,
    policy: &Policy,
    now: i64,
) -> Result<Pruned> {
    use rayon::prelude::*;

    let _s = vci_core::span!(info, "vci.prune.by_values");
    let mut p = Pruned {
        referenced: Some(BTreeSet::new()),
        ..Pruned::default()
    };
    // Every attestation's payload is read: fetch the ones not fetched yet
    // (on a large store, what a fetch downloaded before vci 2.0). One that
    // cannot be fetched is unreadable, and left alone.
    let prefetch_ok = match store.prefetch(Prefetch::Attestations) {
        Ok(h) => {
            if h.unresolved > 0 {
                eprintln!(
                    "vci prune: warning: {} attestation value(s) could not be fetched{}",
                    h.unresolved,
                    h.error.map(|e| format!(": {e}")).unwrap_or_default()
                );
            }
            true
        }
        Err(e) => {
            eprintln!("vci prune: warning: could not fetch the attestations' values: {e:#}");
            false
        }
    };
    let is_git_meta = store.exchange().is_some() && store.kind() == "git-meta";
    let decoded: Vec<(StoredEnvelope, PruneDecoded)> = if let Some(repo) = repo
        && is_git_meta
    {
        vci_git::GitMetaStore::new(repo.clone()).scan_all_cached(
            "prune_v1",
            Vec::new,
            decode_for_prune,
            encode_prune_cache,
            decode_prune_cache,
        )?
    } else {
        store
            .read_all()?
            .into_par_iter()
            .map_init(Vec::new, |scratch, mut e| {
                let d = decode_for_prune(scratch, &e, &e.bytes);
                e.bytes = Vec::new();
                (e, d)
            })
            .collect()
    };
    let mut obj_buckets = ObjectRefBuckets::new();
    let mut current: Vec<Current> = Vec::new();
    for (e, d) in decoded {
        if e.error.is_some() {
            p.referenced = None;
        }
        match d.info {
            Some((m, _)) if m.expires_at <= now => {
                record_object_ref(&mut obj_buckets.doomed, d.has_error, d.obj_refs);
                p.expire(e);
            }
            Some((m, format)) => {
                p.kept += 1;
                current.push((m, e, format, Some(d.obj_refs)));
            }
            None => {
                record_object_ref(&mut obj_buckets.kept, d.has_error, d.obj_refs);
                p.unreadable += 1;
                p.format_one_left += 1;
                // Left alone, so whatever it references stays: the
                // manifest it names when that much can be read, else none
                // is removed.
                match (d.unreadable_manifest_ref, p.referenced.as_mut()) {
                    (Some(r), Some(set)) => {
                        set.insert(r);
                    }
                    (Some(_), None) => {}
                    (None, _) => p.referenced = None,
                }
            }
        }
    }
    apply_rules(
        &mut p,
        current,
        policy,
        |m, e| (m.test_id.clone(), e.signer.clone()),
        Some(&mut obj_buckets),
    );
    if prefetch_ok {
        p.kept_objects = ScannedObjects::Known(obj_buckets.kept);
        p.doomed_objects = ScannedObjects::Known(obj_buckets.doomed);
    }
    Ok(p)
}

/// A current attestation as read: what its statement says, the record,
/// its format (1 or 3), and (on a full-value scan) the format-3 object ids
/// it references.
type Current = (
    EnvelopeMeta,
    StoredEnvelope,
    u8,
    Option<vci_store::key::ObjectRefs>,
);

struct ObjectRefBuckets {
    kept: Option<BTreeSet<String>>,
    doomed: Option<BTreeSet<String>>,
}

impl ObjectRefBuckets {
    fn new() -> Self {
        Self {
            kept: Some(BTreeSet::new()),
            doomed: Some(BTreeSet::new()),
        }
    }
}

/// Group the current attestations by unit and signer (`group_of`), apply
/// [`decide`] to each group, queue what it removes and note the manifests
/// (and, when supplied, format-3 objects) the rest reference.
fn apply_rules(
    p: &mut Pruned,
    current: Vec<Current>,
    policy: &Policy,
    group_of: impl Fn(&EnvelopeMeta, &StoredEnvelope) -> (String, String),
    mut objects: Option<&mut ObjectRefBuckets>,
) {
    let mut groups: BTreeMap<(String, String), Vec<Current>> = BTreeMap::new();
    for (m, e, f, refs) in current {
        groups
            .entry(group_of(&m, &e))
            .or_default()
            .push((m, e, f, refs));
    }
    for (_, group) in groups {
        let cands: Vec<Cand> = group
            .iter()
            .map(|(m, e, f, _)| Cand {
                key: e.key.clone(),
                issued: m.issued_at,
                tree: m.tree.clone(),
                format: *f,
            })
            .collect();
        let doomed: BTreeMap<usize, Why> = decide(&cands, policy).into_iter().collect();
        for (i, (m, e, f, refs)) in group.into_iter().enumerate() {
            match doomed.get(&i) {
                Some(why) => {
                    if let (Some(refs), Some(buckets)) = (refs, objects.as_mut()) {
                        record_object_ref(&mut buckets.doomed, false, refs);
                    }
                    p.doom(e, *why);
                }
                None => {
                    if let (Some(refs), Some(buckets)) = (refs, objects.as_mut()) {
                        record_object_ref(&mut buckets.kept, false, refs);
                    }
                    if f == 1 {
                        p.format_one_left += 1;
                    }
                    if let (Some(r), Some(set)) = (&m.manifest_ref, p.referenced.as_mut()) {
                        set.insert(r.clone());
                    }
                }
            }
        }
    }
}

/// What a listed record is read for on a store with columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The columns do not describe it (a format-1 row, which has none; a
    /// record without a hint; a frame put without columns), or the store
    /// is in the migration window: read and treated as before.
    Read,
    /// The `expires` column says it has expired: a candidate the signed
    /// statement must confirm.
    Expired,
    /// Its unit and signer have a row the rules remove by the hints (or a
    /// row read whole): the signed statements order the group.
    Contested,
}

/// The attestations pass on a store with listing columns (STORE-V2 section
/// 2.1 "Prune"): `list_all` with the columns gives every record's expiry
/// (the `expires` column, from the statement the writer signed) and, from
/// the key hint, its issue time and tree, without a value read. A record
/// the columns do not describe (a format-1 row, which has none; a record
/// without a hint; a frame put without columns) is read and treated as
/// before, and so is every record while the store holds an input manifest
/// (the migration window of section 5: a vci 2.8 that reuses a frame's
/// slot leaves the frame's columns beside its format-1 value, and only the
/// value says what the row is and which manifest it references). The
/// expired candidates are then read and deleted only when the signed
/// statement agrees ([`confirm_expired`]); a unit and signer with a record
/// the rules ([`decide`]) remove by the hints, or with a record read whole
/// (a format-1 row), has every described record read, and the signed
/// `issuedAt`, `expiresAt` and tree order the group as they do on a store
/// without columns. The columns pre-filter and order, the value decides
/// (`decode_record` by its first byte), so a store writer who edits a
/// column or a key's hint can cause extra value reads (the row's, or its
/// unit's), never a wrong deletion.
fn prune_by_columns(store: &dyn AttestationStore, policy: &Policy, now: i64) -> Result<Pruned> {
    let _s = vci_core::span!(info, "vci.prune.by_columns");
    let all = store.list_all()?;
    let refs: Vec<&StoredEnvelope> = all.iter().collect();
    let columns = store.columns(&refs)?;
    let window = !store.manifest_roots()?.is_empty();
    let mut described: Vec<(StoredEnvelope, i64)> = Vec::new();
    let mut rows: Vec<(StoredEnvelope, Role)> = Vec::new();
    // The units and signers whose records the signed statements order.
    let mut contested: BTreeSet<(String, String)> = BTreeSet::new();
    for (e, c) in all.into_iter().zip(columns) {
        match (c.format, c.expires, e.issued) {
            (Some(3), Some(expires), Some(_)) if !window => described.push((e, expires)),
            _ => {
                contested.insert((e.test_key.clone(), e.signer.clone()));
                rows.push((e, Role::Read));
            }
        }
    }
    let mut p = Pruned {
        referenced: Some(BTreeSet::new()),
        ..Pruned::default()
    };
    // The described records: expired by the column, to confirm; the rest
    // ordered by the hints, and the groups with a record the rules remove
    // read whole.
    let mut by_hint: BTreeMap<(String, String), Vec<StoredEnvelope>> = BTreeMap::new();
    for (e, expires) in described {
        if expires <= now {
            rows.push((e, Role::Expired));
        } else {
            by_hint
                .entry((e.test_key.clone(), e.signer.clone()))
                .or_default()
                .push(e);
        }
    }
    // key -> target of the records the hints say the rules remove.
    let mut hint_doomed: BTreeMap<String, String> = BTreeMap::new();
    for (group, list) in &by_hint {
        // The hint's tree is 16 characters: a live tree that starts with it.
        let cands: Vec<Cand> = list
            .iter()
            .map(|e| Cand {
                key: e.key.clone(),
                issued: e.issued.expect("described"),
                tree: e.tree.as_deref().and_then(|t16| {
                    policy
                        .live_trees
                        .iter()
                        .find(|t| t.starts_with(t16))
                        .cloned()
                }),
                format: 3,
            })
            .collect();
        let doomed = decide(&cands, policy);
        if !doomed.is_empty() {
            contested.insert(group.clone());
            hint_doomed.extend(
                doomed
                    .into_iter()
                    .map(|(i, _)| (list[i].key.clone(), list[i].target.clone())),
            );
        }
    }
    for (group, list) in by_hint {
        let role = contested.contains(&group);
        for e in list {
            if role {
                rows.push((e, Role::Contested));
            } else {
                // Current without a read: outside the window no manifest
                // exists for it to reference.
                p.kept += 1;
            }
        }
    }
    // One read of everything the statements must decide.
    if !rows.is_empty() {
        let mut refs: Vec<&mut StoredEnvelope> = rows.iter_mut().map(|(e, _)| e).collect();
        store.read_values(&mut refs)?;
    }
    let mut current: Vec<Current> = Vec::new();
    let unreadable = |p: &mut Pruned, e: &StoredEnvelope| {
        p.unreadable += 1;
        p.format_one_left += 1;
        // Left alone, so whatever it references stays: the manifest it
        // names when that much can be read, else none is removed.
        let r = unreadable_manifest_ref(&e.bytes);
        match (r, p.referenced.as_mut()) {
            (Some(r), Some(set)) => {
                set.insert(r);
            }
            (Some(_), None) => {}
            (None, _) => p.referenced = None,
        }
    };
    for (e, role) in rows {
        if e.error.is_some() {
            p.referenced = None;
        }
        if role == Role::Expired {
            match confirm_expired(&e, now) {
                Ok(()) => p.expire(e),
                Err(Left::Unreadable) => unreadable(&mut p, &e),
                Err(Left::Unconfirmed(m)) => {
                    p.unconfirmed += 1;
                    p.kept += 1;
                    eprintln!(
                        "vci prune: {} {}: left alone: its signed statement does not confirm the store's columns",
                        e.target, e.key
                    );
                    if record_format(&e.bytes) == Some(1) {
                        p.format_one_left += 1;
                    }
                    if let (Some(r), Some(set)) = (&m.manifest_ref, p.referenced.as_mut()) {
                        set.insert(r.clone());
                    }
                }
            }
            continue;
        }
        match record_meta(&e.bytes) {
            Some(m) if m.expires_at <= now => p.expire(e),
            Some(m) => {
                p.kept += 1;
                let format = record_format(&e.bytes).unwrap_or(1);
                current.push((m, e, format, None));
            }
            None => unreadable(&mut p, &e),
        }
    }
    // The signed statements decide; a current record the hints doomed
    // that they keep is said so.
    let current_keys: BTreeSet<String> = current.iter().map(|(_, e, _, _)| e.key.clone()).collect();
    let before = p.doomed.len();
    apply_rules(
        &mut p,
        current,
        policy,
        |_, e| (e.test_key.clone(), e.signer.clone()),
        None,
    );
    let removed: BTreeSet<&String> = p.doomed[before..].iter().map(|(e, _)| &e.key).collect();
    for (k, target) in &hint_doomed {
        if current_keys.contains(k) && !removed.contains(k) {
            p.unconfirmed += 1;
            eprintln!(
                "vci prune: {target} {k}: left alone: its signed statement does not confirm the store's columns"
            );
        }
    }
    Ok(p)
}

/// Why a candidate was left alone ([`confirm_expired`]).
enum Left {
    /// Its value could not be read or is no record.
    Unreadable,
    /// Its signed statement does not say what the columns said; what it
    /// says, for the manifest it references.
    Unconfirmed(Box<EnvelopeMeta>),
}

/// Whether the signed statement of a read candidate agrees with the
/// `expires` column that named it: its `expiresAt` has passed. A format-1
/// value in the slot (a vci 2.8 wrote it over a frame during the migration
/// window, leaving the frame's columns) is read through today's envelope
/// path: the columns never choose the parser.
fn confirm_expired(e: &StoredEnvelope, now: i64) -> Result<(), Left> {
    let Some(m) = record_meta(&e.bytes) else {
        return Err(Left::Unreadable);
    };
    if m.expires_at <= now {
        Ok(())
    } else {
        Err(Left::Unconfirmed(Box::new(m)))
    }
}

/// The stored manifest an unreadable value names when that much of it can
/// be read (`manifestRef` of its statement), else `None`: whatever it
/// references must stay.
fn unreadable_manifest_ref(bytes: &[u8]) -> Option<String> {
    envelope_statement(bytes).and_then(|v| {
        v["predicate"]["manifestRef"]
            .as_str()
            .filter(|r| vci_git::parse_manifest_key(&vci_git::manifest_key(r)).is_some())
            .map(str::to_owned)
    })
}

/// The manifests pass: the base manifests the referenced ones list their
/// entries on top of (vci 2.1.8) are referenced too; then every stored
/// manifest nothing references goes. Returns how many went (on a dry run,
/// how many would): one the backend kept by its own rule is said so and
/// not counted.
/// Maximum number of manifest roots sent in one `remove_manifests` call
/// so very large stores stay well under remote SQL statement limits.
const MANIFEST_REMOVE_BATCH: usize = 500;

#[allow(clippy::too_many_arguments)]
fn report_attestation_summary(
    store: &dyn AttestationStore,
    p: &Pruned,
    policy: &Policy,
    dry_run: bool,
    superseded: bool,
    keep: usize,
    max_age_days: u32,
    manifests: usize,
) {
    let dry = if dry_run { " (dry run)" } else { "" };
    with_buffered_stderr(|err| {
        use std::io::Write as _;

        writeln!(
            err,
            "vci prune: {} expired{}{dry}, {} current, {} unreadable (left alone){}",
            p.expired,
            if superseded {
                format!(", {} superseded", p.older)
            } else {
                String::new()
            },
            p.kept,
            p.unreadable,
            if p.unconfirmed > 0 {
                format!(", {} unconfirmed (left alone)", p.unconfirmed)
            } else {
                String::new()
            }
        )?;
        writeln!(
            err,
            "vci prune: attestations by rule{dry}: {} expired, {} beyond the {keep} newest of their unit and signer, {} older than {} (not their unit's newest), {} format-1 (older than their unit's newest format-3 attestation by the same signer){}",
            p.expired,
            p.older,
            p.aged,
            if max_age_days > 0 {
                format!("{max_age_days} day(s)")
            } else {
                "max_age_days (0: none)".to_owned()
            },
            p.format_one,
            if policy.used.is_empty() {
                String::new()
            } else {
                format!(
                    "; kept whatever the rules: the {} attestation(s) a plan of the checked-out commit used",
                    policy.used.len()
                )
            }
        )?;
        writeln!(
            err,
            "vci prune: {manifests} unreferenced input manifest(s){}",
            if dry_run { " (dry run)" } else { " removed" }
        )?;
        if p.format_one_left == 0 {
            writeln!(
                err,
                "vci prune: no format-1 attestation remains{} (`vci store upgrade --finish` says so too{})",
                if dry_run { " after this prune" } else { "" },
                if store.caps().columns {
                    ", and ends the format-3 migration"
                } else {
                    ""
                }
            )
        } else {
            writeln!(
                err,
                "vci prune: {} format-1 attestation(s) remain{}",
                p.format_one_left,
                if policy.format_rule {
                    " (none older than a format-3 attestation of their unit by the same signer, or made within max_age_days on a tree some branch or tag has at its tip, or a plan of the checked-out commit used them)"
                } else {
                    " ([store] record_format = 1 keeps them)"
                }
            )
        }
    });
}

/// Read-only planning phase for manifest pruning: prefetches referenced
/// manifests, extends the referenced set with any base manifests, and returns
/// the deduplicated list of unreferenced manifest roots (or `None` when an
/// attestation or manifest could not be read).
fn plan_manifest_removals(
    store: &dyn AttestationStore,
    mut referenced: Option<BTreeSet<String>>,
    fetch_hint: &str,
) -> Result<Option<Vec<String>>> {
    // One that cannot be read keeps every manifest (its base is unknown).
    // One the store does not hold at all (2.10) has no base to keep: the
    // attestations that reference it cannot be verified anyway (on vex one
    // such reference kept all 24,681 manifests).
    if let Some(set) = referenced.as_mut() {
        let roots: Vec<&str> = set.iter().map(String::as_str).collect();
        if !roots.is_empty() {
            let _ = store.prefetch(Prefetch::Manifests { roots: &roots });
        }
        // Read referenced manifests in batches so stores can use a single SQL
        // lookup / shared reader borrow instead of one round-trip per root,
        // while keeping peak memory bounded and failing closed on the first
        // unreadable manifest in deterministic sorted order.
        const MANIFEST_READ_BATCH: usize = 250;
        let mut bases = BTreeSet::new();
        let mut failed_root: Option<String> = None;
        'chunks: for chunk in roots.chunks(MANIFEST_READ_BATCH) {
            let stored_batch = store.manifests(chunk)?;
            if stored_batch.len() != chunk.len() {
                failed_root = Some(chunk[0].to_owned());
                break 'chunks;
            }
            for (&r, stored) in chunk.iter().zip(stored_batch) {
                if stored.is_none() {
                    continue;
                }
                let base = stored
                    .filter(|m| m.error.is_none())
                    .map(|m| vci_core::InputManifest::compact_base(&m.bytes));
                match base {
                    Some(Ok(Some(b))) => {
                        bases.insert(b);
                    }
                    Some(Ok(None)) => {}
                    _ => {
                        failed_root = Some(r.to_owned());
                        break 'chunks;
                    }
                }
            }
        }
        if let Some(r) = failed_root {
            eprintln!(
                "vci prune: input manifest {r} could not be read{fetch_hint}, so no input manifest is removed"
            );
            referenced = None;
        } else if let Some(set) = referenced.as_mut() {
            set.extend(bases);
        }
    }
    let Some(set) = referenced else {
        return Ok(None);
    };
    let mut seen = BTreeSet::new();
    let unreferenced: Vec<String> = store
        .manifest_roots()?
        .into_iter()
        .filter(|root| !set.contains(root) && seen.insert(root.clone()))
        .collect();
    Ok(Some(unreferenced))
}

fn report_manifest_chunk(
    store: &dyn AttestationStore,
    chunk: &[String],
    removed: usize,
) -> Result<()> {
    use std::io::Write as _;

    if chunk.is_empty() {
        return Ok(());
    }
    let mut out = std::io::BufWriter::with_capacity(STDOUT_BUF_CAPACITY, std::io::stdout().lock());
    let mut broken_pipe = false;
    report_manifest_chunk_to(store, chunk, removed, &mut out, &mut broken_pipe)?;
    ignore_broken_pipe(out.flush())?;
    Ok(())
}

fn report_manifest_chunk_to(
    store: &dyn AttestationStore,
    chunk: &[String],
    removed: usize,
    out: &mut impl std::io::Write,
    broken_pipe: &mut bool,
) -> Result<()> {
    if removed == chunk.len() {
        if !*broken_pipe {
            match write_manifest_removal_lines(out, "removed", chunk) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => *broken_pipe = true,
                Err(e) => return Err(e.into()),
            }
        }
    } else if removed == 0 {
        if !*broken_pipe {
            match out.flush() {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => *broken_pipe = true,
                Err(e) => return Err(e.into()),
            }
        }
        for root in chunk {
            let key = vci_git::manifest_key(root);
            // The backend's own rule kept it: a referrer it knows
            // of (a writer that stored one since the listing), or
            // its grace period on a shared store.
            eprintln!(
                "vci prune: project {key}: kept by the {} store (referenced, or put within its grace period)",
                store.kind()
            );
        }
    } else {
        let remaining: BTreeSet<String> = store.manifest_roots()?.into_iter().collect();
        for root in chunk {
            let key = vci_git::manifest_key(root);
            if remaining.contains(root) {
                if !*broken_pipe {
                    match out.flush() {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                            *broken_pipe = true;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                eprintln!(
                    "vci prune: project {key}: kept by the {} store (referenced, or put within its grace period)",
                    store.kind()
                );
            } else if !*broken_pipe {
                match writeln!(out, "removed project {key} (unreferenced manifest)") {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => *broken_pipe = true,
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

fn prune_manifests(
    store: &dyn AttestationStore,
    dry_run: bool,
    referenced: Option<BTreeSet<String>>,
    fetch_hint: &str,
) -> Result<usize> {
    let _s = vci_core::span!(info, "vci.prune.manifests");
    let mut manifests = 0usize;
    match plan_manifest_removals(store, referenced, fetch_hint)? {
        Some(unreferenced) => {
            if dry_run {
                manifests = unreferenced.len();
                if !unreferenced.is_empty() {
                    with_buffered_stdout(|out| {
                        write_manifest_removal_lines(out, "would remove", &unreferenced)
                    })?;
                }
            } else {
                for chunk in unreferenced.chunks(MANIFEST_REMOVE_BATCH) {
                    let root_refs: Vec<&str> = chunk.iter().map(String::as_str).collect();
                    let removed = store.remove_manifests(&root_refs)?;
                    manifests += removed;
                    report_manifest_chunk(store, chunk, removed)?;
                }
            }
        }
        None => eprintln!(
            "vci prune: an attestation could not be read{fetch_hint}, so no input manifest is removed"
        ),
    }
    Ok(manifests)
}

/// The objects pass (STORE-V2 sections 1.3 and 2.1): the objects no
/// attestation references and put more than an hour ago (the store's
/// orphan rule, applied again at the delete), then every state object put
/// more than `days` days ago, referenced or not (the records stay valid;
/// `vci explain` then prints the observed value without the attested
/// hash). On git-meta, when `prune_by_values` just scanned every
/// attestation value, `scanned` supplies the referenced object set so the
/// store is not read a second time. Returns how many objects went.
fn prune_objects(
    repo: &vci_git::Repo,
    store: &dyn AttestationStore,
    dry_run: bool,
    days: u32,
    scanned: ScannedObjects,
) -> Result<usize> {
    let _s = vci_core::span!(info, "vci.prune.objects");
    let is_git_meta = store.exchange().is_some() && store.kind() == "git-meta";
    let (orphans, removed) = if is_git_meta {
        match scanned {
            ScannedObjects::Known(None) => (Vec::new(), 0),
            ScannedObjects::Known(Some(referenced)) => {
                let gm = vci_git::GitMetaStore::new(repo.clone());
                gm.prune_orphan_objects_with_referenced(&referenced, dry_run)?
            }
            ScannedObjects::NotScanned => {
                let gm = vci_git::GitMetaStore::new(repo.clone());
                gm.prune_orphan_objects(dry_run)?
            }
        }
    } else {
        let orphans = match store.orphan_objects() {
            Ok(ids) => ids,
            Err(StoreError::Unsupported { .. }) => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let removed = if dry_run || orphans.is_empty() {
            0
        } else {
            let ids: Vec<&str> = orphans.iter().map(String::as_str).collect();
            store.remove_objects(&ids)?
        };
        (orphans, removed)
    };
    if !orphans.is_empty() {
        let verb = if dry_run { "would remove" } else { "removed" };
        with_buffered_stdout(|out| write_orphan_object_lines(out, verb, &orphans))?;
    }
    with_buffered_stderr(|err| {
        use std::io::Write as _;
        writeln!(
            err,
            "vci prune: {} unreferenced object(s){}",
            if dry_run { orphans.len() } else { removed },
            if dry_run { " (dry run)" } else { " removed" }
        )
    });
    let state = if dry_run {
        with_buffered_stderr(|err| {
            use std::io::Write as _;
            writeln!(
                err,
                "vci prune: state objects older than {days} day(s): removed on a run without --dry-run"
            )
        });
        0
    } else {
        let n = store.prune_state_objects(std::time::Duration::from_secs(
            u64::from(days) * 24 * 60 * 60,
        ))?;
        with_buffered_stderr(|err| {
            use std::io::Write as _;
            writeln!(
                err,
                "vci prune: {n} state object(s) older than {days} day(s) removed"
            )
        });
        n
    };
    Ok(removed + state)
}

/// What `prune` (and supersession on store) reads from an envelope's
/// payload (unverified).
pub(crate) struct EnvelopeMeta {
    pub test_id: String,
    pub issued_at: i64,
    pub expires_at: i64,
    /// `commit` (empty when absent).
    pub commit: String,
    /// `toolchain.os` / `toolchain.arch` (empty when absent).
    pub os: String,
    pub arch: String,
    /// The input manifest it references (`manifestRef`; `None` for an
    /// attestation with its manifest inline, made before vci 1.9.0).
    pub manifest_ref: Option<String>,
    /// How long the unit's tests took (`result.durationMs`), when recorded.
    pub duration_ms: Option<u64>,
    /// The checkout's git tree (`tree`, since 2.1.12), when recorded.
    pub tree: Option<String>,
}

/// An envelope's statement (unverified).
fn envelope_statement(bytes: &[u8]) -> Option<serde_json::Value> {
    use base64::Engine as _;
    let env = Envelope::from_json(bytes).ok()?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(&env.payload)
        .ok()?;
    serde_json::from_slice(&payload).ok()
}

/// The inline input manifest of an envelope made before vci 1.9.0
/// (unverified).
pub(crate) fn envelope_inline_manifest(bytes: &[u8]) -> Option<vci_core::InputManifest> {
    let mut v = envelope_statement(bytes)?;
    serde_json::from_value(v["predicate"]["manifest"].take()).ok()
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedEnvelope<'a> {
    #[serde(borrow)]
    #[allow(dead_code)]
    payload_type: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    payload: std::borrow::Cow<'a, str>,
    #[serde(default)]
    #[allow(dead_code)]
    signatures: Vec<BorrowedSignature<'a>>,
}

#[derive(serde::Deserialize)]
struct BorrowedSignature<'a> {
    #[serde(borrow)]
    #[allow(dead_code)]
    keyid: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    #[allow(dead_code)]
    sig: std::borrow::Cow<'a, str>,
}

/// Tolerant optional string that ignores non-string JSON values without
/// allocating a `serde_json::Value` DOM.
#[derive(Default)]
struct OptStr(Option<String>);

impl<'de> serde::Deserialize<'de> for OptStr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptStr;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<OptStr, E> {
                Ok(OptStr(Some(v.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<OptStr, E> {
                Ok(OptStr(Some(v)))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<OptStr, E> {
                Ok(OptStr(None))
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<OptStr, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<OptStr, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptStr(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OptStr, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptStr(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// Tolerant optional `u64` that ignores non-integer JSON values without
/// allocating a `serde_json::Value` DOM.
#[derive(Default)]
struct OptU64(Option<u64>);

impl<'de> serde::Deserialize<'de> for OptU64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptU64;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<OptU64, E> {
                Ok(OptU64(Some(v)))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<OptU64, E> {
                Ok(OptU64(u64::try_from(v).ok()))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<OptU64, E> {
                Ok(OptU64(None))
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<OptU64, E> {
                Ok(OptU64(None))
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<OptU64, E> {
                Ok(OptU64(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<OptU64, E> {
                Ok(OptU64(None))
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<OptU64, E> {
                Ok(OptU64(None))
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<OptU64, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<OptU64, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptU64(None))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OptU64, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OptU64(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// Narrow projection of `predicate.toolchain` (`os`, `arch` only) that skips
/// large gem/package arrays and tolerates non-object values.
#[derive(Default)]
struct OptToolchain {
    os: Option<String>,
    arch: Option<String>,
}

impl<'de> serde::Deserialize<'de> for OptToolchain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptToolchain;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OptToolchain, A::Error> {
                let mut out = OptToolchain::default();
                while let Some(k) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match k.as_ref() {
                        "os" => out.os = map.next_value::<OptStr>()?.0,
                        "arch" => out.arch = map.next_value::<OptStr>()?.0,
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_bool<E: serde::de::Error>(
                self,
                _: bool,
            ) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_i64<E: serde::de::Error>(
                self,
                _: i64,
            ) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_u64<E: serde::de::Error>(
                self,
                _: u64,
            ) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_f64<E: serde::de::Error>(
                self,
                _: f64,
            ) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_str<E: serde::de::Error>(
                self,
                _: &str,
            ) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<OptToolchain, E> {
                Ok(OptToolchain::default())
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<OptToolchain, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<OptToolchain, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptToolchain::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// Narrow projection of `predicate.result` (`durationMs` only) that tolerates
/// non-object values without allocating a DOM.
#[derive(Default)]
struct OptResult {
    duration_ms: Option<u64>,
}

impl<'de> serde::Deserialize<'de> for OptResult {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OptResult;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<OptResult, A::Error> {
                let mut out = OptResult::default();
                while let Some(k) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    match k.as_ref() {
                        "durationMs" => out.duration_ms = map.next_value::<OptU64>()?.0,
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(out)
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<OptResult, E> {
                Ok(OptResult::default())
            }
            fn visit_some<D2: serde::Deserializer<'de>>(
                self,
                d: D2,
            ) -> std::result::Result<OptResult, D2::Error> {
                d.deserialize_any(self)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<OptResult, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(OptResult::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// Narrow projection of an in-toto statement so metadata extraction skips
/// large format-1 fields (`manifest`, `subject`, `toolchain` package lists)
/// without allocating a DOM.
#[derive(serde::Deserialize)]
struct MetaStatement {
    #[serde(default)]
    predicate: Option<MetaPredicate>,
}

#[derive(serde::Deserialize)]
struct MetaPredicate {
    #[serde(rename = "testId", default)]
    test_id: OptStr,
    #[serde(rename = "issuedAt", default)]
    issued_at: OptStr,
    #[serde(rename = "expiresAt", default)]
    expires_at: OptStr,
    #[serde(default)]
    commit: OptStr,
    #[serde(default)]
    toolchain: OptToolchain,
    #[serde(rename = "manifestRef", default)]
    manifest_ref: OptStr,
    #[serde(default)]
    result: OptResult,
    #[serde(default)]
    tree: OptStr,
    #[serde(default)]
    hdr: OptStr,
    #[serde(default)]
    tables: OptStr,
}

fn predicate_meta(p: &mut MetaPredicate, format_one: bool) -> Option<EnvelopeMeta> {
    let test_id = p.test_id.0.take()?;
    let issued_at = parse_rfc3339(p.issued_at.0.as_deref()?).ok()?;
    let expires_at = parse_rfc3339(p.expires_at.0.as_deref()?).ok()?;
    let commit = p.commit.0.take().unwrap_or_default();
    let (os, arch, manifest_ref) = if format_one {
        (
            p.toolchain.os.take().unwrap_or_default(),
            p.toolchain.arch.take().unwrap_or_default(),
            p.manifest_ref.0.take(),
        )
    } else {
        (String::new(), String::new(), None)
    };
    let duration_ms = p.result.duration_ms;
    let tree = p.tree.0.take();
    Some(EnvelopeMeta {
        test_id,
        issued_at,
        expires_at,
        commit,
        os,
        arch,
        manifest_ref,
        duration_ms,
        tree,
    })
}

fn frame_object_refs(st: &MetaStatement, descriptor: &[u8]) -> vci_store::key::ObjectRefs {
    let Some(p) = st.predicate.as_ref() else {
        return vci_store::key::ObjectRefs::Unknown;
    };
    let mut ids = Vec::with_capacity(3);
    for field in [&p.hdr.0, &p.tables.0] {
        match field.as_deref() {
            Some(id) if vci_store::key::is_object_id(id) => ids.push(id.to_owned()),
            _ => return vci_store::key::ObjectRefs::Unknown,
        }
    }
    match vci_core::Descriptor::shape_id(descriptor) {
        Ok(shape) => ids.push(vci_core::objects::hex32(&shape)),
        Err(_) => return vci_store::key::ObjectRefs::Unknown,
    }
    ids.sort();
    ids.dedup();
    vci_store::key::ObjectRefs::Named(ids)
}

/// Decode a stored record once for [`prune_by_values`], reusing `scratch` for
/// base64 decoding and returning both metadata/format and format-3 object
/// references. Uses a strict flat byte-level scanner for the common unescaped
/// format-1 and SSHSIG format-3 paths to avoid recursive `IgnoredAny` traversal
/// over large `manifest` objects and per-frame allocations, falling back to the
/// full `serde_json` / `decode_record` path on any escape or syntax anomaly.
fn prune_record_info_with_buf(
    bytes: &[u8],
    scratch: &mut Vec<u8>,
) -> (Option<(EnvelopeMeta, u8)>, vci_store::key::ObjectRefs) {
    match bytes.first() {
        Some(b'{') => {
            if let Some(meta) = fast_format_one_prune_meta(bytes, scratch) {
                return (Some((meta, 1)), vci_store::key::ObjectRefs::FormatOne);
            }
            (
                envelope_meta_with_buf(bytes, scratch).map(|m| (m, 1)),
                vci_store::key::ObjectRefs::FormatOne,
            )
        }
        Some(b'v') => {
            if let Some(res) = fast_format_three_prune_info(bytes, scratch) {
                return res;
            }
            match decode_record(bytes) {
                Ok(Record::FormatThree(frame)) => {
                    let Ok(mut st) = serde_json::from_slice::<MetaStatement>(&frame.statement)
                    else {
                        return (None, vci_store::key::ObjectRefs::Unknown);
                    };
                    let refs = frame_object_refs(&st, &frame.descriptor);
                    let meta = st.predicate.as_mut().and_then(|p| predicate_meta(p, false));
                    (meta.map(|m| (m, 3)), refs)
                }
                _ => (None, vci_store::key::ObjectRefs::Unknown),
            }
        }
        _ => (None, vci_store::key::ObjectRefs::Unknown),
    }
}

#[inline]
fn json_skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

/// Strictly scan a JSON string starting at `b[i] == b'"'` within validated UTF-8
/// `s`. Returns `(inner_slice, has_escape, next_index)` or `None` on invalid
/// syntax or `\uXXXX` escapes (letting the caller fall back to `serde_json`).
#[inline]
fn json_scan_str<'a>(s: &'a str, i: usize) -> Option<(&'a str, bool, usize)> {
    let b = s.as_bytes();
    if b.get(i) != Some(&b'"') {
        return None;
    }
    let start = i + 1;
    let mut p = start;
    let mut escaped = false;
    loop {
        while p + 8 <= b.len() {
            let chunk = u64::from_ne_bytes(b[p..p + 8].try_into().unwrap());
            let has_high_or_ctrl = (chunk & 0x8080_8080_8080_8080) != 0
                || (chunk.wrapping_sub(0x2020_2020_2020_2020) & !chunk & 0x8080_8080_8080_8080)
                    != 0;
            let xq = chunk ^ 0x2222_2222_2222_2222;
            let has_quote =
                (xq.wrapping_sub(0x0101_0101_0101_0101) & !xq & 0x8080_8080_8080_8080) != 0;
            let xb = chunk ^ 0x5c5c_5c5c_5c5c_5c5c;
            let has_bs =
                (xb.wrapping_sub(0x0101_0101_0101_0101) & !xb & 0x8080_8080_8080_8080) != 0;
            if has_high_or_ctrl || has_quote || has_bs {
                break;
            }
            p += 8;
        }
        if p >= b.len() {
            return None;
        }
        let c = b[p];
        if c == b'"' {
            return Some((&s[start..p], escaped, p + 1));
        }
        if c == b'\\' {
            escaped = true;
            let esc = *b.get(p + 1)?;
            if !matches!(esc, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                return None;
            }
            p += 2;
            continue;
        }
        if c < 0x20 {
            return None;
        }
        p += 1;
    }
}

/// Strictly validate and skip one JSON value starting at `i` without recursion
/// or heap allocation. Returns the index after the value, or `None` on any
/// syntax anomaly or depth > 128 so callers fall back to `serde_json`.
fn json_skip_value(s: &str, i: usize) -> Option<usize> {
    const MAX_DEPTH: usize = 128;
    let b = s.as_bytes();
    let mut stack = [0u8; MAX_DEPTH];
    let mut depth = 0usize;
    let mut p = json_skip_ws(b, i);
    loop {
        match *b.get(p)? {
            b'"' => {
                let (_, _, next) = json_scan_str(s, p)?;
                p = next;
            }
            b'{' => {
                p = json_skip_ws(b, p + 1);
                if b.get(p) == Some(&b'}') {
                    p += 1;
                } else {
                    if depth >= MAX_DEPTH {
                        return None;
                    }
                    stack[depth] = b'{';
                    depth += 1;
                    let (_, _, after_key) = json_scan_str(s, p)?;
                    p = json_skip_ws(b, after_key);
                    if b.get(p) != Some(&b':') {
                        return None;
                    }
                    p = json_skip_ws(b, p + 1);
                    continue;
                }
            }
            b'[' => {
                p = json_skip_ws(b, p + 1);
                if b.get(p) == Some(&b']') {
                    p += 1;
                } else {
                    if depth >= MAX_DEPTH {
                        return None;
                    }
                    stack[depth] = b'[';
                    depth += 1;
                    continue;
                }
            }
            b't' => {
                if b.get(p..p + 4) != Some(b"true") {
                    return None;
                }
                p += 4;
            }
            b'f' => {
                if b.get(p..p + 5) != Some(b"false") {
                    return None;
                }
                p += 5;
            }
            b'n' => {
                if b.get(p..p + 4) != Some(b"null") {
                    return None;
                }
                p += 4;
            }
            b'-' | b'0'..=b'9' => {
                if b[p] == b'-' {
                    p += 1;
                }
                match *b.get(p)? {
                    b'0' => p += 1,
                    b'1'..=b'9' => {
                        p += 1;
                        while p < b.len() && b[p].is_ascii_digit() {
                            p += 1;
                        }
                    }
                    _ => return None,
                }
                if b.get(p) == Some(&b'.') {
                    p += 1;
                    if !b.get(p).is_some_and(u8::is_ascii_digit) {
                        return None;
                    }
                    while p < b.len() && b[p].is_ascii_digit() {
                        p += 1;
                    }
                }
                if matches!(b.get(p), Some(b'e' | b'E')) {
                    p += 1;
                    if matches!(b.get(p), Some(b'+' | b'-')) {
                        p += 1;
                    }
                    if !b.get(p).is_some_and(u8::is_ascii_digit) {
                        return None;
                    }
                    while p < b.len() && b[p].is_ascii_digit() {
                        p += 1;
                    }
                }
            }
            _ => return None,
        }

        // Advance out of any enclosing arrays/objects.
        loop {
            if depth == 0 {
                return Some(p);
            }
            p = json_skip_ws(b, p);
            let container = stack[depth - 1];
            match *b.get(p)? {
                b',' => {
                    p = json_skip_ws(b, p + 1);
                    if container == b'{' {
                        let (_, _, after_key) = json_scan_str(s, p)?;
                        p = json_skip_ws(b, after_key);
                        if b.get(p) != Some(&b':') {
                            return None;
                        }
                        p = json_skip_ws(b, p + 1);
                    }
                    break;
                }
                b'}' if container == b'{' => {
                    depth -= 1;
                    p += 1;
                }
                b']' if container == b'[' => {
                    depth -= 1;
                    p += 1;
                }
                _ => return None,
            }
        }
    }
}

/// Strictly validate `signatures` array for [`BorrowedEnvelope`] (`[{keyid, sig}]`).
fn json_validate_dsse_signatures(s: &str, i: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut p = json_skip_ws(b, i);
    if b.get(p) != Some(&b'[') {
        return None;
    }
    p = json_skip_ws(b, p + 1);
    if b.get(p) == Some(&b']') {
        return Some(p + 1);
    }
    loop {
        if b.get(p) != Some(&b'{') {
            return None;
        }
        p = json_skip_ws(b, p + 1);
        let mut seen = 0u8;
        if b.get(p) != Some(&b'}') {
            loop {
                let (key, esc, after_key) = json_scan_str(s, p)?;
                if esc {
                    return None;
                }
                p = json_skip_ws(b, after_key);
                if b.get(p) != Some(&b':') {
                    return None;
                }
                p = json_skip_ws(b, p + 1);
                match key {
                    "keyid" => {
                        if seen & 1 != 0 {
                            return None;
                        }
                        seen |= 1;
                        let (_, _, next) = json_scan_str(s, p)?;
                        p = next;
                    }
                    "sig" => {
                        if seen & 2 != 0 {
                            return None;
                        }
                        seen |= 2;
                        let (_, _, next) = json_scan_str(s, p)?;
                        p = next;
                    }
                    _ => {
                        p = json_skip_value(s, p)?;
                    }
                }
                p = json_skip_ws(b, p);
                match *b.get(p)? {
                    b',' => p = json_skip_ws(b, p + 1),
                    b'}' => break,
                    _ => return None,
                }
            }
        }
        if seen != 3 {
            return None;
        }
        p = json_skip_ws(b, p + 1);
        match *b.get(p)? {
            b',' => p = json_skip_ws(b, p + 1),
            b']' => return Some(p + 1),
            _ => return None,
        }
    }
}

/// Extract the unescaped base64 `payload` from a DSSE JSON envelope matching
/// [`BorrowedEnvelope`], returning `None` to fall back to `serde_json` on any
/// escape or syntax anomaly.
fn fast_dsse_payload(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    let mut p = json_skip_ws(b, 0);
    if b.get(p) != Some(&b'{') {
        return None;
    }
    p = json_skip_ws(b, p + 1);
    if b.get(p) == Some(&b'}') {
        return None;
    }
    let mut seen = 0u8;
    let mut payload: Option<&str> = None;
    loop {
        let (key, esc, after_key) = json_scan_str(s, p)?;
        if esc {
            return None;
        }
        p = json_skip_ws(b, after_key);
        if b.get(p) != Some(&b':') {
            return None;
        }
        p = json_skip_ws(b, p + 1);
        match key {
            "payloadType" => {
                if seen & 1 != 0 {
                    return None;
                }
                seen |= 1;
                let (_, _, next) = json_scan_str(s, p)?;
                p = next;
            }
            "payload" => {
                if seen & 2 != 0 {
                    return None;
                }
                seen |= 2;
                let (val, val_esc, next) = json_scan_str(s, p)?;
                if val_esc {
                    return None;
                }
                payload = Some(val);
                p = next;
            }
            "signatures" => {
                if seen & 4 != 0 {
                    return None;
                }
                seen |= 4;
                p = json_validate_dsse_signatures(s, p)?;
            }
            _ => {
                p = json_skip_value(s, p)?;
            }
        }
        p = json_skip_ws(b, p);
        match *b.get(p)? {
            b',' => p = json_skip_ws(b, p + 1),
            b'}' => {
                p = json_skip_ws(b, p + 1);
                break;
            }
            _ => return None,
        }
    }
    if p != b.len() || (seen & 3) != 3 {
        return None;
    }
    payload
}

/// Extract prune metadata (and format-3 `hdr`/`tables` ids) from an in-toto
/// statement JSON string, strictly validating all skipped values (including
/// large `manifest` objects) without `serde::de::IgnoredAny` recursion.
fn fast_statement_prune_meta<'a>(
    s: &'a str,
    format_one: bool,
) -> Option<(EnvelopeMeta, Option<&'a str>, Option<&'a str>)> {
    let b = s.as_bytes();
    let mut p = json_skip_ws(b, 0);
    if b.get(p) != Some(&b'{') {
        return None;
    }
    p = json_skip_ws(b, p + 1);
    if b.get(p) == Some(&b'}') {
        return None;
    }
    let mut seen_predicate = false;
    let mut test_id: Option<&str> = None;
    let mut issued_at: Option<&str> = None;
    let mut expires_at: Option<&str> = None;
    let mut manifest_ref: Option<&str> = None;
    let mut tree: Option<&str> = None;
    let mut hdr: Option<&str> = None;
    let mut tables: Option<&str> = None;

    loop {
        let (key, esc, after_key) = json_scan_str(s, p)?;
        if esc {
            return None;
        }
        p = json_skip_ws(b, after_key);
        if b.get(p) != Some(&b':') {
            return None;
        }
        p = json_skip_ws(b, p + 1);
        if key == "predicate" {
            if seen_predicate {
                return None;
            }
            seen_predicate = true;
            if b.get(p) != Some(&b'{') {
                return None;
            }
            p = json_skip_ws(b, p + 1);
            let mut pred_seen = 0u16;
            if b.get(p) == Some(&b'}') {
                p += 1;
            } else {
                loop {
                    let (pk, pk_esc, after_pk) = json_scan_str(s, p)?;
                    if pk_esc {
                        return None;
                    }
                    p = json_skip_ws(b, after_pk);
                    if b.get(p) != Some(&b':') {
                        return None;
                    }
                    p = json_skip_ws(b, p + 1);
                    let mut read_opt_str = |bit: u16, slot: &mut Option<&'a str>| -> Option<()> {
                        if pred_seen & bit != 0 {
                            return None;
                        }
                        pred_seen |= bit;
                        if b.get(p) == Some(&b'"') {
                            let (val, val_esc, next) = json_scan_str(s, p)?;
                            if val_esc {
                                return None;
                            }
                            *slot = Some(val);
                            p = next;
                        } else {
                            p = json_skip_value(s, p)?;
                        }
                        Some(())
                    };
                    match pk {
                        "testId" => read_opt_str(1 << 0, &mut test_id)?,
                        "issuedAt" => read_opt_str(1 << 1, &mut issued_at)?,
                        "expiresAt" => read_opt_str(1 << 2, &mut expires_at)?,
                        "commit" => {
                            if pred_seen & (1 << 3) != 0 {
                                return None;
                            }
                            pred_seen |= 1 << 3;
                            p = json_skip_value(s, p)?;
                        }
                        "toolchain" => {
                            if pred_seen & (1 << 4) != 0 {
                                return None;
                            }
                            pred_seen |= 1 << 4;
                            p = json_skip_value(s, p)?;
                        }
                        "manifestRef" => read_opt_str(1 << 5, &mut manifest_ref)?,
                        "result" => {
                            if pred_seen & (1 << 6) != 0 {
                                return None;
                            }
                            pred_seen |= 1 << 6;
                            p = json_skip_value(s, p)?;
                        }
                        "tree" => read_opt_str(1 << 7, &mut tree)?,
                        "hdr" => read_opt_str(1 << 8, &mut hdr)?,
                        "tables" => read_opt_str(1 << 9, &mut tables)?,
                        _ => {
                            p = json_skip_value(s, p)?;
                        }
                    }
                    p = json_skip_ws(b, p);
                    match *b.get(p)? {
                        b',' => p = json_skip_ws(b, p + 1),
                        b'}' => {
                            p += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
        } else {
            p = json_skip_value(s, p)?;
        }
        p = json_skip_ws(b, p);
        match *b.get(p)? {
            b',' => p = json_skip_ws(b, p + 1),
            b'}' => {
                p = json_skip_ws(b, p + 1);
                break;
            }
            _ => return None,
        }
    }
    if p != b.len() || !seen_predicate {
        return None;
    }
    let test_id = test_id?.to_owned();
    let issued_at = parse_rfc3339(issued_at?).ok()?;
    let expires_at = parse_rfc3339(expires_at?).ok()?;
    let meta = EnvelopeMeta {
        test_id,
        issued_at,
        expires_at,
        commit: String::new(),
        os: String::new(),
        arch: String::new(),
        manifest_ref: if format_one {
            manifest_ref.map(str::to_owned)
        } else {
            None
        },
        duration_ms: None,
        tree: tree.map(str::to_owned),
    };
    Some((meta, hdr, tables))
}

/// Fast-path slice extraction of `payload` from canonical DSSE envelopes
/// `{"payloadType":"...","payload":"<base64>","signatures":[...]}` without
/// scanning the multi-megabyte base64 payload twice (once for UTF-8 and once
/// for JSON string scanning): `base64::decode_vec` validates every payload byte
/// is canonical ASCII base64 (`[A-Za-z0-9+/=]`), so we only need to validate
/// the small prefix and suffix outside `payload`. Returns `None` for any
/// non-canonical layout so the caller falls back to `fast_dsse_payload` /
/// `serde_json`.
fn fast_canonical_dsse_payload(bytes: &[u8]) -> Option<&[u8]> {
    const PREFIX: &[u8] = b"{\"payloadType\":\"";
    const MID: &[u8] = b"\",\"payload\":\"";
    const SUFFIX_KEY: &[u8] = b"\",\"signatures\":";
    if !bytes.starts_with(PREFIX) {
        return None;
    }
    // Find `","payload":"` inside the small header (max 256 bytes).
    let head_end = bytes.len().min(256);
    let head = std::str::from_utf8(&bytes[..head_end]).ok()?;
    let (_, _, after_pt) = json_scan_str(head, PREFIX.len() - 1)?;
    let mid_start = after_pt - 1;
    if !bytes.get(mid_start..)?.starts_with(MID) {
        return None;
    }
    let payload_start = mid_start + MID.len();
    // Locate `","signatures":` near the tail (within last 4 KiB).
    let tail_search_start = bytes.len().saturating_sub(4096).max(payload_start);
    let tail_rel = bytes[tail_search_start..]
        .windows(SUFFIX_KEY.len())
        .rposition(|w| w == SUFFIX_KEY)?;
    let payload_end = tail_search_start + tail_rel;
    let sig_start = payload_end + SUFFIX_KEY.len();
    let tail_str = std::str::from_utf8(&bytes[sig_start..]).ok()?;
    let after_sigs = json_validate_dsse_signatures(tail_str, 0)?;
    let tail_b = tail_str.as_bytes();
    let p = json_skip_ws(tail_b, after_sigs);
    if tail_b.get(p) != Some(&b'}') {
        return None;
    }
    if json_skip_ws(tail_b, p + 1) != tail_b.len() {
        return None;
    }
    Some(&bytes[payload_start..payload_end])
}

fn fast_format_one_prune_meta(bytes: &[u8], scratch: &mut Vec<u8>) -> Option<EnvelopeMeta> {
    use base64::Engine as _;
    let payload_b64 = if let Some(b64) = fast_canonical_dsse_payload(bytes) {
        b64
    } else {
        let env_text = std::str::from_utf8(bytes).ok()?;
        fast_dsse_payload(env_text)?.as_bytes()
    };
    scratch.clear();
    base64::engine::general_purpose::STANDARD
        .decode_vec(payload_b64, scratch)
        .ok()?;
    let st_text = std::str::from_utf8(scratch).ok()?;
    let (meta, _, _) = fast_statement_prune_meta(st_text, true)?;
    Some(meta)
}

/// Minimal LEB128 varint matching `vci_core::frame::take_uv`.
fn frame_take_uv(rest: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for i in 0..10usize {
        let byte = *rest.get(i)?;
        let low = u64::from(byte & 0x7f);
        if i == 9 && low > 1 {
            return None;
        }
        if i > 0 && byte == 0 {
            return None;
        }
        value |= low << (7 * i);
        if byte & 0x80 == 0 {
            *rest = &rest[i + 1..];
            return Some(value);
        }
    }
    None
}

/// Fast zero-allocation validator for SSHSIG (`kind == 1`) format-3 signature
/// frames. Returns `false` for OIDC bundles (`kind == 2`) or invalid frames so
/// the caller falls back to `decode_record`.
fn validate_sshsig_frame(mut rest: &[u8]) -> bool {
    let Some((&1u8, after)) = rest.split_first() else {
        return false;
    };
    rest = after;
    let Some(keyid_len) = frame_take_uv(&mut rest) else {
        return false;
    };
    if keyid_len > rest.len() as u64 {
        return false;
    }
    let (keyid, after) = rest.split_at(keyid_len as usize);
    if std::str::from_utf8(keyid).is_err() {
        return false;
    }
    rest = after;
    let Some(sig_len) = frame_take_uv(&mut rest) else {
        return false;
    };
    sig_len > 0 && sig_len == rest.len() as u64
}

fn fast_format_three_prune_info(
    bytes: &[u8],
    scratch: &mut Vec<u8>,
) -> Option<(Option<(EnvelopeMeta, u8)>, vci_store::key::ObjectRefs)> {
    use base64::Engine as _;
    if bytes.len() > vci_core::MAX_RECORD {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text.as_bytes().contains(&0) {
        return None;
    }
    let (first, rest) = text.split_once('\n')?;
    if first != vci_core::FRAME_FIRST_LINE {
        return None;
    }
    let (statement, rest) = rest.split_once('\n')?;
    let (sig_b64, descriptor_b64) = rest.split_once('\n')?;
    if descriptor_b64.contains('\n') || !statement.starts_with('{') {
        return None;
    }
    scratch.clear();
    base64::engine::general_purpose::STANDARD
        .decode_vec(sig_b64.as_bytes(), scratch)
        .ok()?;
    if !validate_sshsig_frame(scratch) {
        return None;
    }
    scratch.clear();
    base64::engine::general_purpose::STANDARD
        .decode_vec(descriptor_b64.as_bytes(), scratch)
        .ok()?;
    let (meta, hdr, tables) = fast_statement_prune_meta(statement, false)?;
    let refs = match (hdr, tables) {
        (Some(h), Some(t))
            if vci_store::key::is_object_id(h) && vci_store::key::is_object_id(t) =>
        {
            match vci_core::Descriptor::shape_id(scratch) {
                Ok(shape) => {
                    let mut ids =
                        vec![h.to_owned(), t.to_owned(), vci_core::objects::hex32(&shape)];
                    ids.sort();
                    ids.dedup();
                    vci_store::key::ObjectRefs::Named(ids)
                }
                Err(_) => vci_store::key::ObjectRefs::Unknown,
            }
        }
        _ => vci_store::key::ObjectRefs::Unknown,
    };
    Some((Some((meta, 3)), refs))
}

fn envelope_meta_with_buf(bytes: &[u8], scratch: &mut Vec<u8>) -> Option<EnvelopeMeta> {
    use base64::Engine as _;
    let env: BorrowedEnvelope<'_> = serde_json::from_slice(bytes).ok()?;
    scratch.clear();
    base64::engine::general_purpose::STANDARD
        .decode_vec(env.payload.as_bytes(), scratch)
        .ok()?;
    let mut st: MetaStatement = serde_json::from_slice(scratch).ok()?;
    predicate_meta(st.predicate.as_mut()?, true)
}

pub(crate) fn envelope_meta(bytes: &[u8]) -> Option<EnvelopeMeta> {
    let mut scratch = Vec::new();
    envelope_meta_with_buf(bytes, &mut scratch)
}

/// [`envelope_meta`] of a stored record of either format, told apart by
/// its first byte ([`decode_record`]): a format-1 value as before; a
/// format-3 frame from its signed statement, whose toolchain is in the hdr
/// object (`os` and `arch` are empty here) and which names no stored
/// manifest (`manifest_ref` is `None`). Unverified, as before: prune
/// decides what to delete on it, never what to trust.
pub(crate) fn record_meta(bytes: &[u8]) -> Option<EnvelopeMeta> {
    match decode_record(bytes) {
        Ok(Record::FormatOne(bytes)) => envelope_meta(bytes),
        Ok(Record::FormatThree(frame)) => frame_meta(&frame),
        Err(_) => None,
    }
}

fn frame_meta(frame: &vci_core::Frame) -> Option<EnvelopeMeta> {
    let mut st: MetaStatement = serde_json::from_slice(&frame.statement).ok()?;
    predicate_meta(st.predicate.as_mut()?, false)
}

/// What a backend's `upgrade_finish` came to ([`store_upgrade`]), in one
/// shape over the backends' own.
enum Done {
    Finished,
    Already,
    FormatOneRows(usize),
}

#[cfg(any(feature = "sqlite", feature = "libsql"))]
impl From<vci_store_sqlite::Finish> for Done {
    fn from(f: vci_store_sqlite::Finish) -> Done {
        match f {
            vci_store_sqlite::Finish::Finished => Done::Finished,
            vci_store_sqlite::Finish::AlreadyFinished => Done::Already,
            vci_store_sqlite::Finish::FormatOneRows(n) => Done::FormatOneRows(n),
        }
    }
}

/// `vci store upgrade --finish` on git-meta (since 2.10). There is no
/// schema to move, but the migration ends as on the other backends: once
/// every attestation is a format-3 record (by each value's first byte; one
/// not fetched or not a record counts against it), the input manifests
/// left go, since no format-3 record names one, and the next `vci push`
/// publishes their removal. Refused with the count while such an
/// attestation remains (exit 1). Every attestation not fetched yet is
/// fetched first, as `vci prune` does.
fn git_meta_finish(repo: &vci_git::Repo) -> Result<i32> {
    let store = crate::store::for_repo(repo);
    store.status()?;
    match store.prefetch(Prefetch::Attestations) {
        Ok(h) if h.unresolved > 0 => eprintln!(
            "vci: warning: {} attestation value(s) could not be fetched{}",
            h.unresolved,
            h.error.map(|e| format!(": {e}")).unwrap_or_default()
        ),
        Ok(_) => {}
        Err(e) => eprintln!("vci: warning: could not fetch the attestations' values: {e:#}"),
    }
    let (mut one, mut unreadable) = (0usize, 0usize);
    for e in store.read_all()? {
        match record_format(&e.bytes) {
            Some(3) => {}
            Some(_) => one += 1,
            None => unreadable += 1,
        }
    }
    if one + unreadable > 0 {
        println!(
            "store: git-meta: not finished: {one} attestation(s) are format-1 records{}, and a reader of them needs the input manifests; once they have expired or been superseded (`vci prune`) or were attested again with `record_format = 3`, run `vci store upgrade --finish` again",
            if unreadable > 0 {
                format!(" and {unreadable} could not be read (run `vci fetch`)")
            } else {
                String::new()
            }
        );
        return Ok(1);
    }
    let roots = store.manifest_roots()?;
    let refs: Vec<&str> = roots.iter().map(String::as_str).collect();
    let n = if refs.is_empty() {
        0
    } else {
        store.remove_manifests(&refs)?
    };
    println!(
        "store: git-meta: finished: no format-1 attestation remains; {n} input manifest(s) removed{}",
        if n > 0 {
            " (run `vci push` to publish their removal)"
        } else {
            ""
        }
    );
    Ok(0)
}

/// `vci store upgrade --begin` (`begin`) and `--finish` (STORE-V2 section
/// 5, steps 2 and 4), on the store the repository's settings select, opened
/// as the concrete backend: the upgrade steps are the backends' own
/// methods, not the trait's, since a 2.8 schema is brought forward once by
/// an operator and never by a reader. `--begin` adds the format-3 columns
/// and tables in a request of its own (idempotent). `--finish` is refused
/// with the count (exit 1) while an attestation that is not a format-3
/// record remains, counted by the value's first byte on every backend,
/// never by the `format` column; at zero it drops the input manifests and
/// sets schema version 2. git-meta has no schema: `--begin` has nothing to
/// do (exit 0), and `--finish` (since 2.10) counts the same way and, at
/// zero, removes the input manifests left ([`git_meta_finish`]).
pub fn store_upgrade(begin: bool) -> Result<i32> {
    let (repo, _) = open_repo()?;
    let Some(sel) = crate::store::selection_of(&repo) else {
        bail!("the store's settings could not be resolved (`vci store info` says why)");
    };
    let cx = crate::store::open_context(&repo, "store");
    let kind = sel.kind.value.as_str();
    let finished = |f: Done, location: &str| -> i32 {
        match f {
            Done::Finished => {
                println!(
                    "store: {kind} {location}: upgraded to schema version 2: the input manifests are dropped, and a vci before 2.9 reads this store as too new and fails open"
                );
                0
            }
            Done::Already => {
                println!("store: {kind} {location}: at schema version 2 already");
                0
            }
            Done::FormatOneRows(n) => {
                println!(
                    "store: {kind} {location}: not finished: {n} attestation(s) are not format-3 records, and a reader of them needs the input manifests; once they have expired (`vci prune`) or were attested again with `record_format = 3`, run `vci store upgrade --finish` again"
                );
                1
            }
        }
    };
    match kind {
        "git-meta" if begin => {
            println!("store: git-meta has no schema: nothing to upgrade");
            Ok(0)
        }
        "git-meta" => git_meta_finish(&repo),
        #[cfg(feature = "sqlite")]
        "sqlite" => {
            use vci_store_sqlite::{SqliteFactory, SqliteOptions, SqliteStore};
            let path = SqliteFactory::path(&sel, &cx);
            let store = SqliteStore::open_path(
                &path,
                SqliteOptions {
                    busy_timeout: sel.timeout.value,
                    ..SqliteOptions::default()
                },
            );
            let location = path.display().to_string();
            if begin {
                let added = store.upgrade_begin()?;
                println!(
                    "store: sqlite {location}: the format-3 columns and tables are {}",
                    if added { "added" } else { "present" }
                );
                Ok(0)
            } else {
                Ok(finished(Done::from(store.upgrade_finish()?), &location))
            }
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            let store = vci_store_postgres::PgStore::open(&sel, &cx)?;
            let location = store.location();
            if begin {
                store.upgrade_begin()?;
                println!("store: postgres {location}: the format-3 columns and tables are present");
                Ok(0)
            } else {
                let f = match store.upgrade_finish()? {
                    vci_store_postgres::Finish::Done => Done::Finished,
                    vci_store_postgres::Finish::Already => Done::Already,
                    vci_store_postgres::Finish::FormatOneRows(n) => {
                        Done::FormatOneRows(usize::try_from(n).unwrap_or(usize::MAX))
                    }
                };
                Ok(finished(f, &location))
            }
        }
        #[cfg(feature = "libsql")]
        "libsql" => {
            let store = vci_store_libsql::LibsqlStore::open(&sel, &cx)?;
            let location = store.location();
            if begin {
                let sent = store.upgrade_begin()?;
                println!(
                    "store: libsql {location}: the format-3 columns and tables are {}",
                    if sent { "added" } else { "present" }
                );
                Ok(0)
            } else {
                Ok(finished(Done::from(store.upgrade_finish()?), &location))
            }
        }
        other => bail!(
            "this vci cannot upgrade a {other:?} store (from {}): it was built without that backend, or no such backend exists",
            sel.kind.source
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The publication gate: only a shared store without --push signs
    /// without storing.
    #[test]
    fn vci_ci_stores_on_a_shared_store_only_with_push() {
        assert_eq!(store_mode(true, false), StoreMode::SignOnly);
        assert_eq!(store_mode(true, true), StoreMode::Write);
        assert_eq!(store_mode(false, false), StoreMode::Write);
        assert_eq!(store_mode(false, true), StoreMode::Write);
    }

    /// `vci ci --push` on a store without an exchange succeeds without
    /// sending anything (its writes were stored when they were made); a
    /// remote is ignored there and refused by `vci push`.
    #[test]
    fn pushing_a_store_without_an_exchange_sends_nothing() {
        let s = crate::store::mem::MemStore::new();
        assert_eq!(
            push_with(&s, None, false, OnRemote::Ignore, None).unwrap(),
            0
        );
        assert_eq!(
            push_with(&s, Some("origin"), false, OnRemote::Ignore, None).unwrap(),
            0
        );
        let e = push_with(&s, Some("origin"), false, OnRemote::Refuse, None).unwrap_err();
        assert_eq!(e.to_string(), "the memory store does not support a remote");
        let e = push_with(&s, None, true, OnRemote::Ignore, None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "the memory store does not support rewriting history"
        );
        assert_eq!(s.writes(), 0);
    }

    #[test]
    fn verify_trust_pinned_on_the_command_line_is_the_only_trust() {
        let p = |s: &'static str| Some(Utf8Path::new(s));
        let t = |a, i, r| VerifyTrust {
            allowed_signers: a,
            identities: i,
            trusted_root: r,
        };
        // Nothing pinned: the repository's files, for either kind.
        assert!(t(None, None, None).unpinned(true).is_none());
        assert!(t(None, None, None).unpinned(false).is_none());
        // What each kind needs, given.
        assert!(t(None, p("i"), p("r")).unpinned(true).is_none());
        assert!(t(p("a"), p("i"), p("r")).unpinned(true).is_none());
        assert!(t(p("a"), None, None).unpinned(false).is_none());
        assert!(t(p("a"), p("i"), None).unpinned(false).is_none());
        // Pinned, but not what this envelope needs.
        let (why, source) = t(p("a"), None, None).unpinned(true).unwrap();
        assert!(
            why.contains("without --identities and --trusted-root"),
            "{why}"
        );
        assert_eq!(source, "--allowed-signers a");
        let (why, _) = t(None, p("i"), None).unpinned(true).unwrap();
        assert!(why.contains("without --trusted-root ("), "{why}");
        let (why, source) = t(None, p("i"), p("r")).unpinned(false).unwrap();
        assert!(why.contains("SSH-signed") && why.contains("without --allowed-signers"));
        assert_eq!(source, "--identities i, --trusted-root r");
    }

    /// A statement as `vci run` signs it, in the fields prune reads, with
    /// these times (RFC 3339) and tree.
    fn statement(issued: i64, expires: i64, tree: Option<&str>) -> Vec<u8> {
        let mut p = json!({
            "testId": "src/a.test.ts",
            "issuedAt": rfc3339(issued),
            "expiresAt": rfc3339(expires),
            "commit": "c".repeat(40),
            "toolchain": {"os": "linux", "arch": "x86_64"},
            "manifestRef": "ab".repeat(32),
            "result": {"state": "passed", "tests": 1, "failed": 0, "skipped": 0, "durationMs": 7},
        });
        if let Some(t) = tree {
            p["tree"] = json!(t);
        }
        serde_json::to_vec(&json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "src/a.test.ts", "digest": {"blake3": "0".repeat(64)}}],
            "predicateType": vci_core::PREDICATE_TYPE,
            "predicate": p,
        }))
        .unwrap()
    }

    /// The statement as a format-1 value (an unsigned envelope: prune
    /// never verifies) and as a format-3 frame.
    fn both_formats(statement: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use base64::Engine as _;
        let envelope = serde_json::to_vec(&json!({
            "payloadType": vci_attest::PAYLOAD_TYPE,
            "payload": base64::engine::general_purpose::STANDARD.encode(statement),
            "signatures": [{"keyid": "", "sig": "AA=="}],
        }))
        .unwrap();
        let frame = vci_core::Frame {
            statement: statement.to_vec(),
            keyid: "SHA256:test".into(),
            sig: vci_core::FrameSig::SshSig(vec![1, 2, 3]),
            descriptor: vec![0; 33],
        }
        .encode()
        .unwrap()
        .into_bytes();
        (envelope, frame)
    }

    /// `record_meta` reads the same signed facts from a value of either
    /// format, told apart by its first byte; a frame's toolchain is in its
    /// hdr object (empty here) and it names no stored manifest.
    #[test]
    fn record_meta_reads_either_format() {
        let (envelope, frame) = both_formats(&statement(1_000, 2_000, Some("t")));
        let one = record_meta(&envelope).expect("a format-1 record");
        let three = record_meta(&frame).expect("a format-3 record");
        assert_eq!(
            (one.test_id.as_str(), one.issued_at, one.expires_at),
            ("src/a.test.ts", 1_000, 2_000)
        );
        assert_eq!(
            (three.test_id, three.issued_at, three.expires_at),
            (one.test_id.clone(), one.issued_at, one.expires_at)
        );
        assert_eq!((three.commit, three.tree), (one.commit, one.tree));
        assert_eq!(three.duration_ms, Some(7));
        assert_eq!((one.os.as_str(), one.arch.as_str()), ("linux", "x86_64"));
        assert_eq!((three.os.as_str(), three.arch.as_str()), ("", ""));
        assert_eq!(one.manifest_ref.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(three.manifest_ref, None);
        // Byte for byte what `envelope_meta` read before 2.9.
        let before = envelope_meta(&envelope).unwrap();
        assert_eq!(
            (
                before.test_id,
                before.issued_at,
                before.expires_at,
                before.manifest_ref
            ),
            (one.test_id, one.issued_at, one.expires_at, one.manifest_ref)
        );
        assert!(record_meta(b"vci3\n{}\nAA==\nAA==\n").is_none());
        assert!(record_meta(b"").is_none());
        assert!(
            envelope_meta(&frame).is_none(),
            "the format-1 parser alone refuses a frame"
        );
    }

    /// A listed record with this key hint and value, as the columns path
    /// reads it.
    fn candidate(issued: i64, tree16: Option<&str>, value: Vec<u8>) -> StoredEnvelope {
        let hint = vci_store::KeyHint {
            issued,
            tree: tree16.map(str::to_owned),
        };
        let key =
            vci_store::key::attestation_key_hinted(&"1".repeat(64), &"2".repeat(16), "ab", &hint);
        let mut e = StoredEnvelope::from_key("path:src/a.test.ts", &key).unwrap();
        e.set_value(value);
        e
    }

    /// The `expires` column only names a candidate: the signed statement
    /// decides. It is confirmed by a signed `expiresAt` that has passed, in
    /// either format (a 2.8 writer's format-1 value under a frame's
    /// columns included); a statement that says otherwise leaves the
    /// record alone with what it references, and a value that is no record
    /// is unreadable.
    #[test]
    fn confirm_deletes_only_what_the_signed_statement_says() {
        let now = 5_000;
        for (what, bytes) in [
            ("format 1", both_formats(&statement(1_000, 2_000, None)).0),
            ("format 3", both_formats(&statement(1_000, 2_000, None)).1),
        ] {
            let e = candidate(1_000, None, bytes);
            assert!(confirm_expired(&e, now).is_ok(), "{what}");
        }
        // The column said expired; the statement says not.
        let e = candidate(1_000, None, both_formats(&statement(1_000, 9_000, None)).1);
        assert!(matches!(
            confirm_expired(&e, now),
            Err(Left::Unconfirmed(m)) if m.issued_at == 1_000
        ));
        // No record at all.
        let e = candidate(1_000, None, b"vci3z\n{}\nAA==\nAA==\n".to_vec());
        assert!(matches!(confirm_expired(&e, now), Err(Left::Unreadable)));
        let mut e = candidate(1_000, None, Vec::new());
        e.set_error("gone");
        assert!(matches!(confirm_expired(&e, now), Err(Left::Unreadable)));
    }

    fn cand(key: &str, issued: i64, tree: Option<&str>, format: u8) -> Cand {
        Cand {
            key: key.to_owned(),
            issued,
            tree: tree.map(str::to_owned),
            format,
        }
    }

    /// `decide`'s removals as (key, why), sorted by key.
    fn decided(group: &[Cand], p: &Policy) -> Vec<(String, Why)> {
        let mut out: Vec<(String, Why)> = decide(group, p)
            .into_iter()
            .map(|(i, w)| (group[i].key.clone(), w))
            .collect();
        out.sort();
        out
    }

    /// On a store with columns (2.10's rules through the trait, as on
    /// SQLite, PostgreSQL and libSQL): the key hints pick the groups to
    /// read, and the signed statements decide. Unit a's format-3 record
    /// made 30 days ago on a live tree goes by age, its format-1 record by
    /// the format rule, its newest stays; unit b, two current format-3
    /// records within the age, is kept without a value read; a record whose
    /// hint says old but whose statement says new is left alone and said so.
    #[test]
    fn prune_by_columns_applies_the_age_and_format_rules() {
        let s = crate::store::mem::MemStore::new().objects(true);
        let now = 100 * 86_400;
        let day = 86_400;
        let tree = "f".repeat(40);
        let signer = "2".repeat(16);
        let put = |unit: &str, sk: u8, issued_hint: i64, issued: i64, tree: Option<&str>, f: u8| {
            let st = statement(issued, now + 30 * day, tree);
            let (one, three) = both_formats(&st);
            let hint = vci_store::KeyHint {
                issued: issued_hint,
                tree: tree.map(|t| t[..16].to_owned()),
            };
            let sk = format!("{sk:02x}").repeat(32);
            let columns = vci_store::Columns {
                format: Some(3),
                expires: Some(now + 30 * day),
                ..vci_store::Columns::default()
            };
            let value = if f == 1 { one } else { three };
            let att = vci_store::NewAttestation::for_test(unit, &signer, &sk, Some(&hint), &value);
            let att = if f == 3 {
                att.with_columns(&columns)
            } else {
                att
            };
            s.put(&att).unwrap().key
        };
        let a_new = put("src/a.test.ts", 1, now - day, now - day, None, 3);
        let a_old = put(
            "src/a.test.ts",
            2,
            now - 30 * day,
            now - 30 * day,
            Some(&tree),
            3,
        );
        let a_one = put("src/a.test.ts", 3, now - 2 * day, now - 2 * day, None, 1);
        let b_1 = put("src/b.test.ts", 4, now - day, now - day, None, 3);
        let b_2 = put("src/b.test.ts", 5, now - 2 * day, now - 2 * day, None, 3);
        // Unit c: the hint says 40 days old, the statement says a day.
        let c_new = put("src/c.test.ts", 6, now, now, None, 3);
        let c_lying = put("src/c.test.ts", 7, now - 40 * day, now - day, None, 3);
        let mut policy = Policy {
            keep: 2,
            aged_before: Some(now - 14 * day),
            format_rule: true,
            ..Policy::default()
        };
        policy.live_trees.insert(tree.clone());
        let p = prune_by_columns(&s, &policy, now).unwrap();
        let mut doomed: Vec<(String, &str)> =
            p.doomed.iter().map(|(e, n)| (e.key.clone(), *n)).collect();
        doomed.sort();
        let mut want = vec![
            (a_old.clone(), Why::Aged.note()),
            (a_one.clone(), Why::FormatOne.note()),
        ];
        want.sort();
        assert_eq!(doomed, want);
        assert_eq!((p.aged, p.format_one, p.older, p.expired), (1, 1, 0, 0));
        assert_eq!(p.format_one_left, 0);
        assert_eq!(p.unconfirmed, 1, "c's lying hint");
        assert_eq!(p.kept, 5, "a_new, b_1, b_2, c_new, c_lying");
        for k in [&a_new, &b_1, &b_2, &c_new, &c_lying] {
            assert!(s.keys().contains(k), "nothing removed yet: {k}");
        }
        // Without the age limit only the format rule removes.
        policy.aged_before = None;
        let p = prune_by_columns(&s, &policy, now).unwrap();
        assert_eq!((p.aged, p.format_one, p.older), (0, 1, 0));
        // A plan of the checked-out commit used a's format-1 record.
        policy.used.insert(a_one.clone());
        let p = prune_by_columns(&s, &policy, now).unwrap();
        assert_eq!((p.format_one, p.format_one_left), (0, 1));
    }

    /// Of each unit and signer, the `keep` newest by issue time are kept,
    /// and one made on a tree some ref has at its tip.
    #[test]
    fn keep_newest_keeps_the_latest_issued() {
        let g = [
            cand("k1", 1, None, 3),
            cand("k3", 3, None, 3),
            cand("k2", 2, None, 3),
        ];
        let mut p = Policy {
            keep: 2,
            ..Policy::default()
        };
        assert_eq!(decided(&g, &p), [("k1".to_owned(), Why::Superseded)]);
        p.keep = 1;
        assert_eq!(
            decided(&g, &p),
            [
                ("k1".to_owned(), Why::Superseded),
                ("k2".to_owned(), Why::Superseded)
            ]
        );
        p.live_trees.insert("t".to_owned());
        let g = [cand("k1", 1, Some("t"), 3), cand("k3", 3, None, 3)];
        assert!(decided(&g, &p).is_empty(), "on a live tree");
        // Equal issue times: the larger key is the newer.
        let g = [cand("a", 5, None, 3), cand("b", 5, None, 3)];
        assert_eq!(decided(&g, &p), [("a".to_owned(), Why::Superseded)]);
    }

    /// The age limit (2.10) removes what is older than it whatever tree it
    /// was made on, never the unit's newest, never what a plan of the
    /// checked-out commit used; within it, `keep` and the live trees decide.
    #[test]
    fn the_age_limit_spares_the_newest_and_what_the_plan_used() {
        let mut p = Policy {
            keep: 2,
            aged_before: Some(100),
            ..Policy::default()
        };
        p.live_trees.insert("t".to_owned());
        // Every one old: only the newest stays.
        let g = [
            cand("old1", 10, Some("t"), 3),
            cand("old2", 20, None, 3),
            cand("old3", 30, Some("t"), 3),
        ];
        assert_eq!(
            decided(&g, &p),
            [
                ("old1".to_owned(), Why::Aged),
                ("old2".to_owned(), Why::Aged)
            ]
        );
        // One a plan of the checked-out commit used stays, and counts as
        // kept.
        p.used.insert("old1".to_owned());
        assert_eq!(decided(&g, &p), [("old2".to_owned(), Why::Aged)]);
        p.used.clear();
        // Mixed: within the age, keep 2 and the live tree.
        let g = [
            cand("new1", 400, None, 3),
            cand("new2", 300, None, 3),
            cand("new3", 200, Some("t"), 3),
            cand("new4", 150, None, 3),
            cand("old", 50, Some("t"), 3),
        ];
        assert_eq!(
            decided(&g, &p),
            [
                ("new4".to_owned(), Why::Superseded),
                ("old".to_owned(), Why::Aged)
            ]
        );
        // No age limit: as before 2.10.
        p.aged_before = None;
        assert_eq!(decided(&g, &p), [("new4".to_owned(), Why::Superseded)]);
    }

    /// Once a unit and signer has a format-3 record, its format-1 ones
    /// issued before it go, unless a plan of the checked-out commit used
    /// them, the rule is off (`record_format = 1`), or (2.10) one was made
    /// on a live tree within the age limit; a format-1 record issued after
    /// the newest format-3 one (a writer still on format 1) is ranked with
    /// the rest, as are the format-1 ones of a unit without a format-3
    /// record.
    #[test]
    fn format_one_records_older_than_a_format_three_one_go() {
        let mut p = Policy {
            keep: 2,
            format_rule: true,
            ..Policy::default()
        };
        p.live_trees.insert("t".to_owned());
        let g = [
            cand("f3", 30, None, 3),
            cand("f1a", 20, None, 1),
            cand("f1b", 10, None, 1),
        ];
        assert_eq!(
            decided(&g, &p),
            [
                ("f1a".to_owned(), Why::FormatOne),
                ("f1b".to_owned(), Why::FormatOne)
            ]
        );
        p.used.insert("f1a".to_owned());
        assert_eq!(decided(&g, &p), [("f1b".to_owned(), Why::FormatOne)]);
        p.used.clear();
        p.format_rule = false;
        assert_eq!(decided(&g, &p), [("f1b".to_owned(), Why::Superseded)]);
        p.format_rule = true;
        // A format-1 record newer than the format-3 one: ranked as before
        // (the newest stays), the older format-1 one goes.
        let g = [
            cand("f1new", 30, None, 1),
            cand("f3", 20, None, 3),
            cand("f1old", 10, None, 1),
        ];
        assert_eq!(decided(&g, &p), [("f1old".to_owned(), Why::FormatOne)]);
        // Format 1 only: ranked as before.
        let g = [
            cand("a", 30, None, 1),
            cand("b", 20, None, 1),
            cand("c", 10, None, 1),
        ];
        assert_eq!(decided(&g, &p), [("c".to_owned(), Why::Superseded)]);
        // The format-1 records removed do not count towards `keep`.
        let g = [
            cand("a", 40, None, 3),
            cand("f1", 35, None, 1),
            cand("b", 30, None, 3),
            cand("c", 20, None, 3),
        ];
        assert_eq!(
            decided(&g, &p),
            [
                ("c".to_owned(), Why::Superseded),
                ("f1".to_owned(), Why::FormatOne)
            ]
        );
    }

    /// 2.10: a format-1 record made on a tree some ref has at its tip stays
    /// while it is within the age limit (or there is none), as the age and
    /// live-tree rules spare any record, and does not count towards `keep`;
    /// past the age limit it goes. Before, the format rule removed it
    /// whatever the tree, and a branch whose plan skipped the unit on it
    /// ran the unit after a prune elsewhere.
    #[test]
    fn a_format_one_record_on_a_live_tree_stays_within_the_age_limit() {
        let mut p = Policy {
            keep: 2,
            format_rule: true,
            aged_before: Some(100),
            ..Policy::default()
        };
        p.live_trees.insert("t".to_owned());
        let g = [
            cand("f3", 300, None, 3),
            cand("f1live", 200, Some("t"), 1),
            cand("f1dead", 150, None, 1),
            cand("f3b", 120, None, 3),
            cand("f3c", 110, None, 3),
        ];
        // f1live stays and takes no place among the 2 newest: f3b does.
        assert_eq!(
            decided(&g, &p),
            [
                ("f1dead".to_owned(), Why::FormatOne),
                ("f3c".to_owned(), Why::Superseded)
            ]
        );
        // No age limit: within it, whatever its age.
        p.aged_before = None;
        assert_eq!(
            decided(&g, &p),
            [
                ("f1dead".to_owned(), Why::FormatOne),
                ("f3c".to_owned(), Why::Superseded)
            ]
        );
        // Past the age limit it goes, live tree or not.
        p.aged_before = Some(250);
        assert_eq!(
            decided(&g, &p),
            [
                ("f1dead".to_owned(), Why::FormatOne),
                ("f1live".to_owned(), Why::FormatOne),
                ("f3b".to_owned(), Why::Aged),
                ("f3c".to_owned(), Why::Aged)
            ]
        );
        // `--superseded` names no live tree: it goes.
        p.aged_before = Some(100);
        p.live_trees.clear();
        assert_eq!(
            decided(&g, &p),
            [
                ("f1dead".to_owned(), Why::FormatOne),
                ("f1live".to_owned(), Why::FormatOne),
                ("f3c".to_owned(), Why::Superseded)
            ]
        );
    }

    /// `CI` says CI when set to anything but empty, `false` or `0`.
    #[test]
    fn a_jobs_rewrite_threshold_is_between_the_limit_and_half_as_much_again() {
        let mut seen = BTreeSet::new();
        for i in 0..200 {
            let t = rewrite_threshold(2000, &format!("run:{i}"));
            assert!((2000..=3000).contains(&t), "{t}");
            seen.insert(t);
        }
        assert!(seen.len() > 150, "jobs spread: {}", seen.len());
        assert_eq!(rewrite_threshold(1, "x"), 1);
        assert_eq!(rewrite_threshold(2, "x"), rewrite_threshold(2, "x"));
    }

    #[test]
    fn the_expiry_cutoff_is_the_longest_max_ttl_and_an_hour() {
        let now = 1_000_000_000;
        // No vci.toml: the default (30d).
        assert_eq!(
            expiry_cutoff_of(&[None], now),
            Some((now - 30 * 86_400 - 3600, "30d".to_owned()))
        );
        let mixed = b"[policy]\nmax_ttl = \"14d\"\n\n[[projects]]\nname = \"a\"\npath = \"a\"\nadapter = \"rails\"\n[projects.policy]\nmax_ttl = \"20d\"\n\n[[projects]]\nname = \"b\"\npath = \"b\"\nadapter = \"rails\"\n".to_vec();
        assert_eq!(
            expiry_cutoff_of(&[Some(mixed.clone())], now),
            Some((now - 20 * 86_400 - 3600, "20d".to_owned()))
        );
        // A branch that lowers max_ttl does not shorten what its base (or
        // another branch) accepts: the longest of every file.
        let short = b"[policy]\nmax_ttl = \"1d\"\n".to_vec();
        assert_eq!(
            expiry_cutoff_of(&[Some(short.clone()), Some(mixed), None], now),
            Some((now - 30 * 86_400 - 3600, "30d".to_owned()))
        );
        assert_eq!(
            expiry_cutoff_of(&[Some(short)], now),
            Some((now - 86_400 - 3600, "1d".to_owned()))
        );
        // One that does not parse: nothing is removed by age.
        let bad = b"[policy]\nmax_ttl = \"soon\"\n".to_vec();
        assert_eq!(expiry_cutoff_of(&[None, Some(bad)], now), None);
        assert_eq!(expiry_cutoff_of(&[], now), None);
    }

    #[test]
    fn ci_is_any_value_but_empty_false_or_zero() {
        use std::ffi::OsStr;
        assert!(!is_ci(None));
        for v in ["", " ", "false", "FALSE", "False", "0"] {
            assert!(!is_ci(Some(OsStr::new(v))), "{v:?}");
        }
        for v in ["true", "1", "yes", "woodpecker"] {
            assert!(is_ci(Some(OsStr::new(v))), "{v:?}");
        }
    }

    #[test]
    fn urls_are_printed_without_credentials() {
        assert_eq!(
            redact_userinfo("https://x-access-token:ghs_secret@github.com/o/r.git"),
            "https://***@github.com/o/r.git"
        );
        assert_eq!(
            redact_userinfo("https://github.com/o/r.git"),
            "https://github.com/o/r.git"
        );
        assert_eq!(
            redact_userinfo("git@github.com:o/r.git"),
            "git@github.com:o/r.git"
        );
    }

    /// Every CI snippet `vci init` prints installs a vci pinned to a release tag
    /// (the verifier must not move under a workflow), never a branch head.
    #[test]
    fn ci_snippets_pin_vci_to_a_release() {
        for (name, s) in [
            ("vitest", CI_SNIPPET),
            ("pytest", CI_SNIPPET_PYTEST),
            ("go", CI_SNIPPET_GO),
            ("cargo", CI_SNIPPET_CARGO),
            ("rails", CI_SNIPPET_RAILS),
            ("node-test", CI_SNIPPET_NODE_TEST),
        ] {
            let install: Vec<&str> = s
                .lines()
                .filter(|l| {
                    l.contains("cryptographically-verifiable-ci-runner")
                        && !l.trim_start().starts_with('#')
                })
                .collect();
            assert!(!install.is_empty(), "{name}: no vci install step");
            for l in &install {
                assert!(
                    !l.contains("--depth"),
                    "{name}: shallow clone of a branch: {l}"
                );
                if l.contains("cargo install") {
                    assert!(l.contains("--tag v1.0.0"), "{name}: {l}");
                } else if l.contains("git clone") {
                    // A release tag: `v2` (moved only by scripts/publish-release.sh,
                    // to a commit whose manifest names its own binaries) or `v2.x.y`.
                    assert!(
                        s.contains("--detach v2"),
                        "{name}: clone without a pinned checkout"
                    );
                } else if l.contains("uses:") {
                    assert!(l.contains("@v2"), "{name}: {l}");
                }
            }
        }
    }

    #[test]
    fn prune_manifests_batches_remove_manifests_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingStore {
            inner: crate::store::mem::MemStore,
            keep: BTreeSet<String>,
            calls: AtomicUsize,
            batch_sizes: std::sync::Mutex<Vec<usize>>,
        }

        impl AttestationStore for CountingStore {
            fn kind(&self) -> &'static str {
                self.inner.kind()
            }
            fn location(&self) -> String {
                self.inner.location()
            }
            fn caps(&self) -> vci_store::Caps {
                self.inner.caps()
            }
            fn status(&self) -> Result<vci_store::StoreStatus, vci_store::StoreError> {
                self.inner.status()
            }
            fn list_units(
                &self,
                test_ids: &[&str],
            ) -> Result<Vec<Vec<StoredEnvelope>>, vci_store::StoreError> {
                self.inner.list_units(test_ids)
            }
            fn list_all(&self) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                self.inner.list_all()
            }
            fn read_values(
                &self,
                envs: &mut [&mut StoredEnvelope],
            ) -> Result<(), vci_store::StoreError> {
                self.inner.read_values(envs)
            }
            fn manifest(
                &self,
                root: &str,
            ) -> Result<Option<vci_store::StoredManifest>, vci_store::StoreError> {
                self.inner.manifest(root)
            }
            fn manifest_roots(&self) -> Result<Vec<String>, vci_store::StoreError> {
                self.inner.manifest_roots()
            }
            fn put(
                &self,
                att: &vci_store::NewAttestation<'_>,
            ) -> Result<StoredEnvelope, vci_store::StoreError> {
                self.inner.put(att)
            }
            fn put_manifest(
                &self,
                root: &str,
                bytes: &[u8],
            ) -> Result<bool, vci_store::StoreError> {
                self.inner.put_manifest(root, bytes)
            }
            fn remove(
                &self,
                doomed: Vec<StoredEnvelope>,
            ) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                self.inner.remove(doomed)
            }
            fn remove_manifests(&self, roots: &[&str]) -> Result<usize, vci_store::StoreError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.batch_sizes.lock().unwrap().push(roots.len());
                let removable: Vec<&str> = roots
                    .iter()
                    .copied()
                    .filter(|r| !self.keep.contains(*r))
                    .collect();
                if removable.is_empty() {
                    return Ok(0);
                }
                self.inner.remove_manifests(&removable)
            }
        }

        let roots: Vec<String> = (1u8..=10).map(|i| format!("{i:02x}").repeat(32)).collect();
        let make = |keep: &[String]| {
            let inner = crate::store::mem::MemStore::new();
            for r in &roots {
                inner.put_manifest(r, br#"{"v":2}"#).unwrap();
            }
            CountingStore {
                inner,
                keep: keep.iter().cloned().collect(),
                calls: AtomicUsize::new(0),
                batch_sizes: std::sync::Mutex::new(Vec::new()),
            }
        };

        // Dry run: zero remove_manifests calls.
        let s = make(&[]);
        let kept_ref: BTreeSet<String> = [roots[0].clone()].into_iter().collect();
        let n = prune_manifests(&s, true, Some(kept_ref.clone()), "").unwrap();
        assert_eq!(n, 9);
        assert_eq!(s.calls.load(Ordering::SeqCst), 0);
        assert_eq!(s.manifest_roots().unwrap().len(), 10);

        // Full batch: all 9 unreferenced manifests removed in 1 call.
        let n = prune_manifests(&s, false, Some(kept_ref.clone()), "").unwrap();
        assert_eq!(n, 9);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert_eq!(*s.batch_sizes.lock().unwrap(), vec![9]);
        assert_eq!(s.manifest_roots().unwrap(), vec![roots[0].clone()]);

        // Partial keep (grace period): 1 batched call removes 7, keeps 2.
        let s = make(&[roots[1].clone(), roots[2].clone()]);
        let n = prune_manifests(&s, false, Some(kept_ref.clone()), "").unwrap();
        assert_eq!(n, 7);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        let mut left = s.manifest_roots().unwrap();
        left.sort();
        let mut want = vec![roots[0].clone(), roots[1].clone(), roots[2].clone()];
        want.sort();
        assert_eq!(left, want);

        // All kept by backend rule: 1 batched call, 0 removed.
        let s = make(&roots[1..]);
        let n = prune_manifests(&s, false, Some(kept_ref), "").unwrap();
        assert_eq!(n, 0);
        assert_eq!(s.calls.load(Ordering::SeqCst), 1);
        assert_eq!(s.manifest_roots().unwrap().len(), 10);
    }

    #[test]
    fn plan_manifest_removals_batches_manifests_and_fails_closed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BatchCountingStore {
            inner: crate::store::mem::MemStore,
            single_calls: AtomicUsize,
            batch_calls: AtomicUsize,
            batch_sizes: std::sync::Mutex<Vec<usize>>,
            error_root: Option<String>,
            truncate_batch: bool,
        }

        impl AttestationStore for BatchCountingStore {
            fn kind(&self) -> &'static str {
                self.inner.kind()
            }
            fn location(&self) -> String {
                self.inner.location()
            }
            fn caps(&self) -> vci_store::Caps {
                self.inner.caps()
            }
            fn status(&self) -> Result<vci_store::StoreStatus, vci_store::StoreError> {
                self.inner.status()
            }
            fn list_units(
                &self,
                test_ids: &[&str],
            ) -> Result<Vec<Vec<StoredEnvelope>>, vci_store::StoreError> {
                self.inner.list_units(test_ids)
            }
            fn list_all(&self) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                self.inner.list_all()
            }
            fn read_values(
                &self,
                envs: &mut [&mut StoredEnvelope],
            ) -> Result<(), vci_store::StoreError> {
                self.inner.read_values(envs)
            }
            fn manifest(
                &self,
                root: &str,
            ) -> Result<Option<vci_store::StoredManifest>, vci_store::StoreError> {
                self.single_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.manifest(root)
            }
            fn manifests(
                &self,
                roots: &[&str],
            ) -> Result<Vec<Option<vci_store::StoredManifest>>, vci_store::StoreError> {
                self.batch_calls.fetch_add(1, Ordering::SeqCst);
                self.batch_sizes.lock().unwrap().push(roots.len());
                let mut out = self.inner.manifests(roots)?;
                if let Some(err_root) = self.error_root.as_deref() {
                    for (r, slot) in roots.iter().zip(out.iter_mut()) {
                        if *r == err_root {
                            *slot = Some(vci_store::StoredManifest {
                                root: (*r).to_owned(),
                                key: format!("vci:manifest:{r}"),
                                bytes: Vec::new(),
                                error: Some("simulated unreadable manifest".to_owned()),
                            });
                        }
                    }
                }
                if self.truncate_batch && !out.is_empty() {
                    out.pop();
                }
                Ok(out)
            }
            fn manifest_roots(&self) -> Result<Vec<String>, vci_store::StoreError> {
                self.inner.manifest_roots()
            }
            fn put(
                &self,
                att: &vci_store::NewAttestation<'_>,
            ) -> Result<StoredEnvelope, vci_store::StoreError> {
                self.inner.put(att)
            }
            fn put_manifest(
                &self,
                root: &str,
                bytes: &[u8],
            ) -> Result<bool, vci_store::StoreError> {
                self.inner.put_manifest(root, bytes)
            }
            fn remove(
                &self,
                doomed: Vec<StoredEnvelope>,
            ) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                self.inner.remove(doomed)
            }
            fn remove_manifests(&self, roots: &[&str]) -> Result<usize, vci_store::StoreError> {
                self.inner.remove_manifests(roots)
            }
        }

        // 260 referenced roots + 1 missing referenced root + 1 compact base +
        // 2 unreferenced roots -> chunks as [250, 11] with zero single-root
        // `manifest()` calls.
        let root_hex = |n: u32| format!("{n:064x}");
        let base_root = root_hex(900);
        let orphan_a = root_hex(901);
        let orphan_b = root_hex(902);
        let missing_ref = root_hex(903);

        let build_store = |error_root: Option<String>, truncate_batch: bool| {
            let inner = crate::store::mem::MemStore::new();
            inner.put_manifest(&base_root, br#"{"v":2}"#).unwrap();
            inner.put_manifest(&orphan_a, br#"{"v":2}"#).unwrap();
            inner.put_manifest(&orphan_b, br#"{"v":2}"#).unwrap();
            for i in 1u32..=260 {
                let r = root_hex(i);
                if i == 255 {
                    let delta = format!(r#"{{"v":2,"base":"{base_root}"}}"#);
                    inner.put_manifest(&r, delta.as_bytes()).unwrap();
                } else {
                    inner.put_manifest(&r, br#"{"v":2}"#).unwrap();
                }
            }
            BatchCountingStore {
                inner,
                single_calls: AtomicUsize::new(0),
                batch_calls: AtomicUsize::new(0),
                batch_sizes: std::sync::Mutex::new(Vec::new()),
                error_root,
                truncate_batch,
            }
        };

        let mut referenced: BTreeSet<String> = (1u32..=260).map(root_hex).collect();
        referenced.insert(missing_ref);
        let s = build_store(None, false);
        let planned = plan_manifest_removals(&s, Some(referenced.clone()), "")
            .unwrap()
            .expect("missing manifest must not fail closed");
        assert_eq!(s.single_calls.load(Ordering::SeqCst), 0);
        assert_eq!(s.batch_calls.load(Ordering::SeqCst), 2);
        assert_eq!(*s.batch_sizes.lock().unwrap(), vec![250, 11]);
        assert_eq!(planned, vec![orphan_a.clone(), orphan_b.clone()]);

        // Fail-closed: an unreadable manifest in chunk 2 stops all removals.
        let s_err = build_store(Some(root_hex(255)), false);
        let planned = plan_manifest_removals(&s_err, Some(referenced.clone()), "").unwrap();
        assert_eq!(s_err.single_calls.load(Ordering::SeqCst), 0);
        assert!(planned.is_none(), "unreadable manifest must fail closed");

        // Fail-closed: corrupted JSON manifest stops all removals.
        let s_bad = build_store(None, false);
        s_bad
            .inner
            .put_manifest(&root_hex(12), b"not-json")
            .unwrap();
        let planned = plan_manifest_removals(&s_bad, Some(referenced.clone()), "").unwrap();
        assert!(planned.is_none(), "corrupt manifest must fail closed");

        // Fail-closed: short batch length stops all removals.
        let s_short = build_store(None, true);
        let planned = plan_manifest_removals(&s_short, Some(referenced), "").unwrap();
        assert!(planned.is_none(), "short batch response must fail closed");
    }

    #[test]
    fn prune_by_values_tracks_kept_and_doomed_object_refs() {
        let now = 100 * 86_400;
        let day = 86_400;
        let signer = "2".repeat(16);

        let make_frame = |unit: &str, issued: i64, expires: i64, tag: u8| {
            let hdr = format!("{:02x}", tag).repeat(32);
            let tables = format!("{:02x}", tag + 1).repeat(32);
            let shape_bytes = [tag + 2; 32];
            let shape = vci_core::objects::hex32(&shape_bytes);
            let mut desc = shape_bytes.to_vec();
            desc.push(0);
            let st = serde_json::to_vec(&serde_json::json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": unit, "digest": {"blake3": "0".repeat(64)}}],
                "predicateType": vci_core::PREDICATE_TYPE,
                "predicate": {
                    "testId": unit,
                    "issuedAt": rfc3339(issued),
                    "expiresAt": rfc3339(expires),
                    "commit": "c".repeat(40),
                    "hdr": hdr,
                    "tables": tables,
                    "result": {"state": "passed", "tests": 1, "failed": 0, "skipped": 0, "durationMs": 7}
                }
            }))
            .unwrap();
            let frame = vci_core::Frame {
                statement: st,
                keyid: "SHA256:test".into(),
                sig: vci_core::FrameSig::SshSig(vec![1, 2, 3]),
                descriptor: desc,
            }
            .encode()
            .unwrap()
            .into_bytes();
            (frame, [hdr, tables, shape])
        };

        let s = crate::store::mem::MemStore::new();
        let (kept_f, kept_ids) = make_frame("src/a.test.ts", now - day, now + 30 * day, 0x10);
        let (sup_f, sup_ids) = make_frame("src/a.test.ts", now - 5 * day, now + 30 * day, 0x20);
        let (exp_f, exp_ids) = make_frame("src/b.test.ts", now - 40 * day, now - day, 0x30);
        let (f1_env, _) = both_formats(&statement(now - 2 * day, now + 30 * day, None));

        for (i, (unit, val)) in [
            ("src/a.test.ts", kept_f),
            ("src/a.test.ts", sup_f),
            ("src/b.test.ts", exp_f),
            ("src/a.test.ts", f1_env),
        ]
        .into_iter()
        .enumerate()
        {
            let sk = format!("{:02x}", i + 1).repeat(32);
            let att = vci_store::NewAttestation::for_test(unit, &signer, &sk, None, &val);
            s.put(&att).unwrap();
        }

        let policy = Policy {
            keep: 1,
            format_rule: true,
            ..Policy::default()
        };
        let p = prune_by_values(&s, &policy, now).unwrap();
        let ScannedObjects::Known(Some(kept_set)) = p.kept_objects else {
            panic!("expected known kept objects");
        };
        let ScannedObjects::Known(Some(doomed_set)) = p.doomed_objects else {
            panic!("expected known doomed objects");
        };
        let want_kept: BTreeSet<String> = kept_ids.into_iter().collect();
        let want_doomed: BTreeSet<String> = sup_ids.into_iter().chain(exp_ids).collect();
        assert_eq!(kept_set, want_kept);
        assert_eq!(doomed_set, want_doomed);

        // An expired frame with missing hdr/tables poisons doomed_objects
        // (so --dry-run keeps every object) without poisoning kept_objects
        // (so a real run after removing it can still prune orphans).
        let (_, bad_exp) = both_formats(&statement(now - 40 * day, now - day, None));
        let sk = "99".repeat(32);
        s.put(&vci_store::NewAttestation::for_test(
            "src/d.test.ts",
            &signer,
            &sk,
            None,
            &bad_exp,
        ))
        .unwrap();
        let p = prune_by_values(&s, &policy, now).unwrap();
        assert!(matches!(p.kept_objects, ScannedObjects::Known(Some(_))));
        assert!(matches!(p.doomed_objects, ScannedObjects::Known(None)));

        // An unreadable remaining record poisons kept_objects to Known(None).
        let sk = "aa".repeat(32);
        s.put(&vci_store::NewAttestation::for_test(
            "src/e.test.ts",
            &signer,
            &sk,
            None,
            b"vci3\ngarbage\n",
        ))
        .unwrap();
        let p = prune_by_values(&s, &policy, now).unwrap();
        assert!(matches!(p.kept_objects, ScannedObjects::Known(None)));
    }

    #[test]
    fn envelope_meta_skips_inline_manifest_and_tolerates_non_string_optionals() {
        use base64::Engine as _;

        let payload = serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicate": {
                "testId": "src/a.test.ts",
                "issuedAt": rfc3339(1_000),
                "expiresAt": rfc3339(2_000),
                "commit": 12345,
                "toolchain": "not-an-object",
                "manifestRef": 42,
                "result": {"durationMs": "bad"},
                "tree": false,
                "manifest": {"inputs": [{"path": "a.rs", "hash": "0".repeat(64)}]}
            }
        }))
        .unwrap();
        let env = serde_json::to_vec(&serde_json::json!({
            "payloadType": vci_attest::PAYLOAD_TYPE,
            "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
            "signatures": [{"keyid": "", "sig": "AA=="}]
        }))
        .unwrap();
        let m = envelope_meta(&env).expect("parses despite wrong optional field types");
        assert_eq!(m.test_id, "src/a.test.ts");
        assert_eq!((m.issued_at, m.expires_at), (1_000, 2_000));
        assert_eq!(
            (m.commit.as_str(), m.os.as_str(), m.arch.as_str()),
            ("", "", "")
        );
        assert_eq!((m.manifest_ref, m.duration_ms, m.tree), (None, None, None));

        // Valid os/arch/durationMs beside large unknown toolchain/result fields
        // and non-matching types (arrays, objects, negative ints, floats).
        let payload2 = serde_json::to_vec(&serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "predicate": {
                "testId": "src/b.test.ts",
                "issuedAt": rfc3339(3_000),
                "expiresAt": rfc3339(4_000),
                "commit": ["bad", "array"],
                "toolchain": {
                    "os": "linux",
                    "arch": "x86_64",
                    "gems": ["rails==8.0.0", "rspec==3.13.0"],
                    "nested": {"a": [1, 2, 3]}
                },
                "manifestRef": {"not": "a string"},
                "result": {"state": "passed", "durationMs": 42, "extra": [true, null]},
                "tree": "deadbeef"
            }
        }))
        .unwrap();
        let env2 = serde_json::to_vec(&serde_json::json!({
            "payloadType": vci_attest::PAYLOAD_TYPE,
            "payload": base64::engine::general_purpose::STANDARD.encode(&payload2),
            "signatures": [{"keyid": "", "sig": "AA=="}]
        }))
        .unwrap();
        let m2 = envelope_meta(&env2).expect("extracts valid fields while skipping extras");
        assert_eq!(m2.test_id, "src/b.test.ts");
        assert_eq!((m2.issued_at, m2.expires_at), (3_000, 4_000));
        assert_eq!(
            (m2.commit.as_str(), m2.os.as_str(), m2.arch.as_str()),
            ("", "linux", "x86_64")
        );
        assert_eq!(m2.manifest_ref, None);
        assert_eq!(m2.duration_ms, Some(42));
        assert_eq!(m2.tree.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn apply_removals_wraps_remove_in_store_batch() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct BatchEndHook {
            finished: Arc<AtomicUsize>,
            fail: bool,
        }
        impl vci_store::BatchEnd for BatchEndHook {
            fn finish(self: Box<Self>) -> Result<Vec<String>, vci_store::StoreError> {
                self.finished.fetch_add(1, Ordering::SeqCst);
                if self.fail {
                    Err(vci_store::StoreError::invalid(
                        "batch",
                        "",
                        "simulated commit failure",
                    ))
                } else {
                    Ok(Vec::new())
                }
            }
        }

        struct BatchTrackingStore {
            inner: crate::store::mem::MemStore,
            batches_opened: AtomicUsize,
            batches_finished: Arc<AtomicUsize>,
            remove_saw_open_batch: AtomicBool,
            fail_finish: bool,
        }
        impl AttestationStore for BatchTrackingStore {
            fn kind(&self) -> &'static str {
                self.inner.kind()
            }
            fn location(&self) -> String {
                self.inner.location()
            }
            fn caps(&self) -> vci_store::Caps {
                self.inner.caps()
            }
            fn status(&self) -> Result<vci_store::StoreStatus, vci_store::StoreError> {
                self.inner.status()
            }
            fn list_units(
                &self,
                test_ids: &[&str],
            ) -> Result<Vec<Vec<StoredEnvelope>>, vci_store::StoreError> {
                self.inner.list_units(test_ids)
            }
            fn list_all(&self) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                self.inner.list_all()
            }
            fn read_values(
                &self,
                envs: &mut [&mut StoredEnvelope],
            ) -> Result<(), vci_store::StoreError> {
                self.inner.read_values(envs)
            }
            fn manifest(
                &self,
                root: &str,
            ) -> Result<Option<vci_store::StoredManifest>, vci_store::StoreError> {
                self.inner.manifest(root)
            }
            fn manifest_roots(&self) -> Result<Vec<String>, vci_store::StoreError> {
                self.inner.manifest_roots()
            }
            fn put(
                &self,
                att: &vci_store::NewAttestation<'_>,
            ) -> Result<StoredEnvelope, vci_store::StoreError> {
                self.inner.put(att)
            }
            fn put_manifest(
                &self,
                root: &str,
                bytes: &[u8],
            ) -> Result<bool, vci_store::StoreError> {
                self.inner.put_manifest(root, bytes)
            }
            fn remove(
                &self,
                doomed: Vec<StoredEnvelope>,
            ) -> Result<Vec<StoredEnvelope>, vci_store::StoreError> {
                let opened = self.batches_opened.load(Ordering::SeqCst);
                let finished = self.batches_finished.load(Ordering::SeqCst);
                self.remove_saw_open_batch
                    .store(opened > finished, Ordering::SeqCst);
                self.inner.remove(doomed)
            }
            fn remove_manifests(&self, roots: &[&str]) -> Result<usize, vci_store::StoreError> {
                self.inner.remove_manifests(roots)
            }
            fn batch(&self) -> Result<vci_store::WriteBatch, vci_store::StoreError> {
                self.batches_opened.fetch_add(1, Ordering::SeqCst);
                Ok(vci_store::WriteBatch::deferred(Box::new(BatchEndHook {
                    finished: Arc::clone(&self.batches_finished),
                    fail: self.fail_finish,
                })))
            }
        }

        let make = |fail_finish: bool| {
            let inner = crate::store::mem::MemStore::new();
            let signer = "2".repeat(16);
            let mut doomed = Vec::new();
            for i in 1..=3u8 {
                let sk = format!("{i:02x}").repeat(32);
                let att = vci_store::NewAttestation::for_test(
                    "src/a.test.ts",
                    &signer,
                    &sk,
                    None,
                    b"payload",
                );
                let e = inner.put(&att).unwrap();
                doomed.push((e, ""));
            }
            let store = BatchTrackingStore {
                inner,
                batches_opened: AtomicUsize::new(0),
                batches_finished: Arc::new(AtomicUsize::new(0)),
                remove_saw_open_batch: AtomicBool::new(false),
                fail_finish,
            };
            (store, doomed)
        };

        // Dry run opens no batch.
        let (s, doomed) = make(false);
        apply_removals(&s, true, doomed).unwrap();
        assert_eq!(s.batches_opened.load(Ordering::SeqCst), 0);

        // Real removal wraps store.remove inside an open batch and commits it.
        let (s, doomed) = make(false);
        apply_removals(&s, false, doomed).unwrap();
        assert_eq!(s.batches_opened.load(Ordering::SeqCst), 1);
        assert_eq!(s.batches_finished.load(Ordering::SeqCst), 1);
        assert!(s.remove_saw_open_batch.load(Ordering::SeqCst));
        assert_eq!(s.inner.list_all().unwrap().len(), 0);

        // Commit failure from batch.finish propagates as Err.
        let (s, doomed) = make(true);
        assert!(apply_removals(&s, false, doomed).is_err());
        assert_eq!(s.batches_opened.load(Ordering::SeqCst), 1);
        assert_eq!(s.batches_finished.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn prune_cache_entry_round_trips_all_variants_and_skips_errors() {
        let f1 = PruneDecoded {
            has_error: false,
            info: Some((
                EnvelopeMeta {
                    test_id: "src/a.test.ts".to_owned(),
                    issued_at: 1_700_000_000,
                    expires_at: 1_700_086_400,
                    commit: String::new(),
                    os: String::new(),
                    arch: String::new(),
                    manifest_ref: Some("abc123".to_owned()),
                    duration_ms: None,
                    tree: Some("deadbeef".to_owned()),
                },
                1,
            )),
            obj_refs: vci_store::key::ObjectRefs::FormatOne,
            unreadable_manifest_ref: None,
        };
        let encoded_f1 = encode_prune_cache(&f1).expect("f1 encodes");
        let decoded_f1 = decode_prune_cache(&encoded_f1).expect("f1 decodes");
        assert!(!decoded_f1.has_error);
        let (m1, fmt1) = decoded_f1.info.expect("f1 info");
        assert_eq!(fmt1, 1);
        assert_eq!(m1.test_id, "src/a.test.ts");
        assert_eq!(m1.issued_at, 1_700_000_000);
        assert_eq!(m1.expires_at, 1_700_086_400);
        assert_eq!(m1.manifest_ref.as_deref(), Some("abc123"));
        assert_eq!(m1.tree.as_deref(), Some("deadbeef"));
        assert!(matches!(
            decoded_f1.obj_refs,
            vci_store::key::ObjectRefs::FormatOne
        ));

        let f3 = PruneDecoded {
            has_error: false,
            info: Some((
                EnvelopeMeta {
                    test_id: "cargo:crate::ok".to_owned(),
                    issued_at: 1_700_000_100,
                    expires_at: 1_700_086_500,
                    commit: String::new(),
                    os: String::new(),
                    arch: String::new(),
                    manifest_ref: None,
                    duration_ms: None,
                    tree: None,
                },
                3,
            )),
            obj_refs: vci_store::key::ObjectRefs::Named(vec!["id1".to_owned(), "id2".to_owned()]),
            unreadable_manifest_ref: None,
        };
        let decoded_f3 = decode_prune_cache(&encode_prune_cache(&f3).unwrap()).unwrap();
        let (m3, fmt3) = decoded_f3.info.unwrap();
        assert_eq!(fmt3, 3);
        assert_eq!(m3.test_id, "cargo:crate::ok");
        assert_eq!(
            decoded_f3.obj_refs,
            vci_store::key::ObjectRefs::Named(vec!["id1".to_owned(), "id2".to_owned()])
        );

        let unreadable = PruneDecoded {
            has_error: false,
            info: None,
            obj_refs: vci_store::key::ObjectRefs::Unknown,
            unreadable_manifest_ref: Some("ref999".to_owned()),
        };
        let decoded_u = decode_prune_cache(&encode_prune_cache(&unreadable).unwrap()).unwrap();
        assert!(decoded_u.info.is_none());
        assert_eq!(decoded_u.unreadable_manifest_ref.as_deref(), Some("ref999"));
        assert!(matches!(
            decoded_u.obj_refs,
            vci_store::key::ObjectRefs::Unknown
        ));

        // Errored rows must never be cached.
        let errored = PruneDecoded {
            has_error: true,
            info: None,
            obj_refs: vci_store::key::ObjectRefs::Unknown,
            unreadable_manifest_ref: None,
        };
        assert!(encode_prune_cache(&errored).is_none());
    }

    #[test]
    fn prune_record_info_fast_path_matches_serde_and_decode_record() {
        use base64::Engine as _;

        fn assert_f1_parity(raw: &[u8]) {
            let mut s1 = Vec::new();
            let mut s2 = Vec::new();
            let (fast_info, fast_refs) = prune_record_info_with_buf(raw, &mut s1);
            let slow_info = envelope_meta_with_buf(raw, &mut s2).map(|m| (m, 1u8));
            assert!(matches!(fast_refs, vci_store::key::ObjectRefs::FormatOne));
            assert_eq!(
                fast_info.is_some(),
                slow_info.is_some(),
                "parity for {raw:?}"
            );
            if let (Some((fm, ff)), Some((sm, sf))) = (fast_info, slow_info) {
                assert_eq!(ff, sf);
                assert_eq!(fm.test_id, sm.test_id);
                assert_eq!(fm.issued_at, sm.issued_at);
                assert_eq!(fm.expires_at, sm.expires_at);
                assert_eq!(fm.manifest_ref, sm.manifest_ref);
                assert_eq!(fm.tree, sm.tree);
            }
        }

        // 1. Canonical format-1 envelope with large nested manifest and escaped
        // quotes in toolchain (hits fast path).
        let big_entries: String = (0..64)
            .map(|i| {
                format!(
                    r#"{{"exec":false,"hash":"{:064x}","path":"demo/rails-app/file_{i}.rb"}}"#,
                    i
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let stmt = format!(
            r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://vci.dev/test-attestation/v1","predicate":{{"adapter":"rails","commit":"deadbeef","expiresAt":"2026-10-29T21:51:30Z","issuedAt":"2026-10-15T21:51:30Z","manifest":{{"entries":[{big_entries}]}},"manifestRef":"abc123","result":{{"durationMs":42,"state":"passed"}},"testId":"demo/rails-app/test/a_test.rb","toolchain":{{"arch":"x86_64","cfg":["panic=\"unwind\""],"os":"linux"}},"tree":"0123456789abcdef"}}}}"#
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(stmt.as_bytes());
        let canonical_env = format!(
            r#"{{"payloadType":"application/vnd.in-toto+json","payload":"{b64}","signatures":[{{"keyid":"k1","sig":"s1"}}]}}"#
        );
        let mut scratch = Vec::new();
        assert!(
            fast_format_one_prune_meta(canonical_env.as_bytes(), &mut scratch).is_some(),
            "canonical envelope must hit fast path"
        );
        assert_f1_parity(canonical_env.as_bytes());

        // 2. Reordered envelope keys and \u escape in testId (hits fallback,
        // still matches serde identically).
        let esc_stmt = r#"{"predicate":{"testId":"a\u002fb.test.ts","issuedAt":"2026-10-15T21:51:30Z","expiresAt":"2026-10-29T21:51:30Z","tree":null}}"#;
        let esc_b64 = base64::engine::general_purpose::STANDARD.encode(esc_stmt.as_bytes());
        let reordered_env = format!(
            r#"{{"signatures":[],"payload":"{esc_b64}","payloadType":"application/vnd.in-toto+json"}}"#
        );
        assert_f1_parity(reordered_env.as_bytes());

        // 3. Malformed / adversarial format-1 inputs: corrupt JSON inside
        // manifest, duplicate predicate field, trailing garbage, bad base64.
        let bad_manifest_stmt = r#"{"predicate":{"issuedAt":"2026-10-15T21:51:30Z","expiresAt":"2026-10-29T21:51:30Z","manifest":{"broken":tru},"testId":"x"}}"#;
        let bad_manifest_env = format!(
            r#"{{"payloadType":"p","payload":"{}","signatures":[]}}"#,
            base64::engine::general_purpose::STANDARD.encode(bad_manifest_stmt.as_bytes())
        );
        assert_f1_parity(bad_manifest_env.as_bytes());
        assert!(
            prune_record_info_with_buf(bad_manifest_env.as_bytes(), &mut scratch)
                .0
                .is_none()
        );

        let dup_field_stmt = r#"{"predicate":{"testId":"a","testId":"b","issuedAt":"2026-10-15T21:51:30Z","expiresAt":"2026-10-29T21:51:30Z"}}"#;
        let dup_field_env = format!(
            r#"{{"payloadType":"p","payload":"{}","signatures":[]}}"#,
            base64::engine::general_purpose::STANDARD.encode(dup_field_stmt.as_bytes())
        );
        assert_f1_parity(dup_field_env.as_bytes());
        assert!(
            prune_record_info_with_buf(dup_field_env.as_bytes(), &mut scratch)
                .0
                .is_none()
        );

        let trailing_env = format!("{canonical_env} trailing");
        assert_f1_parity(trailing_env.as_bytes());
        assert!(
            prune_record_info_with_buf(trailing_env.as_bytes(), &mut scratch)
                .0
                .is_none()
        );

        let bad_b64_env = r#"{"payloadType":"p","payload":"!!!not-b64!!!","signatures":[]}"#;
        assert_f1_parity(bad_b64_env.as_bytes());

        // 4. Format-3 SSHSIG frame (fast path) and corrupt format-3 frames.
        let hdr_id = "a".repeat(64);
        let tables_id = "b".repeat(64);
        let f3_stmt = format!(
            r#"{{"_type":"https://in-toto.io/Statement/v1","predicate":{{"testId":"cargo:a::t","issuedAt":"2026-12-17T02:32:58Z","expiresAt":"2026-12-31T02:32:58Z","hdr":"{hdr_id}","tables":"{tables_id}","tree":"fedcba9876543210"}}}}"#
        );
        let mut desc_bytes = [0x33u8; 32].to_vec();
        desc_bytes.push(0);
        let frame = vci_core::Frame {
            statement: f3_stmt.into_bytes(),
            keyid: "0123456789abcdef".to_owned(),
            sig: vci_core::FrameSig::SshSig(vec![1, 2, 3, 4]),
            descriptor: desc_bytes,
        };
        let encoded = frame.encode().unwrap();
        assert!(
            fast_format_three_prune_info(encoded.as_bytes(), &mut scratch).is_some(),
            "SSHSIG format-3 frame must hit fast path"
        );
        let (fast_info, fast_refs) = prune_record_info_with_buf(encoded.as_bytes(), &mut scratch);
        let decoded = decode_record(encoded.as_bytes()).unwrap();
        let Record::FormatThree(dec_frame) = decoded else {
            panic!("expected FormatThree");
        };
        let mut slow_st: MetaStatement = serde_json::from_slice(&dec_frame.statement).unwrap();
        let slow_refs = frame_object_refs(&slow_st, &dec_frame.descriptor);
        let slow_meta = predicate_meta(slow_st.predicate.as_mut().unwrap(), false).unwrap();
        let (fast_meta, fast_fmt) = fast_info.expect("fast f3 info");
        assert_eq!(fast_fmt, 3);
        assert_eq!(fast_meta.test_id, slow_meta.test_id);
        assert_eq!(fast_meta.issued_at, slow_meta.issued_at);
        assert_eq!(fast_meta.expires_at, slow_meta.expires_at);
        assert_eq!(fast_meta.tree, slow_meta.tree);
        assert_eq!(fast_meta.manifest_ref, None);
        assert_eq!(fast_refs, slow_refs);

        // Corrupt format-3 frame (bad base64 sig) must return None + Unknown.
        let bad_f3 = format!(
            "vci3\n{}\n!!!\nAAAA",
            String::from_utf8_lossy(&dec_frame.statement)
        );
        let (bad_info, bad_refs) = prune_record_info_with_buf(bad_f3.as_bytes(), &mut scratch);
        assert!(bad_info.is_none());
        assert!(matches!(bad_refs, vci_store::key::ObjectRefs::Unknown));
    }

    #[test]
    fn buffered_stdout_batches_writes_with_exact_parity_and_handles_errors() {
        use std::io;

        struct CountingWriter {
            buf: Vec<u8>,
            writes: usize,
        }
        impl io::Write for CountingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // 549 attestation removals + 20 manifest removals + 10 orphan object removals
        // (matching the multi-hundred-row prune workload) must emit byte-for-byte
        // identical output in <= 2 underlying writes instead of 579.
        let att_rows: Vec<(String, String, &'static str)> = (0..549)
            .map(|i| {
                (
                    format!("target/{i:04}"),
                    format!("vci:test:unit-{i:04}"),
                    if i % 3 == 0 { " (superseded)" } else { "" },
                )
            })
            .collect();
        let manifests: Vec<String> = (0..20).map(|i| format!("{i:064x}")).collect();
        let orphans: Vec<String> = (0..10).map(|i| format!("{:064x}", i + 1000)).collect();

        let mut expected = String::new();
        for (target, key, note) in &att_rows {
            expected.push_str(&format!("removed {target} {key}{note}\n"));
        }
        for root in &manifests {
            let key = vci_git::manifest_key(root);
            expected.push_str(&format!("removed project {key} (unreferenced manifest)\n"));
        }
        for id in &orphans {
            expected.push_str(&format!(
                "removed project object {id} (unreferenced object)\n"
            ));
        }

        let mut sink = CountingWriter {
            buf: Vec::new(),
            writes: 0,
        };
        with_buffered_writer(&mut sink, |out| {
            write_removal_lines(
                out,
                "removed",
                att_rows
                    .iter()
                    .map(|(t, k, n)| (t.as_str(), k.as_str(), *n)),
            )?;
            write_manifest_removal_lines(out, "removed", &manifests)?;
            write_orphan_object_lines(out, "removed", &orphans)
        })
        .unwrap();
        assert_eq!(sink.buf, expected.as_bytes());
        assert!(
            sink.writes <= expected.len().div_ceil(STDOUT_BUF_CAPACITY),
            "expected batched writes, got {} for {} bytes",
            sink.writes,
            expected.len()
        );

        // Dry-run verb parity.
        let mut dry_sink = CountingWriter {
            buf: Vec::new(),
            writes: 0,
        };
        with_buffered_writer(&mut dry_sink, |out| {
            write_removal_lines(
                out,
                "would remove",
                att_rows
                    .iter()
                    .take(3)
                    .map(|(t, k, n)| (t.as_str(), k.as_str(), *n)),
            )?;
            write_manifest_removal_lines(out, "would remove", &manifests[..2])?;
            write_orphan_object_lines(out, "would remove", &orphans[..2])
        })
        .unwrap();
        let expected_dry = expected
            .lines()
            .take(3)
            .chain(expected.lines().skip(549).take(2))
            .chain(expected.lines().skip(569).take(2))
            .map(|l| format!("would remove{}\n", l.strip_prefix("removed").unwrap()))
            .collect::<String>();
        assert_eq!(dry_sink.buf, expected_dry.as_bytes());
        assert_eq!(dry_sink.writes, 1);

        // `store info` text output batches into a single write.
        let settings = vci_store::select::Selection::for_backend("git-meta").describe();
        let status = Ok(StoreStatus::Ready {
            schema_version: Some(2),
        });
        let mut info_sink = CountingWriter {
            buf: Vec::new(),
            writes: 0,
        };
        with_buffered_writer(&mut info_sink, |out| {
            write_store_info_text(
                out,
                "git-meta",
                ".git/meta",
                &settings,
                vci_store::Caps::default(),
                Some("refs/meta/main"),
                &status,
                Some(42),
            )
        })
        .unwrap();
        let info_text = String::from_utf8(info_sink.buf).unwrap();
        assert_eq!(info_sink.writes, 1);
        assert!(info_text.starts_with("store: git-meta\nlocation: .git/meta\nsettings:\n"));
        assert!(info_text.contains("exchange: vci fetch and vci push, on refs/meta/main\n"));
        assert!(info_text.ends_with("status: ready (schema version 2)\nattestations: 42\n"));

        // BrokenPipe on flush and mid-stream write (>64 KiB) is ignored cleanly.
        struct ErrorWriter(io::ErrorKind);
        impl io::Write for ErrorWriter {
            fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "synthetic io error"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        with_buffered_writer(ErrorWriter(io::ErrorKind::BrokenPipe), |out| {
            write_removal_lines(out, "removed", [("t", "k", "")])
        })
        .expect("BrokenPipe on flush must succeed");

        let big_rows: Vec<(String, String, &'static str)> = (0..2_000)
            .map(|i| {
                (
                    format!("target/{i:04}"),
                    format!("vci:test:unit-{i:04}"),
                    " (superseded)",
                )
            })
            .collect();
        with_buffered_writer(ErrorWriter(io::ErrorKind::BrokenPipe), |out| {
            write_removal_lines(
                out,
                "removed",
                big_rows
                    .iter()
                    .map(|(t, k, n)| (t.as_str(), k.as_str(), *n)),
            )
        })
        .expect("BrokenPipe mid-stream must succeed");

        // Non-BrokenPipe I/O errors are propagated.
        let err = with_buffered_writer(ErrorWriter(io::ErrorKind::PermissionDenied), |out| {
            write_removal_lines(out, "removed", [("t", "k", "")])
        })
        .expect_err("non-BrokenPipe I/O error must propagate");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn path_exists_no_statx_matches_path_exists_for_files_dirs_and_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("store.sqlite");
        let dir = t.path().join("subdir");
        let missing = t.path().join("absent.sqlite");
        std::fs::write(&file, b"ok").unwrap();
        std::fs::create_dir(&dir).unwrap();

        assert!(path_exists_no_statx(&file));
        assert_eq!(path_exists_no_statx(&file), file.exists());
        assert!(path_exists_no_statx(&dir));
        assert_eq!(path_exists_no_statx(&dir), dir.exists());
        assert!(!path_exists_no_statx(&missing));
        assert_eq!(path_exists_no_statx(&missing), missing.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let good_link = t.path().join("good-link");
            let dangling_link = t.path().join("dangling-link");
            let dir_link = t.path().join("dir-link");
            symlink(&file, &good_link).unwrap();
            symlink(&missing, &dangling_link).unwrap();
            symlink(&dir, &dir_link).unwrap();

            assert!(path_exists_no_statx(&good_link));
            assert_eq!(path_exists_no_statx(&good_link), good_link.exists());
            assert!(!path_exists_no_statx(&dangling_link));
            assert_eq!(path_exists_no_statx(&dangling_link), dangling_link.exists());
            assert!(path_exists_no_statx(&dir_link));
            assert_eq!(path_exists_no_statx(&dir_link), dir_link.exists());
        }
    }
}
