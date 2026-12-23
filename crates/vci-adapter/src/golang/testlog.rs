//! Parsers for what one `go test` run produces: the vci test log
//! (`vci_testlog.go`, one `<op> <Go-quoted string>` line per event) and the
//! `go test -json` (test2json) event stream.

use std::collections::{BTreeMap, BTreeSet};

use camino::Utf8PathBuf;
use serde::Deserialize;
use vci_core::TestResult;

/// Events of one test binary (and anything it re-executed).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LogEvents {
    /// `pkgdir` records: package directory captured at `internal/testlog` init.
    pub pkgdirs: Vec<Utf8PathBuf>,
    /// `tmpdir` records: private per-process `TMPDIR` created at init.
    pub tmpdirs: Vec<Utf8PathBuf>,
    /// `start` records: `<runtime.Version()> <GOOS>/<GOARCH>`.
    pub starts: Vec<String>,
    pub opens: BTreeSet<Utf8PathBuf>,
    pub stats: BTreeSet<Utf8PathBuf>,
    pub chdirs: BTreeSet<Utf8PathBuf>,
    pub execs: BTreeSet<String>,
    /// Targets of hard and symbolic links the test created (absolute).
    pub links: BTreeSet<Utf8PathBuf>,
    pub env: BTreeSet<String>,
    pub taints: Vec<String>,
}

/// Undo Go's `strconv.Quote`. Fails on anything that is not valid UTF-8
/// after unquoting (a path vci could not name) or a malformed escape.
pub(crate) fn unquote(s: &str) -> Result<String, String> {
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| format!("not a quoted string: {s}"))?;
    let mut out: Vec<u8> = Vec::with_capacity(inner.len());
    let mut it = inner.chars();
    let hex = |it: &mut std::str::Chars<'_>, n: usize| -> Result<u32, String> {
        let h: String = it.by_ref().take(n).collect();
        if h.len() != n {
            return Err(format!("short escape in {s}"));
        }
        u32::from_str_radix(&h, 16).map_err(|e| format!("bad escape {h:?} in {s}: {e}"))
    };
    while let Some(c) = it.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let e = it.next().ok_or_else(|| format!("dangling escape in {s}"))?;
        let ch = match e {
            'a' => '\x07',
            'b' => '\x08',
            'f' => '\x0c',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\x0b',
            '\\' => '\\',
            '"' => '"',
            '\'' => '\'',
            'x' => {
                out.push(hex(&mut it, 2)? as u8);
                continue;
            }
            'u' => char::from_u32(hex(&mut it, 4)?).ok_or_else(|| format!("bad \\u in {s}"))?,
            'U' => char::from_u32(hex(&mut it, 8)?).ok_or_else(|| format!("bad \\U in {s}"))?,
            other => return Err(format!("unknown escape \\{other} in {s}")),
        };
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    String::from_utf8(out).map_err(|_| format!("not UTF-8 after unquoting: {s}"))
}

/// Parse the vci test log. Anything unexpected is a taint.
pub(crate) fn parse_testlog(text: &str) -> LogEvents {
    let mut ev = LogEvents::default();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let Some((op, arg)) = line.split_once(' ') else {
            ev.taints
                .push(format!("vci:bad-testlog-line:{}: {line:?}", i + 1));
            continue;
        };
        let arg = match unquote(arg) {
            Ok(a) => a,
            Err(e) => {
                ev.taints
                    .push(format!("vci:bad-testlog-line:{}: {e}", i + 1));
                continue;
            }
        };
        let path = || Utf8PathBuf::from(&arg);
        match op {
            "pkgdir" => ev.pkgdirs.push(path()),
            "tmpdir" => ev.tmpdirs.push(path()),
            "start" => ev.starts.push(arg.clone()),
            "getenv" => {
                ev.env.insert(arg.clone());
            }
            "open" => {
                ev.opens.insert(path());
            }
            "stat" => {
                ev.stats.insert(path());
            }
            "chdir" => {
                ev.chdirs.insert(path());
            }
            "exec" => {
                ev.execs.insert(arg.clone());
            }
            "link" => {
                ev.links.insert(path());
            }
            "taint" => ev.taints.push(format!("go:testlog: {arg}")),
            other => ev.taints.push(format!("vci:unknown-testlog-op:{other}")),
        }
    }
    ev
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Event {
    action: String,
    package: String,
    import_path: String,
    failed_build: String,
    test: String,
    output: String,
    elapsed: f64,
}

/// A `go test -json` run of one package, reduced to vci's result and the
/// human-readable output.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TestRun {
    pub result: TestResult,
    /// The output `go test -v` would print (every `Output` field, and lines
    /// that are not events).
    pub output: String,
    /// Top-level tests (`TestX`, `FuzzX`, `ExampleX`) that passed or were
    /// skipped (they ran: a skip is the result's business, not a test that
    /// a TestMain kept from running).
    pub passed: BTreeSet<String>,
}

/// Result of parsing a single- or multi-package `go test -json` event stream.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MultiTestRun {
    /// Combined human-readable output (`Output` fields from `output` and
    /// `build-output` events, plus non-JSON lines), in stream order.
    pub output: String,
    /// One [`TestRun`] per requested import path, in the same order.
    pub runs: Vec<TestRun>,
}

#[derive(Default)]
struct PkgAcc {
    tests: BTreeMap<String, String>,
    package_action: String,
    elapsed: f64,
    failed_builds: BTreeSet<String>,
    output: String,
}

/// Whether a `build-fail` / `build-output` `ImportPath` belongs to `pkg`
/// (its main package, internal test variant `P [P.test]`, external test
/// variant `P_test [P.test]`, test binary `P.test`, or a dependency compiled
/// specifically for `P.test`).
fn import_path_matches_pkg(imp: &str, pkg: &str) -> bool {
    if pkg.is_empty() || imp.is_empty() {
        return false;
    }
    if imp == pkg {
        return true;
    }
    if let Some(rest) = imp.strip_prefix(pkg) {
        if rest.starts_with(" [") || rest == ".test" {
            return true;
        }
        if let Some(xrest) = rest.strip_prefix("_test")
            && (xrest.is_empty() || xrest.starts_with(" ["))
        {
            return true;
        }
    }
    imp.strip_suffix(".test]")
        .and_then(|s| s.rsplit_once(" ["))
        .is_some_and(|(_, owner)| owner == pkg)
}

/// Reduce a `go test -json` stream covering one or more requested
/// `import_paths`. `exit_code` is the `go test` process exit code (`None` if
/// killed by a signal).
///
/// For each requested package, state is `passed` only when:
/// - its final package event is `pass` with zero failed tests,
/// - no build failure (via `FailedBuild`, matching `ImportPath`, or an
///   unattributed `build-fail`) affects it,
/// - no foreign (unrequested) package appeared in the stream,
/// - `go test` was not killed by a signal and either exited 0 or its non-zero
///   exit status is explained by at least one requested package failing.
///
/// A package in which no test ran (no test functions, or a `TestMain` that
/// exits before `m.Run`) passes for `go test` but is `no-tests` here.
pub(crate) fn parse_test2json_multi(
    stdout: &str,
    import_paths: &[&str],
    exit_code: Option<i32>,
) -> MultiTestRun {
    let known: BTreeSet<&str> = import_paths
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    let mut by_pkg: BTreeMap<&str, PkgAcc> =
        known.iter().map(|&ip| (ip, PkgAcc::default())).collect();
    let mut combined_output = String::new();
    let mut build_failed_imports: BTreeSet<String> = BTreeSet::new();
    let mut foreign = false;

    for line in stdout.lines() {
        let Ok(e) = serde_json::from_str::<Event>(line) else {
            combined_output.push_str(line);
            combined_output.push('\n');
            continue;
        };
        match e.action.as_str() {
            "output" => {
                combined_output.push_str(&e.output);
                if let Some(acc) = by_pkg.get_mut(e.package.as_str()) {
                    acc.output.push_str(&e.output);
                }
            }
            "build-output" => {
                combined_output.push_str(&e.output);
            }
            "build-fail" => {
                build_failed_imports.insert(e.import_path.clone());
            }
            _ => {}
        }
        if e.action.starts_with("build-") {
            continue;
        }
        let pkg_key = if !e.package.is_empty() {
            if !known.contains(e.package.as_str()) {
                foreign = true;
                continue;
            }
            e.package.as_str()
        } else if import_paths.len() == 1 && !import_paths[0].is_empty() {
            import_paths[0]
        } else {
            if matches!(e.action.as_str(), "pass" | "fail" | "skip") || !e.failed_build.is_empty() {
                foreign = true;
            }
            continue;
        };
        let Some(acc) = by_pkg.get_mut(pkg_key) else {
            foreign = true;
            continue;
        };
        if !e.failed_build.is_empty() {
            acc.failed_builds.insert(e.failed_build.clone());
        }
        if !matches!(e.action.as_str(), "pass" | "fail" | "skip") {
            continue;
        }
        if e.test.is_empty() {
            acc.package_action = e.action.clone();
            acc.elapsed = e.elapsed;
        } else {
            acc.tests.insert(e.test.clone(), e.action.clone());
        }
    }

    let mut accounted_build_fails: BTreeSet<&str> = BTreeSet::new();
    for (&pkg, acc) in &by_pkg {
        if acc.package_action != "pass" {
            for fb in &acc.failed_builds {
                accounted_build_fails.insert(fb.as_str());
            }
            for imp in &build_failed_imports {
                if import_path_matches_pkg(imp, pkg) {
                    accounted_build_fails.insert(imp.as_str());
                }
            }
        }
    }
    let unattributed_build_fail = build_failed_imports
        .iter()
        .any(|imp| !accounted_build_fails.contains(imp.as_str()));

    let any_pkg_failed = import_paths.iter().any(|&ip| {
        if ip.is_empty() {
            return true;
        }
        let Some(acc) = by_pkg.get(ip) else {
            return true;
        };
        let pkg_build_failed = unattributed_build_fail
            || !acc.failed_builds.is_empty()
            || build_failed_imports
                .iter()
                .any(|imp| import_path_matches_pkg(imp, ip));
        pkg_build_failed
            || !matches!(acc.package_action.as_str(), "pass" | "skip")
            || acc.tests.values().any(|a| a == "fail")
    });

    let exit_ok = exit_code == Some(0);
    let unexplained_exit_failure = exit_code.is_none() || (!exit_ok && !any_pkg_failed);

    let mut runs = Vec::with_capacity(import_paths.len());
    for &ip in import_paths {
        let acc = if ip.is_empty() { None } else { by_pkg.get(ip) };
        let Some(acc) = acc else {
            runs.push(TestRun {
                result: TestResult {
                    state: "failed".to_owned(),
                    tests: 0,
                    failed: 1,
                    skipped: 0,
                    duration_ms: 0,
                },
                output: String::new(),
                passed: BTreeSet::new(),
            });
            continue;
        };
        let pkg_build_failed = unattributed_build_fail
            || !acc.failed_builds.is_empty()
            || build_failed_imports
                .iter()
                .any(|imp| import_path_matches_pkg(imp, ip));
        let failed = acc.tests.values().filter(|a| *a == "fail").count() as u32;
        let skipped = acc.tests.values().filter(|a| *a == "skip").count() as u32;
        let passed: BTreeSet<String> = acc
            .tests
            .iter()
            .filter(|(t, a)| matches!(a.as_str(), "pass" | "skip") && !t.contains('/'))
            .map(|(t, _)| t.clone())
            .collect();
        let ok = acc.package_action == "pass"
            && failed == 0
            && !pkg_build_failed
            && !foreign
            && !unexplained_exit_failure;
        let state = if ok && acc.tests.is_empty() {
            "no-tests"
        } else if ok {
            "passed"
        } else if acc.package_action == "skip"
            && !pkg_build_failed
            && !foreign
            && !unexplained_exit_failure
        {
            "skipped"
        } else {
            "failed"
        };
        runs.push(TestRun {
            result: TestResult {
                state: state.to_owned(),
                tests: acc.tests.len() as u32,
                // A failed package with no failed test (build or vet failure, a
                // panic in TestMain) still must not count as a pass.
                failed: if state == "failed" {
                    failed.max(1)
                } else {
                    failed
                },
                skipped,
                duration_ms: (acc.elapsed * 1000.0).max(0.0) as u64,
            },
            output: acc.output.clone(),
            passed,
        });
    }

    MultiTestRun {
        output: combined_output,
        runs,
    }
}

/// Reduce the test2json events of one package `import_path`.
#[cfg(test)]
pub(crate) fn parse_test2json(stdout: &str, import_path: &str, exit_ok: bool) -> TestRun {
    let mut multi = parse_test2json_multi(
        stdout,
        &[import_path],
        if exit_ok { Some(0) } else { Some(1) },
    );
    let mut run = multi.runs.pop().unwrap();
    run.output = multi.output;
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquote_handles_go_escapes() {
        assert_eq!(unquote(r#""/a b/c.txt""#).unwrap(), "/a b/c.txt");
        assert_eq!(unquote(r#""a\nb\t\"q\"\\""#).unwrap(), "a\nb\t\"q\"\\");
        assert_eq!(unquote(r#""é\U0001F600""#).unwrap(), "é😀");
        assert_eq!(unquote("\"é\"").unwrap(), "é");
        assert!(unquote(r#""\xff""#).is_err(), "invalid UTF-8");
        assert!(unquote(r#""\q""#).is_err());
        assert!(unquote("nope").is_err());
    }

    #[test]
    fn testlog_records() {
        let ev = parse_testlog(
            "pkgdir \"/r/b\"\ntmpdir \"/tmp/vci-gotmp/p-123\"\nstart \"go1.26.2 darwin/arm64\"\nlink \"/r/b/testdata/x\"\ngetenv \"B_MODE\"\nopen \"/r/b/testdata/b.json\"\nstat \"/r/b/missing\"\nchdir \"/r/b/testdata\"\nexec \"/bin/echo\"\ntaint \"getwd failed\"\nwat \"x\"\ngarbage\n",
        );
        assert_eq!(ev.pkgdirs, [camino::Utf8PathBuf::from("/r/b")]);
        assert_eq!(
            ev.tmpdirs,
            [camino::Utf8PathBuf::from("/tmp/vci-gotmp/p-123")]
        );
        assert_eq!(ev.starts, ["go1.26.2 darwin/arm64"]);
        assert!(ev.env.contains("B_MODE"));
        assert!(
            ev.opens
                .contains(camino::Utf8Path::new("/r/b/testdata/b.json"))
        );
        assert!(ev.stats.contains(camino::Utf8Path::new("/r/b/missing")));
        assert!(ev.chdirs.contains(camino::Utf8Path::new("/r/b/testdata")));
        assert!(ev.execs.contains("/bin/echo"));
        assert!(ev.links.contains(camino::Utf8Path::new("/r/b/testdata/x")));
        let t = ev.taints.join("\n");
        assert!(t.contains("go:testlog: getwd failed"), "{t}");
        assert!(t.contains("unknown-testlog-op:wat"), "{t}");
        assert!(t.contains("bad-testlog-line:12"), "{t}");
    }

    const PKG: &str = "example.com/m/s";

    fn ev(action: &str, test: &str) -> String {
        format!(r#"{{"Action":"{action}","Package":"{PKG}","Test":"{test}","Elapsed":0.5}}"#)
    }

    #[test]
    fn passing_package_counts_every_test() {
        let s = [
            r#"{"Action":"start","Package":"example.com/m/s"}"#.to_owned(),
            ev("run", "TestA"),
            r#"{"Action":"output","Package":"example.com/m/s","Test":"TestA","Output":"=== RUN   TestA\n"}"#.to_owned(),
            ev("pass", "TestA/sub"),
            ev("pass", "TestA"),
            ev("pass", ""),
        ]
        .join("\n");
        let r = parse_test2json(&s, PKG, true);
        assert!(r.result.is_pass(), "{r:?}");
        assert_eq!(r.result.tests, 2);
        assert_eq!(r.result.duration_ms, 500);
        assert!(r.output.contains("=== RUN   TestA"));
        assert_eq!(r.passed.iter().collect::<Vec<_>>(), ["TestA"]);
        // go test exiting non-zero is never a pass.
        assert!(!parse_test2json(&s, PKG, false).result.is_pass());
    }

    #[test]
    fn skips_failures_and_build_failures_are_not_passes() {
        let skip = [
            ev("skip", "TestOK/sub"),
            ev("pass", "TestOK"),
            ev("pass", ""),
        ]
        .join("\n");
        let r = parse_test2json(&skip, PKG, true);
        assert_eq!(r.result.skipped, 1);
        assert!(!r.result.is_pass());
        // A skipped top-level test ran (a TestMain did not keep it from
        // running): the skip is the result's (`result:skipped`).
        let top = [ev("skip", "TestS"), ev("pass", "TestOK"), ev("pass", "")].join("\n");
        let r = parse_test2json(&top, PKG, true);
        assert_eq!((r.result.state.as_str(), r.result.skipped), ("passed", 1));
        assert_eq!(r.passed.iter().collect::<Vec<_>>(), ["TestOK", "TestS"]);
        let fail = [ev("fail", "TestF"), ev("fail", "")].join("\n");
        let r = parse_test2json(&fail, PKG, false);
        assert_eq!((r.result.state.as_str(), r.result.failed), ("failed", 1));
        let build = [
            r#"{"ImportPath":"example.com/m/s [example.com/m/s.test]","Action":"build-output","Output":"s_test.go:3: undefined: x\n"}"#.to_owned(),
            r#"{"ImportPath":"example.com/m/s [example.com/m/s.test]","Action":"build-fail"}"#.to_owned(),
            ev("fail", ""),
        ]
        .join("\n");
        let r = parse_test2json(&build, PKG, false);
        assert!(!r.result.is_pass());
        assert_eq!(r.result.failed, 1);
        assert!(r.output.contains("undefined: x"));
        // TestMain exiting 0 before m.Run, or no test functions: go test
        // reports a pass, but nothing ran.
        let empty = [
            r#"{"Action":"output","Package":"example.com/m/s","Output":"skipping package\n"}"#
                .to_owned(),
            ev("pass", ""),
        ]
        .join("\n");
        let r = parse_test2json(&empty, PKG, true);
        assert_eq!(r.result.state, "no-tests");
        assert!(!r.result.is_pass());
        let none = ev("skip", "");
        assert_eq!(parse_test2json(&none, PKG, true).result.state, "skipped");
        assert!(!parse_test2json("", PKG, true).result.is_pass());
        let other = [
            ev("pass", ""),
            r#"{"Action":"pass","Package":"other"}"#.to_owned(),
        ]
        .join("\n");
        assert!(!parse_test2json(&other, PKG, true).result.is_pass());
    }

    fn pkg_ev(pkg: &str, action: &str, test: &str, elapsed: f64) -> String {
        format!(r#"{{"Action":"{action}","Package":"{pkg}","Test":"{test}","Elapsed":{elapsed}}}"#)
    }

    #[test]
    fn multi_package_attributes_pass_fail_skip_notests_and_build_failures() {
        let p_ok = "example.com/m/ok";
        let p_fail = "example.com/m/fail";
        let p_skip = "example.com/m/skip";
        let p_notests = "example.com/m/notests";
        let p_xerr = "example.com/m/xerr";
        let p_dep1 = "example.com/m/dep1";
        let p_dep2 = "example.com/m/dep2";

        let stream = [
            r#"{"ImportPath":"example.com/m/xerr_test [example.com/m/xerr.test]","Action":"build-output","Output":"xerr/x_test.go:3: undefined: nope\n"}"#.to_owned(),
            r#"{"ImportPath":"example.com/m/xerr_test [example.com/m/xerr.test]","Action":"build-fail"}"#.to_owned(),
            r#"{"ImportPath":"example.com/m/baddep","Action":"build-output","Output":"baddep/d.go:2: undefined: missing\n"}"#.to_owned(),
            r#"{"ImportPath":"example.com/m/baddep","Action":"build-fail"}"#.to_owned(),
            format!(r#"{{"Action":"fail","Package":"{p_xerr}","Elapsed":0,"FailedBuild":"example.com/m/xerr_test [example.com/m/xerr.test]"}}"#),
            format!(r#"{{"Action":"fail","Package":"{p_dep1}","Elapsed":0,"FailedBuild":"example.com/m/baddep"}}"#),
            format!(r#"{{"Action":"fail","Package":"{p_dep2}","Elapsed":0,"FailedBuild":"example.com/m/baddep"}}"#),
            pkg_ev(p_ok, "pass", "TestA/sub", 0.01),
            pkg_ev(p_ok, "pass", "TestA", 0.02),
            pkg_ev(p_ok, "pass", "", 0.05),
            pkg_ev(p_fail, "fail", "TestF", 0.01),
            pkg_ev(p_fail, "fail", "", 0.02),
            pkg_ev(p_skip, "skip", "TestS", 0.0),
            pkg_ev(p_skip, "pass", "TestRun", 0.0),
            pkg_ev(p_skip, "pass", "", 0.01),
            pkg_ev(p_notests, "pass", "", 0.005),
        ]
        .join("\n");

        let pkgs = [p_ok, p_fail, p_skip, p_notests, p_xerr, p_dep1, p_dep2];
        let m = parse_test2json_multi(&stream, &pkgs, Some(1));
        assert!(m.output.contains("undefined: nope"));
        assert!(m.output.contains("undefined: missing"));
        assert_eq!(m.runs.len(), pkgs.len());

        // ok passes even though other packages failed (exit code 1).
        assert!(m.runs[0].result.is_pass(), "{:?}", m.runs[0]);
        assert_eq!(m.runs[0].result.tests, 2);
        assert_eq!(m.runs[0].result.duration_ms, 50);
        assert_eq!(m.runs[0].passed.iter().collect::<Vec<_>>(), ["TestA"]);

        // fail fails.
        assert_eq!(m.runs[1].result.state, "failed");
        assert_eq!(m.runs[1].result.failed, 1);

        // skip has skipped == 1 (not a pass).
        assert_eq!(m.runs[2].result.state, "passed");
        assert_eq!(m.runs[2].result.skipped, 1);
        assert!(!m.runs[2].result.is_pass());

        // notests is no-tests.
        assert_eq!(m.runs[3].result.state, "no-tests");
        assert!(!m.runs[3].result.is_pass());

        // xerr, dep1, dep2 all fail due to build failures.
        for idx in [4, 5, 6] {
            assert_eq!(m.runs[idx].result.state, "failed", "idx={idx}");
            assert_eq!(m.runs[idx].result.failed, 1, "idx={idx}");
        }

        // Signal death (exit_code = None) fails closed on ALL packages.
        let sig = parse_test2json_multi(&stream, &pkgs, None);
        for r in &sig.runs {
            assert!(!r.result.is_pass(), "{r:?}");
            assert_eq!(r.result.state, "failed");
        }
    }

    #[test]
    fn multi_package_fails_closed_on_unexplained_exit_foreign_or_unattributed_build_fail() {
        let p_a = "example.com/m/a";
        let p_b = "example.com/m/b";
        let both_pass = [
            pkg_ev(p_a, "pass", "TestA", 0.01),
            pkg_ev(p_a, "pass", "", 0.01),
            pkg_ev(p_b, "pass", "TestB", 0.01),
            pkg_ev(p_b, "pass", "", 0.01),
        ]
        .join("\n");

        // Exit 0: both pass.
        let ok = parse_test2json_multi(&both_pass, &[p_a, p_b], Some(0));
        assert!(ok.runs[0].result.is_pass());
        assert!(ok.runs[1].result.is_pass());

        // Unexplained non-zero exit when all requested packages reported pass: fail closed.
        let bad_exit = parse_test2json_multi(&both_pass, &[p_a, p_b], Some(1));
        assert!(!bad_exit.runs[0].result.is_pass());
        assert!(!bad_exit.runs[1].result.is_pass());

        // Unattributed build-fail: fail closed.
        let unattr = format!(
            "{{\"ImportPath\":\"example.com/m/mystery\",\"Action\":\"build-fail\"}}\n{both_pass}"
        );
        let m = parse_test2json_multi(&unattr, &[p_a, p_b], Some(1));
        assert!(!m.runs[0].result.is_pass());
        assert!(!m.runs[1].result.is_pass());

        // Foreign package in stream: fail closed.
        let foreign = format!(
            "{both_pass}\n{}",
            pkg_ev("example.com/m/c", "pass", "", 0.01)
        );
        let m = parse_test2json_multi(&foreign, &[p_a, p_b], Some(0));
        assert!(!m.runs[0].result.is_pass());
        assert!(!m.runs[1].result.is_pass());

        // Prefix collision check: import_path_matches_pkg must not confuse /s with /s2.
        assert!(!import_path_matches_pkg(
            "example.com/m/s2",
            "example.com/m/s"
        ));
        assert!(import_path_matches_pkg(
            "example.com/m/s [example.com/m/s.test]",
            "example.com/m/s"
        ));
        assert!(import_path_matches_pkg(
            "example.com/m/s_test [example.com/m/s.test]",
            "example.com/m/s"
        ));
    }
}
