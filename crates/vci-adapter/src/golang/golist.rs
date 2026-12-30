//! `go list -json` output, the import closure of a package's test binary, and
//! what that closure contributes to an attestation: compile-time inputs
//! (every source, embedded and ignored file of every package inside the
//! repository, the directory listings that decide which files are compiled),
//! external modules as `path@version`, and the reasons the test cannot be
//! attested (taints).
//!
//! The closure starts at the test variants of the package (`P [P.test]`,
//! `P_test [P.test]`) and the package itself, not at the generated test main,
//! so packages only the `testing` harness links (`internal/fuzz`, which
//! imports `os/exec`) are not held against the test.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use camino::{Utf8Path, Utf8PathBuf};
use serde::Deserialize;

use crate::cache_util::{FxHashMap, StatFingerprint};

use super::scan_cache::{GoPkgScanSection, build_scan_section, rel_to_root};
use super::{dirhash, scan};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct GoModule {
    pub path: String,
    pub version: String,
    pub main: bool,
    pub dir: String,
    pub go_mod: String,
    pub sum: String,
    pub replace: Option<Box<GoModule>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct GoError {
    pub err: String,
}

/// One package of `go list -json` (the fields vci uses).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub(crate) struct GoPackage {
    pub dir: String,
    pub import_path: String,
    pub name: String,
    pub for_test: String,
    pub standard: bool,
    pub module: Option<GoModule>,
    #[serde(rename = "Match")]
    pub match_: Vec<String>,
    pub go_files: Vec<String>,
    pub cgo_files: Vec<String>,
    #[serde(rename = "CFiles")]
    pub c_files: Vec<String>,
    #[serde(rename = "CXXFiles")]
    pub cxx_files: Vec<String>,
    pub m_files: Vec<String>,
    pub h_files: Vec<String>,
    pub f_files: Vec<String>,
    pub s_files: Vec<String>,
    pub swig_files: Vec<String>,
    #[serde(rename = "SwigCXXFiles")]
    pub swig_cxx_files: Vec<String>,
    pub syso_files: Vec<String>,
    pub test_go_files: Vec<String>,
    pub x_test_go_files: Vec<String>,
    pub ignored_go_files: Vec<String>,
    pub ignored_other_files: Vec<String>,
    pub embed_patterns: Vec<String>,
    pub embed_files: Vec<String>,
    pub test_embed_patterns: Vec<String>,
    pub test_embed_files: Vec<String>,
    pub x_test_embed_patterns: Vec<String>,
    pub x_test_embed_files: Vec<String>,
    pub imports: Vec<String>,
    pub error: Option<GoError>,
    pub deps_errors: Vec<GoError>,
}

impl GoPackage {
    /// Import path without the ` [P.test]` suffix of test variants.
    pub fn base_path(&self) -> &str {
        self.import_path
            .split_once(" [")
            .map_or(self.import_path.as_str(), |(p, _)| p)
    }

    /// True for a package that has test files (a vci unit).
    pub fn has_tests(&self) -> bool {
        !self.test_go_files.is_empty() || !self.x_test_go_files.is_empty()
    }

    /// Every file of the package that the compiler, the assembler, cgo or
    /// go:embed can read, plus the files build constraints exclude here (they
    /// may be compiled on another platform or with other tags). `tests`:
    /// the package under test, whose `_test.go` files and test embeds are
    /// compiled too; a dependency's are not.
    fn all_files(&self, tests: bool) -> impl Iterator<Item = &String> {
        let own = [
            &self.test_go_files,
            &self.x_test_go_files,
            &self.test_embed_files,
            &self.x_test_embed_files,
        ];
        self.build_files()
            .chain(own.into_iter().filter(move |_| tests).flatten())
            .filter(move |f| tests || !f.ends_with("_test.go"))
    }

    /// The files a dependency contributes to the build (no test files).
    fn build_files(&self) -> impl Iterator<Item = &String> {
        [
            &self.go_files,
            &self.cgo_files,
            &self.c_files,
            &self.cxx_files,
            &self.m_files,
            &self.h_files,
            &self.f_files,
            &self.s_files,
            &self.swig_files,
            &self.swig_cxx_files,
            &self.syso_files,
            &self.ignored_go_files,
            &self.ignored_other_files,
            &self.embed_files,
        ]
        .into_iter()
        .flatten()
    }

    /// Source files whose inclusion build constraints decide (Go, assembly,
    /// C and headers, compiled here or excluded here); not embedded files.
    /// `tests` as for [`Self::all_files`].
    fn constrained_sources(&self, tests: bool) -> impl Iterator<Item = &String> {
        [
            &self.go_files,
            &self.cgo_files,
            &self.c_files,
            &self.cxx_files,
            &self.m_files,
            &self.h_files,
            &self.f_files,
            &self.s_files,
            &self.syso_files,
            &self.test_go_files,
            &self.x_test_go_files,
            &self.ignored_go_files,
            &self.ignored_other_files,
        ]
        .into_iter()
        .flatten()
        .filter(move |f| tests || !f.ends_with("_test.go"))
    }

    /// Native code that is compiled or linked into the test binary.
    fn native_files(&self) -> Vec<&String> {
        [
            &self.cgo_files,
            &self.c_files,
            &self.cxx_files,
            &self.m_files,
            &self.f_files,
            &self.swig_files,
            &self.swig_cxx_files,
            &self.syso_files,
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn embed_patterns_all(&self, tests: bool) -> impl Iterator<Item = &String> {
        let own = [&self.test_embed_patterns, &self.x_test_embed_patterns];
        self.embed_patterns
            .iter()
            .chain(own.into_iter().filter(move |_| tests).flatten())
    }
}

/// Parse the concatenated JSON objects `go list -json` prints.
pub(crate) fn parse_packages(text: &str) -> Result<Vec<GoPackage>, String> {
    serde_json::Deserializer::from_str(text)
        .into_iter::<GoPackage>()
        .map(|r| r.map_err(|e| e.to_string()))
        .collect()
}

/// Taint prefix for a `net` package in the closure; `policy.go_allow_net`
/// waives exactly these.
pub const GO_NET_TAINT: &str = "go:net:";

/// Standard packages whose presence in the closure makes a test
/// non-attestable, and why.
const STD_REFUSED: &[(&str, &str)] = &[
    (
        "os/user",
        "os/user reads the user database without going through package os (libc on macOS, cgo), so what it returns is not observed",
    ),
    ("plugin", "plugin loads native code at run time"),
    (
        "runtime/cgo",
        "cgo is linked in: C code reads files and the environment without going through package os",
    ),
];

/// Identifiers in the code of a non-standard Go source file (the test's own
/// files, packages of the repository and of external modules) that make the
/// test non-attestable, whether called or not (`var environ = os.Environ`
/// is a function value): things package os does not report to the test
/// log and vci's standard library hooks cannot see either.
const SOURCE_IDENTS: &[(&str, &str)] = &[(
    "Environ",
    "refers to Environ (os.Environ, syscall.Environ, exec.Cmd.Environ enumerate the environment; every variable would be an input)",
)];

/// Text anywhere in a non-standard Go source file (comments included) that
/// makes the test non-attestable.
const SOURCE_TEXT: &[(&str, &str)] = &[(
    "go:linkname",
    "uses //go:linkname (it can call runtime and syscall internals that are not observed)",
)];

/// Standard packages whose results can differ between architectures for the
/// same inputs (floating-point code the compiler may fuse differently); a
/// non-standard package importing one is pinned to the attesting
/// architecture.
const FLOAT_STD: &[&str] = &["math", "math/cmplx", "math/rand", "math/rand/v2"];

/// GOOS values go/build knows (internal/syslist, Go 1.26).
const KNOWN_OS: &[&str] = &[
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "hurd",
    "illumos",
    "ios",
    "js",
    "linux",
    "nacl",
    "netbsd",
    "openbsd",
    "plan9",
    "solaris",
    "wasip1",
    "windows",
    "zos",
];

/// GOARCH values go/build knows (internal/syslist, Go 1.26).
const KNOWN_ARCH: &[&str] = &[
    "386",
    "amd64",
    "amd64p32",
    "arm",
    "armbe",
    "arm64",
    "arm64be",
    "loong64",
    "mips",
    "mipsle",
    "mips64",
    "mips64le",
    "mips64p32",
    "mips64p32le",
    "ppc",
    "ppc64",
    "ppc64le",
    "riscv",
    "riscv64",
    "s390",
    "s390x",
    "sparc",
    "sparc64",
    "wasm",
];

/// Whether a Go source file's inclusion depends on GOOS/GOARCH: a
/// `_GOOS`, `_GOARCH` or `_GOOS_GOARCH` name suffix (go/build's rule), or a
/// `//go:build` / `// +build` line naming an OS, an architecture (including
/// levels such as `amd64.v3`) or `unix`.
pub(crate) fn platform_conditional(name: &str, content: &str) -> bool {
    if platform_file_name(name) {
        return true;
    }
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("package ") || t == "package" {
            break;
        }
        let expr = if let Some(e) = t.strip_prefix("//go:build") {
            e
        } else if let Some(e) = t.strip_prefix("// +build") {
            e
        } else {
            continue;
        };
        for tok in expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
            let tag = tok.split('.').next().unwrap_or("");
            if tag == "unix" || KNOWN_OS.contains(&tag) || KNOWN_ARCH.contains(&tag) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn platform_file_name(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    let stem = base.split('.').next().unwrap_or(base);
    let Some(i) = stem.find('_') else {
        return false;
    };
    let mut parts: Vec<&str> = stem[i..].split('_').collect();
    if parts.last() == Some(&"test") {
        parts.pop();
    }
    let n = parts.len();
    (n >= 2 && KNOWN_OS.contains(&parts[n - 2]) && KNOWN_ARCH.contains(&parts[n - 1]))
        || (n >= 1 && (KNOWN_OS.contains(&parts[n - 1]) || KNOWN_ARCH.contains(&parts[n - 1])))
}

/// `(path, version)` identifying an external module, or `None` for a module
/// whose code is a local directory (a `replace` with a path, or no module).
pub(crate) fn module_id(m: &GoModule) -> Option<(String, String)> {
    match &m.replace {
        Some(r) if r.version.is_empty() => None,
        Some(r) => Some((
            m.path.clone(),
            format!("{} => {}@{}", m.version, r.path, r.version),
        )),
        None if m.version.is_empty() => None,
        None => Some((m.path.clone(), m.version.clone())),
    }
}

/// Memoised module cache integrity checks (dirhash of the extracted module
/// against its go.sum hash), shared by the packages of one run.
#[derive(Default)]
pub(crate) struct ModuleCheck {
    done: Mutex<FxHashMap<String, Result<(), String>>>,
}

impl ModuleCheck {
    fn check(&self, m: &GoModule) -> Result<(), String> {
        let src = m.replace.as_deref().unwrap_or(m);
        let key = format!("{}@{}", src.path, src.version);
        if let Some(r) = self
            .done
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return r.clone();
        }
        let r = if src.sum.is_empty() {
            Err(format!("{key} has no go.sum hash"))
        } else if src.dir.is_empty() {
            Err(format!("{key} is not in the module cache"))
        } else {
            match dirhash::hash_dir(Utf8Path::new(&src.dir), &key) {
                Ok(h) if h == src.sum => Ok(()),
                Ok(h) => Err(format!(
                    "{key} in the module cache ({}) does not match go.sum: {h}, want {}",
                    src.dir, src.sum
                )),
                Err(e) => Err(format!("hashing {key} in {}: {e}", src.dir)),
            }
        };
        self.done
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, r.clone());
        r
    }
}

/// What one package's test contributes to its attestation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Analysis {
    /// Compile-time inputs (read).
    pub files: BTreeSet<Utf8PathBuf>,
    /// Paths looked up and not found at compile time (an assembler
    /// `#include` resolved elsewhere).
    pub probes: BTreeSet<Utf8PathBuf>,
    /// Directory listings (package directories, go:embed trees).
    pub dirs: BTreeSet<Utf8PathBuf>,
    /// External modules as (path, version).
    pub externals: BTreeSet<(String, String)>,
    pub taints: Vec<String>,
    /// Local Go files whose inclusion depends on GOOS/GOARCH, or whose code
    /// refers to `GOOS`/`GOARCH` (`runtime.GOOS`): the test may behave or
    /// read differently on another platform.
    pub platform_files: BTreeSet<Utf8PathBuf>,
    /// Why the test's results may differ on another architecture
    /// (floating-point code in a non-standard package of the closure).
    pub arch_specific: BTreeSet<String>,
    /// `Test*`/`Fuzz*` functions the package's compiled `_test.go` files
    /// declare: each must have run and passed.
    pub declared_tests: BTreeSet<String>,
}

/// Directories an embed pattern can take files from: the static prefix of the
/// pattern and, when that is a directory, every directory below it (a
/// pattern matching a directory embeds its whole tree). Symlinks are not
/// followed (go:embed rejects them).
fn embed_dirs(pkg_dir: &Utf8Path, pattern: &str, out: &mut BTreeSet<Utf8PathBuf>) {
    let pattern = pattern.strip_prefix("all:").unwrap_or(pattern);
    let mut prefix = pkg_dir.to_owned();
    for comp in pattern.split('/') {
        if comp.contains(['*', '?', '[', '\\']) {
            break;
        }
        prefix.push(comp);
    }
    let mut stack = vec![prefix];
    while let Some(d) = stack.pop() {
        if !matches!(
            super::wave::GoWaveLstat::probe_live(d.as_std_path()),
            super::wave::GoWaveLstat::Dir(_)
        ) {
            continue;
        }
        if let Ok(rd) = d.read_dir_utf8() {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(e.path().to_owned());
                }
            }
        }
        out.insert(d);
    }
}

/// Merge a cached `GoPackage` set with live `go list -e -deps -test` output.
/// Live errors always win; target records (`!match_.is_empty()`, which carry
/// resolved `TestEmbedFiles`/`XTestEmbedFiles`) are preserved over
/// dependency-only records (`match_.is_empty()`), with `match_` unioned.
pub(crate) fn merge_packages(existing: Vec<GoPackage>, live: Vec<GoPackage>) -> Vec<GoPackage> {
    let mut by_path: BTreeMap<String, GoPackage> = existing
        .into_iter()
        .map(|p| (p.import_path.clone(), p))
        .collect();
    for mut p in live {
        if let Some(prev) = by_path.remove(&p.import_path) {
            if p.error.is_some() || !p.deps_errors.is_empty() {
                by_path.insert(p.import_path.clone(), p);
            } else if !p.match_.is_empty() {
                for m in prev.match_ {
                    if !p.match_.contains(&m) {
                        p.match_.push(m);
                    }
                }
                p.match_.sort();
                by_path.insert(p.import_path.clone(), p);
            } else if !prev.match_.is_empty() {
                by_path.insert(prev.import_path.clone(), prev);
            } else {
                by_path.insert(p.import_path.clone(), p);
            }
        } else {
            by_path.insert(p.import_path.clone(), p);
        }
    }
    by_path.into_values().collect()
}

/// Reachable closure of `pattern` (the unit package, its `for_test` variants,
/// and transitive `imports`), returning `None` if `pattern` has no matched
/// unit, any import is unlisted, or any package in the closure has `Error` /
/// `DepsErrors`.
pub(crate) fn reachable_for_pattern<'a>(
    pkgs: &'a [GoPackage],
    by_path: &BTreeMap<&'a str, &'a GoPackage>,
    pattern: &str,
) -> Option<Vec<&'a GoPackage>> {
    let unit = pkgs
        .iter()
        .find(|p| p.for_test.is_empty() && p.match_.iter().any(|m| m == pattern))?;
    let ip = unit.import_path.as_str();
    let mut stack: Vec<&GoPackage> = pkgs.iter().filter(|p| p.for_test == ip).collect();
    stack.push(unit);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut reachable: Vec<&GoPackage> = Vec::new();
    while let Some(p) = stack.pop() {
        if !seen.insert(p.import_path.as_str()) {
            continue;
        }
        if p.error.is_some() || !p.deps_errors.is_empty() {
            return None;
        }
        reachable.push(p);
        for imp in &p.imports {
            if imp == "C" {
                continue;
            }
            let dep = *by_path.get(imp.as_str())?;
            stack.push(dep);
        }
    }
    Some(reachable)
}

/// Scan one non-standard Go file: refusals (taints), and what its code
/// refers to.
fn scan_source(
    path: &Utf8Path,
    file_texts: &mut FxHashMap<Utf8PathBuf, String>,
    taints: &mut Vec<String>,
) -> Option<scan::GoTokens> {
    let text = if let Some(cached) = file_texts.get(path) {
        cached.as_str()
    } else {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                file_texts.insert(path.to_owned(), s);
                file_texts.get(path).map(String::as_str).unwrap_or("")
            }
            Err(e) => {
                taints.push(format!("go:source: cannot read {path}: {e}"));
                return None;
            }
        }
    };
    for (tok, why) in SOURCE_TEXT {
        if text.contains(tok) {
            taints.push(format!("go:source: {path} {why}"));
        }
    }
    let t = scan::go_tokens(text);
    for (id, why) in SOURCE_IDENTS {
        if t.idents.contains(*id) {
            taints.push(format!("go:source: {path} {why}"));
        }
    }
    Some(t)
}

/// The closure of the test of the package matched by `pattern` (as given to
/// `go list`), and what it contributes. `project_dir` decides what is local:
/// packages under it (including `vendor/`) and packages of modules without a
/// version (a `replace` with a directory, go.work members) are hashed file by
/// file; the caller refuses local files outside the repository. `goroot`
/// holds the assembler's shared headers (`pkg/include`).
pub(crate) fn analyse(
    pkgs: &[GoPackage],
    pattern: &str,
    project_dir: &Utf8Path,
    goroot: &Utf8Path,
    modcheck: &ModuleCheck,
) -> Analysis {
    let mut a = Analysis::default();
    let by_path: BTreeMap<&str, &GoPackage> =
        pkgs.iter().map(|p| (p.import_path.as_str(), p)).collect();
    let Some(unit) = pkgs
        .iter()
        .find(|p| p.for_test.is_empty() && p.match_.iter().any(|m| m == pattern))
    else {
        a.taints.push(format!("go list: no package for {pattern}"));
        return a;
    };
    let ip = unit.import_path.as_str();
    let xtest = format!("{ip}_test");
    let unit_dir = Utf8PathBuf::from(&unit.dir);
    let mut file_texts: FxHashMap<Utf8PathBuf, String> = FxHashMap::default();
    for f in unit.test_go_files.iter().chain(&unit.x_test_go_files) {
        let path = unit_dir.join(f);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                a.declared_tests.extend(scan::declared_tests(&text));
                file_texts.insert(path, text);
            }
            Err(e) => a.taints.push(format!("go:source: cannot read {path}: {e}")),
        }
    }
    let mut stack: Vec<&GoPackage> = pkgs.iter().filter(|p| p.for_test == ip).collect();
    stack.push(unit);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut closure: Vec<&GoPackage> = Vec::new();
    while let Some(p) = stack.pop() {
        if !seen.insert(p.import_path.as_str()) {
            continue;
        }
        closure.push(p);
        for imp in &p.imports {
            if imp == "C" {
                a.taints.push(format!(
                    "go:cgo: {} imports \"C\" (C code reads files and the environment without going through package os)",
                    p.base_path()
                ));
                continue;
            }
            match by_path.get(imp.as_str()) {
                Some(q) => stack.push(q),
                None => a.taints.push(format!(
                    "go list: {} imports {imp}, which is not listed",
                    p.import_path
                )),
            }
        }
    }
    closure.sort_by(|x, y| x.import_path.cmp(&y.import_path));
    for p in closure {
        let base = p.base_path();
        // The package under test (its test variants included) compiles its
        // `_test.go` files; a dependency's are not part of this test.
        let is_unit = base == ip || base == xtest;
        if let Some(e) = &p.error {
            a.taints
                .push(format!("go list: {}: {}", p.import_path, e.err));
        }
        for e in &p.deps_errors {
            a.taints
                .push(format!("go list: {}: {}", p.import_path, e.err));
        }
        let native = p.native_files();
        if p.standard {
            if base == "net" {
                a.taints.push(format!(
                    "{GO_NET_TAINT} the test links package net (network I/O is not observed; set policy.go_allow_net to vouch that these tests use no network)"
                ));
            }
            if let Some((_, why)) = STD_REFUSED.iter().find(|(n, _)| *n == base) {
                a.taints.push(format!("go:{base}: {why}"));
            }
            if !p.cgo_files.is_empty() && base != "runtime/cgo" {
                a.taints.push(format!(
                    "go:cgo: {base} is built with cgo here (C code is not observed)"
                ));
            }
            continue;
        }
        if p.imports.iter().any(|i| i == "syscall") {
            a.taints.push(format!(
                "go:syscall: {base} imports syscall (system calls made directly are not observed)"
            ));
        }
        if base.starts_with("golang.org/x/sys/") && base != "golang.org/x/sys/cpu" {
            a.taints.push(format!(
                "go:x/sys: {base} is linked (system calls made directly are not observed)"
            ));
        }
        if !native.is_empty() {
            a.taints.push(format!(
                "go:native: {base} compiles or links native code ({}) that is not observed",
                native
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(m) = p.imports.iter().find(|i| FLOAT_STD.contains(&i.as_str())) {
            a.arch_specific
                .insert(format!("{base} imports {m} (floating-point results)"));
        }
        let dir = Utf8PathBuf::from(&p.dir);
        if p.dir.is_empty() || !dir.is_absolute() {
            a.taints
                .push(format!("go list: {} has no directory", p.import_path));
            continue;
        }
        let external = if dir.starts_with(project_dir) {
            None
        } else {
            p.module
                .as_ref()
                .and_then(|m| module_id(m).map(|id| (m, id)))
        };
        for f in [&p.go_files, &p.cgo_files].into_iter().flatten() {
            let path = dir.join(f);
            let Some(t) = scan_source(&path, &mut file_texts, &mut a.taints) else {
                continue;
            };
            if t.uses_floating_point() {
                a.arch_specific
                    .insert(format!("{base}: floating point in {f}"));
            }
            // A runtime platform check in the repository's own code: the
            // test may take another path (read another file) elsewhere.
            if external.is_none() && t.platform_dependent() {
                a.platform_files.insert(path);
            }
        }
        match external {
            Some((m, id)) => {
                if let Err(e) = modcheck.check(m) {
                    a.taints.push(format!("go:module-cache: {e}"));
                }
                a.externals.insert(id);
            }
            None => {
                a.dirs.insert(dir.clone());
                for f in p.all_files(is_unit) {
                    a.files.insert(dir.join(f));
                }
                for pat in p.embed_patterns_all(is_unit) {
                    embed_dirs(&dir, pat, &mut a.dirs);
                }
                for f in p.constrained_sources(is_unit) {
                    let path = dir.join(f);
                    if platform_file_name(f) {
                        a.platform_files.insert(path);
                        continue;
                    }
                    let text = match file_texts.get(&path) {
                        Some(cached) => cached.as_str(),
                        None => match std::fs::read_to_string(&path) {
                            Ok(s) => {
                                file_texts.insert(path.clone(), s);
                                file_texts.get(&path).map(String::as_str).unwrap_or("")
                            }
                            Err(_) => "",
                        },
                    };
                    if platform_conditional(f, text) {
                        a.platform_files.insert(path);
                    }
                }
                if !p.s_files.is_empty() {
                    let inc = scan::follow_includes(&dir, &p.s_files, goroot, super::normalise);
                    a.files.extend(inc.files);
                    a.probes.extend(inc.probes);
                    a.taints.extend(inc.taints);
                }
                // Profile-guided optimisation: `go test` builds the package
                // under test with its default.pgo (-pgo=auto).
                let pgo = dir.join("default.pgo");
                if p.import_path == ip && pgo.is_file() {
                    a.files.insert(pgo);
                }
                if let Some(m) = &p.module {
                    let gomod = m
                        .replace
                        .as_deref()
                        .map_or(m.go_mod.as_str(), |r| r.go_mod.as_str());
                    if !gomod.is_empty() {
                        a.files.insert(Utf8PathBuf::from(gomod));
                    }
                }
            }
        }
    }
    a.taints.sort();
    a.taints.dedup();
    a
}

const GO_KEYWORDS: &[&str] = &[
    "break",
    "case",
    "chan",
    "const",
    "continue",
    "default",
    "defer",
    "else",
    "fallthrough",
    "for",
    "func",
    "go",
    "goto",
    "if",
    "import",
    "interface",
    "map",
    "package",
    "range",
    "return",
    "select",
    "struct",
    "switch",
    "type",
    "var",
];

fn is_valid_go_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return false;
    }
    !GO_KEYWORDS.contains(&s)
}

fn is_native_or_non_go_build_file(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "c" | "cc"
            | "cxx"
            | "cpp"
            | "h"
            | "hh"
            | "hpp"
            | "hxx"
            | "m"
            | "mm"
            | "s"
            | "S"
            | "sx"
            | "f"
            | "F"
            | "for"
            | "f90"
            | "swig"
            | "swigcxx"
            | "syso"
    )
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GoFileHeader {
    package_name: String,
    imports_embed: bool,
    body_start: usize,
}

/// Result of parsing a `.go` file for `go-deps-v2` cache keying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GoDepsFileKind {
    /// Clean header-only Go source: `go list -e -deps -test -json=<DEPS_FIELDS>`
    /// depends strictly on pre-package build constraints (if any), `package`,
    /// and `import` paths.
    Header {
        /// Exact raw bytes preceding the `package` keyword when any build
        /// constraint (`//go:build` or `+build`) appeared before `package`;
        /// empty otherwise.
        build_preamble: Vec<u8>,
        package_name: String,
        imports: Vec<String>,
    },
    /// File uses `//go:embed` / `import "embed"`, another `//go:` or `//line`
    /// directive, or non-trivial header syntax: hash full bytes so any edit
    /// falls back fail-closed to live `go list`.
    FullBytes,
    /// File imports `"C"` or carries `#cgo` directives: bail out of `go-deps`
    /// caching fail-closed so cgo modules always run live `go list`.
    CgoBailout,
}

enum StrictCommentErr {
    Fallback,
    Cgo,
}

fn skip_go_ws_and_comments_pre_pkg(text: &str) -> Result<(usize, bool), StrictCommentErr> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut has_build_tag = false;
    while pos < bytes.len() {
        match bytes[pos] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                pos += 1;
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'/' => {
                let comment_start = pos + 2;
                pos += 2;
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
                let body = text[comment_start..pos].trim_end_matches('\r');
                let trimmed = body.trim_start_matches([' ', '\t']);
                if body.contains("#cgo") {
                    return Err(StrictCommentErr::Cgo);
                }
                if body.starts_with("go:build")
                    || trimmed.starts_with("go:build")
                    || trimmed.starts_with("+build")
                {
                    has_build_tag = true;
                } else if body.starts_with("go:")
                    || trimmed.starts_with("go:")
                    || body.starts_with("line ")
                {
                    return Err(StrictCommentErr::Fallback);
                }
                if pos < bytes.len() && bytes[pos] == b'\n' {
                    pos += 1;
                }
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'*' => {
                let inner_start = pos + 2;
                pos += 2;
                let mut closed = false;
                while pos + 1 < bytes.len() {
                    if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        let inner = &text[inner_start..pos];
                        if inner.contains("#cgo") {
                            return Err(StrictCommentErr::Cgo);
                        }
                        if inner.starts_with("line ")
                            || inner.contains("go:")
                            || inner.contains("+build")
                        {
                            return Err(StrictCommentErr::Fallback);
                        }
                        pos += 2;
                        closed = true;
                        break;
                    }
                    pos += 1;
                }
                if !closed {
                    return Err(StrictCommentErr::Fallback);
                }
            }
            _ => break,
        }
    }
    Ok((pos, has_build_tag))
}

fn skip_go_ws_and_comments_strict(
    text: &str,
    mut pos: usize,
) -> Result<(usize, bool), StrictCommentErr> {
    let bytes = text.as_bytes();
    let mut saw_nl = false;
    while pos < bytes.len() {
        match bytes[pos] {
            b' ' | b'\t' | b'\r' => {
                pos += 1;
            }
            b'\n' => {
                saw_nl = true;
                pos += 1;
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'/' => {
                let comment_start = pos + 2;
                pos += 2;
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
                let body = text[comment_start..pos].trim_end_matches('\r');
                let trimmed = body.trim_start_matches([' ', '\t']);
                if body.contains("#cgo") {
                    return Err(StrictCommentErr::Cgo);
                }
                if body.starts_with("go:")
                    || trimmed.starts_with("go:")
                    || trimmed.starts_with("+build")
                    || body.starts_with("line ")
                {
                    return Err(StrictCommentErr::Fallback);
                }
                if pos < bytes.len() && bytes[pos] == b'\n' {
                    saw_nl = true;
                    pos += 1;
                }
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'*' => {
                let inner_start = pos + 2;
                pos += 2;
                let mut closed = false;
                while pos + 1 < bytes.len() {
                    if bytes[pos] == b'\n' {
                        saw_nl = true;
                    }
                    if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        let inner = &text[inner_start..pos];
                        if inner.contains("#cgo") {
                            return Err(StrictCommentErr::Cgo);
                        }
                        if inner.starts_with("line ")
                            || inner.contains("go:")
                            || inner.contains("+build")
                        {
                            return Err(StrictCommentErr::Fallback);
                        }
                        pos += 2;
                        closed = true;
                        break;
                    }
                    pos += 1;
                }
                if !closed {
                    return Err(StrictCommentErr::Fallback);
                }
            }
            _ => break,
        }
    }
    Ok((pos, saw_nl))
}

fn parse_deps_import_spec(
    text: &str,
    mut pos: usize,
    imports: &mut Vec<String>,
) -> Result<usize, StrictCommentErr> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return Err(StrictCommentErr::Fallback);
    }
    if bytes[pos] == b'.' {
        pos += 1;
        let (next, saw_nl) = skip_go_ws_and_comments_strict(text, pos)?;
        if saw_nl {
            return Err(StrictCommentErr::Fallback);
        }
        pos = next;
    } else if bytes[pos] != b'"' && bytes[pos] != b'`' {
        let Some((alias, end)) = read_go_ident(text, pos) else {
            return Err(StrictCommentErr::Fallback);
        };
        if !is_valid_go_ident(alias) {
            return Err(StrictCommentErr::Fallback);
        }
        let (next, saw_nl) = skip_go_ws_and_comments_strict(text, end)?;
        if saw_nl {
            return Err(StrictCommentErr::Fallback);
        }
        pos = next;
    }
    if pos >= bytes.len() {
        return Err(StrictCommentErr::Fallback);
    }
    let quote = bytes[pos];
    if quote != b'"' && quote != b'`' {
        return Err(StrictCommentErr::Fallback);
    }
    let start = pos + 1;
    let mut i = start;
    while i < bytes.len() && bytes[i] != quote {
        let b = bytes[i];
        if !(0x20..0x7f).contains(&b) || (quote == b'"' && b == b'\\') {
            return Err(StrictCommentErr::Fallback);
        }
        i += 1;
    }
    if i >= bytes.len() {
        return Err(StrictCommentErr::Fallback);
    }
    let path = &text[start..i];
    if path.is_empty() {
        return Err(StrictCommentErr::Fallback);
    }
    if path == "C" {
        return Err(StrictCommentErr::Cgo);
    }
    if path == "embed" {
        return Err(StrictCommentErr::Fallback);
    }
    if path.starts_with('/')
        || path.starts_with('.')
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_whitespace())
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(StrictCommentErr::Fallback);
    }
    imports.push(path.to_owned());
    Ok(i + 1)
}

/// Parse a `.go` file strictly for `go-deps-v2` cache keying.
/// Returns [`GoDepsFileKind::Header`] only when `go list -e -deps -test`
/// depends solely on build constraints, `package`, and `import` declarations;
/// returns [`GoDepsFileKind::CgoBailout`] on `import "C"` / `#cgo`, and
/// [`GoDepsFileKind::FullBytes`] on `import "embed"`, `//go:*` directives in
/// the body, `//line`/`/*line`, or any non-trivial header syntax.
pub(crate) fn parse_go_deps_header(bytes: &[u8]) -> GoDepsFileKind {
    if bytes.contains(&0) {
        return GoDepsFileKind::FullBytes;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return GoDepsFileKind::FullBytes;
    };
    if text.starts_with('\u{FEFF}') {
        return GoDepsFileKind::FullBytes;
    }

    let (pkg_kw_pos, has_build_tag) = match skip_go_ws_and_comments_pre_pkg(text) {
        Ok(v) => v,
        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
    };
    let Some((kw, after_kw)) = read_go_ident(text, pkg_kw_pos) else {
        return GoDepsFileKind::FullBytes;
    };
    if kw != "package" {
        return GoDepsFileKind::FullBytes;
    }
    let (pkg_pos, saw_nl) = match skip_go_ws_and_comments_strict(text, after_kw) {
        Ok(v) => v,
        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
    };
    if saw_nl {
        return GoDepsFileKind::FullBytes;
    }
    let Some((pkg, pkg_end)) = read_go_ident(text, pkg_pos) else {
        return GoDepsFileKind::FullBytes;
    };
    if !is_valid_go_ident(pkg) || pkg == "_" || pkg == "documentation" {
        return GoDepsFileKind::FullBytes;
    }

    let mut header_end = pkg_end;
    let (mut pos, saw_nl) = match skip_go_ws_and_comments_strict(text, pkg_end) {
        Ok(v) => v,
        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
    };
    let mut imports: Vec<String> = Vec::new();
    if pos < bytes.len() {
        if bytes[pos] == b';' {
            pos += 1;
            header_end = pos;
        } else if !saw_nl {
            return GoDepsFileKind::FullBytes;
        }

        loop {
            let (p, _) = match skip_go_ws_and_comments_strict(text, pos) {
                Ok(v) => v,
                Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
            };
            if p == bytes.len() {
                header_end = p;
                break;
            }
            let Some((tok, after_tok)) = read_go_ident(text, p) else {
                return GoDepsFileKind::FullBytes;
            };
            if tok == "import" {
                let (p_imp, _) = match skip_go_ws_and_comments_strict(text, after_tok) {
                    Ok(v) => v,
                    Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                    Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                };
                if p_imp >= bytes.len() {
                    return GoDepsFileKind::FullBytes;
                }
                if bytes[p_imp] == b'(' {
                    let mut cur = p_imp + 1;
                    loop {
                        let (q, _) = match skip_go_ws_and_comments_strict(text, cur) {
                            Ok(v) => v,
                            Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                            Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                        };
                        if q >= bytes.len() {
                            return GoDepsFileKind::FullBytes;
                        }
                        if bytes[q] == b')' {
                            cur = q + 1;
                            break;
                        }
                        let spec_end = match parse_deps_import_spec(text, q, &mut imports) {
                            Ok(end) => end,
                            Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                            Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                        };
                        let (after_spec, spec_nl) =
                            match skip_go_ws_and_comments_strict(text, spec_end) {
                                Ok(v) => v,
                                Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                                Err(StrictCommentErr::Fallback) => {
                                    return GoDepsFileKind::FullBytes;
                                }
                            };
                        if after_spec >= bytes.len() {
                            return GoDepsFileKind::FullBytes;
                        }
                        if bytes[after_spec] == b')' {
                            cur = after_spec;
                        } else if bytes[after_spec] == b';' {
                            cur = after_spec + 1;
                        } else if spec_nl {
                            cur = after_spec;
                        } else {
                            return GoDepsFileKind::FullBytes;
                        }
                    }
                    header_end = cur;
                    let (after_close, close_nl) = match skip_go_ws_and_comments_strict(text, cur) {
                        Ok(v) => v,
                        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                    };
                    if after_close == bytes.len() {
                        pos = after_close;
                    } else if bytes[after_close] == b';' {
                        pos = after_close + 1;
                        header_end = pos;
                    } else if close_nl {
                        pos = after_close;
                    } else {
                        return GoDepsFileKind::FullBytes;
                    }
                } else {
                    let spec_end = match parse_deps_import_spec(text, p_imp, &mut imports) {
                        Ok(end) => end,
                        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                    };
                    header_end = spec_end;
                    let (after_spec, spec_nl) = match skip_go_ws_and_comments_strict(text, spec_end)
                    {
                        Ok(v) => v,
                        Err(StrictCommentErr::Cgo) => return GoDepsFileKind::CgoBailout,
                        Err(StrictCommentErr::Fallback) => return GoDepsFileKind::FullBytes,
                    };
                    if after_spec == bytes.len() {
                        pos = after_spec;
                    } else if bytes[after_spec] == b';' {
                        pos = after_spec + 1;
                        header_end = pos;
                    } else if spec_nl {
                        pos = after_spec;
                    } else {
                        return GoDepsFileKind::FullBytes;
                    }
                }
            } else if matches!(tok, "func" | "var" | "type" | "const") {
                break;
            } else {
                return GoDepsFileKind::FullBytes;
            }
        }
    }

    let body = &text[header_end..];
    if body.contains("#cgo") {
        return GoDepsFileKind::CgoBailout;
    }
    if body.contains("//go:") || body.contains("//line") || body.contains("/*line") {
        return GoDepsFileKind::FullBytes;
    }

    GoDepsFileKind::Header {
        build_preamble: if has_build_tag {
            bytes[..pkg_kw_pos].to_vec()
        } else {
            Vec::new()
        },
        package_name: pkg.to_owned(),
        imports,
    }
}

/// Skip ASCII whitespace and Go comments, reporting whether a newline was seen.
/// When `check_build_tags` is true (before the `package` clause), any
/// `//go:build` or `// +build` / `//+build` comment bails out fail-closed.
fn skip_go_ws_and_comments(
    text: &str,
    mut pos: usize,
    check_build_tags: bool,
) -> Result<(usize, bool), &'static str> {
    let bytes = text.as_bytes();
    let mut saw_nl = false;
    while pos < bytes.len() {
        match bytes[pos] {
            b' ' | b'\t' | b'\r' => {
                pos += 1;
            }
            b'\n' => {
                saw_nl = true;
                pos += 1;
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'/' => {
                let comment_start = pos + 2;
                pos += 2;
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
                if check_build_tags {
                    let body = text[comment_start..pos].trim_end_matches('\r');
                    let trimmed = body.trim_start_matches([' ', '\t']);
                    if body.starts_with("go:build")
                        || trimmed.starts_with("go:build")
                        || trimmed.starts_with("+build")
                    {
                        return Err("build constraint");
                    }
                }
                if pos < bytes.len() && bytes[pos] == b'\n' {
                    saw_nl = true;
                    pos += 1;
                }
            }
            b'/' if pos + 1 < bytes.len() && bytes[pos + 1] == b'*' => {
                pos += 2;
                let mut closed = false;
                while pos + 1 < bytes.len() {
                    if bytes[pos] == b'\n' {
                        saw_nl = true;
                    }
                    if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        pos += 2;
                        closed = true;
                        break;
                    }
                    pos += 1;
                }
                if !closed {
                    return Err("unterminated block comment");
                }
            }
            _ => break,
        }
    }
    Ok((pos, saw_nl))
}

fn read_go_ident(text: &str, pos: usize) -> Option<(&str, usize)> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() || !(bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
        return None;
    }
    let mut end = pos + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    Some((&text[pos..end], end))
}

fn read_go_import_path(text: &str, pos: usize) -> Result<(&str, usize), &'static str> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return Err("expected import path");
    }
    let quote = bytes[pos];
    if quote != b'"' && quote != b'`' {
        return Err("expected import path string");
    }
    let start = pos + 1;
    let mut i = start;
    while i < bytes.len() && bytes[i] != quote {
        let b = bytes[i];
        if !(0x20..0x7f).contains(&b) || (quote == b'"' && b == b'\\') {
            return Err("non-trivial import path");
        }
        i += 1;
    }
    if i >= bytes.len() {
        return Err("unterminated import string");
    }
    let path = &text[start..i];
    if path.is_empty() {
        return Err("empty import path");
    }
    if path == "C" {
        return Err("cgo import C");
    }
    if path.starts_with('/')
        || path.starts_with('.')
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_whitespace())
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("non-canonical import path");
    }
    Ok((path, i + 1))
}

fn parse_import_spec(
    text: &str,
    mut pos: usize,
    imports_embed: &mut bool,
) -> Result<usize, &'static str> {
    let bytes = text.as_bytes();
    if pos >= bytes.len() {
        return Err("expected import spec");
    }
    if bytes[pos] == b'.' {
        pos += 1;
        let (next, saw_nl) = skip_go_ws_and_comments(text, pos, false)?;
        if saw_nl {
            return Err("newline after import alias");
        }
        pos = next;
    } else if bytes[pos] != b'"' && bytes[pos] != b'`' {
        let (alias, end) = read_go_ident(text, pos).ok_or("invalid import alias")?;
        if !is_valid_go_ident(alias) {
            return Err("keyword import alias");
        }
        let (next, saw_nl) = skip_go_ws_and_comments(text, end, false)?;
        if saw_nl {
            return Err("newline after import alias");
        }
        pos = next;
    }
    let (path, end) = read_go_import_path(text, pos)?;
    if path == "embed" {
        *imports_embed = true;
    }
    Ok(end)
}

/// Parse the Go file header (`package` clause + all `import` declarations)
/// fail-closed. Bails out on build constraints (`//go:build`, `// +build`),
/// `import "C"`, `package documentation`, non-ASCII identifiers, or any header
/// syntax that could diverge from `go/build`.
fn parse_go_file_header(text: &str) -> Result<GoFileHeader, &'static str> {
    let bytes = text.as_bytes();
    if bytes.contains(&0) {
        return Err("nul byte in go source");
    }
    if text.starts_with('\u{FEFF}') {
        return Err("utf8 bom in go source");
    }

    let (pos, _) = skip_go_ws_and_comments(text, 0, true)?;
    let (kw, pos) = read_go_ident(text, pos).ok_or("missing package keyword")?;
    if kw != "package" {
        return Err("expected package keyword");
    }
    let (pos, saw_nl) = skip_go_ws_and_comments(text, pos, false)?;
    if saw_nl {
        return Err("newline before package name");
    }
    let (pkg, pkg_end) = read_go_ident(text, pos).ok_or("missing package name")?;
    if !is_valid_go_ident(pkg) || pkg == "_" || pkg == "documentation" {
        return Err("unsupported package name");
    }

    let mut header_end = pkg_end;
    let (mut pos, saw_nl) = skip_go_ws_and_comments(text, pkg_end, false)?;
    if pos == bytes.len() {
        return Ok(GoFileHeader {
            package_name: pkg.to_owned(),
            imports_embed: false,
            body_start: header_end,
        });
    }
    if bytes[pos] == b';' {
        pos += 1;
        header_end = pos;
    } else if !saw_nl {
        return Err("expected terminator after package clause");
    }

    let mut imports_embed = false;
    loop {
        let (p, _) = skip_go_ws_and_comments(text, pos, false)?;
        if p == bytes.len() {
            return Ok(GoFileHeader {
                package_name: pkg.to_owned(),
                imports_embed,
                body_start: header_end,
            });
        }
        let (tok, after_tok) = read_go_ident(text, p).ok_or("unexpected top-level token")?;
        if tok == "import" {
            let (p_imp, _) = skip_go_ws_and_comments(text, after_tok, false)?;
            if p_imp >= bytes.len() {
                return Err("incomplete import declaration");
            }
            if bytes[p_imp] == b'(' {
                let mut cur = p_imp + 1;
                loop {
                    let (q, _) = skip_go_ws_and_comments(text, cur, false)?;
                    if q >= bytes.len() {
                        return Err("unterminated import block");
                    }
                    if bytes[q] == b')' {
                        cur = q + 1;
                        break;
                    }
                    let spec_end = parse_import_spec(text, q, &mut imports_embed)?;
                    let (after_spec, spec_nl) = skip_go_ws_and_comments(text, spec_end, false)?;
                    if after_spec >= bytes.len() {
                        return Err("unterminated import block");
                    }
                    if bytes[after_spec] == b')' {
                        cur = after_spec;
                    } else if bytes[after_spec] == b';' {
                        cur = after_spec + 1;
                    } else if spec_nl {
                        cur = after_spec;
                    } else {
                        return Err("expected separator in import block");
                    }
                }
                header_end = cur;
                let (after_close, close_nl) = skip_go_ws_and_comments(text, cur, false)?;
                if after_close == bytes.len() {
                    pos = after_close;
                } else if bytes[after_close] == b';' {
                    pos = after_close + 1;
                    header_end = pos;
                } else if close_nl {
                    pos = after_close;
                } else {
                    return Err("expected terminator after import block");
                }
            } else {
                let spec_end = parse_import_spec(text, p_imp, &mut imports_embed)?;
                header_end = spec_end;
                let (after_spec, spec_nl) = skip_go_ws_and_comments(text, spec_end, false)?;
                if after_spec == bytes.len() {
                    pos = after_spec;
                } else if bytes[after_spec] == b';' {
                    pos = after_spec + 1;
                    header_end = pos;
                } else if spec_nl {
                    pos = after_spec;
                } else {
                    return Err("expected terminator after import spec");
                }
            }
        } else if matches!(tok, "func" | "var" | "type" | "const") {
            return Ok(GoFileHeader {
                package_name: pkg.to_owned(),
                imports_embed,
                body_start: header_end,
            });
        } else {
            return Err("unexpected top-level declaration");
        }
    }
}

fn simple_star_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => name == pattern,
        Some((prefix, suffix)) => {
            name.len() >= prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
        }
    }
}

/// Strictly fail-closed validation of `//go:embed` directives:
/// accepts only simple, unambiguous, column-0 single-pattern regular-file
/// globs (such as `//go:embed data/*.txt`) in non-test files that import
/// `"embed"` and match at least one non-hidden, non-symlink regular file in
/// a non-symlink directory with no nested `go.mod`. Every other `//go:embed`
/// (broken patterns, `all:`, directory embeds, `_test.go` embeds, missing
/// `import "embed"`, quotes, `?`, `[...]`, symlinks, etc.) bails out to live
/// `go list`.
type DirScanCache = FxHashMap<Utf8PathBuf, super::DirEntriesWithStat>;

#[allow(clippy::too_many_arguments)]
fn validate_simple_go_embeds(
    root: &Utf8Path,
    pkg_dir: &Utf8Path,
    pkg_entries: &[(String, super::DirEntryKind)],
    dir_cache: &mut DirScanCache,
    dir_stamps: &mut BTreeMap<String, StatFingerprint>,
    text: &str,
    body_start: usize,
    imports_embed: bool,
    is_test: bool,
) -> Result<(), &'static str> {
    if !text.contains("//go:embed") {
        return Ok(());
    }
    if is_test {
        return Err("go:embed in test file");
    }
    if !imports_embed {
        return Err("go:embed without embed import");
    }
    if text[..body_start].contains("//go:embed") {
        return Err("go:embed in header");
    }
    for line in text[body_start..].lines() {
        if !line.contains("//go:embed") {
            continue;
        }
        let Some(after) = line.strip_prefix("//go:embed") else {
            return Err("non-trivial go:embed");
        };
        if !after.starts_with([' ', '\t']) {
            return Err("non-trivial go:embed");
        }
        let pat = after.trim_end_matches('\r').trim();
        if pat.is_empty()
            || pat.starts_with("all:")
            || pat.contains("//")
            || pat.bytes().any(|b| {
                !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'*'))
            })
        {
            return Err("non-trivial go:embed pattern");
        }
        let segs: Vec<&str> = pat.split('/').collect();
        if segs.is_empty() || segs.iter().any(|s| s.is_empty()) {
            return Err("invalid go:embed path");
        }
        let (dir_segs, file_pat) = (&segs[..segs.len() - 1], segs[segs.len() - 1]);
        if file_pat == "."
            || file_pat == ".."
            || file_pat.starts_with('.')
            || file_pat.starts_with('_')
            || is_windows_reserved_name(file_pat)
            || file_pat.bytes().filter(|&b| b == b'*').count() > 1
        {
            return Err("non-trivial go:embed file pattern");
        }
        let mut cur = pkg_dir.to_owned();
        for seg in dir_segs {
            if *seg == "."
                || *seg == ".."
                || seg.starts_with('.')
                || seg.starts_with('_')
                || seg.contains('*')
                || is_windows_reserved_name(seg)
            {
                return Err("non-trivial go:embed dir segment");
            }
            cur.push(seg);
            if !dir_cache.contains_key(&cur) {
                let (stat, scanned) = super::read_dir_entries_fast_with_stat(&cur)
                    .map_err(|_| "go:embed dir missing or not regular dir")?;
                let rel = rel_to_root(root, &cur).ok_or("go:embed dir outside root")?;
                dir_stamps.insert(rel, stat.clone());
                dir_cache.insert(cur.clone(), (stat, scanned));
            }
            let (_, entries) = dir_cache
                .get(&cur)
                .ok_or("go:embed dir missing or not regular dir")?;
            if entries.iter().any(|(name, _)| name == "go.mod") {
                return Err("go:embed dir crosses nested go.mod");
            }
        }
        let target_entries: &[(String, super::DirEntryKind)] = if cur == pkg_dir {
            pkg_entries
        } else {
            dir_cache
                .get(&cur)
                .map(|(_, e)| e.as_slice())
                .ok_or("go:embed read_dir failed")?
        };
        let mut matched = 0usize;
        for (name, kind) in target_entries {
            if name == "go.mod" && cur != pkg_dir {
                return Err("go:embed target contains go.mod");
            }
            if !simple_star_match(file_pat, name) {
                continue;
            }
            if *kind != super::DirEntryKind::File {
                return Err("go:embed matched non-regular file");
            }
            if name.starts_with('.')
                || name.starts_with('_')
                || is_windows_reserved_name(name)
                || name
                    .bytes()
                    .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
            {
                return Err("go:embed matched special name");
            }
            matched += 1;
        }
        if matched == 0 {
            return Err("go:embed pattern matched no files");
        }
    }
    Ok(())
}

/// Strictly validate `go.mod` syntax for the fast-list scanner: requires
/// exactly one clean `module <path>` directive and only known safe directives
/// (`module`, `go`, `toolchain`, `require`, `exclude`, `replace`, `tool`,
/// `retract`), explicitly bailing out on `ignore`, `godebug`, or any unknown
/// or malformed directive.
pub(crate) fn validate_gomod_for_fast_list(content: &str) -> Result<(), &'static str> {
    let mut module_count = 0usize;
    let mut go_count = 0usize;
    let mut toolchain_count = 0usize;
    let mut in_block: Option<&'static str> = None;

    let validate_block_entry = |kind: &str, spec: &[String]| -> Result<(), &'static str> {
        match kind {
            "require" | "exclude" => {
                if spec.len() != 2 {
                    return Err("go.mod require/exclude entry");
                }
            }
            "replace" => {
                super::parse_replace_spec(spec).map_err(|_| "go.mod replace entry")?;
            }
            "tool" => {
                if spec.len() != 1 {
                    return Err("go.mod tool entry");
                }
            }
            "retract" => {
                if spec.is_empty() || spec.len() > 2 {
                    return Err("go.mod retract entry");
                }
            }
            _ => return Err("go.mod unknown block"),
        }
        Ok(())
    };

    for line in content.lines() {
        let tokens = super::lex_gomod_line(line).map_err(|_| "go.mod lex error")?;
        if tokens.is_empty() {
            continue;
        }
        if let Some(kind) = in_block {
            if tokens.first().map(String::as_str) == Some(")") {
                if tokens.len() != 1 {
                    return Err("go.mod trailing tokens after )");
                }
                in_block = None;
                continue;
            }
            let (spec, closes) = if tokens.last().map(String::as_str) == Some(")") {
                (&tokens[..tokens.len() - 1], true)
            } else {
                (&tokens[..], false)
            };
            if !spec.is_empty() {
                validate_block_entry(kind, spec)?;
            }
            if closes {
                in_block = None;
            }
            continue;
        }

        let dir = tokens[0].as_str();
        match dir {
            "module" => {
                if tokens.len() != 2 {
                    return Err("go.mod module directive");
                }
                let mp = &tokens[1];
                if mp.is_empty()
                    || mp.starts_with('/')
                    || mp.starts_with('.')
                    || mp.contains('\\')
                    || mp.bytes().any(|b| !(0x21..0x7f).contains(&b))
                    || mp.split('/').any(|s| s.is_empty() || s == "." || s == "..")
                {
                    return Err("go.mod ambiguous module path");
                }
                module_count += 1;
            }
            "go" => {
                if tokens.len() != 2
                    || !tokens[1].as_bytes().first().is_some_and(u8::is_ascii_digit)
                    || tokens[1]
                        .bytes()
                        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
                {
                    return Err("go.mod go version directive");
                }
                go_count += 1;
            }
            "toolchain" => {
                if tokens.len() != 2 || tokens[1].is_empty() {
                    return Err("go.mod toolchain directive");
                }
                toolchain_count += 1;
            }
            "require" | "exclude" | "replace" | "tool" | "retract" => {
                let block_kind: &'static str = match dir {
                    "require" => "require",
                    "exclude" => "exclude",
                    "replace" => "replace",
                    "tool" => "tool",
                    "retract" => "retract",
                    _ => unreachable!(),
                };
                if tokens.get(1).map(String::as_str) == Some("(") {
                    if tokens.last().map(String::as_str) == Some(")") && tokens.len() >= 3 {
                        let inner = &tokens[2..tokens.len() - 1];
                        if !inner.is_empty() {
                            validate_block_entry(block_kind, inner)?;
                        }
                    } else if tokens.len() == 2 {
                        in_block = Some(block_kind);
                    } else {
                        return Err("go.mod malformed block");
                    }
                } else {
                    validate_block_entry(block_kind, &tokens[1..])?;
                }
            }
            "ignore" => return Err("go.mod ignore directive"),
            "godebug" => return Err("go.mod godebug directive"),
            _ => return Err("go.mod unknown directive"),
        }
    }

    if in_block.is_some() {
        return Err("go.mod unclosed block");
    }
    if module_count != 1 || go_count > 1 || toolchain_count > 1 {
        return Err("go.mod invalid top-level directives");
    }
    Ok(())
}

/// Parsed clean `go.mod` eligible for fail-closed direct module resolution
/// without spawning `go list -m -json all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectGoMod {
    pub module_path: String,
    pub go_version: Option<(u32, u32, Option<u32>)>,
    pub requires: BTreeMap<String, String>,
}

fn parse_u32_no_leading_zero(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Parse a strict numeric Go version (`MAJOR.MINOR` or `MAJOR.MINOR.PATCH`).
/// Rejects rc/beta/devel/non-numeric suffixes fail-closed. Tuple ordering
/// `(major, minor, patch)` matches `cmd/go/internal/gover.Compare`
/// (`None < Some(0)`, so `1.25 < 1.25.0`).
pub(crate) fn parse_go_version(s: &str) -> Option<(u32, u32, Option<u32>)> {
    let mut parts = s.split('.');
    let major = parse_u32_no_leading_zero(parts.next()?)?;
    let minor = parse_u32_no_leading_zero(parts.next()?)?;
    let patch = match parts.next() {
        Some(p) => Some(parse_u32_no_leading_zero(p)?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parse `GOVERSION` (e.g. `go1.26.11` or `go1.20`) strictly.
pub(crate) fn parse_runner_go_version(goversion: &str) -> Option<(u32, u32, Option<u32>)> {
    let rest = goversion.strip_prefix("go")?;
    parse_go_version(rest)
}

fn is_valid_direct_mod_path(mp: &str) -> bool {
    !mp.is_empty()
        && !mp.starts_with('/')
        && !mp.ends_with('/')
        && !mp.starts_with('.')
        && mp.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'-' | b'/')
        })
        && !mp
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn is_valid_direct_mod_version(ver: &str) -> bool {
    ver.starts_with('v')
        && ver.len() >= 2
        && !ver.contains("..")
        && ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Escape a Go module path or version for `$GOMODCACHE/cache/download/`
/// (`golang.org/x/mod/module.EscapePath` / `EscapeVersion`): every ASCII
/// uppercase letter `A-Z` becomes `!` + lowercase `a-z`. Rejects any string
/// containing `!`, `\`, non-ASCII, or `..` segments fail-closed.
pub(crate) fn escape_go_module_str(s: &str) -> Result<String, &'static str> {
    if s.is_empty() || s.starts_with('/') || s.ends_with('/') {
        return Err("invalid module string");
    }
    if s.split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("unsafe module path segment");
    }
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'-' | b'/')) {
            return Err("non-trivial module string char");
        }
        if b.is_ascii_uppercase() {
            out.push('!');
            out.push(b.to_ascii_lowercase() as char);
        } else {
            out.push(b as char);
        }
    }
    Ok(out)
}

/// Strictly fail-closed `go.mod` parser for direct module resolution without
/// spawning `go list -m -json all`.
///
/// For the root `go.mod` (`allow_retract = false`), accepts ONLY `module`,
/// optional `go`, and optional `require` directives (no `replace`, `exclude`,
/// `retract`, `toolchain`, `tool`, `ignore`, `godebug`, duplicates, or
/// malformed syntax). For cached dependency `.mod` files (`allow_retract =
/// true`), also ignores `retract` directives (which Go ignores on non-main
/// modules).
pub(crate) fn parse_direct_gomod(
    content: &str,
    allow_retract: bool,
) -> Result<DirectGoMod, &'static str> {
    if content.as_bytes().contains(&0) || content.starts_with('\u{FEFF}') {
        return Err("go.mod binary or BOM");
    }
    let mut module_path: Option<String> = None;
    let mut go_version: Option<(u32, u32, Option<u32>)> = None;
    let mut requires: BTreeMap<String, String> = BTreeMap::new();
    let mut in_block: Option<&'static str> = None;

    let mut handle_entry = |kind: &str, spec: &[String]| -> Result<(), &'static str> {
        match kind {
            "require" => {
                if spec.len() != 2 {
                    return Err("go.mod require entry");
                }
                let (path, ver) = (&spec[0], &spec[1]);
                if !is_valid_direct_mod_path(path) || !is_valid_direct_mod_version(ver) {
                    return Err("go.mod require path/version");
                }
                if requires.insert(path.clone(), ver.clone()).is_some() {
                    return Err("go.mod duplicate require");
                }
                Ok(())
            }
            "retract" if allow_retract => {
                if spec.is_empty() || spec.len() > 2 {
                    return Err("go.mod retract entry");
                }
                Ok(())
            }
            _ => Err("go.mod unsupported block"),
        }
    };

    for line in content.lines() {
        let tokens = super::lex_gomod_line(line).map_err(|_| "go.mod lex error")?;
        if tokens.is_empty() {
            continue;
        }
        if let Some(kind) = in_block {
            if tokens.first().map(String::as_str) == Some(")") {
                if tokens.len() != 1 {
                    return Err("go.mod trailing tokens after )");
                }
                in_block = None;
                continue;
            }
            let (spec, closes) = if tokens.last().map(String::as_str) == Some(")") {
                (&tokens[..tokens.len() - 1], true)
            } else {
                (&tokens[..], false)
            };
            if !spec.is_empty() {
                handle_entry(kind, spec)?;
            }
            if closes {
                in_block = None;
            }
            continue;
        }

        match tokens[0].as_str() {
            "module" => {
                if tokens.len() != 2 || module_path.is_some() {
                    return Err("go.mod module directive");
                }
                let mp = &tokens[1];
                if !is_valid_direct_mod_path(mp) {
                    return Err("go.mod invalid module path");
                }
                module_path = Some(mp.clone());
            }
            "go" => {
                if tokens.len() != 2 || go_version.is_some() {
                    return Err("go.mod go directive");
                }
                let parsed = parse_go_version(&tokens[1]).ok_or("go.mod non-trivial go version")?;
                go_version = Some(parsed);
            }
            "require" => {
                if tokens.get(1).map(String::as_str) == Some("(") {
                    if tokens.last().map(String::as_str) == Some(")") && tokens.len() >= 3 {
                        let inner = &tokens[2..tokens.len() - 1];
                        if !inner.is_empty() {
                            handle_entry("require", inner)?;
                        }
                    } else if tokens.len() == 2 {
                        in_block = Some("require");
                    } else {
                        return Err("go.mod malformed require block");
                    }
                } else {
                    handle_entry("require", &tokens[1..])?;
                }
            }
            "retract" if allow_retract => {
                if tokens.get(1).map(String::as_str) == Some("(") {
                    if tokens.last().map(String::as_str) == Some(")") && tokens.len() >= 3 {
                        let inner = &tokens[2..tokens.len() - 1];
                        if !inner.is_empty() {
                            handle_entry("retract", inner)?;
                        }
                    } else if tokens.len() == 2 {
                        in_block = Some("retract");
                    } else {
                        return Err("go.mod malformed retract block");
                    }
                } else {
                    handle_entry("retract", &tokens[1..])?;
                }
            }
            _ => return Err("go.mod directive requires go list -m"),
        }
    }

    if in_block.is_some() {
        return Err("go.mod unclosed block");
    }
    let module_path = module_path.ok_or("go.mod missing module directive")?;
    if requires.contains_key(&module_path) {
        return Err("go.mod self-require");
    }
    Ok(DirectGoMod {
        module_path,
        go_version,
        requires,
    })
}

/// Parse `go.sum` strictly: every non-empty line must have exactly 3
/// whitespace-separated fields `<module> <version> h1:<hash>`.
pub(crate) fn parse_go_sum(
    bytes: &[u8],
) -> Result<BTreeMap<(String, String), BTreeSet<String>>, &'static str> {
    if bytes.contains(&0) {
        return Err("go.sum nul byte");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "go.sum non-utf8")?;
    let mut out: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(mod_path) = fields.next() else {
            continue;
        };
        let Some(ver) = fields.next() else {
            return Err("go.sum wrong field count");
        };
        let Some(hash) = fields.next() else {
            return Err("go.sum wrong field count");
        };
        if fields.next().is_some() {
            return Err("go.sum too many fields");
        }
        if !hash.starts_with("h1:") {
            return Err("go.sum unsupported hash algorithm");
        }
        out.entry((mod_path.to_owned(), ver.to_owned()))
            .or_default()
            .insert(hash.to_owned());
    }
    Ok(out)
}

/// Compute Go's `h1:` hash of a single cached `.mod` file (`<mod> <ver>/go.mod`
/// entry in `go.sum`): `h1:` + base64(SHA-256(`"<sha256_hex(bytes)>  go.mod\n"`)).
pub(crate) fn gomod_h1_hash(mod_bytes: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};

    let file_hex = hex::encode(Sha256::digest(mod_bytes));
    let summary = format!("{file_hex}  go.mod\n");
    format!(
        "h1:{}",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(summary.as_bytes()))
    )
}

/// Fail-closed pure-Rust scanner for `go list -json=... ./...`: returns the
/// sorted list of canonical package directories under `root` that contain
/// `_test.go` files, or `Err(reason)` whenever any non-trivial condition holds
/// so the caller falls back immediately to live `go list`.
#[cfg(test)]
pub(crate) fn scan_module_test_dirs(
    root: &Utf8Path,
    max_dirs: usize,
    max_go_files: usize,
    max_go_bytes: u64,
) -> Result<Vec<Utf8PathBuf>, &'static str> {
    scan_module_test_dirs_with_gomod(root, None, None, None, max_dirs, max_go_files, max_go_bytes)
}

/// Like [`scan_module_test_dirs`], reusing an already-validated `go.mod` byte
/// slice, `vendor_present` check, and pre-scanned root entries when available.
pub(crate) fn scan_module_test_dirs_with_gomod(
    root: &Utf8Path,
    preloaded_go_mod: Option<&[u8]>,
    prechecked_vendor_present: Option<bool>,
    preloaded_root_entries: Option<&[(String, super::DirEntryKind)]>,
    max_dirs: usize,
    max_go_files: usize,
    max_go_bytes: u64,
) -> Result<Vec<Utf8PathBuf>, &'static str> {
    let preloaded_root = match preloaded_root_entries {
        Some(entries) => {
            let std_root = root.as_std_path();
            let cached_fp = super::dirfd_scope::get_pre_stat(std_root)
                .filter(|fp| {
                    #[cfg(unix)]
                    {
                        #[allow(clippy::unnecessary_cast)]
                        {
                            (fp.mode & libc::S_IFMT as u32) == libc::S_IFDIR as u32
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = fp;
                        true
                    }
                })
                .or_else(|| match super::wave::get_lstat_if_cached(std_root) {
                    Some(super::wave::GoWaveLstat::Dir(fp)) => Some(fp),
                    _ => None,
                });
            let fp = match cached_fp {
                Some(fp) => fp,
                None => match super::wave::GoWaveLstat::probe_live(std_root) {
                    super::wave::GoWaveLstat::Dir(fp) => fp,
                    _ => return Err("read_dir failed"),
                },
            };
            Some((fp, entries))
        }
        None => None,
    };
    scan_module_test_dirs_with_stamps(
        root,
        preloaded_go_mod,
        prechecked_vendor_present,
        preloaded_root,
        max_dirs,
        max_go_files,
        max_go_bytes,
    )
    .map(|(dirs, _)| dirs)
}

/// Pure-Rust Go module test-directory scanner that also collects directory and
/// `.go` file `StatFingerprint` stamps atomically from the open fds so warm
/// runs can validate against `go-direct-plan-v1` with zero directory reads or
/// `.go` file reads.
pub(crate) fn scan_module_test_dirs_with_stamps(
    root: &Utf8Path,
    preloaded_go_mod: Option<&[u8]>,
    prechecked_vendor_present: Option<bool>,
    preloaded_root: Option<(StatFingerprint, &[(String, super::DirEntryKind)])>,
    max_dirs: usize,
    max_go_files: usize,
    max_go_bytes: u64,
) -> Result<(Vec<Utf8PathBuf>, GoPkgScanSection), &'static str> {
    let owned_go_mod;
    let go_mod_text = match preloaded_go_mod {
        Some(bytes) => std::str::from_utf8(bytes).map_err(|_| "unreadable go.mod")?,
        None => {
            let go_mod_path = root.join("go.mod");
            let bytes = super::read_regular_non_symlink_bytes(go_mod_path.as_std_path())
                .map_err(|_| "unreadable go.mod")?;
            owned_go_mod = String::from_utf8(bytes).map_err(|_| "unreadable go.mod")?;
            owned_go_mod.as_str()
        }
    };
    validate_gomod_for_fast_list(go_mod_text)?;

    match prechecked_vendor_present {
        Some(true) => return Err("vendor dir present"),
        Some(false) => {}
        None => {
            let vendor_path = root.join("vendor");
            let vendor_probe = if super::wave::snapshot_wave_is_active()
                && let Some(cached) = super::wave::get_lstat_if_cached(vendor_path.as_std_path())
            {
                cached
            } else {
                let live = super::dirfd_scope::lstat_rel_from_root("vendor").unwrap_or_else(|| {
                    super::wave::GoWaveLstat::probe_live(vendor_path.as_std_path())
                });
                super::wave::record_lstat_if_active(vendor_path.as_std_path(), &live);
                live
            };
            if !matches!(vendor_probe, super::wave::GoWaveLstat::NotFound) {
                return Err("vendor dir present");
            }
        }
    }

    let mut test_dirs: Vec<Utf8PathBuf> = Vec::new();
    let mut dir_stamps: BTreeMap<String, StatFingerprint> = BTreeMap::new();
    let mut file_stamps: BTreeMap<String, StatFingerprint> = BTreeMap::new();
    let mut stack: Vec<Utf8PathBuf> = vec![root.to_owned()];
    let mut dir_cache: DirScanCache = FxHashMap::default();
    let mut dirs_seen = 0usize;
    let mut go_files_seen = 0usize;
    let mut go_bytes_seen = 0u64;

    while let Some(dir) = stack.pop() {
        dirs_seen += 1;
        if dirs_seen > max_dirs {
            return Err("too many directories");
        }
        let is_root = dir == root;
        let owned_entries;
        let (dir_stat, entries): (StatFingerprint, &[(String, super::DirEntryKind)]) =
            if is_root && let Some((ref stat, pre)) = preloaded_root {
                (stat.clone(), pre)
            } else if let Some((stat, cached)) = dir_cache.remove(&dir) {
                owned_entries = cached;
                (stat, owned_entries.as_slice())
            } else {
                let (stat, scanned) = super::read_dir_entries_fast_with_stat(&dir)?;
                owned_entries = scanned;
                (stat, owned_entries.as_slice())
            };
        let rel_dir = rel_to_root(root, &dir).ok_or("dir outside root")?;
        dir_stamps.insert(rel_dir, dir_stat);

        let mut subdirs: Vec<Utf8PathBuf> = Vec::new();
        let mut go_entries: Vec<(String, Utf8PathBuf)> = Vec::new();
        let mut has_native_file = false;

        for (name, kind) in entries {
            if name == ".git" {
                continue;
            }
            match kind {
                super::DirEntryKind::Symlink => return Err("symlink in module tree"),
                super::DirEntryKind::Dir => {
                    if name == "vendor" {
                        return Err("vendor dir present");
                    }
                    if name.starts_with('.') || name.starts_with('_') || name == "testdata" {
                        continue;
                    }
                    subdirs.push(dir.join(name));
                }
                super::DirEntryKind::File => {
                    if !is_root && name == "go.mod" {
                        return Err("nested go.mod");
                    }
                    if name.starts_with('.') || name.starts_with('_') {
                        continue;
                    }
                    if name.ends_with(".go") {
                        if platform_file_name(name) {
                            return Err("platform-suffixed go file");
                        }
                        go_entries.push((name.clone(), dir.join(name)));
                    } else if is_native_or_non_go_build_file(name) {
                        has_native_file = true;
                    }
                }
                super::DirEntryKind::Other => return Err("irregular file in module tree"),
            }
        }

        if !go_entries.is_empty() {
            if has_native_file {
                return Err("native source file in package");
            }
            go_entries.sort_by(|a, b| a.0.cmp(&b.0));

            let mut non_test_pkg: Option<String> = None;
            let mut test_pkgs: Vec<String> = Vec::new();

            for (name, path) in go_entries {
                go_files_seen += 1;
                if go_files_seen > max_go_files {
                    return Err("too many go files");
                }
                let (file_stat, bytes) =
                    super::read_regular_non_symlink_with_stat(path.as_std_path())
                        .map_err(|_| "read go file failed")?;
                let rel_file = rel_to_root(root, &path).ok_or("go file outside root")?;
                file_stamps.insert(rel_file, file_stat);

                go_bytes_seen = go_bytes_seen.saturating_add(bytes.len() as u64);
                if go_bytes_seen > max_go_bytes {
                    return Err("too many go bytes");
                }
                let text = std::str::from_utf8(&bytes).map_err(|_| "non-utf8 go source")?;
                let is_test = name.ends_with("_test.go");
                let header = parse_go_file_header(text)?;
                validate_simple_go_embeds(
                    root,
                    &dir,
                    entries,
                    &mut dir_cache,
                    &mut dir_stamps,
                    text,
                    header.body_start,
                    header.imports_embed,
                    is_test,
                )?;
                if is_test {
                    test_pkgs.push(header.package_name);
                } else if let Some(prev) = &non_test_pkg {
                    if prev != &header.package_name {
                        return Err("multiple package names in directory");
                    }
                } else {
                    non_test_pkg = Some(header.package_name);
                }
            }

            if let Some(pkg) = non_test_pkg {
                if pkg.ends_with("_test") {
                    return Err("non-test file uses _test package");
                }
                let xtest = format!("{pkg}_test");
                if test_pkgs.iter().any(|t| t != &pkg && t != &xtest) {
                    return Err("mismatched test package name");
                }
            } else if !test_pkgs.is_empty() {
                let mut base_pkg: Option<&str> = None;
                for t in &test_pkgs {
                    let base = t.strip_suffix("_test").unwrap_or(t.as_str());
                    if base.is_empty() || base.ends_with("_test") {
                        return Err("ambiguous test-only package name");
                    }
                    if let Some(prev) = base_pkg {
                        if prev != base {
                            return Err("mismatched test-only package names");
                        }
                    } else {
                        base_pkg = Some(base);
                    }
                }
            }

            if !test_pkgs.is_empty() {
                test_dirs.push(dir);
            }
        }

        subdirs.sort();
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }

    test_dirs.sort();
    test_dirs.dedup();
    let section = build_scan_section(root, &test_dirs, dir_stamps, file_stamps)
        .ok_or("invalid scan stamp path")?;
    Ok((test_dirs, section))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_file_names_follow_go_build() {
        for (name, want) in [
            ("b_linux.go", true),
            ("b_linux_test.go", true),
            ("b_darwin_arm64.go", true),
            ("b_amd64.go", true),
            ("b_amd64_test.go", true),
            ("linux.go", false),
            ("b.go", false),
            ("b_test.go", false),
            ("b_linux.pb.go", true),
            ("b_notanos.go", false),
            ("x/y/b_windows.go", true),
        ] {
            assert_eq!(platform_conditional(name, ""), want, "{name}");
        }
    }

    #[test]
    fn build_constraints_naming_a_platform() {
        let c = |s: &str| platform_conditional("b.go", s);
        assert!(c("//go:build linux\n\npackage b\n"));
        assert!(c(
            "// Copyright\n\n//go:build !windows && cgo\n\npackage b\n"
        ));
        assert!(c("//go:build unix\npackage b\n"));
        assert!(c("//go:build amd64.v3\npackage b\n"));
        assert!(c("// +build darwin\n\npackage b\n"));
        assert!(!c("//go:build integration\n\npackage b\n"));
        assert!(!c("//go:build ignore\npackage b\n"));
        assert!(
            !c("package b\n\n//go:build linux\n"),
            "after the package clause"
        );
        assert!(!c("package b\n"));
    }

    #[test]
    fn module_ids() {
        let m = GoModule {
            path: "golang.org/x/sync".into(),
            version: "v0.20.0".into(),
            ..Default::default()
        };
        assert_eq!(
            module_id(&m),
            Some(("golang.org/x/sync".into(), "v0.20.0".into()))
        );
        let mut r = m.clone();
        r.replace = Some(Box::new(GoModule {
            path: "example.com/fork".into(),
            version: "v1.0.0".into(),
            ..Default::default()
        }));
        assert_eq!(
            module_id(&r).unwrap().1,
            "v0.20.0 => example.com/fork@v1.0.0"
        );
        r.replace = Some(Box::new(GoModule {
            path: "../fork".into(),
            dir: "/x/fork".into(),
            ..Default::default()
        }));
        assert_eq!(module_id(&r), None, "a directory replacement is local code");
        assert_eq!(module_id(&GoModule::default()), None);
    }

    fn pkg(ip: &str, dir: &str, imports: &[&str]) -> GoPackage {
        GoPackage {
            import_path: ip.into(),
            dir: dir.into(),
            imports: imports.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// The closure starts at the test variants, not at the test main: the
    /// harness's own dependencies (os/exec through internal/fuzz, net through
    /// nothing) are not held against the test; `net` reached from the test
    /// is; every local package brings its directory listing and files.
    #[test]
    fn closure_from_the_test_variants() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::create_dir_all(root.join("lib/data/sub")).unwrap();
        std::fs::write(root.join("b/b.go"), "package b\n").unwrap();
        std::fs::write(root.join("b/b_test.go"), "package b\n").unwrap();
        std::fs::write(root.join("b/b_linux.go"), "package b\n").unwrap();
        std::fs::write(root.join("lib/lib.go"), "package lib\n").unwrap();
        std::fs::write(root.join("lib/data/sub/x.txt"), "x").unwrap();
        let d = |s: &str| root.join(s).to_string();
        let mut b = pkg("m/b", &d("b"), &["m/lib"]);
        b.match_ = vec!["./b".into()];
        b.go_files = vec!["b.go".into()];
        b.ignored_go_files = vec!["b_linux.go".into()];
        let mut bt = pkg("m/b [m/b.test]", &d("b"), &["m/lib", "testing"]);
        bt.for_test = "m/b".into();
        bt.go_files = vec!["b.go".into(), "b_test.go".into()];
        let mut lib = pkg("m/lib", &d("lib"), &["net/http"]);
        lib.go_files = vec!["lib.go".into()];
        lib.embed_patterns = vec!["data".into()];
        let mut net_http = pkg("net/http", "/goroot/src/net/http", &["net"]);
        net_http.standard = true;
        let mut net = pkg("net", "/goroot/src/net", &[]);
        net.standard = true;
        let mut testing = pkg("testing", "/goroot/src/testing", &[]);
        testing.standard = true;
        let mut main = pkg(
            "m/b.test",
            &d("b"),
            &["m/b [m/b.test]", "testing/internal/testdeps"],
        );
        main.name = "main".into();
        let mut deps = pkg("testing/internal/testdeps", "/g", &["os/exec"]);
        deps.standard = true;
        let mut exec = pkg("os/exec", "/g", &[]);
        exec.standard = true;
        let pkgs = vec![b, bt, lib, net_http, net, testing, main, deps, exec];
        let a = analyse(&pkgs, "./b", &root, &root, &ModuleCheck::default());
        assert!(
            a.taints.iter().any(|t| t.starts_with(GO_NET_TAINT)),
            "{:?}",
            a.taints
        );
        assert_eq!(a.taints.len(), 1, "{:?}", a.taints);
        for f in ["b/b.go", "b/b_test.go", "b/b_linux.go", "lib/lib.go"] {
            assert!(a.files.contains(&root.join(f)), "{f}: {:?}", a.files);
        }
        for dir in ["b", "lib", "lib/data", "lib/data/sub"] {
            assert!(a.dirs.contains(&root.join(dir)), "{dir}: {:?}", a.dirs);
        }
        assert_eq!(
            a.platform_files.iter().collect::<Vec<_>>(),
            [&root.join("b/b_linux.go")]
        );
        assert!(a.externals.is_empty());
        let a = analyse(&pkgs, "./nope", &root, &root, &ModuleCheck::default());
        assert!(a.taints[0].contains("no package"), "{:?}", a.taints);
    }

    #[test]
    fn syscall_cgo_and_source_tokens_taint() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("b")).unwrap();
        std::fs::write(
            root.join("b/b_test.go"),
            "package b\nimport \"os\"\nvar e = os.Environ()\n",
        )
        .unwrap();
        let d = root.join("b").to_string();
        let mut b = pkg("m/b", &d, &[]);
        b.match_ = vec!["./b".into()];
        let mut bt = pkg(
            "m/b [m/b.test]",
            &d,
            &["syscall", "C", "golang.org/x/sys/unix"],
        );
        bt.for_test = "m/b".into();
        bt.go_files = vec!["b_test.go".into()];
        bt.syso_files = vec!["blob.syso".into()];
        let mut sys = pkg("syscall", "/g", &[]);
        sys.standard = true;
        let mut unix = pkg("golang.org/x/sys/unix", "/mod/x/sys/unix", &[]);
        unix.module = Some(GoModule {
            path: "golang.org/x/sys".into(),
            version: "v0.1.0".into(),
            ..Default::default()
        });
        let a = analyse(
            &[b, bt, sys, unix],
            "./b",
            &root,
            &root,
            &ModuleCheck::default(),
        );
        let all = a.taints.join("\n");
        for want in [
            "go:syscall:",
            "go:cgo:",
            "go:x/sys:",
            "go:native:",
            "os.Environ",
            "go:module-cache:",
        ] {
            assert!(all.contains(want), "{want} in {all}");
        }
        assert_eq!(
            a.externals.iter().next().unwrap(),
            &("golang.org/x/sys".to_owned(), "v0.1.0".to_owned())
        );
    }

    #[test]
    fn fast_list_go_header_and_gomod_validation() {
        let h = parse_go_file_header(
            "// Doc comment\n/* block */\npackage c\n\nimport (\n\t_ \"embed\"\n\t. `strings`\n\tsort \"sort\"\n)\n\nvar x = 1\n",
        )
        .unwrap();
        assert_eq!(h.package_name, "c");
        assert!(h.imports_embed);

        let h_semi =
            parse_go_file_header("package a; import \"testing\"; func TestX() {}").unwrap();
        assert_eq!(h_semi.package_name, "a");
        assert!(!h_semi.imports_embed);

        for bad in [
            "//go:build linux\n\npackage a\n",
            "// +build !windows\n\npackage a\n",
            "//+build custom\n\npackage a\n",
            "package a\nimport \"C\"\n",
            "package a\nimport (\n\t\"fmt\"\n\t\"C\"\n)\n",
            "package documentation\n",
            "package _\n",
            "packge a\n",
            "package a\nimport \"unterminated\n",
            "package a\nimport (\n\t\"fmt\"\n",
            "package a\nimport \"./rel\"\n",
            "/* unterminated\npackage a\n",
            "\u{FEFF}package a\n",
            "package a\n\0",
            "package a\nnot_a_decl\n",
        ] {
            assert!(
                parse_go_file_header(bad).is_err(),
                "must bail out on: {bad:?}"
            );
        }

        assert!(
            validate_gomod_for_fast_list(
                "module example.com/app\n\ngo 1.25.0\n\nrequire (\n\tgolang.org/x/sync v0.20.0\n)\n"
            )
            .is_ok()
        );
        for bad_mod in [
            "go 1.25.0\n",
            "module example.com/a\nmodule example.com/b\n",
            "module example.com/a\nignore ./foo\n",
            "module example.com/a\ngodebug default=go1.21\n",
            "module example.com/a\nnot a directive\n",
            "module ../ambiguous\n",
            "module example.com/a\nrequire (\n\tfoo v1.0.0\n",
        ] {
            assert!(
                validate_gomod_for_fast_list(bad_mod).is_err(),
                "must bail out on go.mod: {bad_mod:?}"
            );
        }
    }

    #[test]
    fn merge_packages_preserves_target_embeds_and_live_errors() {
        let mut a_target = pkg("m/a", "/r/a", &[]);
        a_target.match_ = vec!["./a".into()];
        a_target.test_embed_files = vec!["data/t.txt".into()];

        let a_dep = pkg("m/a", "/r/a", &[]);
        let mut b_target = pkg("m/b", "/r/b", &["m/a"]);
        b_target.match_ = vec!["./b".into()];

        // Existing target ./a merged with live ./b (where m/a is only a dep):
        // preserves m/a's Match and TestEmbedFiles.
        let merged = merge_packages(
            vec![a_target.clone()],
            vec![a_dep.clone(), b_target.clone()],
        );
        let ma = merged.iter().find(|p| p.import_path == "m/a").unwrap();
        assert_eq!(ma.match_, ["./a"]);
        assert_eq!(ma.test_embed_files, ["data/t.txt"]);
        assert!(merged.iter().any(|p| p.import_path == "m/b"));

        // Reverse order: existing dep-only m/a upgraded when ./a is a live target.
        let merged_rev = merge_packages(vec![a_dep, b_target], vec![a_target.clone()]);
        let ma_rev = merged_rev.iter().find(|p| p.import_path == "m/a").unwrap();
        assert_eq!(ma_rev.match_, ["./a"]);
        assert_eq!(ma_rev.test_embed_files, ["data/t.txt"]);

        // Live error always wins over cached clean package.
        let mut a_err = pkg("m/a", "/r/a", &[]);
        a_err.error = Some(GoError {
            err: "broken".into(),
        });
        let merged_err = merge_packages(vec![a_target], vec![a_err]);
        let ma_err = merged_err.iter().find(|p| p.import_path == "m/a").unwrap();
        assert_eq!(ma_err.error.as_ref().unwrap().err, "broken");
    }

    #[test]
    fn reachable_for_pattern_validates_complete_closure_and_rejects_errors() {
        let mut a = pkg("m/a", "/r/a", &["m/lib"]);
        a.match_ = vec!["./a".into()];
        let mut at = pkg("m/a [m/a.test]", "/r/a", &["m/lib", "testing"]);
        at.for_test = "m/a".into();
        let lib = pkg("m/lib", "/r/lib", &[]);
        let mut testing = pkg("testing", "/g/testing", &[]);
        testing.standard = true;

        let pkgs = vec![a.clone(), at.clone(), lib.clone(), testing.clone()];
        let by_path: BTreeMap<&str, &GoPackage> =
            pkgs.iter().map(|p| (p.import_path.as_str(), p)).collect();
        let reach = reachable_for_pattern(&pkgs, &by_path, "./a").unwrap();
        assert_eq!(reach.len(), 4);
        assert!(reachable_for_pattern(&pkgs, &by_path, "./missing").is_none());

        // Missing transitive dep -> fails closed.
        let incomplete = vec![a.clone(), at.clone(), testing.clone()];
        let by_inc: BTreeMap<&str, &GoPackage> = incomplete
            .iter()
            .map(|p| (p.import_path.as_str(), p))
            .collect();
        assert!(reachable_for_pattern(&incomplete, &by_inc, "./a").is_none());

        // Error in dependency -> fails closed.
        let mut bad_lib = lib;
        bad_lib.error = Some(GoError { err: "bad".into() });
        let with_err = vec![a, at, bad_lib, testing];
        let by_err: BTreeMap<&str, &GoPackage> = with_err
            .iter()
            .map(|p| (p.import_path.as_str(), p))
            .collect();
        assert!(reachable_for_pattern(&with_err, &by_err, "./a").is_none());
    }

    #[test]
    fn direct_gomod_parser_versions_escaping_and_gosum() {
        assert_eq!(parse_go_version("1.25"), Some((1, 25, None)));
        assert_eq!(parse_go_version("1.25.0"), Some((1, 25, Some(0))));
        assert!(parse_go_version("1.25").unwrap() < parse_go_version("1.25.0").unwrap());
        assert_eq!(
            parse_runner_go_version("go1.26.11"),
            Some((1, 26, Some(11)))
        );
        assert_eq!(parse_go_version("1.25rc1"), None);
        assert_eq!(parse_go_version("1.02"), None);
        assert_eq!(parse_runner_go_version("devel"), None);

        assert_eq!(
            escape_go_module_str("github.com/BurntSushi/toml").unwrap(),
            "github.com/!burnt!sushi/toml"
        );
        assert!(escape_go_module_str("example.com/!bad").is_err());
        assert!(escape_go_module_str("example.com/../escape").is_err());

        let m = parse_direct_gomod(
            "module example.com/abcd\n\ngo 1.25.0\n\nrequire golang.org/x/sync v0.20.0\n",
            false,
        )
        .unwrap();
        assert_eq!(m.module_path, "example.com/abcd");
        assert_eq!(m.go_version, Some((1, 25, Some(0))));
        assert_eq!(
            m.requires.get("golang.org/x/sync").map(String::as_str),
            Some("v0.20.0")
        );

        let block = parse_direct_gomod(
            "module example.com/m\n\ngo 1.24.0\n\nrequire (\n\ta.com/x v1.0.0\n\tb.com/y v2.1.0 // indirect\n)\n",
            false,
        )
        .unwrap();
        assert_eq!(block.requires.len(), 2);

        // Root go.mod must bail out on replace, exclude, retract, toolchain, tool, ignore, godebug, duplicates, self-require.
        for bad in [
            "module example.com/a\ngo 1.25.0\nreplace x => ./x\n",
            "module example.com/a\ngo 1.25.0\nexclude x v1.0.0\n",
            "module example.com/a\ngo 1.25.0\nretract v1.0.0\n",
            "module example.com/a\ngo 1.25.0\ntoolchain go1.25.1\n",
            "module example.com/a\ngo 1.25.0\ntool example.com/cmd\n",
            "module example.com/a\ngo 1.25.0\nignore ./tmp\n",
            "module example.com/a\ngo 1.25.0\ngodebug default=go1.21\n",
            "module example.com/a\ngo 1.25.0\nrequire x v1.0.0\nrequire x v1.1.0\n",
            "module example.com/a\ngo 1.25.0\nrequire example.com/a v1.0.0\n",
            "go 1.25.0\n",
            "module example.com/a\ngo 1.25rc1\n",
        ] {
            assert!(
                parse_direct_gomod(bad, false).is_err(),
                "must reject: {bad:?}"
            );
        }
        // Cached dep .mod allows retract.
        assert!(
            parse_direct_gomod("module example.com/dep\ngo 1.25.0\nretract v0.1.0\n", true).is_ok()
        );

        let sum = parse_go_sum(
            b"golang.org/x/sync v0.20.0 h1:e0PTpb7pjO8GAtTs2dQ6jYa5BWYlMuX047Dco/pItO4=\n\
              golang.org/x/sync v0.20.0/go.mod h1:9xrNwdLfx4jkKbNva9FpL6vEN7evnE43NNNJQ2LF3+0=\n",
        )
        .unwrap();
        assert_eq!(
            sum[&("golang.org/x/sync".to_owned(), "v0.20.0/go.mod".to_owned())]
                .iter()
                .next()
                .map(String::as_str),
            Some("h1:9xrNwdLfx4jkKbNva9FpL6vEN7evnE43NNNJQ2LF3+0=")
        );
        assert!(parse_go_sum(b"malformed line\n").is_err());
        assert_eq!(
            gomod_h1_hash(b"module golang.org/x/sync\n\ngo 1.25.0\n"),
            "h1:9xrNwdLfx4jkKbNva9FpL6vEN7evnE43NNNJQ2LF3+0="
        );
    }
}
