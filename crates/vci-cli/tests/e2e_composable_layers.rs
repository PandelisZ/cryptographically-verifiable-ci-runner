//! End-to-end tests for Predicate v3 composable orthogonal input layers
//! (`VCI_LAYERED_INPUTS=1`):
//! - Deduplication of shared boot + orthogonal feature `LayerShape` objects
//! - Backward compatibility alongside Format 3 / Predicate v2 attestations
//! - BuildKit DAG orthogonality (editing feature A re-runs only feature A units)
//! - `DirListing` boundary soundness (adding a file invalidates and runs)
//! - Adversarial store tampering (corrupting or deleting a `LayerShape` forces a run)
//! - Supersession of earlier Predicate v3 attestations across commits

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use assert_cmd::cargo::CommandCargoExt;
use serde_json::Value;
use vci_attest::Statement;
use vci_core::{
    EntryKind, LAYER_SHAPE_VERSION, LayerShape, ObjectKind, PREDICATE_TYPE_V2, PREDICATE_TYPE_V3,
    Shape, VciPredicateV3,
};
use vci_store::{AttestationStore, Record, decode_record};
use vci_store_sqlite::{SqliteOptions, SqliteStore};

const SCRUB: &[&str] = &[
    "VCI_E2E_BIN",
    "VCI_BASE_REF",
    "GITHUB_BASE_REF",
    "GITHUB_REF",
    "GITHUB_OUTPUT",
    "GITHUB_ACTIONS",
    "VCI_SIGNING_KEY",
    "VCI_JOBS",
    "VCI_TIMING",
    "VCI_LAYERED_INPUTS",
    "CI",
];

fn node_available() -> bool {
    Command::new("node")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn keygen(path: &Path) {
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "trusted", "-f"])
        .arg(path)
        .status()
        .unwrap();
    assert!(st.success());
}

fn pubkey(path: &Path) -> String {
    let t = fs::read_to_string(path.with_extension("pub")).unwrap();
    t.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

struct World {
    _tmp: tempfile::TempDir,
    work: PathBuf,
    key: PathBuf,
    db: PathBuf,
    gitconfig: PathBuf,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let key = tmp.path().join("id_ed25519");
        let db = work.join(".git/vci-store.sqlite");
        let gitconfig = tmp.path().join("gitconfig");
        fs::create_dir_all(&work).unwrap();
        fs::write(&gitconfig, "").unwrap();
        keygen(&key);

        let w = World {
            _tmp: tmp,
            work,
            key,
            db,
            gitconfig,
        };
        w.populate();
        w
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(&self.work)
            .env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn populate(&self) {
        fs::create_dir_all(self.work.join(".vci")).unwrap();
        fs::create_dir_all(self.work.join("src/boot")).unwrap();
        fs::create_dir_all(self.work.join("src/feat_a")).unwrap();
        fs::create_dir_all(self.work.join("src/feat_b")).unwrap();
        fs::create_dir_all(self.work.join("fixtures")).unwrap();
        fs::create_dir_all(self.work.join("test")).unwrap();

        fs::write(
            self.work.join("vci.toml"),
            r#"project = "."
adapter = "node-test"

[policy]
platform = "any"
max_ttl = "30d"
"#,
        )
        .unwrap();
        fs::write(
            self.work.join(".vci/allowed_signers"),
            format!("trusted {}\n", pubkey(&self.key)),
        )
        .unwrap();
        fs::write(
            self.work.join("package.json"),
            "{\"name\":\"layered-e2e\",\"scripts\":{\"test\":\"node --test\"}}\n",
        )
        .unwrap();

        // 5 shared boot modules imported by ALL 4 tests.
        for i in 0..5 {
            fs::write(
                self.work.join(format!("src/boot/b{i}.js")),
                format!("module.exports = () => {i};\n"),
            )
            .unwrap();
        }
        // 5 feat_a modules imported by tests a1 & a2.
        for i in 0..5 {
            fs::write(
                self.work.join(format!("src/feat_a/a{i}.js")),
                format!("module.exports = () => 10 + {i};\n"),
            )
            .unwrap();
        }
        // 5 feat_b modules imported by tests b1 & b2.
        for i in 0..5 {
            fs::write(
                self.work.join(format!("src/feat_b/f{i}.js")),
                format!("module.exports = () => 20 + {i};\n"),
            )
            .unwrap();
        }
        fs::write(self.work.join("fixtures/one.txt"), "1\n").unwrap();

        let boot_imports = (0..5)
            .map(|i| format!("const b{i} = require('../src/boot/b{i}.js');"))
            .collect::<Vec<_>>()
            .join("\n");
        let a_imports = (0..5)
            .map(|i| format!("const a{i} = require('../src/feat_a/a{i}.js');"))
            .collect::<Vec<_>>()
            .join("\n");
        let b_imports = (0..5)
            .map(|i| format!("const f{i} = require('../src/feat_b/f{i}.js');"))
            .collect::<Vec<_>>()
            .join("\n");

        for n in 1..=2 {
            // a1 & a2 also list `fixtures/` to test DirListing boundary soundness!
            fs::write(
                self.work.join(format!("test/a{n}.test.js")),
                format!(
                    "const test = require('node:test');\n\
                     const assert = require('node:assert/strict');\n\
                     const fs = require('node:fs');\n\
                     const path = require('node:path');\n\
                     {boot_imports}\n\
                     {a_imports}\n\
                     test('a{n}', () => {{\n\
                       const files = fs.readdirSync(path.join(__dirname, '..', 'fixtures'));\n\
                       assert.ok(files.includes('one.txt'));\n\
                       assert.equal(b0() + b1() + b2() + b3() + b4() + a0() + a1() + a2() + a3() + a4(), 70);\n\
                     }});\n"
                ),
            )
            .unwrap();
            fs::write(
                self.work.join(format!("test/b{n}.test.js")),
                format!(
                    "const test = require('node:test');\n\
                     const assert = require('node:assert/strict');\n\
                     {boot_imports}\n\
                     {b_imports}\n\
                     test('b{n}', () => {{\n\
                       assert.equal(b0() + b1() + b2() + b3() + b4() + f0() + f1() + f2() + f3() + f4(), 120);\n\
                     }});\n"
                ),
            )
            .unwrap();
        }

        self.git(&["init", "-b", "main", "-q"]);
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "-m", "initial"]);
    }

    fn vci(&self, args: &[&str], layered: bool) -> Output {
        let mut cmd = Command::cargo_bin("vci").unwrap();
        cmd.args(args)
            .current_dir(&self.work)
            .env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("VCI_STORE", "sqlite")
            .env("VCI_BASE_REF", "main")
            .env("TZ", "UTC");
        for k in SCRUB {
            cmd.env_remove(k);
        }
        if layered {
            cmd.env("VCI_LAYERED_INPUTS", "1");
        }
        cmd.output().unwrap()
    }

    fn plan_json(&self) -> Value {
        let out = self.vci(&["plan", "--base-ref", "main", "--format", "json"], false);
        assert!(
            out.status.success(),
            "vci plan failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn verdicts(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let v = self.plan_json();
        let mut skip = BTreeSet::new();
        let mut run = BTreeSet::new();
        for f in v["files"].as_array().unwrap() {
            let id = f["testId"].as_str().unwrap().to_owned();
            if f["skip"].as_bool().unwrap() {
                skip.insert(id);
            } else {
                run.insert(id);
            }
        }
        (skip, run)
    }
}

#[test]
fn e2e_layered_run_plan_orthogonality_dir_listing_and_tampering() {
    if !node_available() {
        eprintln!("SKIPPED: node not installed");
        return;
    }
    let w = World::new();

    // 1. Run with VCI_LAYERED_INPUTS=1 -> emits Predicate v3 + orthogonal LayerShapes.
    let run_out = w.vci(&["run", "--key", w.key.to_str().unwrap()], true);
    assert!(
        run_out.status.success(),
        "vci run failed:\n{}{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Inspect SQLite store directly: verify Predicate v3 records and LayerShape deduplication.
    let store = SqliteStore::open_path(&w.db, SqliteOptions::default());
    let all_records = store.read_all().unwrap();
    assert!(
        !all_records.is_empty(),
        "no records stored!\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let mut layer_ids: BTreeSet<String> = BTreeSet::new();
    let mut unit_layers: Vec<(String, Vec<String>)> = Vec::new();
    for unit in [
        "test/a1.test.js",
        "test/a2.test.js",
        "test/b1.test.js",
        "test/b2.test.js",
    ] {
        let tk = vci_core::test_key(unit);
        let cands: Vec<_> = all_records.iter().filter(|e| e.test_key == tk).collect();
        assert_eq!(cands.len(), 1, "expected 1 attestation for {unit}");
        let Record::FormatThree(frame) = decode_record(&cands[0].bytes).unwrap() else {
            panic!("expected FormatThree frame for {unit}");
        };
        let st: Statement = serde_json::from_slice(&frame.statement).unwrap();
        assert_eq!(st.predicate_type, PREDICATE_TYPE_V3);
        let p3: VciPredicateV3 = serde_json::from_value(st.predicate).unwrap();
        assert!(
            p3.layers.len() >= 2,
            "expected >= 2 orthogonal layers (boot + feature) for {unit}, got {}",
            p3.layers.len()
        );
        for lr in &p3.layers {
            layer_ids.insert(lr.shape.clone());
        }
        unit_layers.push((
            unit.to_owned(),
            p3.layers.iter().map(|l| l.shape.clone()).collect(),
        ));
    }
    // Every LayerShape decodes cleanly as version-2 LayerShape with NO DirListing entries!
    let refs: Vec<&str> = layer_ids.iter().map(String::as_str).collect();
    let objs = store.get_objects(&refs).unwrap();
    assert_eq!(objs.len(), layer_ids.len());
    for o in &objs {
        let bytes = &o.bytes;
        assert_eq!(bytes[2], ObjectKind::Shape as u8);
        assert_eq!(bytes[3], LAYER_SHAPE_VERSION);
        let ls = LayerShape::decode(bytes).unwrap();
        assert!(
            ls.entries.iter().all(|e| e.kind != EntryKind::DirListing),
            "DirListing must never enter a LayerShape"
        );
        // Shape::decode (v1) rejects it cleanly.
        assert!(Shape::decode(bytes).is_err());
    }
    // a1 and a2 share identical layers; b1 and b2 share identical layers; a1 != b1.
    assert_eq!(unit_layers[0].1, unit_layers[1].1);
    assert_eq!(unit_layers[2].1, unit_layers[3].1);
    assert_ne!(unit_layers[0].1, unit_layers[2].1);
    drop(store);

    // 2. `vci plan` skips ALL 4 units!
    let (skip, run) = w.verdicts();
    assert_eq!(skip.len(), 4, "expected all 4 units skipped, run={run:?}");
    assert!(run.is_empty());

    // 3. BuildKit DAG orthogonality: edit 1 file in feat_a -> ONLY a1 & a2 run; b1 & b2 SKIP!
    let feat_a0 = w.work.join("src/feat_a/a0.js");
    let orig_a0 = fs::read_to_string(&feat_a0).unwrap();
    fs::write(&feat_a0, "module.exports = () => 10; // edited\n").unwrap();
    let (skip, run) = w.verdicts();
    assert_eq!(
        run,
        BTreeSet::from(["test/a1.test.js".to_owned(), "test/a2.test.js".to_owned()])
    );
    assert_eq!(
        skip,
        BTreeSet::from(["test/b1.test.js".to_owned(), "test/b2.test.js".to_owned()])
    );
    fs::write(&feat_a0, &orig_a0).unwrap();

    // 4. DirListing boundary soundness: adding a file in `fixtures/` forces a1 & a2 to run!
    let added = w.work.join("fixtures/two.txt");
    fs::write(&added, "2\n").unwrap();
    let (skip, run) = w.verdicts();
    assert_eq!(
        run,
        BTreeSet::from(["test/a1.test.js".to_owned(), "test/a2.test.js".to_owned()])
    );
    assert_eq!(
        skip,
        BTreeSet::from(["test/b1.test.js".to_owned(), "test/b2.test.js".to_owned()])
    );
    fs::remove_file(&added).unwrap();

    // 5. Editing a shared boot file invalidates ALL 4 units!
    let boot0 = w.work.join("src/boot/b0.js");
    let orig_b0 = fs::read_to_string(&boot0).unwrap();
    fs::write(&boot0, "module.exports = () => 0; // boot edit\n").unwrap();
    let (skip, run) = w.verdicts();
    assert!(skip.is_empty());
    assert_eq!(run.len(), 4);

    // 6. Supersession across commits: commit the boot edit and re-run with VCI_LAYERED_INPUTS=1.
    w.git(&["checkout", "-q", "-b", "feat"]);
    w.git(&["add", "src/boot/b0.js"]);
    w.git(&["commit", "-q", "-m", "edit boot0"]);
    let run2 = w.vci(&["run", "--key", w.key.to_str().unwrap()], true);
    assert!(
        run2.status.success(),
        "second vci run failed:\n{}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let (skip, run) = w.verdicts();
    assert_eq!(
        skip.len(),
        4,
        "expected all 4 skipped after second run, run={run:?}"
    );
    let _ = orig_b0;

    // 7a. Adversarial: corrupting a shared LayerShape blob directly in SQLite forces RUN!
    let any_layer = layer_ids.iter().next().unwrap().clone();
    let orig_layer_bytes: Vec<u8> = {
        let conn = rusqlite::Connection::open(&w.db).unwrap();
        let bytes: Vec<u8> = conn
            .query_row(
                "SELECT bytes FROM objects WHERE id = ?1",
                [&any_layer],
                |r| r.get(0),
            )
            .unwrap();
        let mut bad = bytes.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        conn.execute(
            "UPDATE objects SET bytes = ?1 WHERE id = ?2",
            rusqlite::params![bad, &any_layer],
        )
        .unwrap();
        bytes
    };
    let (_skip, run) = w.verdicts();
    assert!(
        !run.is_empty(),
        "corrupting a referenced LayerShape blob must force affected units to run"
    );
    // Restore original bytes -> all 4 skip again!
    {
        let conn = rusqlite::Connection::open(&w.db).unwrap();
        conn.execute(
            "UPDATE objects SET bytes = ?1 WHERE id = ?2",
            rusqlite::params![orig_layer_bytes, &any_layer],
        )
        .unwrap();
    }
    let (skip, run) = w.verdicts();
    assert_eq!(skip.len(), 4);
    assert!(run.is_empty());

    // 7b. Adversarial: deleting a shared LayerShape object directly from SQLite forces RUN!
    {
        let conn = rusqlite::Connection::open(&w.db).unwrap();
        let deleted = conn
            .execute("DELETE FROM objects WHERE id = ?1", [&any_layer])
            .unwrap();
        assert_eq!(deleted, 1, "expected LayerShape row in objects table");
    }
    let (skip, run) = w.verdicts();
    assert!(
        !run.is_empty(),
        "deleting a referenced LayerShape must force affected units to run (skip={skip:?})"
    );
}

#[test]
fn e2e_git_meta_store_layered_roundtrip() {
    if !node_available() {
        eprintln!("SKIPPED: node not installed");
        return;
    }
    let w = World::new();

    // Run against the default unmodified git-meta store (`VCI_STORE=git-meta`)!
    let mut run_cmd = Command::cargo_bin("vci").unwrap();
    run_cmd
        .args(["run", "--key", w.key.to_str().unwrap()])
        .current_dir(&w.work)
        .env("GIT_CONFIG_GLOBAL", &w.gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("VCI_STORE", "git-meta")
        .env("VCI_BASE_REF", "main")
        .env("TZ", "UTC")
        .env("VCI_LAYERED_INPUTS", "1");
    let run_out = run_cmd.output().unwrap();
    assert!(
        run_out.status.success(),
        "git-meta layered run failed:\n{}{}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let mut plan_cmd = Command::cargo_bin("vci").unwrap();
    plan_cmd
        .args(["plan", "--base-ref", "main", "--format", "json"])
        .current_dir(&w.work)
        .env("GIT_CONFIG_GLOBAL", &w.gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("VCI_STORE", "git-meta")
        .env("VCI_BASE_REF", "main")
        .env("TZ", "UTC");
    let plan_out = plan_cmd.output().unwrap();
    assert!(
        plan_out.status.success(),
        "git-meta layered plan failed:\n{}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let v: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    let skipped = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["skip"].as_bool().unwrap())
        .count();
    assert_eq!(skipped, 4, "git-meta store must skip all 4 layered units");
}

#[test]
fn e2e_backward_compatibility_v2_and_v3_coexist() {
    if !node_available() {
        eprintln!("SKIPPED: node not installed");
        return;
    }
    let w = World::new();

    // 1. Default `vci run` (no env var) emits Predicate v2 (Format 3).
    let out_v2 = w.vci(
        &[
            "run",
            "--key",
            w.key.to_str().unwrap(),
            "test/a1.test.js",
            "test/a2.test.js",
        ],
        false,
    );
    assert!(
        out_v2.status.success(),
        "v2 run failed:\n{}",
        String::from_utf8_lossy(&out_v2.stderr)
    );

    // 2. Layered `vci run` (`VCI_LAYERED_INPUTS=1`) emits Predicate v3 for b1 & b2.
    let out_v3 = w.vci(
        &[
            "run",
            "--key",
            w.key.to_str().unwrap(),
            "test/b1.test.js",
            "test/b2.test.js",
        ],
        true,
    );
    assert!(
        out_v3.status.success(),
        "v3 run failed:\n{}",
        String::from_utf8_lossy(&out_v3.stderr)
    );

    // Verify store contains BOTH Predicate v2 and Predicate v3 records.
    let store = SqliteStore::open_path(&w.db, SqliteOptions::default());
    let all_records = store.read_all().unwrap();
    let pred_type = |unit: &str| {
        let tk = vci_core::test_key(unit);
        let cands: Vec<_> = all_records.iter().filter(|e| e.test_key == tk).collect();
        let Record::FormatThree(frame) = decode_record(&cands[0].bytes).unwrap() else {
            panic!("expected FormatThree");
        };
        let st: Statement = serde_json::from_slice(&frame.statement).unwrap();
        st.predicate_type
    };
    assert_eq!(pred_type("test/a1.test.js"), PREDICATE_TYPE_V2);
    assert_eq!(pred_type("test/a2.test.js"), PREDICATE_TYPE_V2);
    assert_eq!(pred_type("test/b1.test.js"), PREDICATE_TYPE_V3);
    assert_eq!(pred_type("test/b2.test.js"), PREDICATE_TYPE_V3);
    drop(store);

    // 3. `vci plan` skips ALL 4 units across mixed Predicate v2 + Predicate v3!
    let (skip, run) = w.verdicts();
    assert_eq!(
        skip.len(),
        4,
        "mixed v2+v3 plan must skip all 4, run={run:?}"
    );
    assert!(run.is_empty());
}
