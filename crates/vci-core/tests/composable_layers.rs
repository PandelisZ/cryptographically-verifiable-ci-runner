use std::collections::BTreeMap;
use std::fs;

use camino::Utf8PathBuf;
use vci_core::objects::{hex32, object_id};
use vci_core::{
    ABSENT_HASH, CheckoutCache, ContextV3, DEFAULT_MIN_LAYER_ENTRIES, DecodeError, Descriptor,
    EXTERNALS_LAYER_VERSION, EncodeError, EntryKind, EnvEntry, External, ExternalsLayer,
    InputEntry, InputManifest, LAYER_SHAPE_VERSION, LayerRef, LayerShape, LayeredRun, MAX_LAYERS,
    Observation, Predicate, PredicateError, RepoPath, ResolvedPredicate, Shape, ShapeEntry, Tables,
    TestResult, Toolchain, UnitInputs, VciPredicate, check_layer_disjointness, is_layer_safe_kind,
};

fn rp(s: &str) -> RepoPath {
    RepoPath::new(s).unwrap()
}

fn h(seed: u8) -> String {
    hex32(&[seed; 32])
}

fn file_entry(path: &str, seed: u8) -> InputEntry {
    InputEntry {
        path: rp(path),
        kind: EntryKind::File,
        exec: false,
        size: 100 + u64::from(seed),
        hash: h(seed),
    }
}

fn dir_listing_entry(path: &str, seed: u8) -> InputEntry {
    InputEntry {
        path: rp(path),
        kind: EntryKind::DirListing,
        exec: false,
        size: 3,
        hash: h(seed),
    }
}

fn ext(name: &str, ver: &str) -> External {
    External {
        name: name.to_owned(),
        version: ver.to_owned(),
    }
}

fn env_e(key: &str, seed: Option<u8>) -> EnvEntry {
    EnvEntry {
        key: key.to_owned(),
        hash: seed.map_or_else(|| ABSENT_HASH.to_owned(), h),
    }
}

fn sample_v1_predicate(
    test_id: &str,
    manifest: &InputManifest,
    waived: Vec<String>,
) -> VciPredicate {
    let global = InputManifest::default();
    VciPredicate {
        core: Predicate {
            tool_version: "2.12.0".to_owned(),
            adapter: "vitest".to_owned(),
            test_id: test_id.to_owned(),
            argv: vec!["vitest".to_owned(), "run".to_owned(), test_id.to_owned()],
            repo_id: "repo-1".to_owned(),
            commit: "a".repeat(40),
            tree_dirty: false,
            tree: Some("b".repeat(40)),
            toolchain: Toolchain {
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                node: "22.0.0".to_owned(),
                ..Toolchain::default()
            },
            global_input_root: global.root(),
            input_root: manifest.root(),
            manifest: None,
            manifest_ref: Some(manifest.root()),
            global_manifest: global,
            result: TestResult {
                state: "passed".to_owned(),
                tests: 1,
                failed: 0,
                skipped: 0,
                duration_ms: 42,
            },
            tainted: vec![],
            issued_at: "2026-12-23T00:00:00Z".to_owned(),
            expires_at: "2027-01-23T00:00:00Z".to_owned(),
        },
        env_config_digest: h(9),
        project_dir: ".".to_owned(),
        runner_project: String::new(),
        project_name: String::new(),
        platform_specific: vec![],
        arch_specific: vec![],
        waived,
        cfg_predicates: vec![],
        declared_inputs: vec![],
        env_set: vec![],
        rails_inputs: String::new(),
        ignored_inputs: vec![],
    }
}

#[test]
fn externals_layer_roundtrip_and_version_isolation() {
    let layer = ExternalsLayer {
        externals: vec![
            ext("lodash", "4.17.21"),
            ext("react", "19.0.0"),
            ext("vitest", "3.0.0"),
        ],
    };
    let bytes = layer.encode().unwrap();
    assert_eq!(&bytes[..4], &[b'v', b'o', 2, EXTERNALS_LAYER_VERSION]);
    assert_eq!(ExternalsLayer::decode(&bytes).unwrap(), layer);

    // Zero type confusion: Tables::decode rejects ExternalsLayer (version 2).
    assert_eq!(
        Tables::decode(&bytes).unwrap_err(),
        DecodeError::Version(EXTERNALS_LAYER_VERSION)
    );

    // Zero type confusion: ExternalsLayer::decode rejects Tables (version 1).
    let tables = Tables {
        waivers: vec!["w".to_owned()],
        env_names: vec!["CI".to_owned()],
        externals: layer.externals.clone(),
    };
    let tbytes = tables.encode().unwrap();
    assert_eq!(
        ExternalsLayer::decode(&tbytes).unwrap_err(),
        DecodeError::Version(1)
    );

    // Trailing byte is refused.
    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(
        ExternalsLayer::decode(&bad).unwrap_err(),
        DecodeError::Trailing(1)
    );

    // Unsorted externals refused at encode.
    let unsorted = ExternalsLayer {
        externals: vec![ext("z", "1"), ext("a", "1")],
    };
    assert!(matches!(
        unsorted.encode().unwrap_err(),
        EncodeError::Unsorted(_)
    ));
}

#[test]
fn layer_shape_roundtrip_version_isolation_and_soundness_rejections() {
    let ls = LayerShape {
        entries: vec![
            ShapeEntry {
                path: rp("a/boot.ts"),
                kind: EntryKind::File,
                exec: false,
            },
            ShapeEntry {
                path: rp("a/helper.ts"),
                kind: EntryKind::File,
                exec: true,
            },
            ShapeEntry {
                path: rp("b/absent.ts"),
                kind: EntryKind::Absent,
                exec: false,
            },
            ShapeEntry {
                path: rp("c/dir"),
                kind: EntryKind::Dir,
                exec: false,
            },
            ShapeEntry {
                path: rp("d/link"),
                kind: EntryKind::Symlink,
                exec: false,
            },
        ],
    };
    let bytes = ls.encode().unwrap();
    assert_eq!(&bytes[..4], &[b'v', b'o', 3, LAYER_SHAPE_VERSION]);
    assert_eq!(LayerShape::decode(&bytes).unwrap(), ls);
    assert!(ls.contains_path(&rp("a/boot.ts")));
    assert!(!ls.contains_path(&rp("a/other.ts")));

    // Zero type confusion with Shape (version 1).
    assert_eq!(
        Shape::decode(&bytes).unwrap_err(),
        DecodeError::Version(LAYER_SHAPE_VERSION)
    );
    let shape = Shape {
        entries: ls.entries.clone(),
        groups: vec![],
    };
    let sbytes = shape.encode().unwrap();
    assert_eq!(
        LayerShape::decode(&sbytes).unwrap_err(),
        DecodeError::Version(1)
    );

    // Every context-dependent kind is rejected at encode time.
    for kind in [
        EntryKind::DirListing,
        EntryKind::Excluded,
        EntryKind::AutoloadMiss,
        EntryKind::AutoloadDir,
    ] {
        assert!(!is_layer_safe_kind(kind));
        let path = if kind == EntryKind::AutoloadMiss {
            rp(".vci-autoload/Foo")
        } else {
            rp("src/dir")
        };
        let bad = LayerShape {
            entries: vec![ShapeEntry {
                path,
                kind,
                exec: false,
            }],
        };
        assert_eq!(
            bad.encode().unwrap_err(),
            EncodeError::ContextDependentLayerEntry(kind)
        );
    }

    // Craft raw wire bytes with a DirListing kind byte (3) inside a version-2 LayerShape:
    // decoder MUST refuse it!
    let mut forged = vec![b'v', b'o', 3, LAYER_SHAPE_VERSION, 1, 0, 3];
    forged.extend_from_slice(b"src");
    forged.push(3); // DirListing kind byte
    assert_eq!(
        LayerShape::decode(&forged).unwrap_err(),
        DecodeError::ContextDependentLayerEntry(EntryKind::DirListing)
    );

    // Duplicate RepoPath in one LayerShape (even with distinct kind/exec) is refused.
    let dup = LayerShape {
        entries: vec![
            ShapeEntry {
                path: rp("a/x.ts"),
                kind: EntryKind::File,
                exec: false,
            },
            ShapeEntry {
                path: rp("a/x.ts"),
                kind: EntryKind::File,
                exec: true,
            },
        ],
    };
    assert!(matches!(
        dup.encode().unwrap_err(),
        EncodeError::DuplicateLayerPath(_)
    ));
}

#[test]
fn dag_decomposition_deduplication_and_orthogonality() {
    // 4 units with:
    // - Shared boot layer (6 files used by ALL 4 units)
    // - Feature A layer (5 files used by units 0, 1)
    // - Feature B layer (5 files used by units 2, 3)
    // - Shared DirListing (used by ALL 4 units -> MUST stay in own, NEVER in a LayerShape!)
    // - Shared Externals (same across all 4 units)
    let boot: Vec<InputEntry> = (0..6)
        .map(|i| file_entry(&format!("boot/f{i}.ts"), 10 + i))
        .collect();
    let feat_a: Vec<InputEntry> = (0..5)
        .map(|i| file_entry(&format!("feat_a/a{i}.ts"), 30 + i))
        .collect();
    let feat_b: Vec<InputEntry> = (0..5)
        .map(|i| file_entry(&format!("feat_b/b{i}.ts"), 50 + i))
        .collect();
    let listing = dir_listing_entry("src", 99);
    let exts = vec![ext("react", "19.0.0"), ext("vitest", "3.0.0")];
    let env = vec![env_e("NODE_ENV", Some(7))];

    let make_manifest = |extra_layer: &[InputEntry], own_path: &str, own_seed: u8| {
        let mut entries = Vec::new();
        entries.extend(boot.iter().cloned());
        entries.extend(extra_layer.iter().cloned());
        entries.push(listing.clone());
        entries.push(file_entry(own_path, own_seed));
        entries.sort();
        InputManifest {
            entries,
            externals: exts.clone(),
            env: env.clone(),
        }
    };

    let m0 = make_manifest(&feat_a, "tests/t0.test.ts", 100);
    let m1 = make_manifest(&feat_a, "tests/t1.test.ts", 101);
    let m2 = make_manifest(&feat_b, "tests/t2.test.ts", 102);
    let m3 = make_manifest(&feat_b, "tests/t3.test.ts", 103);

    let units = vec![
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m0,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m1,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m2,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m3,
            waived: &[],
        },
    ];

    let run = LayeredRun::build(&units).unwrap();
    // Exactly 3 orthogonal layers: boot (6), feat_a (5), feat_b (5).
    assert_eq!(run.layers.len(), 3);
    assert!(run.externals.is_some());
    // Tables.externals is hoisted out and empty!
    assert!(run.tables[0].value.externals.is_empty());
    // DirListing MUST remain in own_shape, NEVER in any LayerShape!
    for l in &run.layers {
        assert!(
            l.value
                .entries
                .iter()
                .all(|e| is_layer_safe_kind(e.kind) && e.kind != EntryKind::DirListing)
        );
    }
    assert!(
        run.own_shape
            .value
            .entries
            .iter()
            .any(|e| e.path == rp("src") && e.kind == EntryKind::DirListing)
    );
    // own_shape contains ONLY the 1 DirListing + 4 per-unit test files = 5 entries (NOT 21!).
    assert_eq!(run.own_shape.value.entries.len(), 5);

    // Units 0 & 1 share the exact same 2 layer IDs (boot + feat_a); units 2 & 3 share (boot + feat_b).
    assert_eq!(run.units[0].layers.len(), 2);
    assert_eq!(run.units[0].layers, run.units[1].layers);
    assert_eq!(run.units[2].layers, run.units[3].layers);
    assert_ne!(run.units[0].layers, run.units[2].layers);

    // BuildKit DAG orthogonality: edit 1 file in feat_a -> boot and feat_b layer IDs AND roots
    // are 100% unchanged!
    let mut feat_a_edited = feat_a.clone();
    feat_a_edited[0].hash = h(222);
    let m0_b = make_manifest(&feat_a_edited, "tests/t0.test.ts", 100);
    let m1_b = make_manifest(&feat_a_edited, "tests/t1.test.ts", 101);
    let units_b = vec![
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m0_b,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m1_b,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m2,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m3,
            waived: &[],
        },
    ];
    let run_b = LayeredRun::build(&units_b).unwrap();
    // Every LayerShape ID and ExternalsLayer ID is IDENTICAL across commits!
    let ids_a: Vec<_> = run.layers.iter().map(|l| l.id).collect();
    let ids_b: Vec<_> = run_b.layers.iter().map(|l| l.id).collect();
    assert_eq!(ids_a, ids_b);
    assert_eq!(
        run.externals.as_ref().unwrap().id,
        run_b.externals.as_ref().unwrap().id
    );
    // Units 2 & 3 (using boot + feat_b) have the EXACT SAME layered input_root!
    assert_eq!(run.units[2].input_root, run_b.units[2].input_root);
    assert_eq!(run.units[3].input_root, run_b.units[3].input_root);
    // Units 0 & 1 (using feat_a) have DIFFERENT input_root because feat_a's layer_root changed!
    assert_ne!(run.units[0].input_root, run_b.units[0].input_root);
    assert_ne!(run.units[1].input_root, run_b.units[1].input_root);
}

#[test]
fn max_layers_cap_demotes_overflow_to_own_soundly() {
    // Construct 20 distinct equivalence classes (each with 4 files) all referenced by unit 0,
    // and each paired with a distinct partner unit so every class has >= 2 users.
    let num_classes = MAX_LAYERS + 4;
    let mut manifests = Vec::new();
    let mut u0_entries = Vec::new();
    for c in 0..num_classes {
        let mut partner_entries = Vec::new();
        for f in 0..DEFAULT_MIN_LAYER_ENTRIES {
            let e = file_entry(&format!("c{c:02}/f{f}.ts"), (c * 10 + f) as u8);
            u0_entries.push(e.clone());
            partner_entries.push(e);
        }
        partner_entries.push(file_entry(&format!("p{c:02}.test.ts"), 200 + c as u8));
        partner_entries.sort();
        manifests.push(InputManifest {
            entries: partner_entries,
            externals: vec![],
            env: vec![],
        });
    }
    u0_entries.sort();
    manifests.insert(
        0,
        InputManifest {
            entries: u0_entries,
            externals: vec![],
            env: vec![],
        },
    );

    let units: Vec<UnitInputs<'_>> = manifests
        .iter()
        .map(|m| UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: m,
            waived: &[],
        })
        .collect();

    let run = LayeredRun::build(&units).unwrap();
    // Unit 0 must be capped at MAX_LAYERS.
    assert_eq!(run.units[0].layers.len(), MAX_LAYERS);
    // Overflow entries (4 classes * 4 files = 16) are in unit 0's own entries, NOT lost!
    assert_eq!(
        run.units[0].descriptor.own.len(),
        4 * DEFAULT_MIN_LAYER_ENTRIES
    );
    // Every layer referenced by unit 0 is disjoint from unit 0's own entries.
    let by_id: BTreeMap<_, _> = run.layers.iter().map(|l| (l.id, &l.value)).collect();
    let u0_layers: Vec<&LayerShape> = run.units[0]
        .layers
        .iter()
        .map(|(id, _)| *by_id.get(id).unwrap())
        .collect();
    let u0_own: Vec<&ShapeEntry> = run.units[0]
        .descriptor
        .own
        .iter()
        .map(|&i| &run.own_shape.value.entries[i])
        .collect();
    check_layer_disjointness(&u0_layers, &u0_own).unwrap();
}

#[test]
fn predicate_v3_context_and_validation_rules() {
    let mut entries: Vec<InputEntry> = (0..5)
        .map(|i| file_entry(&format!("shared/s{i}.ts"), 10 + i))
        .collect();
    entries.push(file_entry("t0.test.ts", 50));
    entries.sort();
    let m0 = InputManifest {
        entries: entries.clone(),
        externals: vec![ext("vitest", "3.0.0")],
        env: vec![env_e("CI", Some(1))],
    };
    let mut entries1 = entries[..5].to_vec();
    entries1.push(file_entry("t1.test.ts", 51));
    entries1.sort();
    let m1 = InputManifest {
        entries: entries1,
        externals: vec![ext("vitest", "3.0.0")],
        env: vec![env_e("CI", Some(1))],
    };

    let waived = vec!["net:localhost".to_owned()];
    let p0 = sample_v1_predicate("t0.test.ts", &m0, waived.clone());
    let hdr = p0.hdr().unwrap();
    let hdr_bytes = hdr.encode().unwrap();
    let hdr_id = object_id(&hdr_bytes);

    let units = vec![
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m0,
            waived: &waived,
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m1,
            waived: &waived,
        },
    ];
    let run = LayeredRun::build(&units).unwrap();
    let tables = &run.tables[0];
    let ext_layer = run.externals.as_ref().unwrap();
    let u0 = &run.units[0];

    let v3 = p0
        .to_v3(
            &hdr_id,
            &tables.id,
            &tables.value,
            u0.ext_layer.as_ref(),
            &u0.layers,
            &m0.entries_root(),
        )
        .unwrap();
    let json = v3.to_json().unwrap();
    let parsed = vci_core::VciPredicateV3::from_json(json.as_bytes()).unwrap();
    assert_eq!(parsed, v3);

    let ctx =
        ContextV3::decode(&parsed, &hdr_bytes, &tables.bytes, Some(&ext_layer.bytes)).unwrap();
    let resolved = ctx.resolve(&parsed, &u0.input_root).unwrap();
    assert_eq!(resolved.version(), 3);
    assert_eq!(resolved.input_root(), u0.input_root);
    assert_eq!(resolved.waived(), vec!["net:localhost"]);
    assert_eq!(resolved.layers().len(), 1);
    assert_eq!(resolved.ext_layer_id(), Some(hex32(&ext_layer.id).as_str()));

    // Missing extLayer bytes fails ContextV3::decode.
    assert!(matches!(
        ContextV3::decode(&parsed, &hdr_bytes, &tables.bytes, None).unwrap_err(),
        PredicateError::MissingExtLayer(_)
    ));

    // Tampered extLayer bytes fails ContextV3::decode with ObjectId mismatch.
    let mut bad_ext = ext_layer.bytes.clone();
    bad_ext[0] ^= 0xff;
    assert!(matches!(
        ContextV3::decode(&parsed, &hdr_bytes, &tables.bytes, Some(&bad_ext)).unwrap_err(),
        PredicateError::ObjectId {
            what: "extLayer",
            ..
        }
    ));

    // Unsorted / duplicate layers refused by ResolvedPredicate::v3.
    let mut dup_layers = parsed.clone();
    dup_layers.layers.push(dup_layers.layers[0].clone());
    assert!(matches!(
        ResolvedPredicate::v3(&dup_layers, &u0.input_root, &hdr, &tables.value).unwrap_err(),
        PredicateError::LayersUnsorted
    ));

    // > MAX_LAYERS refused by ResolvedPredicate::v3.
    let mut too_many = parsed.clone();
    too_many.layers = (0..=MAX_LAYERS)
        .map(|i| LayerRef {
            shape: hex32(&[i as u8; 32]),
            root: h(1),
        })
        .collect();
    assert!(matches!(
        ResolvedPredicate::v3(&too_many, &u0.input_root, &hdr, &tables.value).unwrap_err(),
        PredicateError::TooManyLayers { .. }
    ));

    // Non-empty tables.externals while ext_layer is set is refused.
    let mut non_empty_tables = tables.value.clone();
    non_empty_tables.externals.push(ext("vitest", "3.0.0"));
    assert!(matches!(
        ResolvedPredicate::v3(&parsed, &u0.input_root, &hdr, &non_empty_tables).unwrap_err(),
        PredicateError::TablesExternalsNotEmpty
    ));
}

#[test]
fn real_checkout_soundness_dir_listing_autoload_miss_and_layer_edit() {
    let dir = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
    fs::create_dir_all(root.join("shared")).unwrap();
    fs::create_dir_all(root.join("fixtures")).unwrap();
    fs::create_dir_all(root.join("models")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    for i in 0..5 {
        fs::write(root.join(format!("shared/s{i}.rb")), format!("v={i}\n")).unwrap();
    }
    fs::write(root.join("fixtures/one.json"), "{}\n").unwrap();
    fs::write(root.join("models/user.rb"), "class User; end\n").unwrap();
    fs::write(root.join("tests/a_test.rb"), "assert true\n").unwrap();
    fs::write(root.join("tests/b_test.rb"), "assert true\n").unwrap();

    let capture_unit = |test_file: &str| {
        let mut obs = Vec::new();
        for i in 0..5 {
            obs.push((rp(&format!("shared/s{i}.rb")), Observation::Read));
        }
        obs.push((rp("fixtures"), Observation::ReadDir));
        obs.push((rp("models/.vci-autoload"), Observation::AutoloadDir));
        obs.push((rp(".vci-autoload/ghost"), Observation::AutoloadMiss));
        obs.push((rp(test_file), Observation::Read));
        let cache = CheckoutCache::new(&root);
        InputManifest::capture_cached(&cache, &obs, vec![], &[], |_| None).unwrap()
    };

    let m_a = capture_unit("tests/a_test.rb");
    let m_b = capture_unit("tests/b_test.rb");
    let units = vec![
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m_a,
            waived: &[],
        },
        UnitInputs {
            header: 0,
            group: Some("g"),
            manifest: &m_b,
            waived: &[],
        },
    ];
    let run = LayeredRun::build(&units).unwrap();
    assert_eq!(run.layers.len(), 1);
    let shared_layer = &run.layers[0];
    let u0 = &run.units[0];
    let u0_own_refs: Vec<&ShapeEntry> = u0
        .descriptor
        .own
        .iter()
        .map(|&i| &run.own_shape.value.entries[i])
        .collect();

    let compute_current_root = || {
        let cache = CheckoutCache::new(&root);
        let obs_layer = InputManifest::observe_layer(&shared_layer.value.entries, &cache).unwrap();
        let lroot = InputManifest::layer_root_of(obs_layer.iter().collect());
        let obs_own = InputManifest::observe_own(&u0_own_refs, &cache, &[]).unwrap();
        let oroot = InputManifest::layer_root_of(obs_own.iter().collect());
        let lid = hex32(&shared_layer.id);
        let root_v2 = InputManifest::layered_root(&[(&lid, &lroot)], &oroot, &[], &[]);
        (lroot, oroot, root_v2)
    };

    // Unchanged checkout matches both layer_root and composite layered_root.
    let (lr0, or0, root0) = compute_current_root();
    assert_eq!(lr0, u0.layers[0].1);
    assert_eq!(or0, u0.own_root);
    assert_eq!(root0, u0.input_root);

    // 1a. Adding a file to a DirListing directory invalidates own_root & layered_root
    //     even while shared_layer's layer_root stays unchanged!
    fs::write(root.join("fixtures/two.json"), "{}\n").unwrap();
    let (lr1a, or1a, root1a) = compute_current_root();
    assert_eq!(lr1a, u0.layers[0].1);
    assert_ne!(or1a, u0.own_root);
    assert_ne!(root1a, u0.input_root);
    fs::remove_file(root.join("fixtures/two.json")).unwrap();
    assert_eq!(compute_current_root().2, u0.input_root);

    // 1b. Adding a matching file to an AutoloadDir invalidates AutoloadMiss in own_root
    //     & layered_root while shared_layer's layer_root stays unchanged!
    fs::write(root.join("models/ghost.rb"), "class Ghost; end\n").unwrap();
    let (lr1, or1, root1) = compute_current_root();
    assert_eq!(lr1, u0.layers[0].1);
    assert_ne!(or1, u0.own_root);
    assert_ne!(root1, u0.input_root);
    fs::remove_file(root.join("models/ghost.rb")).unwrap();
    assert_eq!(compute_current_root().2, u0.input_root);

    // 2. Editing a file inside the shared layer (exact same byte length!) invalidates
    //    layer_root & layered_root immediately!
    fs::write(root.join("shared/s0.rb"), "v=9\n").unwrap();
    let (lr2, or2, root2) = compute_current_root();
    assert_ne!(lr2, u0.layers[0].1);
    assert_eq!(or2, u0.own_root);
    assert_ne!(root2, u0.input_root);

    // 3. Descriptor encode/decode with empty externals round-trips cleanly.
    let desc_bytes = u0
        .descriptor
        .encode_with_externals(&run.tables[0].value.env_names, &[])
        .unwrap();
    let decoded =
        Descriptor::decode_with_externals(&desc_bytes, &run.tables[0].value.env_names, &[])
            .unwrap();
    assert_eq!(decoded, u0.descriptor);
}
