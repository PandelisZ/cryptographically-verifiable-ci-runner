//! git-meta behind the attestation store trait ([`GitMetaStore`]): every
//! answer is the one the concrete [`AttestStore`] gives, the reader pool
//! never hides a store created or downloaded later, and writes keep their
//! keys.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use camino::{Utf8Path, Utf8PathBuf};
use common::*;
use vci_git::meta::reader_queries;
use vci_git::{AttestStore, GitError, GitMetaFactory, GitMetaStore, KeyHint, Repo};
use vci_store::select::Selection;
use vci_store::{
    AttestationStore, BackendFactory, GONE, NOT_FETCHED, NewAttestation, OpenContext, Prefetch,
    PushStatus, StoreError, StoreStatus, StoredEnvelope, ValueState, key,
};

const S1: &str = "0123456789abcdef";
const S2: &str = "fedcba9876543210";
const A: &str = "src/a.test.ts";
const B: &str = "src/b.test.ts";
const C: &str = "src/c.test.ts";
const D: &str = "src/d.test.ts";
const E: &str = "src/e.test.ts";
/// The repository root: stored on the `project` target.
const ROOT: &str = ".";
/// A cargo unit: stored on `path:rust/core`.
const CARGO: &str = "rust/core#test:it";
const TREE: &str = "0123456789abcdef";
const NONE: &str = "src/none.test.ts";

/// A world whose remote serves partial clones (as GitHub does).
fn lazy_world(n: usize) -> World {
    let w = world(n);
    git(&w.remote, &["config", "uploadpack.allowFilter", "true"]);
    w
}

fn repo(root: &Utf8Path) -> Repo {
    Repo::discover(root).unwrap()
}

/// A fresh clone of the world's remote: code only, no metadata and no store
/// (`--no-local`, so no object of the remote is hard-linked).
fn fresh_clone(w: &World, name: &str) -> Utf8PathBuf {
    let base = w.remote.parent().unwrap();
    let dir = base.join(name);
    git(
        base,
        &["clone", "-q", "--no-local", w.remote.as_str(), dir.as_str()],
    );
    dir
}

/// An attestation-sized envelope whose payload references `manifest_root`.
fn env(tag: &str, manifest_root: &str) -> Vec<u8> {
    let payload = serde_json::json!({
        "predicate": {"manifestRef": manifest_root},
        "pad": tag.repeat(2000 / tag.len().max(1)),
    });
    dsse(&payload)
}

/// An envelope whose predicate has every field `vci run` writes that the
/// command line's envelope reader requires (test id, issued and expiry
/// times), referencing `manifest_root`.
fn full_env(test_id: &str, manifest_root: &str) -> Vec<u8> {
    dsse(&serde_json::json!({
        "predicate": {
            "testId": test_id,
            "issuedAt": "2026-10-01T00:00:00Z",
            "expiresAt": "2027-10-01T00:00:00Z",
            "manifestRef": manifest_root,
        },
    }))
}

fn dsse(payload: &serde_json::Value) -> Vec<u8> {
    serde_json::json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64::engine::general_purpose::STANDARD.encode(payload.to_string()),
        "signatures": [],
    })
    .to_string()
    .into_bytes()
}

fn manifest(tag: &str) -> Vec<u8> {
    format!("manifest {tag} {}", "m".repeat(3000)).into_bytes()
}

/// A real input manifest listing `paths`, and its root.
fn real_manifest(paths: &[&str]) -> (String, Vec<u8>) {
    let m = vci_core::InputManifest {
        entries: paths
            .iter()
            .map(|p| vci_core::manifest::InputEntry {
                path: vci_core::RepoPath::try_from(*p).unwrap(),
                kind: vci_core::manifest::EntryKind::File,
                exec: false,
                size: 1,
                hash: "ab".repeat(32),
            })
            .collect(),
        externals: vec![],
        env: vec![],
    };
    (m.root(), m.to_compact().into_bytes())
}

fn hint(issued: i64, tree: Option<&str>) -> KeyHint {
    KeyHint {
        issued,
        tree: tree.map(str::to_owned),
    }
}

/// Make the stored value of `key` a reference to a blob the object
/// database does not hold (as an interrupted download leaves it).
fn lose_blob(dir: &Utf8Path, key: &str) {
    let db = rusqlite::Connection::open(dir.join(".git/git-meta.sqlite")).unwrap();
    let n = db
        .execute(
            "UPDATE metadata SET value = ?1, is_git_ref = 1, is_promised = 0 WHERE key = ?2",
            rusqlite::params![format!("{:040x}", 0xdead_u32), key],
        )
        .unwrap();
    assert_eq!(n, 1, "{key}");
}

/// A clone holding every kind of entry: values written here (inline),
/// fetched values (blob references), a fetched value whose blob is gone,
/// values not fetched (promised), hinted and unhinted keys, on path, cargo
/// and project targets.
struct Rich {
    _w: World,
    repo: Repo,
    /// What each (test id, signer) holds.
    values: BTreeMap<(String, String), Vec<u8>>,
    /// The key whose blob is gone.
    lost: String,
}

fn rich() -> Rich {
    let w = lazy_world(1);
    let a = repo(&w.clones[0]);
    let st = AttestStore::new(&a);
    let (r1, r2) = (hex64(0xe1), hex64(0xe2));
    st.put_manifest(&r1, &manifest("one")).unwrap();
    st.put_manifest(&r2, &manifest("two")).unwrap();
    let mut values = BTreeMap::new();
    let mut put = |id: &str, signer: &str, sk: u8, h: Option<KeyHint>, v: Vec<u8>| {
        let e = st
            .put_hinted(id, signer, &hex64(sk), h.as_ref(), &v)
            .unwrap();
        values.insert((id.to_owned(), signer.to_owned()), v);
        e.key
    };
    put(A, S1, 1, None, env("a1", &r1));
    let lost = put(A, S2, 2, Some(hint(100, Some(TREE))), env("a2", &r1));
    put(B, S1, 3, Some(hint(200, None)), env("b1", &r2));
    put(C, S1, 4, None, env("c1", &r2));
    put(ROOT, S1, 5, Some(hint(300, Some(TREE))), env("root", &r1));
    put(CARGO, S2, 6, None, env("cargo", &r2));
    assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    let dir = fresh_clone(&w, "fresh");
    let rf = repo(&dir);
    let sf = AttestStore::new(&rf);
    assert!(sf.fetch(Some("origin")).unwrap().found);
    // A, the root and the cargo unit fetched; B and C not.
    sf.hydrate_units([A, ROOT, CARGO]).unwrap();
    lose_blob(&dir, &lost);
    let d = env("d1", &r1);
    sf.put(D, S1, &hex64(7), &d).unwrap();
    values.insert((D.to_owned(), S1.to_owned()), d);
    Rich {
        _w: w,
        repo: rf,
        values,
        lost,
    }
}

fn unit_of(e: &StoredEnvelope) -> &'static str {
    [A, B, C, D, ROOT, CARGO]
        .into_iter()
        .find(|id| key::test_key(id) == e.test_key)
        .expect("a known unit")
}

/// Plan test 1: Key-only listings are the reader's, values cleared.
#[test]
fn listings_match() {
    let r = rich();
    let gs = GitMetaStore::new(r.repo.clone());
    let reader = AttestStore::new(&r.repo).reader().unwrap();
    let ids = [A, B, C, D, ROOT, CARGO, NONE, A];
    let got = gs.list_units(&ids).unwrap();
    assert_eq!(got.len(), ids.len());
    for (id, list) in ids.iter().zip(&got) {
        let want = reader.candidates_reading(id, |_| false).unwrap();
        assert_eq!(list, &want, "{id}");
        assert!(list.windows(2).all(|p| p[0].key < p[1].key), "{id}");
        for e in list {
            assert_eq!(e.state(), ValueState::Unread, "{id}");
            assert_eq!(e.target, key::target_label(id));
            let h = key::parse_key_hint(&e.key);
            assert_eq!(e.issued, h.as_ref().map(|h| h.issued));
            assert_eq!(e.tree, h.and_then(|h| h.tree));
        }
    }
    // A: one unhinted key and one hinted; the unknown unit: nothing; the
    // duplicate answered twice.
    assert_eq!(got[0].len(), 2);
    assert_eq!(got[0].iter().filter(|e| e.issued.is_some()).count(), 1);
    assert!(got[6].is_empty());
    assert_eq!(got[0], got[7]);
    assert_eq!(got[4][0].target, "project");
    assert_eq!(got[5][0].target, "path:rust/core");

    let all = gs.list_all().unwrap();
    let mut want = reader.all().unwrap();
    for e in &mut want {
        e.bytes.clear();
        e.error = None;
    }
    assert_eq!(all, want);
    assert_eq!(all.len(), 7);
    assert!(
        all.windows(2)
            .all(|p| (&p[0].target, &p[0].key) < (&p[1].target, &p[1].key))
    );
    assert!(all.iter().all(|e| e.state() == ValueState::Unread));
    assert!(all.iter().any(|e| e.key == r.lost));
}

/// Plan test 2: Values read in place are `AttestStore::read_values`'s, entry for
/// entry.
#[test]
fn read_values_match() {
    let r = rich();
    let gs = GitMetaStore::new(r.repo.clone());
    let st = AttestStore::new(&r.repo);
    let mut ours = gs.list_all().unwrap();
    let mut theirs = ours.clone();
    // D's key goes after the listing.
    let d: Vec<StoredEnvelope> = ours.iter().filter(|e| unit_of(e) == D).cloned().collect();
    assert_eq!(st.remove_envelopes(d).unwrap().len(), 1);

    gs.read_values(&mut ours.iter_mut().collect::<Vec<_>>())
        .unwrap();
    st.read_values(theirs.iter_mut()).unwrap();
    assert_eq!(ours, theirs);
    for e in &ours {
        let unit = unit_of(e);
        match (unit, e.state()) {
            (B | C, ValueState::NotFetched) => {
                assert_eq!(e.error.as_deref(), Some(NOT_FETCHED));
            }
            (D, ValueState::Unreadable(why)) => assert_eq!(why, GONE),
            (A, ValueState::Unreadable(why)) if e.key == r.lost => {
                assert!(
                    why.starts_with("blob ")
                        && why.ends_with(" is missing from the object database"),
                    "{why}"
                );
            }
            (_, ValueState::Read(b)) => {
                assert_eq!(
                    b,
                    r.values[&(unit.to_owned(), e.signer.clone())].as_slice(),
                    "{unit}"
                );
            }
            (unit, state) => panic!("{unit}: {state:?}"),
        }
    }
    assert_eq!(
        ours.iter()
            .filter(|e| matches!(e.state(), ValueState::Read(_)))
            .count(),
        3
    );
}

/// Plan test 3: `read_units` reads each unit with one targeted query on a pooled
/// reader (never the scan of every row `read_values` makes), and answers
/// what the default (listing, then `read_values`) answers.
#[test]
fn read_units_is_targeted_and_equal() {
    let r = rich();
    let gs = GitMetaStore::new(r.repo.clone());
    let ids = [A, B, C, D, ROOT, CARGO, NONE];

    let before = reader_queries();
    let targeted = gs.read_units(&ids).unwrap();
    let targeted_queries = reader_queries() - before;

    let before = reader_queries();
    let mut default = gs.list_units(&ids).unwrap();
    {
        let mut refs: Vec<&mut StoredEnvelope> = default.iter_mut().flatten().collect();
        gs.read_values(&mut refs).unwrap();
    }
    let default_queries = reader_queries() - before;

    assert_eq!(targeted, default);
    assert_eq!(
        targeted_queries,
        ids.len() as u64,
        "one query per unit and no scan"
    );
    assert_eq!(
        default_queries,
        ids.len() as u64 + 1,
        "the listing's queries and the scan of every row"
    );
    // A reads its fetched value and its lost one; B is not fetched.
    let a = &targeted[0];
    assert!(a.iter().any(|e| e.key == r.lost && e.error.is_some()));
    assert!(
        a.iter()
            .any(|e| e.signer == S1 && e.bytes == r.values[&(A.to_owned(), S1.to_owned())])
    );
    assert!(targeted[1].iter().all(StoredEnvelope::not_fetched));
    assert!(targeted[6].is_empty());
    // One reader served it all, and went back to the pool.
    assert_eq!(gs.pooled_readers(), 1);
}

/// Plan test 4: Errors keep their fields, their text and their type.
#[test]
fn error_mapping() {
    let e = StoreError::from(GitError::Invalid {
        what: "signer_id",
        value: "XYZ".to_owned(),
        reason: "must be exactly 16 characters",
    });
    match &e {
        StoreError::Invalid {
            what,
            value,
            reason,
        } => assert_eq!(
            (*what, value.as_str(), *reason),
            ("signer_id", "XYZ", "must be exactly 16 characters")
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        e.to_string(),
        "invalid signer_id: \"XYZ\": must be exactly 16 characters"
    );

    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    match gs.put_manifest("../x", b"m") {
        Err(StoreError::Invalid { what, value, .. }) => {
            assert_eq!((what, value.as_str()), ("input root", "../x"))
        }
        other => panic!("{other:?}"),
    }
    match gs.put_manifest(&hex64(1), b"\xff") {
        Err(StoreError::Invalid { what, reason, .. }) => {
            assert_eq!((what, reason), ("manifest", "must be UTF-8"))
        }
        other => panic!("{other:?}"),
    }
    match gs.put(&NewAttestation::for_test(A, "XYZ", &hex64(1), None, b"{}")) {
        Err(StoreError::Invalid { what, .. }) => assert_eq!(what, "signer_id"),
        other => panic!("{other:?}"),
    }
    assert_eq!(gs.count().unwrap(), 0);

    // NoMetaRemote comes back out of the store error.
    let err = gs.exchange().unwrap().fetch(None).unwrap_err();
    assert!(
        matches!(
            err.downcast_backend::<GitError>(),
            Some(GitError::NoMetaRemote(_))
        ),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .starts_with("no git-meta remote is configured")
    );
    let direct = StoreError::from(GitError::NoMetaRemote("no remote".to_owned()));
    assert!(matches!(
        direct.downcast_backend::<GitError>(),
        Some(GitError::NoMetaRemote(m)) if m == "no remote"
    ));

    // The text is the git error's, byte for byte.
    let g = GitError::Store("/r/.git/git-meta.sqlite: disk I/O error".to_owned());
    let text = g.to_string();
    let s = StoreError::from(g);
    assert_eq!(s.to_string(), text);
    assert_eq!(s.code(), "backend");
    assert_eq!(
        StoreError::Backend(Box::new(GitError::Store("x".to_owned()))).to_string(),
        "git-meta store: x"
    );
}

/// The published store of the lazy tests: A twice, B and C once; two
/// manifests.
fn publish(w: &World) -> [String; 2] {
    let a = repo(&w.clones[0]);
    let st = AttestStore::new(&a);
    let (r1, r2) = (hex64(0xe1), hex64(0xe2));
    st.put_manifest(&r1, &manifest("one")).unwrap();
    st.put_manifest(&r2, &manifest("two")).unwrap();
    st.put(A, S1, &hex64(1), &env("a1", &r1)).unwrap();
    st.put(A, S2, &hex64(2), &env("a2", &r1)).unwrap();
    st.put(B, S1, &hex64(3), &env("b1", &r2)).unwrap();
    st.put(C, S1, &hex64(4), &env("c1", &r2)).unwrap();
    assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    [r1, r2]
}

/// Plan test 5: A reader opened before the store existed is not kept: after a fetch
/// creates the store, the same handle reads it.
#[test]
fn pool_sees_a_store_created_later() {
    let w = lazy_world(1);
    publish(&w);
    let f = fresh_clone(&w, "fresh");
    let gs = GitMetaStore::new(repo(&f));
    assert_eq!(
        gs.status().unwrap(),
        StoreStatus::Absent {
            advice: "run `vci fetch`".to_owned()
        }
    );
    let before = gs.list_units(&[A, B]).unwrap();
    assert!(before.iter().all(Vec::is_empty), "{before:?}");
    assert_eq!(gs.count().unwrap(), 0);
    assert_eq!(
        gs.pooled_readers(),
        0,
        "a reader without a store is dropped"
    );
    assert!(
        !f.join(".git/git-meta.sqlite").exists(),
        "reading created it"
    );

    let out = gs.exchange().unwrap().fetch(Some("origin")).unwrap();
    assert!(out.found);
    let after = gs.list_units(&[A, B]).unwrap();
    assert_eq!((after[0].len(), after[1].len()), (2, 1), "{after:?}");
    assert_eq!(gs.count().unwrap(), 4);
    assert_eq!(
        gs.status().unwrap(),
        StoreStatus::Ready {
            schema_version: None
        }
    );
    assert_eq!(gs.pooled_readers(), 1);
}

/// Plan test 6: A value read as not fetched reads as its bytes after a prefetch,
/// through the same handle and its pooled readers.
#[test]
fn pool_is_refreshed_after_prefetch() {
    let w = lazy_world(1);
    let [r1, _] = publish(&w);
    let f = fresh_clone(&w, "fresh");
    let gs = GitMetaStore::new(repo(&f));
    gs.exchange().unwrap().fetch(Some("origin")).unwrap();
    // B fetched and read first, so the pooled reader has a `git cat-file`
    // from before A's values arrive.
    let h = gs
        .prefetch(Prefetch::Units {
            test_ids: &[B],
            choose: None,
        })
        .unwrap();
    assert_eq!(h.resolved, 1, "{h:?}");
    let b = gs.read_units(&[B]).unwrap();
    assert_eq!(b[0][0].bytes, env("b1", &hex64(0xe2)));
    assert_eq!(gs.pooled_readers(), 1);

    let mut a = gs.list_units(&[A]).unwrap().remove(0);
    gs.read_values(&mut a.iter_mut().collect::<Vec<_>>())
        .unwrap();
    assert!(
        a.iter().all(|e| e.state() == ValueState::NotFetched),
        "{a:?}"
    );
    assert!(
        gs.read_units(&[A]).unwrap()[0]
            .iter()
            .all(StoredEnvelope::not_fetched)
    );
    // This store is small, so B's prefetch also brought the manifests.
    assert_eq!(gs.manifest(&r1).unwrap().unwrap().bytes, manifest("one"));
    assert_eq!(gs.pooled_readers(), 1);

    // Choosing A's attestation by S2 fetches that envelope; r1 is already
    // here. Then the rest.
    let h = gs
        .prefetch(Prefetch::Units {
            test_ids: &[A],
            choose: Some(&|c: &[StoredEnvelope]| {
                c.iter()
                    .enumerate()
                    .filter(|(_, e)| e.signer == S2)
                    .map(|(i, _)| i)
                    .collect()
            }),
        })
        .unwrap();
    assert_eq!((h.resolved, h.unresolved), (1, 0), "{h:?}");
    assert_eq!(gs.pooled_readers(), 0, "the pool is emptied");
    let a = gs.read_units(&[A]).unwrap().remove(0);
    assert!(
        a.iter()
            .any(|e| e.signer == S2 && e.bytes == env("a2", &r1))
    );
    assert!(a.iter().any(|e| e.signer == S1 && e.not_fetched()));
    assert_eq!(gs.manifest(&r1).unwrap().unwrap().bytes, manifest("one"));

    let h = gs
        .prefetch(Prefetch::Units {
            test_ids: &[A],
            choose: None,
        })
        .unwrap();
    assert_eq!(h.resolved, 1, "{h:?}");
    let mut a = gs.list_units(&[A]).unwrap().remove(0);
    gs.read_values(&mut a.iter_mut().collect::<Vec<_>>())
        .unwrap();
    let got: BTreeSet<Vec<u8>> = a.into_iter().map(|e| e.bytes).collect();
    let want: BTreeSet<Vec<u8>> = [env("a1", &r1), env("a2", &r1)].into_iter().collect();
    assert_eq!(got, want);
}

/// The manifest an envelope names, as the command line's supersession
/// clean-up read it before the trait (`cmds::envelope_meta`): `None` when
/// the predicate lacks its test id or times; for this file's envelopes,
/// whose times parse, the same answer.
fn cli_manifest_ref(bytes: &[u8]) -> Option<Option<String>> {
    let env: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let payload = base64::engine::general_purpose::STANDARD
        .decode(env["payload"].as_str()?)
        .ok()?;
    let st: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    let p = &st["predicate"];
    p["testId"].as_str()?;
    p["issuedAt"].as_str()?;
    p["expiresAt"].as_str()?;
    Some(p["manifestRef"].as_str().map(str::to_owned))
}

/// vci 2.7.32's `drop_orphan_manifests`, without the removal: the roots it
/// would remove.
fn orphans_today(st: &AttestStore, roots: &[&str]) -> Vec<String> {
    let roots: BTreeSet<String> = roots.iter().map(|r| (*r).to_owned()).collect();
    if roots.is_empty() {
        return Vec::new();
    }
    let undecided = st.hydrate_manifest_referrers(&roots).unwrap();
    let mut referenced = BTreeSet::new();
    for e in st.list(None).unwrap() {
        if e.not_fetched() {
            continue;
        }
        if e.error.is_some() {
            return Vec::new();
        }
        match cli_manifest_ref(&e.bytes) {
            Some(m) => referenced.extend(m),
            None => return Vec::new(),
        }
    }
    roots
        .difference(&referenced)
        .filter(|r| !undecided.contains(*r))
        .cloned()
        .collect()
}

/// Plan test 7: `orphan_manifests` answers as the supersession clean-up did: kept
/// when referenced, removed when not, kept when an attestation not fetched
/// could reference it, nothing removed when a referrer cannot be parsed.
#[test]
fn orphan_manifests_matches_today() {
    // A store whose values are all here.
    let w = lazy_world(1);
    let a = repo(&w.clones[0]);
    let st = AttestStore::new(&a);
    let gs = GitMetaStore::new(a.clone());
    let (ra, ma) = real_manifest(&[A, D]);
    let (rb, mb) = real_manifest(&[B]);
    let (rc, mc) = real_manifest(&[C]);
    for (r, m) in [(&ra, &ma), (&rb, &mb), (&rc, &mc)] {
        st.put_manifest(r, m).unwrap();
    }
    st.put(A, S1, &hex64(1), &full_env(A, &ra)).unwrap();
    st.put(D, S1, &hex64(2), &full_env(D, &ra)).unwrap();
    let b = st.put(B, S1, &hex64(3), &full_env(B, &rb)).unwrap();
    let roots = [ra.as_str(), rb.as_str(), rc.as_str()];
    let check = |want: &[&String]| {
        let today = orphans_today(&st, &roots);
        assert_eq!(gs.orphan_manifests(&roots).unwrap(), today);
        assert_eq!(today.iter().collect::<Vec<_>>(), want);
    };
    // Referenced kept, unreferenced removed.
    check(&[&rc]);
    // B's attestation superseded: its manifest goes too.
    gs.remove(vec![b]).unwrap();
    let mut both = vec![&rb, &rc];
    both.sort();
    check(&both);
    assert!(gs.orphan_manifests(&[]).unwrap().is_empty());
    // Publish before an unparseable referrer joins.
    assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    let e = st.put(E, S1, &hex64(4), b"not json").unwrap();
    check(&[]);
    gs.remove(vec![e]).unwrap();
    check(&both);

    // Clones that fetched A's attestation (then superseded it here) and the
    // manifests: D's attestation, which could reference ra (ra lists D's
    // path), is not fetched.
    let lazy = |name: &str, online: bool| {
        let f = fresh_clone(&w, name);
        let rf = repo(&f);
        let sf = AttestStore::new(&rf);
        sf.fetch(Some("origin")).unwrap();
        sf.hydrate_units([A]).unwrap();
        sf.hydrate_manifests([ra.as_str(), rb.as_str()]).unwrap();
        for e in sf.list(Some(A)).unwrap() {
            assert!(sf.remove(&e).unwrap());
        }
        assert!(sf.list(Some(D)).unwrap()[0].not_fetched());
        if !online {
            git(
                &f,
                &["config", "remote.meta.url", "/nonexistent/remote.git"],
            );
        }
        rf
    };
    let roots = [ra.as_str(), rb.as_str()];
    for online in [true, false] {
        let x = lazy(&format!("today-{online}"), online);
        let y = lazy(&format!("trait-{online}"), online);
        let today = orphans_today(&AttestStore::new(&x), &roots);
        let ours = GitMetaStore::new(y.clone())
            .orphan_manifests(&roots)
            .unwrap();
        assert_eq!(ours, today, "online: {online}");
        // Online, D's attestation is fetched and references ra; offline, ra
        // cannot be decided. Either way only rb goes.
        assert_eq!(ours, vec![rb.clone()], "online: {online}");
        let d = AttestStore::new(&y).list(Some(D)).unwrap().remove(0);
        assert_eq!(d.not_fetched(), !online, "{d:?}");
    }
}

/// Plan test 8 (2.8): git-meta's batch is one transaction: its writes are
/// visible to other readers, and durable, once it finishes, and it ends in
/// the state its calls reach one by one (the same inputs written twice keep
/// one key, a put then removed is gone).
#[test]
fn batch_is_one_transaction() {
    let (_t, root) = init_repo();
    let r = repo(&root);
    let gs = GitMetaStore::new(r.clone());
    let before = gs
        .put_for_test(C, S1, &hex64(3), None, &env("c", &hex64(0xe0)))
        .unwrap();
    let batch = gs.batch().unwrap();
    assert!(batch.defers_writes());
    let m = hex64(0xe1);
    assert!(gs.put_manifest(&m, &manifest("one")).unwrap());
    assert!(
        !gs.put_manifest(&m, &manifest("one")).unwrap(),
        "the batch's own write"
    );
    let put = gs
        .put(&NewAttestation::for_test(
            A,
            S1,
            &hex64(1),
            Some(&hint(1, None)),
            &env("a", &m),
        ))
        .unwrap();
    // The same inputs again under a newer hint: replaces the batch's own.
    let newer = gs
        .put(&NewAttestation::for_test(
            A,
            S1,
            &hex64(1),
            Some(&hint(2, None)),
            &env("a2", &m),
        ))
        .unwrap();
    assert_ne!(newer.key, put.key);
    let b = gs
        .put_for_test(B, S1, &hex64(2), None, &env("b", &m))
        .unwrap();
    assert_eq!(gs.remove(vec![b.clone()]).unwrap(), vec![b]);
    assert_eq!(gs.remove(vec![before.clone()]).unwrap(), vec![before]);
    // Another reader sees none of it yet.
    assert!(AttestStore::new(&r).list(Some(A)).unwrap().is_empty());
    assert_eq!(AttestStore::new(&r).list(Some(C)).unwrap().len(), 1);
    batch.finish().unwrap();
    let a = AttestStore::new(&r).list(Some(A)).unwrap();
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(a[0].key, newer.key);
    assert_eq!(a[0].bytes, env("a2", &m));
    assert!(gs.list_units(&[B]).unwrap()[0].is_empty());
    assert!(gs.list_units(&[C]).unwrap()[0].is_empty());
    assert_eq!(gs.manifest(&m).unwrap().unwrap().bytes, manifest("one"));
    assert_eq!(gs.count().unwrap(), 1);
    // A second batch on the same thread works as the first, and one inside
    // it joins it.
    let again = gs.batch().unwrap();
    let inner = gs.batch().unwrap();
    gs.put_for_test(C, S1, &hex64(3), None, &env("c", &m))
        .unwrap();
    inner.finish().unwrap();
    assert_eq!(
        AttestStore::new(&r).count().unwrap(),
        1,
        "the outer batch is open"
    );
    again.finish().unwrap();
    assert_eq!(gs.count().unwrap(), 2);
}

/// A finished batch leaves no write-ahead log behind, even while a pooled
/// reader (a read-only connection, which cannot checkpoint when it closes)
/// keeps the store open, as vci run's does: the batch's one transaction
/// wrote every page it changed to the log (20 MB for 1,200 units), and the
/// next process to open the store read all of it first (a plan's first
/// read 2-4 times main's).
#[test]
fn a_finished_batch_leaves_no_write_ahead_log() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    gs.put_for_test(C, S1, &hex64(3), None, &env("c", &hex64(0xe0)))
        .unwrap();
    assert_eq!(gs.list_units(&[A]).unwrap()[0].len(), 0);
    assert_eq!(gs.pooled_readers(), 1);
    let wal = root.join(".git/git-meta.sqlite-wal");
    let batch = gs.batch().unwrap();
    for i in 0..200u64 {
        let unit = format!("src/u{i:03}.test.ts");
        let m = format!("{:064x}", 0xe000 + i);
        gs.put_manifest(&m, &manifest(&unit)).unwrap();
        gs.put_for_test(&unit, S1, &format!("{i:064x}"), None, &env(&unit, &m))
            .unwrap();
    }
    assert!(batch.finish().unwrap().is_empty());
    assert_eq!(gs.pooled_readers(), 1);
    let left = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert_eq!(left, 0, "the batch left a {left}-byte log");
    assert_eq!(gs.count().unwrap(), 201);
    drop(gs);
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);
}

/// What a batch stores is what the same calls store one by one: the same
/// rows, the same log operations and deletion records, so `vci push`
/// publishes the same.
#[test]
fn a_batch_stores_what_the_calls_store_one_by_one() {
    let rows = |batched: bool| {
        let (t, root) = init_repo();
        let r = repo(&root);
        let gs = GitMetaStore::new(r.clone());
        let m = hex64(0xe1);
        let old = gs
            .put_for_test(B, S1, &hex64(9), Some(&hint(1, None)), &env("old", &m))
            .unwrap();
        let batch = batched.then(|| gs.batch().unwrap());
        gs.put_manifest(&m, &manifest("one")).unwrap();
        gs.put_manifest(&m, &manifest("one")).unwrap();
        gs.put_for_test(A, S1, &hex64(1), Some(&hint(1, None)), &env("a", &m))
            .unwrap();
        gs.put_for_test(B, S1, &hex64(9), Some(&hint(2, None)), &env("new", &m))
            .unwrap();
        gs.remove(vec![old]).unwrap();
        gs.put_for_test(C, S1, &hex64(3), None, &env("c", &m))
            .unwrap();
        gs.remove_manifests(&[m.as_str()]).unwrap();
        if let Some(b) = batch {
            b.finish().unwrap();
        }
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        let q = |sql: &str| -> Vec<String> {
            let mut st = db.prepare(sql).unwrap();
            st.query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let out = (
            q(
                "SELECT target_type || ' ' || target_value || ' ' || key || ' ' || value || ' ' || value_type || ' ' || is_git_ref FROM metadata ORDER BY 1",
            ),
            q(
                "SELECT target_type || ' ' || target_value || ' ' || key || ' ' || operation || ' ' || value FROM metadata_log ORDER BY rowid",
            ),
            q(
                "SELECT tombstone_type || ' ' || target_type || ' ' || target_value || ' ' || key FROM tombstones ORDER BY 1",
            ),
        );
        drop(t);
        out
    };
    assert_eq!(rows(true), rows(false));
}

/// A batch whose commit went through stored its writes, even when
/// stamping their log entries afterwards fails: `finish` is `Ok` with a
/// warning (it used to fail, and vci run refused every unit it had
/// stored).
#[test]
fn a_stamp_that_fails_after_the_commit_is_a_warning() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    gs.put_for_test(C, S1, &hex64(3), None, &env("c", &hex64(0xe0)))
        .unwrap();
    let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no_stamp BEFORE UPDATE OF timestamp ON metadata_log
         BEGIN SELECT RAISE(ABORT, 'stamp refused by test trigger'); END;",
    )
    .unwrap();
    let batch = gs.batch().unwrap();
    let m = hex64(0xe1);
    gs.put_manifest(&m, &manifest("one")).unwrap();
    let a = gs
        .put_for_test(A, S1, &hex64(1), None, &env("a", &m))
        .unwrap();
    // A later millisecond than the writes', so the stamp is an update.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let warnings = batch.finish().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("stamping the 2 write(s) of the batch after its commit: ")
            && warnings[0].contains("stamp refused by test trigger"),
        "{warnings:?}"
    );
    let r = repo(&root);
    assert_eq!(AttestStore::new(&r).list(Some(A)).unwrap()[0].key, a.key);
    assert!(gs.manifest(&m).unwrap().is_some());
}

/// A batch's write that SQLite refuses fails with the text git-meta gives
/// the same write one by one (`git-meta: <SQLite's message>`, as vci 2.7
/// printed it), not a path-prefixed store error.
#[test]
fn a_refused_write_reads_the_same_in_a_batch() {
    let refused = |batched: bool| {
        let (_t, root) = init_repo();
        let gs = GitMetaStore::new(repo(&root));
        gs.put_for_test(C, S1, &hex64(3), None, &env("c", &hex64(0xe0)))
            .unwrap();
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_insert BEFORE INSERT ON metadata
             BEGIN SELECT RAISE(ABORT, 'refused by test trigger'); END;",
        )
        .unwrap();
        let batch = batched.then(|| gs.batch().unwrap());
        let e = gs
            .put_manifest(&hex64(0xe1), &manifest("one"))
            .unwrap_err()
            .to_string();
        if let Some(b) = batch {
            b.finish().unwrap();
        }
        e
    };
    assert_eq!(refused(false), "git-meta: refused by test trigger");
    assert_eq!(refused(true), refused(false));
}

/// Plan test 9: The timing report is the line vci has always printed.
#[test]
fn timing_report_line() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    gs.put_manifest(&hex64(1), b"m").unwrap();
    let lines = gs.timing_report();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let l = &lines[0];
    assert!(l.starts_with("put_manifest seconds: session "), "{l}");
    let numbers: Vec<&str> = l
        .strip_prefix("put_manifest seconds: ")
        .unwrap()
        .split(", ")
        .collect();
    assert_eq!(numbers.len(), 4, "{l}");
    for (part, name) in numbers
        .iter()
        .zip(["session", "read current", "set", "stamp"])
    {
        let n = part.strip_prefix(name).unwrap().trim();
        assert!(n.parse::<f64>().is_ok() && n.contains('.'), "{l}");
    }
}

/// Plan test 10: `put` stores under the keys `put_hinted` stores under, and replaces
/// the same inputs' keys as it does.
#[test]
fn put_keeps_semantics() {
    let (_tx, x) = init_repo();
    let (_ty, y) = init_repo();
    let (rx, ry) = (repo(&x), repo(&y));
    let old = AttestStore::new(&rx);
    let gs = GitMetaStore::new(ry.clone());
    let tree40 = "0123456789abcdef0123456789abcdef01234567";
    // (test id, signer, storage key seed, hint, envelope)
    type Step<'a> = (&'a str, &'a str, u8, Option<KeyHint>, &'a [u8]);
    let steps: Vec<Step> = vec![
        (A, S1, 1, Some(hint(100, None)), b"a old"),
        // A newer hint replaces the key of the same inputs.
        (A, S1, 1, Some(hint(200, Some(TREE))), b"a new"),
        // No hint: the existing key is kept.
        (A, S1, 1, None, b"a unhinted"),
        // The same bytes again: nothing changes.
        (A, S1, 1, None, b"a unhinted"),
        // Another signer, other inputs: slots of their own.
        (A, S2, 1, None, b"a by s2"),
        (A, S1, 2, None, b"a other inputs"),
        // A plain key replaced by a hinted one.
        (A, S1, 2, Some(hint(300, None)), b"a other inputs, hinted"),
        // The project target, a 40-digit tree, and a cargo unit.
        (
            ROOT,
            S1,
            3,
            Some(hint(5, Some(tree40))),
            b"root\twith\ttabs\n",
        ),
        (CARGO, S2, 4, None, b"cargo"),
    ];
    for (id, signer, sk, h, bytes) in steps {
        let sk = hex64(sk);
        let a = old.put_hinted(id, signer, &sk, h.as_ref(), bytes).unwrap();
        let b = gs
            .put(&NewAttestation::for_test(
                id,
                signer,
                &sk,
                h.as_ref(),
                bytes,
            ))
            .unwrap();
        assert_eq!(
            (&a.key, &a.target, &a.test_key, &a.signer, &a.storage_key),
            (&b.key, &b.target, &b.test_key, &b.signer, &b.storage_key),
            "{id} {signer}"
        );
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(b.state(), ValueState::Read(bytes));
        // The trait's entry takes `issued` and `tree` from the key it was
        // stored under (`put_hinted`'s from the hint it was given, so none
        // for a key kept without one, and the tree uncut).
        let from_key = key::parse_key_hint(&b.key);
        assert_eq!(b.issued, from_key.as_ref().map(|h| h.issued));
        assert_eq!(b.tree, from_key.and_then(|h| h.tree));
        if h.is_some() {
            assert_eq!(a.issued, b.issued);
        }
        let listed = |r: &Repo| -> Vec<(String, String, Vec<u8>)> {
            AttestStore::new(r)
                .list(None)
                .unwrap()
                .into_iter()
                .map(|e| (e.target, e.key, e.bytes))
                .collect()
        };
        assert_eq!(listed(&rx), listed(&ry), "after {id} {signer}");
    }
    let keys: Vec<String> = gs.read_all().unwrap().into_iter().map(|e| e.key).collect();
    assert_eq!(keys.len(), 5, "{keys:?}");
    assert!(keys.iter().any(|k| k.ends_with(":c8.0123456789abcdef")));
    assert!(keys.iter().any(|k| k.ends_with(":5.0123456789abcdef")));
    assert!(!keys.iter().any(|k| k.ends_with(":64.-")));
}

/// git-meta's put is not one atomic step (the put contract says so):
/// concurrent puts of one slot may leave several records, and the slot's
/// next put collapses them to one.
#[test]
fn racing_puts_of_one_slot_collapse_on_the_next_put() {
    let (_t, x) = init_repo();
    let gs = GitMetaStore::new(repo(&x));
    let sk = hex64(9);
    let threads = 6;
    let barrier = std::sync::Barrier::new(threads);
    std::thread::scope(|sc| {
        for i in 0..threads {
            let (gs, sk, barrier) = (&gs, &sk, &barrier);
            sc.spawn(move || {
                barrier.wait();
                let h = hint(100 + i as i64, None);
                // A racing put may also fail ("database is locked").
                let _ = gs.put_for_test(A, S1, sk, Some(&h), format!("w{i}").as_bytes());
            });
        }
    });
    let raced = gs.list_units(&[A]).unwrap().remove(0).len();
    assert!((1..=threads).contains(&raced), "{raced}");
    let last = gs
        .put_for_test(A, S1, &sk, Some(&hint(1000, None)), b"last")
        .unwrap();
    let mut l = gs.list_units(&[A]).unwrap().remove(0);
    assert_eq!(
        l.len(),
        1,
        "{:?}",
        l.iter().map(|e| &e.key).collect::<Vec<_>>()
    );
    assert_eq!(l[0].key, last.key);
    gs.read_values(&mut l.iter_mut().collect::<Vec<_>>())
        .unwrap();
    assert_eq!(l[0].bytes, b"last");
}

/// The factory opens git-meta for its repository, whatever the selection
/// says beyond the name.
#[test]
fn the_factory_opens_this_repository() {
    let (_t, root) = init_repo();
    let r = repo(&root);
    let f = GitMetaFactory::new(r.clone());
    assert_eq!(f.kind(), "git-meta");
    let cx = OpenContext {
        repo_root: root.clone().into(),
        git_dir: root.join(".git").into(),
        git_common_dir: root.join(".git").into(),
        repo_id: std::sync::Arc::new(|| Err("unused".to_owned())),
        jobs: 2,
        command: "plan".to_owned(),
        long_running: false,
    };
    let s = vci_store::open(&[&f], &Selection::for_backend("git-meta"), &cx).unwrap();
    assert_eq!(s.kind(), "git-meta");
    assert_eq!(
        s.location(),
        ".git/git-meta.sqlite (exchanged on refs/meta/main)"
    );
    let caps = s.caps();
    assert!(caps.lazy_values && caps.keeps_hints && !caps.shared_writes);
    let ex = s.exchange().unwrap();
    assert_eq!(ex.exchange_point(), "refs/meta/main");
    assert_eq!(ex.remote_location("origin"), None);
    git(
        &root,
        &[
            "remote",
            "add",
            "origin",
            "https://x-access-token:ghs_secret@github.com/o/r.git",
        ],
    );
    assert_eq!(
        ex.remote_location("origin").as_deref(),
        Some("https://***@github.com/o/r.git")
    );
    // Writes through it are the repository's; hints are kept.
    s.put_for_test(A, S1, &hex64(1), None, b"{}").unwrap();
    assert_eq!(AttestStore::new(&r).count().unwrap(), 1);
    s.set_flag("plan:natives:x");
    assert!(s.flag("plan:natives:x"));
    s.remember_passing(TREE, &[(key::test_key(A), "k".to_owned())]);
    assert_eq!(
        s.passing_on(TREE)
            .get(&key::test_key(A))
            .map(String::as_str),
        Some("k")
    );
}

/// Parallel `read_all` and `scan_all_with` match `AttestStore::list(None)`
/// across inline rows, git-ref blob rows, promised rows, and missing-blob
/// rows, in exact `(target, key)` order, with `scan_all_with` leaving
/// `env.bytes` empty.
#[test]
fn parallel_read_all_and_scan_all_with_match_list() {
    let r = rich();
    let gs = GitMetaStore::new(r.repo.clone());
    // Add enough extra large (>4 KB) blob-backed and inline records so the
    // multi-worker parallel path is always exercised across both storage kinds.
    let big = "x".repeat(8 * 1024);
    for i in 10..22u8 {
        let payload = if i % 2 == 0 {
            format!("{{\"big\":\"{big}-{i}\"}}")
        } else {
            format!("small-{i}")
        };
        gs.put_for_test(
            &format!("src/unit_{i}.test.ts"),
            S1,
            &hex64(i),
            Some(&hint(100 + i64::from(i), None)),
            payload.as_bytes(),
        )
        .unwrap();
    }
    let expected = AttestStore::new(&r.repo).list(None).unwrap();
    let got_all = gs.read_all().unwrap();
    assert_eq!(got_all, expected);

    let scanned = gs
        .scan_all_with(Vec::<u8>::new, |scratch, env, bytes| {
            scratch.clear();
            scratch.extend_from_slice(bytes);
            (env.error.clone(), scratch.clone())
        })
        .unwrap();
    assert_eq!(scanned.len(), expected.len());
    for ((env, (err, bytes)), exp) in scanned.into_iter().zip(expected) {
        assert!(env.bytes.is_empty(), "scan_all_with must not retain bytes");
        assert_eq!(env.target, exp.target);
        assert_eq!(env.key, exp.key);
        assert_eq!(env.test_key, exp.test_key);
        assert_eq!(env.signer, exp.signer);
        assert_eq!(env.storage_key, exp.storage_key);
        assert_eq!(env.issued, exp.issued);
        assert_eq!(env.tree, exp.tree);
        assert_eq!(env.error, exp.error);
        assert_eq!(err, exp.error);
        if exp.error.is_none() {
            assert_eq!(bytes, exp.bytes);
        } else {
            assert!(bytes.is_empty());
        }
    }
}

/// `GitMetaStore::remove` wraps multi-envelope deletes in a single write
/// batch: an error on a later item rolls back earlier deletes in the call
/// instead of leaving a partial removal on disk, and a valid batch commits
/// all deletes cleanly.
#[test]
fn remove_is_transactional_and_rolls_back_on_error() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    let mut envs = Vec::new();
    for i in 1..=6u8 {
        let e = gs
            .put_for_test(
                &format!("src/u{i}.test.ts"),
                S1,
                &hex64(i),
                Some(&hint(100 + i64::from(i), None)),
                format!("payload-{i}").as_bytes(),
            )
            .unwrap();
        envs.push(e);
    }
    assert_eq!(gs.count().unwrap(), 6);

    // Put an invalid target after valid envelopes: the whole batch must roll
    // back and leave all 6 records intact.
    let mut bad = envs[..3].to_vec();
    let mut poisoned = envs[3].clone();
    poisoned.target = "not-a-valid-target:bad".to_owned();
    bad.push(poisoned);
    assert!(gs.remove(bad).is_err());
    assert_eq!(gs.count().unwrap(), 6);

    // Removing 5 valid envelopes in one call removes all 5 cleanly.
    let removed = gs.remove(envs[..5].to_vec()).unwrap();
    assert_eq!(removed.len(), 5);
    assert_eq!(gs.count().unwrap(), 1);
    let left = gs.read_all().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key, envs[5].key);
}

/// A batch that overwrites the same key more than once stamps only the latest
/// `metadata_log` entry for that key (matching `ORDER BY timestamp DESC,
/// rowid DESC LIMIT 1`), leaves a 0-byte WAL, and advances the timestamp past
/// the pre-commit write time.
#[test]
fn batch_rowid_stamping_deduplicates_repeated_writes_to_same_key() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    let m1 = hex64(0xe1);
    let m2 = hex64(0xe2);
    gs.put_manifest(&m1, &manifest("seed")).unwrap();

    let batch = gs.batch().unwrap();
    let sk = hex64(7);
    gs.put_for_test(A, S1, &sk, None, &env("first", &m1))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    gs.put_for_test(A, S1, &sk, None, &env("second", &m2))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let finish_start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!(batch.finish().unwrap().is_empty());

    let wal = root.join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    let mut stmt = db
        .prepare("SELECT rowid, timestamp FROM metadata_log WHERE key LIKE 'vci:attestation:%' ORDER BY rowid ASC")
        .unwrap();
    let entries: Vec<(i64, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        entries.len(),
        2,
        "expected 2 log rows for overwritten key: {entries:?}"
    );
    assert!(
        entries[0].1 < finish_start,
        "earlier log row should not be restamped: {entries:?} vs {finish_start}"
    );
    assert!(
        entries[1].1 >= finish_start,
        "latest log row should be stamped at finish: {entries:?} vs {finish_start}"
    );
}

/// Cold `scan_all_cached` persists blob-ref mappings to the rebuildable sidecar
/// cache without writing to `git-meta.sqlite`, serves warm hits without
/// re-decoding, and automatically recovers if the sidecar is corrupted.
#[test]
fn blob_ref_sidecar_does_not_mutate_sqlite_and_recovers_from_corruption() {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    let big_body = format!(r#"{{"payload":"{}"}}"#, "x".repeat(20_000));
    gs.put_for_test(A, S1, &hex64(1), None, big_body.as_bytes())
        .unwrap();
    let blob_oid = {
        let mut child = std::process::Command::new("git")
            .args(["hash-object", "-w", "--stdin"])
            .current_dir(root.as_std_path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(big_body.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let db_path = root.join(".git/git-meta.sqlite");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute(
            "UPDATE metadata SET value = ?1, is_git_ref = 1 WHERE key LIKE 'vci:attestation:%'",
            rusqlite::params![blob_oid],
        )
        .unwrap();
    }
    let gs = GitMetaStore::new(repo(&root));
    let kind = "sidecar_test_v1";
    let sidecar = root.join(format!(".git/vci-blob-ref-{kind}.v1"));
    let _ = std::fs::remove_file(&sidecar);
    let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();

    // Sleep briefly so any unexpected SQLite write would visibly change mtime.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let run_scan = |calls: &AtomicUsize| {
        gs.scan_all_cached(
            kind,
            || (),
            |_, _env, bytes| {
                calls.fetch_add(1, Ordering::Relaxed);
                bytes.len()
            },
            |len| Some(len.to_string()),
            |s| s.parse::<usize>().ok(),
        )
        .unwrap()
    };

    let decode_calls = AtomicUsize::new(0);
    let cold = run_scan(&decode_calls);
    assert_eq!(cold.len(), 1);
    assert_eq!(cold[0].1, big_body.len());
    assert_eq!(decode_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "cold scan_all_cached must not write to git-meta.sqlite"
    );
    assert!(sidecar.exists(), "sidecar cache should be written");
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let has_table: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_blob_ref'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            has_table, 0,
            "vci_blob_ref SQLite table must not be created"
        );
    }

    // Warm scan hits sidecar without decoding again.
    decode_calls.store(0, Ordering::Relaxed);
    let warm = run_scan(&decode_calls);
    assert_eq!(warm.len(), 1);
    assert_eq!(warm[0].1, big_body.len());
    assert_eq!(decode_calls.load(Ordering::Relaxed), 0);

    // Corrupt the sidecar and confirm scan_all_cached recovers and rebuilds it
    // without touching git-meta.sqlite.
    std::fs::write(&sidecar, b"VCIBR1\0\0corrupted-bytes").unwrap();
    decode_calls.store(0, Ordering::Relaxed);
    let recovered = run_scan(&decode_calls);
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].1, big_body.len());
    assert_eq!(decode_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "recovering from corrupt sidecar must still not mutate git-meta.sqlite"
    );

    // Subsequent warm scan serves from the rebuilt sidecar.
    decode_calls.store(0, Ordering::Relaxed);
    let warm2 = run_scan(&decode_calls);
    assert_eq!(warm2.len(), 1);
    assert_eq!(warm2[0].1, big_body.len());
    assert_eq!(decode_calls.load(Ordering::Relaxed), 0);
}

/// Bulk removals across the 64-row SQLite chunk boundary preserve exact input
/// ordering in `metadata_log`, deduplicate repeated items, skip missing items,
/// upsert `tombstones`, and still fire `vci_cover_gone_rows`.
#[test]
fn bulk_remove_envelopes_and_project_keys_preserve_order_duplicates_and_triggers() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    let mut envs = Vec::new();
    let batch = gs.batch().unwrap();
    for i in 0..75u8 {
        let e = gs
            .put_for_test(
                &format!("src/u{i:03}.test.ts"),
                S1,
                &hex64(i + 1),
                None,
                format!("body-{i}").as_bytes(),
            )
            .unwrap();
        envs.push(e);
    }
    let mut roots = Vec::new();
    for i in 0..70u8 {
        let r = hex64(100 + i);
        gs.put_manifest(&r, &manifest(&format!("m-{i}"))).unwrap();
        roots.push(r);
    }
    assert!(batch.finish().unwrap().is_empty());

    // Build a removal list with reversed order, a duplicate, and a missing row.
    let mut to_remove: Vec<StoredEnvelope> = envs[..70].iter().rev().cloned().collect();
    to_remove.push(envs[0].clone()); // duplicate of already-removed item
    let mut missing = envs[70].clone();
    missing.key = format!("{}-missing", missing.key);
    to_remove.push(missing);

    let removed = gs.remove(to_remove).unwrap();
    assert_eq!(removed.len(), 70);
    // Exact input order (reversed 69..=0).
    for (pos, e) in removed.iter().enumerate() {
        assert_eq!(e.key, envs[69 - pos].key);
    }
    assert_eq!(gs.count().unwrap(), 5);

    // Check `metadata_log` insertion order matches returned removal order.
    let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    let mut stmt = db
        .prepare("SELECT key FROM metadata_log WHERE operation = 'rm' AND key LIKE 'vci:attestation:%' ORDER BY rowid ASC")
        .unwrap();
    let log_keys: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(log_keys.len(), 70);
    for (pos, k) in log_keys.iter().enumerate() {
        assert_eq!(*k, envs[69 - pos].key);
    }
    let tomb_count: i64 = db
        .query_row(
            "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata' AND key LIKE 'vci:attestation:%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tomb_count, 70);

    // Bulk manifest removal over the chunk boundary also removes exact count.
    let root_refs: Vec<&str> = roots.iter().map(String::as_str).collect();
    let removed_manifests = gs.remove_manifests(&root_refs).unwrap();
    assert_eq!(removed_manifests, 70);
    assert!(gs.manifest_roots().unwrap().is_empty());
}

/// Chunked `apply_batch_stamps` (>250 rowids) stamps every row inside the
/// transaction before `COMMIT` and leaves a 0-byte WAL.
#[test]
fn batch_stamps_over_chunk_boundary_in_tx_before_commit() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    gs.put_manifest(&hex64(0xf0), &manifest("seed")).unwrap();

    let batch = gs.batch().unwrap();
    for i in 0..260u16 {
        let mut h = [0u8; 32];
        h[0] = (i >> 8) as u8;
        h[1] = (i & 0xff) as u8;
        h[31] = 0xab;
        let root_hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        gs.put_manifest(&root_hex, &manifest(&format!("m-{i}")))
            .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(5));
    let finish_start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!(batch.finish().unwrap().is_empty());

    let wal = root.join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    let stamped: i64 = db
        .query_row(
            "SELECT count(*) FROM metadata_log WHERE key LIKE 'vci:manifest:%' AND timestamp >= ?1",
            [finish_start],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stamped, 260);
}

/// `finish_without_checkpoint` commits writes visibly so a subsequent
/// `compact()` call checkpoints the WAL once, removes `-wal`, and leaves
/// steady-state `compact_store` as a read-only fast path.
#[test]
fn finish_without_checkpoint_commits_and_compact_store_fast_path_cleans_wal() {
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));
    let e1 = gs
        .put_for_test(A, S1, &hex64(1), None, &env("a", &hex64(0xe1)))
        .unwrap();
    let e2 = gs
        .put_for_test(B, S1, &hex64(2), None, &env("b", &hex64(0xe2)))
        .unwrap();
    // Seed an old materialized log row (>2 days old) and sync_state marker.
    {
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let old = now - 3 * 86_400 * 1000;
        db.execute(
            "INSERT OR REPLACE INTO sync_state (id, last_materialized) VALUES (1, ?1)",
            [now - 1000],
        )
        .unwrap();
        db.execute(
            "UPDATE metadata_log SET timestamp = ?1 WHERE key = ?2",
            rusqlite::params![old, e2.key],
        )
        .unwrap();
    }

    let r = repo(&root);
    let batch = AttestStore::new(&r).batch().unwrap();
    gs.remove(vec![e1]).unwrap();
    let compacted_in_batch = gs.compact_log_in_batch().unwrap();
    assert_eq!(compacted_in_batch, 1);
    assert!(batch.finish_without_checkpoint().unwrap().is_empty());

    // Immediately visible to a fresh reader.
    let left = GitMetaStore::new(repo(&root)).read_all().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key, e2.key);

    // `compact()` drops pooled readers and checkpoints cleanly, leaving no WAL.
    assert!(gs.compact().unwrap().is_none());
    let wal = root.join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    // Second `compact_store()` hits the read-only fast path without mutating SQLite.
    let db_path = root.join(".git/git-meta.sqlite");
    let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let c2 = AttestStore::new(&r).compact_store().unwrap();
    assert_eq!(c2.log_rows, 0);
    assert!(c2.vacuumed.is_none());
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "steady-state compact_store should not mutate git-meta.sqlite"
    );
}

/// Coalesced `collect_objects` removes unreferenced objects, expired state
/// objects, and stale run-state links in one batch transaction (leaving a
/// 0-byte WAL) while preserving the `began` race guard on keys touched since
/// the listing began.
#[test]
fn collect_objects_coalesces_objects_state_and_links_in_single_batch() {
    use vci_core::ObjectKind;
    let (_t, root) = init_repo();
    let gs = GitMetaStore::new(repo(&root));

    let make_obj = |kind: ObjectKind, body: &[u8]| -> Vec<u8> {
        let mut out = vec![b'v', b'o', kind as u8, 1];
        out.extend_from_slice(body);
        out
    };
    let hdr_bytes = make_obj(ObjectKind::Hdr, b"hdr-body");
    let state_bytes = make_obj(ObjectKind::State, b"state-body");
    let kept_bytes = make_obj(ObjectKind::Hdr, b"kept-body");
    let hdr_id = vci_core::objects::hex32(&vci_core::object_id(&hdr_bytes));
    let state_id = vci_core::objects::hex32(&vci_core::object_id(&state_bytes));
    let kept_id = vci_core::objects::hex32(&vci_core::object_id(&kept_bytes));
    let shape_id = hex64(0x44);
    gs.put_objects(&[
        vci_store::NewObject::new(ObjectKind::Hdr, &hdr_bytes),
        vci_store::NewObject::new(ObjectKind::State, &state_bytes),
        vci_store::NewObject::new(ObjectKind::Hdr, &kept_bytes),
    ])
    .unwrap();
    let old_hint = KeyHint {
        tree: Some(TREE.to_owned()),
        issued: 1_000,
    };
    gs.put_run_state(&shape_id, std::slice::from_ref(&old_hint), &state_id)
        .unwrap();

    // Age hdr, state, and run-state link past the grace/retention windows,
    // while keeping `kept_id` in the future to exercise the `began` race guard.
    {
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let old = now - 10 * 86_400 * 1000;
        db.execute(
            "UPDATE metadata SET last_timestamp = ?1 WHERE key IN (?2, ?3, ?4)",
            rusqlite::params![
                old,
                key::object_key(ObjectKind::Hdr, &hdr_id),
                key::object_key(ObjectKind::State, &state_id),
                key::run_state_key(&shape_id, &old_hint, &state_id),
            ],
        )
        .unwrap();
        let future = now + 60_000;
        db.execute(
            "UPDATE metadata SET last_timestamp = ?1 WHERE key = ?2",
            rusqlite::params![future, key::object_key(ObjectKind::Hdr, &kept_id)],
        )
        .unwrap();
    }

    let collected = gs
        .collect_objects(std::time::Duration::from_secs(24 * 60 * 60))
        .unwrap();
    assert_eq!(collected.objects, 1);
    assert_eq!(collected.state, 1);
    assert_eq!(collected.links, 1);
    assert_eq!(
        collected.touched, 1,
        "kept_id touched at/after began must be spared by the race guard inside the coalesced batch"
    );

    let wal = root.join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    // Verify `began` race guard still protects keys written at/after `began`
    // inside an outer batch.
    let r = repo(&root);
    let st = AttestStore::new(&r);
    let guard = st.batch().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (removed, touched) = st
        .remove_project_keys_untouched(vec![key::object_key(ObjectKind::Hdr, &kept_id)], now)
        .unwrap();
    assert!(guard.finish().unwrap().is_empty());
    assert_eq!(removed, 0);
    assert_eq!(touched, 1);
}

/// `drop_deletion_records` uses a read-only pre-check when no old tombstones
/// exist, and `drop_deletion_records_in_batch` + `finish_and_compact` coalesce
/// tombstone drops, new removals, and WAL truncation while preserving
/// `vci_cover` / `vci_cover_gone` invariants.
#[test]
fn drop_deletion_records_in_batch_and_finish_and_compact_preserve_coverage_and_ro_fast_path() {
    let w = lazy_world(1);
    let r = repo(&w.clones[0]);
    let gs = GitMetaStore::new(r.clone());
    let e1 = gs
        .put_for_test(A, S1, &hex64(1), None, &env("a1", &hex64(0xe1)))
        .unwrap();
    let e2 = gs
        .put_for_test(B, S1, &hex64(2), None, &env("b1", &hex64(0xe2)))
        .unwrap();
    let e3 = gs
        .put_for_test(C, S1, &hex64(3), None, &env("c1", &hex64(0xe3)))
        .unwrap();
    AttestStore::new(&r).push(None).unwrap();

    // Remove e1 and push so its deletion is published on local and remote.
    gs.remove(vec![e1]).unwrap();
    AttestStore::new(&r).push(None).unwrap();

    // Read-only fast path: with no tombstones older than the default window,
    // `drop_deletion_records` must not touch git-meta.sqlite.
    let db_path = w.clones[0].join(".git/git-meta.sqlite");
    let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let no_drop = AttestStore::new(&r).drop_deletion_records().unwrap();
    assert_eq!(no_drop.dropped, 0);
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "drop_deletion_records with no old tombstones must not mutate git-meta.sqlite"
    );

    // Backdate e1's published tombstone past the 6h window and seed `vci_cover`
    // to the current local metadata commit.
    let local_before = git(&w.clones[0], &["rev-parse", "refs/meta/local/main"]);
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let old = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            - 24 * 60 * 60 * 1000;
        db.execute(
            "UPDATE tombstones SET timestamp = ?1 WHERE tombstone_type = 'metadata'",
            [old],
        )
        .unwrap();
    }

    // Coalesce a new removal (e2), dropping old tombstone (e1), log compaction,
    // and WAL truncation into a single outer batch.
    let gm = AttestStore::new(&r);
    let batch = gm.batch().unwrap();
    gs.remove(vec![e2]).unwrap();
    let (dropped, pending) = gm
        .drop_deletion_records_in_batch()
        .unwrap()
        .expect("in-batch drop should run when batch is open");
    assert_eq!(dropped.dropped, 1);
    assert_eq!(dropped.unpublished, 0);
    let _ = gm.compact_log_in_batch().unwrap();
    let (warnings, outcome) = batch.finish_and_compact().unwrap();
    assert!(warnings.is_empty());
    assert_eq!(outcome, vci_git::meta::BatchCompactOutcome::Done(None));
    if let Some(p) = pending {
        p.commit(&gm).unwrap();
    }

    let wal = w.clones[0].join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    // `refs/meta/local/main` advanced to a new commit without e1's tombstone,
    // and `vci_cover` tracks that commit with an empty `vci_cover_gone`.
    let local_after = git(&w.clones[0], &["rev-parse", "refs/meta/local/main"]);
    assert_ne!(local_after, local_before);
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let covered: String = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(covered, local_after);
        let gone_count: i64 = db
            .query_row("SELECT count(*) FROM vci_cover_gone", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gone_count, 0);
    }

    // e3 remains intact and pushing succeeds cleanly.
    let remaining = GitMetaStore::new(repo(&w.clones[0])).read_all().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].key, e3.key);
    AttestStore::new(&r).push(None).unwrap();
}

/// `AttestStore::flag()` on a fresh DB (or missing DB) is strictly read-only:
/// zero writes, no WAL creation, no `vci_flags` table created. `set_flag()`
/// creates `vci_flags` on first write and is idempotent on repeat writes.
#[test]
fn flag_is_read_only_on_fresh_db_and_set_flag_round_trips() {
    let (_tmp, root) = init_repo();
    let r = repo(&root);
    let gs = GitMetaStore::new(r.clone());
    let db_path = root.join(".git/git-meta.sqlite");
    let wal_path = root.join(".git/git-meta.sqlite-wal");

    // Missing DB: returns false without creating git-meta.sqlite.
    assert!(!gs.flag("plan:natives:rails"));
    assert!(!db_path.exists());

    // Populate a fresh DB (no `vci_flags` table yet).
    gs.put_for_test(A, S1, &hex64(1), None, b"{}").unwrap();
    assert!(db_path.exists());
    let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));

    // Concurrent read-only flag checks must not mutate git-meta.sqlite or
    // create `vci_flags`.
    std::thread::scope(|sc| {
        for _ in 0..4 {
            sc.spawn(|| {
                let s = GitMetaStore::new(repo(&root));
                assert!(!s.flag("plan:natives:rails"));
                assert!(!s.flag("plan:unused_hint:rails"));
            });
        }
    });
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "flag() on a fresh DB must not write to git-meta.sqlite"
    );
    assert_eq!(
        std::fs::metadata(&wal_path).map_or(0, |m| m.len()),
        0,
        "flag() must not leave WAL bytes"
    );
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let has_table: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_flags'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_table, 0, "flag() must not create vci_flags table");
    }

    // `set_flag()` creates `vci_flags` and round-trips through `flag()`.
    gs.set_flag("plan:natives:rails");
    assert!(gs.flag("plan:natives:rails"));
    assert!(!gs.flag("plan:unused_hint:rails"));

    // Calling `set_flag()` again for an already-set flag is read-only.
    let mtime_after_set = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    gs.set_flag("plan:natives:rails");
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_after_set,
        "idempotent set_flag() must not rewrite git-meta.sqlite"
    );
}

/// `remember_passing()` / `passing_on()` persist via an atomic checksummed
/// sidecar (`<store_dir>/vci-memo.v1`) without touching `git-meta.sqlite`,
/// fall back to legacy SQLite `vci_memo` when no sidecar exists, recover from
/// corruption, and are safe under concurrent readers and writers.
#[test]
fn remember_passing_sidecar_round_trip_legacy_fallback_and_concurrency() {
    let (_tmp, root) = init_repo();
    let r = repo(&root);
    let gs = GitMetaStore::new(r.clone());
    let db_path = root.join(".git/git-meta.sqlite");
    let memo_path = root.join(".git/vci-memo.v1");

    // No store yet -> no-op, no sidecar created.
    gs.remember_passing(TREE, &[(key::test_key(A), "k1".to_owned())]);
    assert!(gs.passing_on(TREE).is_empty());
    assert!(!memo_path.exists());

    // Create the store, then verify legacy SQLite `vci_memo` fallback works
    // read-only when `vci-memo.v1` is absent.
    gs.put_for_test(A, S1, &hex64(1), None, b"{}").unwrap();
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch(
            "CREATE TABLE vci_memo (
               tree16 TEXT NOT NULL, test_key TEXT NOT NULL, key TEXT NOT NULL, at INTEGER NOT NULL,
               PRIMARY KEY (tree16, test_key));",
        )
        .unwrap();
        db.execute(
            "INSERT INTO vci_memo (tree16, test_key, key, at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![TREE, key::test_key(A), "legacy-key", 1_700_000_000_000i64],
        )
        .unwrap();
    }
    assert_eq!(
        gs.passing_on(TREE)
            .get(&key::test_key(A))
            .map(String::as_str),
        Some("legacy-key")
    );

    // Drop legacy table so we can verify `remember_passing` never recreates it
    // or mutates `git-meta.sqlite`.
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch("DROP TABLE vci_memo;").unwrap();
    }
    let mtime_before = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));

    let tree2 = "fedcba9876543210";
    let items1 = vec![
        (key::test_key(A), "key-a1".to_owned()),
        (key::test_key(B), "key-b1".to_owned()),
    ];
    let items2 = vec![(key::test_key(A), "key-a2".to_owned())];
    gs.remember_passing(TREE, &items1);
    gs.remember_passing(tree2, &items2);
    assert!(memo_path.exists());
    assert_eq!(
        gs.passing_on(TREE),
        items1.iter().cloned().collect::<BTreeMap<_, _>>()
    );
    assert_eq!(
        gs.passing_on(tree2),
        items2.iter().cloned().collect::<BTreeMap<_, _>>()
    );
    assert!(gs.passing_on("0000000000000000").is_empty());

    // Re-remembering identical items within 24h is a no-op (sidecar mtime unchanged).
    let memo_mtime = std::fs::metadata(&memo_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    gs.remember_passing(TREE, &items1);
    assert_eq!(
        std::fs::metadata(&memo_path).unwrap().modified().unwrap(),
        memo_mtime,
        "unchanged remember_passing should not rewrite vci-memo.v1"
    );

    // Corrupt sidecar -> `passing_on` returns empty safely and next
    // `remember_passing` rebuilds it cleanly.
    std::fs::write(&memo_path, b"VCIMM1\0\0corrupted").unwrap();
    assert!(gs.passing_on(TREE).is_empty());
    gs.remember_passing(TREE, &items1);
    assert_eq!(
        gs.passing_on(TREE),
        items1.iter().cloned().collect::<BTreeMap<_, _>>()
    );

    // Concurrent readers + writers must never panic, tear, or mutate SQLite.
    let valid_keys: std::collections::BTreeSet<String> = (0..40)
        .map(|i| format!("concurrent-key-{i}"))
        .chain(["key-a1".to_owned(), "key-b1".to_owned()])
        .collect();
    let root_ref = &root;
    let valid_keys = &valid_keys;
    std::thread::scope(|sc| {
        for w in 0..4usize {
            sc.spawn(move || {
                let s = GitMetaStore::new(repo(root_ref));
                for step in 0..10usize {
                    let k = format!("concurrent-key-{}", w * 10 + step);
                    s.remember_passing(TREE, &[(key::test_key(A), k)]);
                }
            });
        }
        for _ in 0..8usize {
            sc.spawn(move || {
                let s = GitMetaStore::new(repo(root_ref));
                for _ in 0..30 {
                    let m = s.passing_on(TREE);
                    for v in m.values() {
                        assert!(valid_keys.contains(v), "unexpected/torn memo value: {v}");
                    }
                }
            });
        }
    });

    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before,
        "remember_passing/passing_on must not mutate git-meta.sqlite"
    );
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let has_table: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_memo'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_table, 0, "vci_memo SQLite table must not be created");
    }
}

/// Bulk contiguous-run stamping in `BatchGuard::finish` updates only the latest
/// `metadata_log` rows written by the batch (including across non-contiguous
/// rowid gaps caused by overwritten keys) while leaving earlier log rows untouched
/// and leaving a 0-byte/absent WAL.
#[test]
fn batch_finish_stamps_non_contiguous_rowid_runs_and_preserves_earlier_log_rows() {
    let (_tmp, root) = init_repo();
    let r = repo(&root);
    let gs = GitMetaStore::new(r.clone());

    let batch = gs.batch().unwrap();
    // Write 3 keys, overwrite the middle key (creating a non-contiguous gap in
    // the deduplicated final log rowids), and write 2 more keys.
    gs.put_for_test(A, S1, &hex64(1), None, &env("a1", &hex64(0x11)))
        .unwrap();
    gs.put_for_test(B, S1, &hex64(2), None, &env("b1", &hex64(0x22)))
        .unwrap();
    gs.put_for_test(C, S1, &hex64(3), None, &env("c1", &hex64(0x33)))
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(15));
    // Overwrite B (same signer + key) so B's earlier metadata_log row stays in
    // the gap and must not be overwritten by the contiguous-run stamp.
    gs.put_for_test(B, S1, &hex64(2), None, &env("b2", &hex64(0x23)))
        .unwrap();
    gs.put_for_test(A, S1, &hex64(4), None, &env("a4", &hex64(0x44)))
        .unwrap();
    let before_finish = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    std::thread::sleep(std::time::Duration::from_millis(15));
    assert!(batch.finish().unwrap().is_empty());

    let wal = root.join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal).map_or(0, |m| m.len()), 0);

    let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    let mut stmt = db
        .prepare("SELECT rowid, key, timestamp FROM metadata_log ORDER BY rowid ASC")
        .unwrap();
    let rows: Vec<(i64, String, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // 5 inserts total: rowid 2 is the superseded first write of B; rowids 1, 3, 4, 5 are final.
    assert_eq!(rows.len(), 5);
    assert!(
        rows[1].2 < before_finish,
        "superseded log row in gap must keep its original earlier timestamp: {:?}",
        rows[1]
    );
    for idx in [0usize, 2, 3, 4] {
        assert!(
            rows[idx].2 >= before_finish,
            "final log row {idx} must be stamped at batch finish: {:?}",
            rows[idx]
        );
    }
}

/// Incremental push after deletion commits directly on top of the remote tip
/// (single parent), and a peer's coalesced incremental fetch materializes the
/// deletions and new values in one SQLite write transaction leaving `vci_complete`,
/// `vci_cover`, and 0-byte/absent WAL cleanly updated.
#[test]
fn incremental_push_after_delete_and_coalesced_fetch_preserve_parity() {
    use vci_store::Exchange as _;

    let w = world(2);
    let ga = GitMetaStore::new(repo(&w.clones[0]));
    let gb = GitMetaStore::new(repo(&w.clones[1]));

    // Seed 3 attestations on clone A and sync to B.
    let e1 = ga
        .put_for_test(A, S1, &hex64(1), None, &env("a1", &hex64(0xaa)))
        .unwrap();
    let e2 = ga
        .put_for_test(B, S1, &hex64(2), None, &env("b1", &hex64(0xbb)))
        .unwrap();
    let e3 = ga
        .put_for_test(C, S1, &hex64(3), None, &env("c1", &hex64(0xcc)))
        .unwrap();
    ga.push(None, vci_store::PushMode::default()).unwrap();
    gb.fetch(None).unwrap();
    assert_eq!(gb.read_all().unwrap().len(), 3);

    // Clone A deletes e1 and e2 and adds e4, then pushes.
    let tip_before = git(&w.clones[0], &["rev-parse", "refs/meta/remotes/main"]);
    let batch = ga.batch().unwrap();
    ga.remove(vec![e1.clone(), e2.clone()]).unwrap();
    let e4 = ga
        .put_for_test(A, S1, &hex64(4), None, &env("a4", &hex64(0xdd)))
        .unwrap();
    batch.finish().unwrap();
    let pushed = ga.push(None, vci_store::PushMode::default()).unwrap();
    assert!(matches!(pushed.status, vci_store::PushStatus::Pushed));

    // Pushed commit must have `tip_before` as its sole direct parent (no extra rebase commit).
    let parents_line = git(
        &w.clones[0],
        &["rev-list", "--parents", "-n", "1", "refs/meta/local/main"],
    );
    let parents: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(parents.len(), 2);
    assert_eq!(parents[1], tip_before);

    // Clone B fetches incrementally via coalesced materialize_lazy.
    gb.fetch(None).unwrap();
    let remaining: Vec<String> = gb.read_all().unwrap().into_iter().map(|e| e.key).collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.contains(&e3.key));
    assert!(remaining.contains(&e4.key));

    let wal_b = w.clones[1].join(".git/git-meta.sqlite-wal");
    assert_eq!(std::fs::metadata(&wal_b).map_or(0, |m| m.len()), 0);
    let local_b = git(&w.clones[1], &["rev-parse", "refs/meta/local/main"]);
    let db_b = rusqlite::Connection::open(w.clones[1].join(".git/git-meta.sqlite")).unwrap();
    let covered_b: String = db_b
        .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(covered_b, local_b);
    let complete_b: i64 = db_b
        .query_row(
            "SELECT count(*) FROM vci_complete WHERE commit_id = ?1",
            [&local_b],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(complete_b, 1);
}

/// Bulk removal (`>= 64` items) on an idle warm DB uses the staged copy-on-write
/// batch path without WAL double-write, preserving exact removal order, 0 B WAL,
/// `PRAGMA integrity_check == ok`, and clean fallback to in-place WAL when a
/// concurrent reader holds the live database open.
#[test]
fn bulk_remove_staged_warm_batch_preserves_durability_zero_wal_and_concurrent_fallback() {
    let (_t, root) = init_repo();
    let r = repo(&root);
    let st = AttestStore::new(&r);

    // 1. Seed 150 envelopes in one batch and finish so the live DB is warm with 0 B WAL.
    {
        let b = st.batch().unwrap();
        for i in 0..150u32 {
            let unit = format!("tests/staged_{i:03}.test.ts");
            st.put(
                &unit,
                S1,
                &hex64(i as u8),
                &env(&format!("v-{i}"), &hex64(0xe0)),
            )
            .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    let db_path = root.join(".git/git-meta.sqlite");
    let wal_path = root.join(".git/git-meta.sqlite-wal");
    let shm_path = root.join(".git/git-meta.sqlite-shm");
    assert_eq!(std::fs::metadata(&wal_path).map_or(0, |m| m.len()), 0);

    // 2. Idle bulk prune of 70 envelopes (>= 64) via `finish_and_compact`:
    //    staged path publishes atomically with 0 B WAL, no `-shm`, integrity ok,
    //    and exact `metadata_log` removal order.
    let all = st.list(None).unwrap();
    assert_eq!(all.len(), 150);
    let doomed1: Vec<_> = all.iter().take(70).cloned().collect();
    let expected_keys: Vec<String> = doomed1.iter().map(|e| e.key.clone()).collect();
    {
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(doomed1).unwrap();
        assert_eq!(removed.len(), 70);
        let (warnings, _outcome) = b.finish_and_compact().unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
    assert_eq!(std::fs::metadata(&wal_path).map_or(0, |m| m.len()), 0);
    assert!(
        !shm_path.exists(),
        "staged publish must leave no stale -shm sidecar"
    );
    {
        let check = rusqlite::Connection::open(&db_path).unwrap();
        let ic: String = check
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ic, "ok");
        let meta_left: i64 = check
            .query_row("SELECT count(*) FROM metadata", [], |r| r.get(0))
            .unwrap();
        assert_eq!(meta_left, 80);
        let tomb_cnt: i64 = check
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tomb_cnt, 70);
        let mut stmt = check
            .prepare("SELECT key FROM metadata_log WHERE operation = 'rm' ORDER BY rowid ASC")
            .unwrap();
        let rm_keys: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rm_keys, expected_keys);
    }

    // 3. Concurrent-reader fallback: hold an external SQLite read transaction open
    //    so `-shm` stays active on disk; removing 70 more rows must cleanly fall
    //    back to in-place WAL and succeed without losing any deletions.
    let concurrent_reader = rusqlite::Connection::open(&db_path).unwrap();
    let _: i64 = concurrent_reader
        .query_row("SELECT count(*) FROM metadata", [], |r| r.get(0))
        .unwrap();
    let doomed2: Vec<_> = st.list(None).unwrap().into_iter().take(70).collect();
    assert_eq!(doomed2.len(), 70);
    {
        let b = st.batch().unwrap();
        let removed = st.remove_envelopes(doomed2).unwrap();
        assert_eq!(removed.len(), 70);
        let (warnings, _) = b.finish_and_compact().unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
    drop(concurrent_reader);
    assert_eq!(st.list(None).unwrap().len(), 10);
    let check = rusqlite::Connection::open(&db_path).unwrap();
    let ic: String = check
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok");
}
