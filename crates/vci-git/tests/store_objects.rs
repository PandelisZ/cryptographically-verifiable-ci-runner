//! Format-3 objects and records on git-meta (STORE-V2 section 2.2): what the
//! conformance suite cannot see from the trait alone. Objects are base64
//! string values under `project` at `vci/object/<kind>/<id>/__value`; a
//! record is the text frame, read through the same lossy-UTF-8 path a vci
//! before 2.9 reads it, where it is not an envelope and only makes the unit
//! run; objects are lazy and one prefetch fetches their blobs; a merge puts
//! back an object a local record names that another clone deleted; the
//! orphan scan keeps every object while a record cannot be fetched; and an
//! idempotent put inside a batch restarts the grace period.

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use base64::Engine as _;
use camino::{Utf8Path, Utf8PathBuf};
use common::*;
use git_meta_lib::{MetaValue, Session, Target};
use vci_core::ObjectKind;
use vci_git::{AttestStore, GitMetaStore, Repo};
use vci_store::conformance::scenarios::Run3;
use vci_store::{
    AttestationStore, Columns, ManifestRef, NewAttestation, OBJECT_GRACE, Prefetch, PushMode,
    Record, decode_record, key,
};

const S1: &str = "0123456789abcdef";
const A: &str = "src/a.test.ts";

/// A world whose remote serves partial clones (as GitHub does).
fn lazy_world(n: usize) -> World {
    let w = world(n);
    git(&w.remote, &["config", "uploadpack.allowFilter", "true"]);
    w
}

fn repo(root: &Utf8Path) -> Repo {
    Repo::discover(root).unwrap()
}

/// A fresh clone of the world's remote: code only, no metadata and no store.
fn fresh_clone(w: &World, name: &str) -> Utf8PathBuf {
    let base = w.remote.parent().unwrap();
    let dir = base.join(name);
    git(
        base,
        &["clone", "-q", "--no-local", w.remote.as_str(), dir.as_str()],
    );
    dir
}

/// The store of `dir`, with a metadata remote for `origin`.
fn store(dir: &Utf8Path) -> GitMetaStore {
    let r = repo(dir);
    AttestStore::new(&r).ensure_remote(Some("origin")).unwrap();
    GitMetaStore::new(r)
}

fn push(s: &GitMetaStore) {
    s.exchange().unwrap().push(None, PushMode::Merge).unwrap();
}

fn fetch(s: &GitMetaStore) -> vci_store::FetchOutcome {
    s.exchange().unwrap().fetch(None).unwrap()
}

/// Move the objects `ids` of the store in `dir` back in time by `by` (every
/// kind), as the conformance world does.
fn age(dir: &Utf8Path, ids: &[&str], by: Duration) {
    let db = rusqlite::Connection::open(dir.join(".git/git-meta.sqlite")).unwrap();
    let by = i64::try_from(by.as_millis()).unwrap();
    for id in ids {
        for kind in [
            ObjectKind::Hdr,
            ObjectKind::Tables,
            ObjectKind::Shape,
            ObjectKind::State,
        ] {
            db.execute(
                "UPDATE metadata SET last_timestamp = last_timestamp - ?1
                 WHERE target_type = 'project' AND key = ?2",
                rusqlite::params![by, key::object_key(kind, id)],
            )
            .unwrap();
        }
    }
}

/// The objects `s` holds among `ids`, prefetched first.
fn objects(s: &GitMetaStore, ids: &[&str]) -> Vec<String> {
    s.prefetch(Prefetch::Objects { ids }).unwrap();
    s.get_objects(ids)
        .unwrap()
        .into_iter()
        .map(|o| o.id)
        .collect()
}

/// Put a run's objects and one record of it (signer S1, storage key `sk`).
fn put_run(s: &GitMetaStore, run: &Run3, sk: &str) -> (Vec<u8>, Columns) {
    s.put_objects(&run.new_objects()).unwrap();
    let (rec, cols) = run.record(A, 1, 7);
    s.put(&NewAttestation::for_test(A, S1, sk, None, &rec).with_columns(&cols))
        .unwrap();
    (rec, cols)
}

/// The three named ids of a run, sorted (the state object is in no field).
fn named(run: &Run3) -> Vec<String> {
    run.named()
}

#[test]
fn objects_are_base64_values_at_vci_object_paths_that_an_older_vci_never_lists() {
    let w = lazy_world(1);
    let s = store(&w.clones[0]);
    let run = Run3::build(&["src/one.ts", "src/two.ts"]);
    assert_eq!(s.put_objects(&run.new_objects()).unwrap(), 4);

    // As stored: a string value, the base64 of the bytes, under the key
    // vci:object:<kind>:<id> of the project target.
    let session = Session::open(w.clones[0].as_std_path()).unwrap();
    let project = session.target(&Target::project());
    for (kind, bytes) in &run.objects {
        let id = vci_core::objects::hex32(&vci_core::object_id(bytes));
        let k = key::object_key(*kind, &id);
        assert_eq!(k, format!("vci:object:{}:{id}", *kind as u8));
        let text = base64::engine::general_purpose::STANDARD.encode(bytes);
        assert_eq!(
            project.get_value(&k).unwrap(),
            Some(MetaValue::String(text.clone())),
            "{kind}"
        );
        let path = git_meta_lib::tree_paths::tree_path(&Target::project(), &k).unwrap();
        assert_eq!(
            path,
            format!("project/vci/object/{}/{id}/__value", *kind as u8)
        );
    }

    // What a vci before 2.9 lists: no attestation, no manifest (its key
    // prefixes are others), while the objects are there for this one.
    let st = s.attest_store();
    assert!(st.list(None).unwrap().is_empty());
    assert_eq!(st.count().unwrap(), 0);
    assert!(st.manifests().unwrap().is_empty());
    assert_eq!(s.list_all().unwrap().len(), 0);
    assert_eq!(objects(&s, &run.id_refs()), run.id_refs());
    let rows = st.reader().unwrap().object_rows().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.kind, r.id.as_str(), r.fetched))
            .collect::<Vec<_>>(),
        run.objects
            .iter()
            .zip(run.id_refs())
            .map(|((k, _), id)| (*k, id, true))
            .collect::<Vec<_>>()
    );

    // Pushed, the remote's tree holds each at its path, as its base64.
    push(&s);
    for (kind, bytes) in &run.objects {
        let id = vci_core::objects::hex32(&vci_core::object_id(bytes));
        let blob = git(
            &w.remote,
            &[
                "rev-parse",
                &format!(
                    "refs/meta/main:project/vci/object/{}/{id}/__value",
                    *kind as u8
                ),
            ],
        );
        let text = git(&w.remote, &["cat-file", "-p", &blob]);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(text.trim_end())
                .unwrap(),
            *bytes,
            "{kind}"
        );
    }
}

#[test]
fn a_frame_reads_as_text_that_an_older_vci_rejects_without_an_error() {
    let w = lazy_world(1);
    let s = store(&w.clones[0]);
    let run = Run3::build(&["src/a.test.ts"]);
    let (rec, cols) = put_run(&s, &run, &hex64(3));
    let got = s.read_units(&[A]).unwrap().remove(0);
    assert_eq!(got.len(), 1);
    let e = &got[0];
    assert_eq!(e.bytes, rec, "the frame, byte for byte");
    assert!(e.error.is_none());
    assert_eq!(
        s.columns(&[e]).unwrap(),
        vec![Columns::default()],
        "git-meta keeps no columns; the ones put are {cols:?}"
    );

    // The text a vci before 2.9 reads (git-meta's values are lossy UTF-8
    // strings): the same bytes, since a frame is UTF-8 without NUL. Its
    // envelope parser (`Envelope::from_json`, a serde_json parse of the
    // value) then refuses it as not an envelope (no panic, an `Err`): the
    // `envelope` check fails and the unit runs. Its manifest collector
    // cannot tell what it names, so it keeps every manifest.
    let text = String::from_utf8_lossy(&e.bytes).into_owned();
    assert_eq!(text.as_bytes(), rec.as_slice());
    assert!(text.starts_with("vci3\n"));
    assert!(serde_json::from_slice::<serde_json::Value>(&e.bytes).is_err());
    // This vci tells it apart by its first byte.
    assert!(matches!(
        decode_record(&e.bytes),
        Ok(Record::FormatThree(_))
    ));
    assert_eq!(e.manifest_ref(), ManifestRef::Inline);

    // Fetched into another clone through blobs, the same bytes.
    push(&s);
    let f = fresh_clone(&w, "fresh");
    let sf = store(&f);
    assert!(fetch(&sf).found);
    sf.prefetch(Prefetch::Units {
        test_ids: &[A],
        choose: None,
    })
    .unwrap();
    let got = sf.read_units(&[A]).unwrap().remove(0);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].bytes, rec);
    assert_eq!(got[0].error, None);
}

#[test]
fn objects_are_lazy_and_one_prefetch_fetches_their_blobs() {
    let w = lazy_world(1);
    let s = store(&w.clones[0]);
    let run = Run3::build(&["src/a.test.ts", "src/b.ts"]);
    put_run(&s, &run, &hex64(3));
    push(&s);

    let f = fresh_clone(&w, "fresh");
    let sf = store(&f);
    assert!(
        sf.get_objects(&run.id_refs()).unwrap().is_empty(),
        "no store"
    );
    assert!(fetch(&sf).found);
    let rows = sf.attest_store().reader().unwrap().object_rows().unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| !r.fetched), "promised rows: {rows:?}");
    assert!(
        sf.get_objects(&run.id_refs()).unwrap().is_empty(),
        "not fetched: left out, no error"
    );
    assert!(sf.orphan_objects().unwrap().is_empty());

    let h = sf
        .prefetch(Prefetch::Objects {
            ids: &run.id_refs(),
        })
        .unwrap();
    assert_eq!((h.resolved, h.unresolved, h.fetched), (4, 0, 4), "{h:?}");
    let got = sf.get_objects(&run.id_refs()).unwrap();
    assert_eq!(got.len(), 4);
    for (o, (kind, bytes)) in got.iter().zip(&run.objects) {
        assert_eq!((o.kind, &o.bytes), (*kind, bytes));
    }
    let again = sf
        .prefetch(Prefetch::Objects {
            ids: &run.id_refs(),
        })
        .unwrap();
    assert_eq!((again.resolved, again.fetched), (0, 0), "{again:?}");
    let unknown = hex64(0xee);
    let h = sf.prefetch(Prefetch::Objects { ids: &[&unknown] }).unwrap();
    assert_eq!(h, vci_store::Hydration::default(), "an id the store lacks");
}

#[test]
fn a_merge_puts_back_an_object_a_local_record_names() {
    let w = lazy_world(1);
    let a = store(&w.clones[0]);
    let run = Run3::build(&["src/a.test.ts"]);
    put_run(&a, &run, &hex64(3));
    push(&a);

    // Another clone deletes the four objects (as a prune that knows no
    // record naming them would) and publishes the deletions.
    let b_dir = fresh_clone(&w, "b");
    let b = store(&b_dir);
    assert!(fetch(&b).found);
    {
        let session = Session::open(b_dir.as_std_path()).unwrap();
        let project = session.target(&Target::project());
        for (kind, id) in run.objects.iter().map(|(k, _)| *k).zip(run.id_refs()) {
            assert!(project.remove(&key::object_key(kind, id)).unwrap());
        }
    }
    // A third clone fetched the run before the deletions, values not
    // fetched: it merges them too, and puts nothing back, since a record it
    // never read is not one its plans relied on.
    let c_dir = fresh_clone(&w, "c");
    let c = store(&c_dir);
    assert!(fetch(&c).found);
    assert_eq!(
        c.attest_store()
            .reader()
            .unwrap()
            .object_rows()
            .unwrap()
            .len(),
        4
    );
    push(&b);
    let out = fetch(&c);
    assert!(out.notes.iter().all(|n| !n.contains("put back")), "{out:?}");
    assert!(
        c.attest_store()
            .reader()
            .unwrap()
            .object_rows()
            .unwrap()
            .is_empty()
    );
    assert!(objects(&c, &run.id_refs()).is_empty());

    // The first clone's merge applies the deletions, then puts back the
    // objects its record names, from its own commit before the merge; the
    // state object is in no field and stays deleted.
    let out = fetch(&a);
    assert!(
        out.notes
            .iter()
            .any(|n| n.starts_with("put back 3 object(s)")),
        "{out:?}"
    );
    let mut back = objects(&a, &run.id_refs());
    back.sort();
    assert_eq!(back, named(&run));
    assert!(a.get_objects(&[&run.ids.state]).unwrap().is_empty());
    let got = a.read_units(&[A]).unwrap().remove(0);
    assert_eq!(got.len(), 1, "the record is untouched");

    // Published, the other clone has them again.
    push(&a);
    assert!(fetch(&b).found);
    let mut again = objects(&b, &run.id_refs());
    again.sort();
    assert_eq!(again, named(&run));

    // A second fetch with nothing new puts nothing back.
    let out = fetch(&a);
    assert!(out.notes.iter().all(|n| !n.contains("put back")), "{out:?}");
}

#[test]
fn the_orphan_scan_keeps_every_object_while_a_record_cannot_be_fetched() {
    let w = lazy_world(1);
    let a = store(&w.clones[0]);
    let run = Run3::build(&["src/a.test.ts"]);
    put_run(&a, &run, &hex64(3));
    push(&a);

    let b_dir = fresh_clone(&w, "b");
    let b = store(&b_dir);
    assert!(fetch(&b).found);
    age(&b_dir, &run.id_refs(), OBJECT_GRACE * 2);
    // Offline: the record cannot be fetched, so it might name anything.
    git(
        &b_dir,
        &["config", "remote.meta.url", "/nonexistent/remote.git"],
    );
    assert!(b.orphan_objects().unwrap().is_empty());
    assert_eq!(b.remove_objects(&run.id_refs()).unwrap(), 0);
    assert_eq!(
        b.attest_store()
            .reader()
            .unwrap()
            .object_rows()
            .unwrap()
            .len(),
        4
    );
    // Online, the scan fetches the record first: it names three of them.
    git(&b_dir, &["config", "remote.meta.url", w.remote.as_str()]);
    assert!(b.orphan_objects().unwrap().is_empty());
    assert_eq!(b.remove_objects(&run.id_refs()).unwrap(), 0);
    let rec = b.read_units(&[A]).unwrap().remove(0);
    assert_eq!(rec.len(), 1);
    assert!(rec[0].error.is_none(), "fetched by the scan: {rec:?}");

    // Without the record, the three named objects are orphans; the state
    // object has no referrer a store without columns can see.
    b.remove(rec).unwrap();
    assert_eq!(b.orphan_objects().unwrap(), named(&run));
    assert_eq!(b.remove_objects(&run.id_refs()).unwrap(), 3);
    assert_eq!(objects(&b, &run.id_refs()), vec![run.ids.state.clone()]);
    assert_eq!(b.prune_state_objects(OBJECT_GRACE).unwrap(), 1);
    assert!(objects(&b, &run.id_refs()).is_empty());
    assert_eq!(b.prune_state_objects(Duration::ZERO).unwrap(), 0);
}

#[test]
fn an_idempotent_put_in_a_batch_restarts_the_grace_period() {
    let w = lazy_world(1);
    let dir = &w.clones[0];
    let s = store(dir);
    let run = Run3::build(&["src/a.test.ts"]);
    let batch = s.batch().unwrap();
    assert_eq!(s.put_objects(&run.new_objects()).unwrap(), 4);
    assert_eq!(
        s.put_objects(&run.new_objects()).unwrap(),
        0,
        "in the batch"
    );
    batch.finish().unwrap();
    assert_eq!(objects(&s, &run.id_refs()).len(), 4);

    age(dir, &run.id_refs(), OBJECT_GRACE * 2);
    assert_eq!(s.orphan_objects().unwrap(), named(&run));
    let batch = s.batch().unwrap();
    assert_eq!(s.put_objects(&run.new_objects()).unwrap(), 0);
    batch.finish().unwrap();
    assert!(
        s.orphan_objects().unwrap().is_empty(),
        "the batch's re-put moved every put time to now"
    );
    assert_eq!(s.remove_objects(&run.id_refs()).unwrap(), 0);

    age(dir, &run.id_refs(), OBJECT_GRACE * 2);
    assert_eq!(s.remove_objects(&run.id_refs()).unwrap(), 3);
    assert_eq!(objects(&s, &run.id_refs()), vec![run.ids.state.clone()]);
}

/// Run-state links (2.10): `put_run_state` stores one string value per
/// hint under `vci:run-state:<shape>:<hint>:<state>` on the project target
/// (published by a push like any value); another clone names the run's
/// state object from the record's key alone, with the link not fetched
/// (a promised row) and the state object not fetched either; the state
/// TTL removes the state object and keeps the link while the run has a
/// record here (so the plan can say the state expired); and the link goes
/// with the run's last record, at the next prune.
#[test]
fn a_run_state_link_names_the_state_object_and_goes_with_the_runs_last_record() {
    use vci_store::{KeyHint, RunOf, run_state_key};
    let w = lazy_world(1);
    let a_dir = &w.clones[0];
    let a = store(a_dir);
    let run = Run3::build(&["src/a.test.ts"]);
    let hint = KeyHint {
        issued: 0x6a00_0000,
        tree: Some("0123456789abcdef".into()),
    };
    let batch = a.batch().unwrap();
    a.put_objects(&run.new_objects()).unwrap();
    assert_eq!(
        a.put_run_state(
            &run.ids.shape,
            &[hint.clone(), hint.clone()],
            &run.ids.state
        )
        .unwrap(),
        1,
        "one link per distinct hint"
    );
    let (rec, cols) = run.record(A, 1, 7);
    a.put(&NewAttestation::for_test(A, S1, &hex64(3), Some(&hint), &rec).with_columns(&cols))
        .unwrap();
    batch.finish().unwrap();
    assert_eq!(
        a.put_run_state(&run.ids.shape, std::slice::from_ref(&hint), &run.ids.state)
            .unwrap(),
        0,
        "stored before"
    );
    let link = run_state_key(&run.ids.shape, &hint, &run.ids.state);
    let session = Session::open(a_dir.as_std_path()).unwrap();
    assert_eq!(
        session.target(&Target::project()).get_value(&link).unwrap(),
        Some(MetaValue::String(run.ids.state.clone()))
    );
    drop(session);
    push(&a);

    let b_dir = fresh_clone(&w, "b");
    let b = store(&b_dir);
    assert!(fetch(&b).found);
    let listed = b.list_units(&[A]).unwrap().remove(0);
    assert_eq!(listed.len(), 1);
    let ask = |s: &GitMetaStore, shape: &str| {
        s.run_state_objects(&[RunOf {
            record: &listed[0],
            shape,
        }])
        .unwrap()
    };
    assert_eq!(
        ask(&b, &run.ids.shape),
        vec![Some(run.ids.state.clone())],
        "from the promised link's key"
    );
    assert_eq!(ask(&b, &hex64(9)), vec![None], "another shape: no link");

    // The state TTL takes the state object, not the link: the run's record
    // is still here.
    age(&b_dir, &[&run.ids.state], Duration::from_secs(3 * 86_400));
    assert_eq!(
        b.prune_state_objects(Duration::from_secs(2 * 86_400))
            .unwrap(),
        1
    );
    assert!(objects(&b, &[&run.ids.state]).is_empty());
    assert_eq!(ask(&b, &run.ids.shape), vec![Some(run.ids.state.clone())]);

    // The run's last record gone: the next prune drops the link too.
    b.remove(listed.clone()).unwrap();
    assert_eq!(b.prune_state_objects(Duration::ZERO).unwrap(), 0);
    let left = b
        .attest_store()
        .reader()
        .unwrap()
        .run_state_keys("vci:run-state:")
        .unwrap();
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(ask(&b, &run.ids.shape), vec![None]);
}

/// Put `run`'s objects, its run-state link for `hint` and one record of it
/// carrying `hint` (signer S1, storage key `sk`), in one batch, as `vci run`
/// does.
fn put_run_hinted(s: &GitMetaStore, run: &Run3, hint: &vci_store::KeyHint, sk: &str) {
    let batch = s.batch().unwrap();
    s.put_objects(&run.new_objects()).unwrap();
    s.put_run_state(&run.ids.shape, std::slice::from_ref(hint), &run.ids.state)
        .unwrap();
    let (rec, cols) = run.record(A, 1, 7);
    s.put(&NewAttestation::for_test(A, S1, sk, Some(hint), &rec).with_columns(&cols))
        .unwrap();
    batch.finish().unwrap();
}

/// 2.10.1: a record not fetched yet names its run's objects from keys
/// alone: the shape and state objects of the run-state link its hint
/// carries, and the objects the metadata commit that added it added (the
/// first run's four; the second run's hdr, shape and state, its tables
/// object having been stored before). One prefetch fetches the unit's
/// records and those objects (`Prefetch::UnitsWithObjects`). This store is
/// small, so that prefetch also brings the other run's objects. With
/// nothing of the units left to fetch, a later prefetch fetches nothing.
#[test]
fn a_new_records_run_objects_come_from_keys_and_its_records_round_trip() {
    use vci_store::{KeyHint, hint_segment};
    let w = lazy_world(1);
    let a = store(&w.clones[0]);
    let hint1 = KeyHint {
        issued: 0x6a00_0000,
        tree: Some("0123456789abcdef".into()),
    };
    let run1 = Run3::build(&[A, "src/b.ts"]);
    put_run_hinted(&a, &run1, &hint1, &hex64(3));
    push(&a);
    let f = fresh_clone(&w, "fresh");
    let b = store(&f);
    assert!(fetch(&b).found);

    // A run on another hdr (another tool version), published after b's
    // fetch.
    let mut run2 = Run3::build(&[A, "src/c.ts"]);
    let mut hdr = vci_core::Hdr::decode(&run2.objects[0].1).unwrap();
    hdr.tool_version = "2.10.1".into();
    let bytes = hdr.encode().unwrap();
    run2.ids.hdr = vci_core::objects::hex32(&vci_core::object_id(&bytes));
    run2.objects[0] = (ObjectKind::Hdr, bytes);
    assert_eq!(run2.ids.tables, run1.ids.tables, "one tables object");
    let hint2 = KeyHint {
        issued: 0x6a00_0100,
        tree: Some("fedcba9876543210".into()),
    };
    put_run_hinted(&a, &run2, &hint2, &hex64(4));
    push(&a);
    assert!(fetch(&b).found);

    let listed = b.list_units(&[A]).unwrap().remove(0);
    let of = |h: &KeyHint| {
        listed
            .iter()
            .find(|r| r.key.ends_with(&hint_segment(h)))
            .unwrap()
    };
    let (r1, r2) = (of(&hint1), of(&hint2));
    let sorted = |mut v: Vec<(ObjectKind, String)>| {
        v.sort();
        v
    };
    let got = b.run_objects(&[r1, r2]).unwrap();
    assert_eq!(
        sorted(got[0].clone()),
        sorted(vec![
            (ObjectKind::Hdr, run1.ids.hdr.clone()),
            (ObjectKind::Tables, run1.ids.tables.clone()),
            (ObjectKind::Shape, run1.ids.shape.clone()),
            (ObjectKind::State, run1.ids.state.clone()),
        ]),
        "the first run: its link, and its commit added all four"
    );
    assert_eq!(
        sorted(got[1].clone()),
        sorted(vec![
            (ObjectKind::Hdr, run2.ids.hdr.clone()),
            (ObjectKind::Shape, run2.ids.shape.clone()),
            (ObjectKind::State, run2.ids.state.clone()),
        ]),
        "the second run: its link and what its commit added (not the tables)"
    );

    let fetched = |ids: &[&String]| -> Vec<bool> {
        let rows = b.attest_store().reader().unwrap().object_rows().unwrap();
        ids.iter()
            .map(|id| rows.iter().find(|r| &&r.id == id).unwrap().fetched)
            .collect()
    };
    let two: Vec<&str> = got[1].iter().map(|(_, id)| id.as_str()).collect();
    let h = b
        .prefetch(Prefetch::UnitsWithObjects {
            test_ids: &[A],
            choose: None,
            objects: &two,
        })
        .unwrap();
    assert_eq!(
        (h.resolved, h.unresolved, h.fetched),
        (2, 0, 2),
        "the units' values only: {h:?}"
    );
    assert_eq!(
        fetched(&[&run2.ids.hdr, &run2.ids.shape, &run2.ids.state]),
        [true; 3],
        "with them"
    );
    let one: Vec<&str> = got[0].iter().map(|(_, id)| id.as_str()).collect();
    let h = b
        .prefetch(Prefetch::UnitsWithObjects {
            test_ids: &[A],
            choose: None,
            objects: &one,
        })
        .unwrap();
    assert_eq!(h, vci_store::Hydration::default());
    // This store is small, so the first prefetch already brought every
    // object beside the records. A prefetch with nothing of the units
    // left still fetches nothing of its own.
    assert_eq!(
        fetched(&[&run1.ids.shape, &run1.ids.state]),
        [true; 2],
        "brought beside the first prefetch, not by this one"
    );
}

#[test]
fn run_objects_finds_reused_hdr_via_run_object_links_in_one_round_trip() {
    use vci_store::{KeyHint, hint_segment};
    let w = lazy_world(1);
    let a = store(&w.clones[0]);
    let put_linked = |run: &Run3, hint: &KeyHint, sk: &str| {
        let batch = a.batch().unwrap();
        a.put_objects(&run.new_objects()).unwrap();
        a.put_run_state(&run.ids.shape, std::slice::from_ref(hint), &run.ids.state)
            .unwrap();
        a.put_run_objects(
            std::slice::from_ref(hint),
            S1,
            &[
                (ObjectKind::Hdr, run.ids.hdr.as_str()),
                (ObjectKind::Tables, run.ids.tables.as_str()),
                (ObjectKind::Shape, run.ids.shape.as_str()),
                (ObjectKind::State, run.ids.state.as_str()),
            ],
        )
        .unwrap();
        let (rec, cols) = run.record(A, 1, 7);
        a.put(&NewAttestation::for_test(A, S1, sk, Some(hint), &rec).with_columns(&cols))
            .unwrap();
        batch.finish().unwrap();
    };

    let hint1 = KeyHint {
        issued: 0x6a00_0000,
        tree: Some("0123456789abcdef".into()),
    };
    let run1 = Run3::build(&[A, "src/b.ts"]);
    put_linked(&run1, &hint1, &hex64(11));
    push(&a);

    // Second run on a later commit reusing the EXACT same hdr object:
    // its metadata commit does NOT add the hdr blob, so `objects_added_with`
    // alone cannot find it — only `vci:run-object:` links can.
    let hint2 = KeyHint {
        issued: 0x6a00_0200,
        tree: Some("fedcba9876543210".into()),
    };
    let run2 = Run3::build(&[A, "src/c.ts"]);
    assert_eq!(run2.ids.hdr, run1.ids.hdr, "same hdr reused across runs");
    put_linked(&run2, &hint2, &hex64(12));
    push(&a);

    let f = fresh_clone(&w, "fresh-linked");
    let b = store(&f);
    assert!(fetch(&b).found);

    let listed = b.list_units(&[A]).unwrap().remove(0);
    let r2 = listed
        .iter()
        .find(|r| r.key.ends_with(&hint_segment(&hint2)))
        .unwrap();
    let got = b.run_objects(&[r2]).unwrap();
    assert!(
        got[0].contains(&(ObjectKind::Hdr, run2.ids.hdr.clone())),
        "run_objects must resolve reused hdr via run-object links: {:?}",
        got[0]
    );

    let fetched_hdr = || {
        b.attest_store()
            .reader()
            .unwrap()
            .object_rows()
            .unwrap()
            .into_iter()
            .find(|r| r.id == run2.ids.hdr)
            .unwrap()
            .fetched
    };
    assert!(
        !fetched_hdr(),
        "reused hdr starts promised on partial clone"
    );

    let hdr_ids: Vec<&str> = got[0]
        .iter()
        .filter(|(k, _)| *k == ObjectKind::Hdr)
        .map(|(_, id)| id.as_str())
        .collect();
    let h = b
        .prefetch(Prefetch::UnitsWithObjects {
            test_ids: &[A],
            choose: None,
            objects: &hdr_ids,
        })
        .unwrap();
    assert_eq!(h.unresolved, 0);
    assert!(
        fetched_hdr(),
        "reused hdr must be hydrated alongside unit envelopes in Prefetch::UnitsWithObjects"
    );
    let objs = b.get_objects(&hdr_ids).unwrap();
    assert_eq!(objs.len(), 1);
    assert_eq!(objs[0].id, run2.ids.hdr);
    let second = b.prefetch(Prefetch::Objects { ids: &hdr_ids }).unwrap();
    assert_eq!(
        second,
        vci_store::Hydration::default(),
        "no second fetch needed once hdr was hydrated beside units"
    );
}

#[test]
fn prune_orphan_objects_with_referenced_matches_orphan_scan_and_respects_grace() {
    let w = lazy_world(1);
    let dir = &w.clones[0];
    let s = store(dir);
    let run1 = Run3::build(&[A]);
    let run2 = Run3::build(&[A, "src/b.test.ts"]);
    let sk2 = hex64(0x22);
    put_run(&s, &run1, &hex64(0x11));
    put_run(&s, &run2, &sk2);

    // Within OBJECT_GRACE: even unreferenced objects are kept.
    let empty = BTreeSet::new();
    let (ids, removed) = s
        .prune_orphan_objects_with_referenced(&empty, false)
        .unwrap();
    assert!(ids.is_empty() && removed == 0);

    // Age both runs' objects past OBJECT_GRACE, then drop run2's record.
    age(dir, &run1.id_refs(), OBJECT_GRACE * 2);
    age(dir, &run2.id_refs(), OBJECT_GRACE * 2);
    let rec2: Vec<_> = s
        .read_units(&[A])
        .unwrap()
        .remove(0)
        .into_iter()
        .filter(|e| e.key.contains(&sk2))
        .collect();
    assert_eq!(rec2.len(), 1);
    s.remove(rec2).unwrap();

    // Only run1's named objects are referenced; run2's exclusive objects are orphans.
    let ref1: BTreeSet<String> = named(&run1).into_iter().collect();
    let expected = s.orphan_objects().unwrap();
    assert!(!expected.is_empty());

    // Dry run returns the exact same sorted ids without removing anything.
    let (dry_ids, dry_removed) = s.prune_orphan_objects_with_referenced(&ref1, true).unwrap();
    assert_eq!(dry_ids, expected);
    assert_eq!(dry_removed, 0);
    assert_eq!(s.orphan_objects().unwrap(), expected);

    // Real run removes those exact objects in one session, keeping run1's
    // objects and every state object untouched.
    let (real_ids, real_removed) = s
        .prune_orphan_objects_with_referenced(&ref1, false)
        .unwrap();
    assert_eq!(real_ids, expected);
    assert_eq!(real_removed, expected.len());
    assert!(s.orphan_objects().unwrap().is_empty());
    assert_eq!(objects(&s, &run1.id_refs()).len(), 4);
    assert!(s.get_objects(&[&run2.ids.state]).unwrap().len() == 1);

    // Remove run1's record too and test single-scan `prune_orphan_objects`.
    let rec1 = s.read_units(&["src/a.test.ts"]).unwrap().remove(0);
    s.remove(rec1).unwrap();
    let expected1 = s.orphan_objects().unwrap();
    assert_eq!(expected1, named(&run1));
    let (dry1, n_dry1) = s.prune_orphan_objects(true).unwrap();
    assert_eq!((dry1, n_dry1), (expected1.clone(), 0));
    let (real1, n_real1) = s.prune_orphan_objects(false).unwrap();
    assert_eq!((real1, n_real1), (expected1.clone(), expected1.len()));
    assert!(s.orphan_objects().unwrap().is_empty());
}
