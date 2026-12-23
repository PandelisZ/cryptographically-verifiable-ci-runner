//! Which format-3 objects and run links a push removes, decided from keys
//! and local data alone (vci 2.11, [`vci_store::AttestationStore::collect_objects`]).
//!
//! # The rule
//!
//! A run writes, in the batch that stores its records, a run-object link
//! `vci:run-object:<hint>:<signer>:<kind>:<id>` ([`vci_store::run_object_key`])
//! for each of its objects (hdr, tables, shape, state) and each key hint its
//! records carry, whether it put the object or found it stored. A record
//! names only objects of its own run (its statement's hdr and tables, its
//! descriptor's shape; the plan finds its state through the run-state link
//! of its hint), so the objects a record whose key carries `(hint, signer)`
//! may name are among those the links of `(hint, signer)` name: its run's
//! **family** of links. Then, from keys alone:
//!
//! * a family is **live** while some record's key carries its hint and
//!   signer, or while its hint was issued less than [`run_grace_secs`] ago
//!   (an hour: a run still storing outside a batch, which writes its links
//!   before its records);
//! * a record whose `(hint, signer)` has no family (a vci before 2.11, or a
//!   key without a hint) is **legacy**: it may name any object;
//! * an object is **named** when a live family's link, or a run-state link
//!   of a hint some record carries, names it, or when a legacy record's
//!   value, read here, names it;
//! * an hdr, tables or shape object nothing names goes, unless a legacy
//!   record's value is not here (or cannot be read, or there are more than
//!   [`LEGACY_READS_MAX`] to read): then none goes;
//! * a state object goes when nothing names it, or when the newest live
//!   link that names it was issued longer ago than the state TTL (`[store]
//!   explain_hashes_days`); legacy records do not keep one (a record finds
//!   its state only through a run-state link);
//! * a run link goes when its family (its hint, for a run-state link) is
//!   not live.
//!
//! The objects and links chosen are removed only when their row was last
//! put or fetched before the collection began (checked in the delete's
//! write transaction), so a run beside it that names an object again (an
//! idempotent put moves the row's time to now) keeps it. A record pushed
//! by another clone after this one fetched names objects through its own
//! links: the merge of the push puts back an object this clone removed that
//! a live family names, fetching its value from the remote when it is not
//! here, and, while a legacy record whose value is not here is in the store
//! (one a vci before 2.11 published since), every object this clone removed
//! that the remote still holds ([`crate::AttestStore`]'s put-back of
//! objects).
//!
//! Not covered: a family is a key hint (one-second resolution, a tree) and a
//! signer, so a legacy record signed by the same key on the same tree in the
//! same second as a 2.11 run counts as that run's, and an object only it
//! names can go (its unit runs once). Telling them apart needs a key per
//! record or a record key older readers cannot parse.

use std::collections::{BTreeMap, BTreeSet};

use vci_core::ObjectKind;
use vci_store::key::object_key;

use crate::meta::ObjectRow;

/// How long after its hint's issue time a family counts as live without
/// a record, by default: a run that stores outside a batch (only the first
/// one into a repository without a store) puts its links before its
/// records. Inside a batch the links and the records are one transaction,
/// and a row written after a collection began is never removed by it.
pub const RUN_GRACE_SECS: i64 = 60 * 60;

/// [`RUN_GRACE_SECS`], or `VCI_STORE_RUN_GRACE_SECS` (tests).
pub fn run_grace_secs() -> i64 {
    std::env::var("VCI_STORE_RUN_GRACE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map_or(RUN_GRACE_SECS, |v| v.max(0))
}

/// The most legacy record values a collection reads (local reads only,
/// never a fetch); with more, the legacy records are not read and keep
/// every hdr, tables and shape object.
pub const LEGACY_READS_MAX: usize = 10_000;

/// [`LEGACY_READS_MAX`], or `VCI_STORE_LEGACY_READS_MAX` (tests).
pub fn legacy_reads_max() -> usize {
    std::env::var("VCI_STORE_LEGACY_READS_MAX")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(LEGACY_READS_MAX)
}

/// The most objects and links one collection removes (`VCI_STORE_REMOVALS_MAX`
/// in tests): each becomes a changed entry and a deletion record of the
/// push, so the first collection of a large store (vex's of 14 November:
/// about 44,000 objects and as many links) is spread over several pushes
/// of a second or so each instead of one that serializes 110,000 entries
/// (about 30 s).
pub const REMOVALS_MAX: usize = 10_000;

/// [`REMOVALS_MAX`], or `VCI_STORE_REMOVALS_MAX` (at least 1).
pub fn removals_max() -> usize {
    std::env::var("VCI_STORE_REMOVALS_MAX")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(REMOVALS_MAX, |v| v.max(1))
}

/// Keep at most `max` of what `d` removes, hdr, tables and shape objects
/// first, then state objects, then links (each in key order, so that
/// clones collecting at once choose the same ones); how many were left
/// for a later collection. Leaving any of them is safe: what is named is
/// decided again at each collection, from what remains.
pub fn cap(d: &mut Decision, max: usize) -> usize {
    let mut room = max;
    let mut deferred = 0;
    for v in [&mut d.objects, &mut d.state, &mut d.links] {
        if v.len() > room {
            deferred += v.len() - room;
            v.truncate(room);
        }
        room -= v.len();
    }
    deferred
}

/// What the store holds, as keys (values not read).
#[derive(Debug, Default)]
pub struct Keys {
    /// Every attestation key and whether its value is not here (promised).
    pub records: Vec<(String, bool)>,
    /// Every run-object link's key.
    pub run_object_links: Vec<String>,
    /// Every run-state link's key.
    pub run_state_links: Vec<String>,
    /// Every object row.
    pub objects: Vec<ObjectRow>,
}

/// What a collection removes, as `project` keys, and what it found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// hdr, tables and shape objects.
    pub objects: Vec<String>,
    /// State objects.
    pub state: Vec<String>,
    /// Run-object and run-state links.
    pub links: Vec<String>,
    /// Legacy records (see the module docs).
    pub legacy: usize,
    /// Legacy records whose value is not here.
    pub legacy_unread: usize,
    /// Whether the legacy records keep every hdr, tables and shape object.
    pub blocked: bool,
}

/// The objects the legacy records name, from their values read here:
/// `None` when one cannot be decided (it may name any object).
pub type LegacyNames = Option<BTreeSet<String>>;

/// Decide what to remove (see the module docs). `now` is in seconds,
/// `state_ttl_secs` the state TTL, `grace_secs` [`run_grace_secs`]; `read_legacy` reads the values of the
/// legacy records (all here) and returns the objects they name, or `None`.
pub fn decide(
    keys: &Keys,
    now: i64,
    state_ttl_secs: i64,
    grace_secs: i64,
    read_legacy: impl FnOnce(&[&str]) -> LegacyNames,
) -> Decision {
    let mut out = Decision::default();
    // The families of links, and the record families and hints.
    let mut families: BTreeSet<(&str, &str)> = BTreeSet::new();
    let links: Vec<(&str, &str, &str, ObjectKind, &str)> = keys
        .run_object_links
        .iter()
        .filter_map(|k| {
            let (hint, signer, kind, id) = vci_store::parse_run_object_key(k)?;
            families.insert((hint, signer));
            Some((k.as_str(), hint, signer, kind, id))
        })
        .collect();
    let mut record_families: BTreeSet<(String, &str)> = BTreeSet::new();
    let mut record_hints: BTreeSet<String> = BTreeSet::new();
    let mut legacy: Vec<(&str, bool)> = Vec::new();
    for (key, promised) in &keys.records {
        let Some((_, signer, _)) = vci_store::parse_key(key) else {
            continue;
        };
        match vci_store::parse_key_hint(key) {
            Some(h) => {
                let seg = vci_store::hint_segment(&h);
                if !families.contains(&(seg.as_str(), signer)) {
                    legacy.push((key, *promised));
                }
                record_families.insert((seg.clone(), signer));
                record_hints.insert(seg);
            }
            None => legacy.push((key, *promised)),
        }
    }
    let recent = |seg: &str| hint_issued(seg).is_some_and(|t| t > now - grace_secs);
    let live = |hint: &str, signer: &str| {
        record_families.contains(&(hint.to_owned(), signer)) || recent(hint)
    };
    // What the live links name, with the newest issue time of a live link
    // naming each state object.
    let mut named: BTreeSet<&str> = BTreeSet::new();
    let mut state_newest: BTreeMap<&str, i64> = BTreeMap::new();
    for (key, hint, signer, kind, id) in &links {
        if live(hint, signer) {
            named.insert(id);
            if *kind == ObjectKind::State {
                note_state(&mut state_newest, id, hint);
            }
        } else {
            out.links.push((*key).to_owned());
        }
    }
    for key in &keys.run_state_links {
        let Some((shape, hint, state)) = vci_store::parse_run_state_key(key) else {
            continue;
        };
        let seg = vci_store::hint_segment(&hint);
        if record_hints.contains(&seg) || recent(&seg) {
            named.insert(shape);
            named.insert(state);
            note_state(&mut state_newest, state, &seg);
        } else {
            out.links.push(key.clone());
        }
    }
    // The legacy records: read here, or keeping every hdr, tables and shape.
    // Skip `read_legacy` completely when every non-state object is already
    // named by a live link: no non-state object is a candidate for removal.
    out.legacy = legacy.len();
    out.legacy_unread = legacy.iter().filter(|(_, p)| *p).count();
    let has_unnamed_non_state = keys
        .objects
        .iter()
        .any(|o| o.kind != ObjectKind::State && !named.contains(o.id.as_str()));
    let legacy_names: LegacyNames = if legacy.is_empty() {
        Some(BTreeSet::new())
    } else if out.legacy_unread > 0 || legacy.len() > legacy_reads_max() {
        None
    } else if !has_unnamed_non_state {
        Some(BTreeSet::new())
    } else {
        let ks: Vec<&str> = legacy.iter().map(|(k, _)| *k).collect();
        read_legacy(&ks)
    };
    out.blocked = legacy_names.is_none();
    let state_cutoff = now.saturating_sub(state_ttl_secs);
    for o in &keys.objects {
        if o.kind == ObjectKind::State {
            let aged = state_newest
                .get(o.id.as_str())
                .is_none_or(|t| *t < state_cutoff);
            if aged {
                out.state.push(object_key(o.kind, &o.id));
            }
            continue;
        }
        let Some(legacy) = &legacy_names else {
            continue;
        };
        if !named.contains(o.id.as_str()) && !legacy.contains(&o.id) {
            out.objects.push(object_key(o.kind, &o.id));
        }
    }
    out.objects.sort();
    out.state.sort();
    out.links.sort();
    out
}

/// Note that a live link issued at `hint` names the state object `id`.
fn note_state<'a>(map: &mut BTreeMap<&'a str, i64>, id: &'a str, hint: &str) {
    let t = hint_issued(hint).unwrap_or(i64::MAX);
    let e = map.entry(id).or_insert(i64::MIN);
    *e = (*e).max(t);
}

/// The issue time (seconds) a hint segment (`<issued hex>.<tree>`) gives.
fn hint_issued(seg: &str) -> Option<i64> {
    let (issued, _) = seg.split_once('.')?;
    i64::from_str_radix(issued, 16).ok()
}

/// The records that have no family of run-object links (see [`decide`]:
/// legacy) and no value here: each may name any object. `records` as
/// [`Keys::records`], `links` as [`Keys::run_object_links`].
pub fn unread_legacy<'a>(records: &'a [(String, bool)], links: &[String]) -> BTreeSet<&'a str> {
    let families: BTreeSet<(&str, &str)> = links
        .iter()
        .filter_map(|k| {
            let (hint, signer, _, _) = vci_store::parse_run_object_key(k)?;
            Some((hint, signer))
        })
        .collect();
    records
        .iter()
        .filter(|(_, promised)| *promised)
        .filter(|(key, _)| {
            let Some((_, signer, _)) = vci_store::parse_key(key) else {
                return false;
            };
            vci_store::parse_key_hint(key)
                .is_none_or(|h| !families.contains(&(vci_store::hint_segment(&h).as_str(), signer)))
        })
        .map(|(k, _)| k.as_str())
        .collect()
}

/// The ids of the objects the live families name, and the shape and state
/// of each run-state link whose hint a record carries (the merge's put-back
/// of objects, key-only): see [`decide`].
pub fn live_named(keys: &Keys, now: i64, grace_secs: i64) -> BTreeSet<String> {
    let mut record_families: BTreeSet<(String, String)> = BTreeSet::new();
    let mut record_hints: BTreeSet<String> = BTreeSet::new();
    for (key, _) in &keys.records {
        let (Some((_, signer, _)), Some(h)) =
            (vci_store::parse_key(key), vci_store::parse_key_hint(key))
        else {
            continue;
        };
        let seg = vci_store::hint_segment(&h);
        record_families.insert((seg.clone(), signer.to_owned()));
        record_hints.insert(seg);
    }
    let recent = |seg: &str| hint_issued(seg).is_some_and(|t| t > now - grace_secs);
    let mut out = BTreeSet::new();
    for k in &keys.run_object_links {
        if let Some((hint, signer, _, id)) = vci_store::parse_run_object_key(k)
            && (record_families.contains(&(hint.to_owned(), signer.to_owned())) || recent(hint))
        {
            out.insert(id.to_owned());
        }
    }
    for k in &keys.run_state_links {
        if let Some((shape, hint, state)) = vci_store::parse_run_state_key(k) {
            let seg = vci_store::hint_segment(&hint);
            if record_hints.contains(&seg) || recent(&seg) {
                out.insert(shape.to_owned());
                out.insert(state.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vci_store::{KeyHint, attestation_key_hinted, run_object_key, run_state_key};

    const NOW: i64 = 2_000_000_000;
    const DAY: i64 = 86_400;
    const SIGNER: &str = "0123456789abcdef";
    const OTHER: &str = "fedcba9876543210";

    fn id(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn hint(issued: i64) -> KeyHint {
        KeyHint {
            issued,
            tree: Some("aaaaaaaaaaaaaaaa".to_owned()),
        }
    }

    fn record(unit: char, signer: &str, issued: i64) -> String {
        attestation_key_hinted(&unit.to_string().repeat(64), signer, "bb", &hint(issued))
    }

    fn row(kind: ObjectKind, c: char) -> ObjectRow {
        ObjectRow {
            kind,
            id: id(c),
            put_at: 0,
            fetched: true,
        }
    }

    /// A run issued at `issued` by `signer`, naming hdr `h`, tables `t`,
    /// shape `s` and state `st`.
    fn links(issued: i64, signer: &str, objs: &[(ObjectKind, char)]) -> Vec<String> {
        objs.iter()
            .map(|(k, c)| run_object_key(&hint(issued), signer, *k, &id(*c)))
            .collect()
    }

    fn all_rows() -> Vec<ObjectRow> {
        vec![
            row(ObjectKind::Hdr, '1'),
            row(ObjectKind::Hdr, '2'),
            row(ObjectKind::Tables, '3'),
            row(ObjectKind::Shape, '4'),
            row(ObjectKind::Shape, '5'),
            row(ObjectKind::State, '6'),
            row(ObjectKind::State, '7'),
        ]
    }

    fn run_a() -> Vec<String> {
        links(
            NOW - 3 * DAY,
            SIGNER,
            &[
                (ObjectKind::Hdr, '1'),
                (ObjectKind::Tables, '3'),
                (ObjectKind::Shape, '4'),
                (ObjectKind::State, '6'),
            ],
        )
    }

    fn run_b() -> Vec<String> {
        // Names the tables again (content-addressed: the same object).
        links(
            NOW - 2 * DAY,
            SIGNER,
            &[
                (ObjectKind::Hdr, '2'),
                (ObjectKind::Tables, '3'),
                (ObjectKind::Shape, '5'),
                (ObjectKind::State, '7'),
            ],
        )
    }

    fn never(_: &[&str]) -> LegacyNames {
        panic!("no legacy record to read")
    }

    #[test]
    fn a_run_without_records_leaves_its_objects_unless_another_live_run_names_them() {
        let mut ls = run_a();
        ls.extend(run_b());
        let keys = Keys {
            // Only run b has a record left.
            records: vec![(record('c', SIGNER, NOW - 2 * DAY), true)],
            run_object_links: ls,
            run_state_links: vec![],
            objects: all_rows(),
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, never);
        assert_eq!(
            d.objects,
            vec![
                object_key(ObjectKind::Hdr, &id('1')),
                object_key(ObjectKind::Shape, &id('4'))
            ],
            "the tables run b names again stay"
        );
        assert_eq!(d.state, vec![object_key(ObjectKind::State, &id('6'))]);
        assert_eq!(d.links.len(), 4, "run a's links");
        assert!(d.links.iter().all(|l| run_a().contains(l)));
        assert!(!d.blocked);
    }

    #[test]
    fn a_family_is_its_hint_and_signer() {
        // A record of run a's hint by another signer does not keep run a.
        let keys = Keys {
            records: vec![(record('c', OTHER, NOW - 3 * DAY), true)],
            run_object_links: run_a(),
            run_state_links: vec![],
            objects: all_rows(),
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |_| None);
        // That record is legacy (no family of its own) and not here: it
        // keeps every hdr, tables and shape object.
        assert!(d.blocked);
        assert_eq!((d.legacy, d.legacy_unread), (1, 1));
        assert!(d.objects.is_empty());
        // State objects are kept only by links: both go.
        assert_eq!(d.state.len(), 2);
    }

    #[test]
    fn legacy_records_read_here_name_what_they_keep() {
        let legacy_key = record('d', SIGNER, NOW - 9 * DAY);
        let keys = Keys {
            records: vec![(legacy_key.clone(), false)],
            run_object_links: vec![],
            run_state_links: vec![],
            objects: all_rows(),
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |ks| {
            assert_eq!(ks, [legacy_key.as_str()]);
            Some([id('2'), id('3'), id('5')].into_iter().collect())
        });
        assert_eq!(
            d.objects,
            vec![
                object_key(ObjectKind::Hdr, &id('1')),
                object_key(ObjectKind::Shape, &id('4'))
            ]
        );
        // One that cannot be decided keeps them all.
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |_| None);
        assert!(d.blocked && d.objects.is_empty());
    }

    #[test]
    fn a_legacy_run_state_link_keeps_its_shape_and_state_while_its_hint_has_a_record() {
        let k = record('d', SIGNER, NOW - 3 * DAY);
        let keys = Keys {
            records: vec![(k, false)],
            run_object_links: vec![],
            run_state_links: vec![run_state_key(&id('4'), &hint(NOW - 3 * DAY), &id('6'))],
            objects: all_rows(),
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |_| {
            Some(BTreeSet::from([id('1'), id('3')]))
        });
        assert_eq!(
            d.objects,
            vec![
                object_key(ObjectKind::Hdr, &id('2')),
                object_key(ObjectKind::Shape, &id('5'))
            ]
        );
        assert_eq!(d.state, vec![object_key(ObjectKind::State, &id('7'))]);
        assert!(d.links.is_empty());
        // With a state TTL of two days, the run's state is aged.
        let d = decide(&keys, NOW, 2 * DAY, RUN_GRACE_SECS, |_| {
            Some(BTreeSet::from([id('1'), id('3')]))
        });
        assert_eq!(d.state.len(), 2);
    }

    #[test]
    fn a_recent_run_without_records_is_live() {
        // Its records may not be stored yet.
        let ls = links(NOW - 60, SIGNER, &[(ObjectKind::Hdr, '1')]);
        let keys = Keys {
            records: vec![],
            run_object_links: ls,
            run_state_links: vec![],
            objects: vec![row(ObjectKind::Hdr, '1')],
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, never);
        assert!(d.objects.is_empty() && d.links.is_empty(), "{d:?}");
    }

    #[test]
    fn a_cap_keeps_the_first_objects_then_state_then_links() {
        let mut d = Decision {
            objects: vec!["o1".into(), "o2".into()],
            state: vec!["s1".into(), "s2".into()],
            links: vec!["l1".into()],
            ..Decision::default()
        };
        assert_eq!(cap(&mut d, 3), 2);
        assert_eq!(d.objects, ["o1", "o2"]);
        assert_eq!(d.state, ["s1"]);
        assert!(d.links.is_empty());
        let mut d = Decision {
            objects: vec!["o1".into()],
            ..Decision::default()
        };
        assert_eq!(cap(&mut d, 10_000), 0);
        assert_eq!(d.objects, ["o1"]);
    }

    #[test]
    fn unread_legacy_counts_promised_records_without_a_family() {
        let linked = record('a', SIGNER, NOW - DAY);
        let mut keys = Keys {
            records: vec![(linked, true), (record('b', SIGNER, NOW - 2 * DAY), false)],
            run_object_links: links(NOW - DAY, SIGNER, &[(ObjectKind::Hdr, '1')]),
            ..Keys::default()
        };
        let unread = |k: &Keys| unread_legacy(&k.records, &k.run_object_links).len();
        assert_eq!(unread(&keys), 0, "b's value is here");
        keys.records.push((record('c', OTHER, NOW - DAY), true));
        assert_eq!(unread(&keys), 1, "c's signer has no family");
    }

    #[test]
    fn a_key_without_a_hint_is_legacy() {
        let k = vci_store::attestation_key(&"e".repeat(64), SIGNER, "bb");
        let keys = Keys {
            records: vec![(k, true)],
            run_object_links: vec![],
            run_state_links: vec![],
            objects: all_rows(),
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, never);
        assert!(d.blocked && d.objects.is_empty());
        assert_eq!(d.legacy, 1);
    }

    #[test]
    fn live_named_is_what_the_live_families_name() {
        let mut ls = run_a();
        ls.extend(run_b());
        let keys = Keys {
            records: vec![(record('c', SIGNER, NOW - 2 * DAY), true)],
            run_object_links: ls,
            run_state_links: vec![],
            objects: vec![],
        };
        let named = live_named(&keys, NOW, RUN_GRACE_SECS);
        assert_eq!(named, BTreeSet::from([id('2'), id('3'), id('5'), id('7')]));
    }

    #[test]
    fn decide_skips_read_legacy_when_all_non_state_objects_are_named() {
        // Legacy records exist and are local, an aged state object and dead
        // links exist, but every non-state object is already named by a live
        // run's links -> `read_legacy` must never be invoked.
        let legacy_key = record('d', SIGNER, NOW - 9 * DAY);
        let dead_links = links(NOW - 10 * DAY, OTHER, &[(ObjectKind::State, '6')]);
        let mut all_links = run_b();
        all_links.extend(dead_links.clone());
        let keys = Keys {
            records: vec![
                (record('c', SIGNER, NOW - 2 * DAY), true),
                (legacy_key, false),
            ],
            run_object_links: all_links,
            run_state_links: vec![],
            objects: vec![
                row(ObjectKind::Hdr, '2'),
                row(ObjectKind::Tables, '3'),
                row(ObjectKind::Shape, '5'),
                row(ObjectKind::State, '6'),
                row(ObjectKind::State, '7'),
            ],
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, never);
        assert_eq!(
            d,
            Decision {
                objects: vec![],
                state: vec![object_key(ObjectKind::State, &id('6'))],
                links: dead_links,
                legacy: 1,
                legacy_unread: 0,
                blocked: false,
            }
        );
    }

    #[test]
    fn decide_preserves_blocked_when_legacy_unread_even_if_all_non_state_named() {
        let legacy_key = record('d', SIGNER, NOW - 9 * DAY);
        let keys = Keys {
            records: vec![
                (record('c', SIGNER, NOW - 2 * DAY), true),
                (legacy_key, true),
            ],
            run_object_links: run_b(),
            run_state_links: vec![],
            objects: vec![
                row(ObjectKind::Hdr, '2'),
                row(ObjectKind::Tables, '3'),
                row(ObjectKind::Shape, '5'),
                row(ObjectKind::State, '6'),
                row(ObjectKind::State, '7'),
            ],
        };
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, never);
        assert_eq!(
            d,
            Decision {
                objects: vec![],
                state: vec![object_key(ObjectKind::State, &id('6'))],
                links: vec![],
                legacy: 1,
                legacy_unread: 1,
                blocked: true,
            }
        );
    }

    #[test]
    fn decide_calls_read_legacy_when_any_non_state_object_is_unnamed() {
        let legacy_key = record('d', SIGNER, NOW - 9 * DAY);
        let keys = Keys {
            records: vec![
                (record('c', SIGNER, NOW - 2 * DAY), true),
                (legacy_key.clone(), false),
            ],
            run_object_links: run_b(),
            run_state_links: vec![],
            objects: all_rows(),
        };
        // Legacy record names hdr '1' (not named by run_b), leaves shape '4' unnamed.
        let mut called = 0usize;
        let d = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |ks| {
            called += 1;
            assert_eq!(ks, [legacy_key.as_str()]);
            Some(BTreeSet::from([id('1')]))
        });
        assert_eq!(called, 1);
        assert_eq!(
            d,
            Decision {
                objects: vec![object_key(ObjectKind::Shape, &id('4'))],
                state: vec![object_key(ObjectKind::State, &id('6'))],
                links: vec![],
                legacy: 1,
                legacy_unread: 0,
                blocked: false,
            }
        );

        // Unreadable/corrupt legacy record returns None -> blocked=true,
        // non-state objects kept, state objects still aged out.
        let mut called_blocked = 0usize;
        let d_blocked = decide(&keys, NOW, 7 * DAY, RUN_GRACE_SECS, |ks| {
            called_blocked += 1;
            assert_eq!(ks, [legacy_key.as_str()]);
            None
        });
        assert_eq!(called_blocked, 1);
        assert_eq!(
            d_blocked,
            Decision {
                objects: vec![],
                state: vec![object_key(ObjectKind::State, &id('6'))],
                links: vec![],
                legacy: 1,
                legacy_unread: 0,
                blocked: true,
            }
        );
    }
}
