//! The PostgreSQL backend's own tests (store plan step C, tests 1 to 15,
//! then the format-3 tests 16 to 23 of STORE-V2 section 2.1).
//!
//! Tests 1 and 2 need no server. The others need one
//! (`VCI_TEST_POSTGRES_URL`, see `common`) and are skipped, saying so,
//! without it.

mod common;

use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use common::{cx, cx_for, pg, selection};
use vci_core::ObjectKind;
use vci_store::conformance::scenarios::Run3;
use vci_store::select::{Secret, Source, Sourced};
use vci_store::{
    AttestationStore, Columns, KeyHint, ManifestRef, NewAttestation, NewObject, OBJECT_GRACE,
    Prefetch, StoreError, StoreStatus, StoredEnvelope, ValueState, key,
};
use vci_store_postgres::{Finish, PgStore};

const S1: &str = "1111111111111111";
const S2: &str = "2222222222222222";
const UNIT_A: &str = "src/a.test.ts";
const UNIT_B: &str = "src/b.test.ts";
const UNIT_C: &str = "rust/core#test:it";
const UNIT_ROOT: &str = ".";
const TREE: &str = "0123456789abcdef";

fn hex64(seed: usize) -> String {
    format!("{seed:064x}")
}

fn hint(issued: i64) -> KeyHint {
    KeyHint {
        issued,
        tree: Some(TREE.to_owned()),
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// A DSSE-shaped envelope whose payload references `manifest_root`
/// (`predicate.manifestRef`; `None` writes `null`, an inline manifest).
fn envelope(manifest_root: Option<&str>, pad: usize) -> Vec<u8> {
    let payload = serde_json::json!({
        "predicate": {"manifestRef": manifest_root},
        "pad": "p".repeat(pad),
    });
    serde_json::json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": b64(payload.to_string().as_bytes()),
        "signatures": [],
    })
    .to_string()
    .into_bytes()
}

/// Compact manifest bytes (only `v` and `base` are read by the store).
fn manifest(tag: &str, base: Option<&str>) -> Vec<u8> {
    let mut m = serde_json::json!({"v": 2, "entries": [], "externals": [], "env": [], "tag": tag});
    if let Some(b) = base {
        m["base"] = serde_json::Value::String(b.to_owned());
    }
    m.to_string().into_bytes()
}

fn keys(l: &[StoredEnvelope]) -> Vec<String> {
    l.iter().map(|e| e.key.clone()).collect()
}

fn read_bytes(s: &PgStore, id: &str) -> Vec<(String, Vec<u8>)> {
    let mut l = s.list_units(&[id]).unwrap().remove(0);
    for e in &l {
        assert_eq!(e.state(), ValueState::Unread, "listings are key-only");
    }
    let mut refs: Vec<&mut StoredEnvelope> = l.iter_mut().collect();
    s.read_values(&mut refs).unwrap();
    l.into_iter().map(|e| (e.key, e.bytes)).collect()
}

fn root_ref(bytes: &[u8]) -> String {
    match key::envelope_manifest_ref(bytes) {
        ManifestRef::Root(r) => r,
        other => panic!("no manifest root: {other:?}"),
    }
}

// ---- 1, 2: no server ---------------------------------------------------------------

/// Test 1: a closed port fails within the connect timeout, then at once,
/// and no text shows the password.
#[test]
fn an_unreachable_server_fails_fast_and_shows_no_secret() {
    let mut sel = selection("postgres://u:s3cret-c@127.0.0.1:1/x", "vci", "t");
    sel.connect_timeout = Sourced {
        value: Duration::from_secs(1),
        source: Source::Env("VCI_STORE_CONNECT_TIMEOUT_SECS"),
    };
    let s = PgStore::open(&sel, &cx()).unwrap();
    let t = Instant::now();
    let first = s.list_units(&[UNIT_A]).unwrap_err();
    assert!(
        matches!(
            first,
            StoreError::Unavailable { .. } | StoreError::Timeout { .. }
        ),
        "{first:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let t = Instant::now();
    let mut texts = vec![first.to_string(), format!("{first:?}")];
    for _ in 0..40 {
        let e = s.list_units(&[UNIT_A]).unwrap_err();
        assert!(matches!(e, StoreError::Unavailable { .. }), "{e:?}");
        texts.push(e.to_string());
    }
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    assert!(s.passing_on(TREE).is_empty());
    assert!(!s.flag("plan:natives:p"));
    s.remember_passing(TREE, &[(key::test_key(UNIT_A), hex64(1))]);
    s.set_flag("plan:natives:p");
    s.warm();
    let env = envelope(None, 10);
    let errors = [
        s.status().map(|_| ()),
        s.list_all().map(|_| ()),
        s.count().map(|_| ()),
        s.manifest(&hex64(1)).map(|_| ()),
        s.manifest_roots().map(|_| ()),
        s.put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), &env)
            .map(|_| ()),
        s.put_manifest(&hex64(1), &manifest("m", None)).map(|_| ()),
        s.remove_manifests(&[&hex64(1)]).map(|_| ()),
        s.orphan_manifests(&[&hex64(1)]).map(|_| ()),
        s.batch().map(|_| ()),
        s.prefetch(Prefetch::Units {
            test_ids: &[UNIT_A],
            choose: None,
        })
        .map(|_| ()),
    ];
    for e in errors {
        let e = e.expect_err("every call fails");
        texts.push(e.to_string());
        texts.push(format!("{e:?}"));
    }
    texts.push(format!("{s:?}"));
    texts.push(s.location());
    for t in &texts {
        assert!(!t.contains("s3cret-c"), "the password shows in {t:?}");
    }
    assert!(
        s.location()
            .starts_with("postgres://***@127.0.0.1:1/x schema vci namespace t")
    );
}

/// A peer that accepts connections and never answers (a frozen server, a
/// stuck proxy, another service on the port): the whole connection,
/// startup and TLS request included, is bounded by the connect timeout,
/// and the breaker then answers every call at once.
#[test]
fn a_server_that_never_answers_is_given_up_on_in_time() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for c in listener.incoming() {
            // Keep each connection open, unread and unanswered.
            held.push(c);
        }
    });
    for mode in ["?sslmode=disable", "", "?sslmode=require"] {
        let url = format!("postgres://u:s3cret-silent@127.0.0.1:{port}/x{mode}");
        let mut sel = selection(&url, "vci", "t");
        sel.connect_timeout = Sourced {
            value: Duration::from_secs(1),
            source: Source::Env("VCI_STORE_CONNECT_TIMEOUT_SECS"),
        };
        let s = PgStore::open(&sel, &cx()).unwrap();
        let t = Instant::now();
        let first = s.list_units(&[UNIT_A]).unwrap_err();
        assert!(
            matches!(first, StoreError::Timeout { .. }),
            "{mode}: {first:?}"
        );
        assert!(
            t.elapsed() < Duration::from_secs(3),
            "{mode}: {:?}",
            t.elapsed()
        );
        let t = Instant::now();
        for _ in 0..20 {
            let e = s.status().unwrap_err();
            assert!(matches!(e, StoreError::Unavailable { .. }), "{e:?}");
            assert!(!e.to_string().contains("s3cret-silent"), "{e}");
        }
        assert!(
            s.put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), b"x")
                .is_err()
        );
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        assert!(!first.to_string().contains("s3cret-silent"), "{first}");
    }
}

/// A password holding an unencoded `@` (the client library ends it at the
/// first `@` and takes the rest for the host, so its host is a piece of the
/// password), `/` or `?`, percent-encoded, or quoted in a libpq string: no
/// piece of it reaches `location()`, `Debug` or an error, the first
/// connection's or the breaker's. The passwords are built of the tokens
/// below, so any piece of one, `Zk9ss@127.0.0.1` included, shows as one.
#[test]
fn no_piece_of_a_password_shows_not_even_as_a_host() {
    const TOKENS: [&str; 4] = ["Xq7pa", "Zk9ss", "Wm8rr", "Yv3qq"];
    let clean = |url: &str, text: &str| {
        for t in TOKENS {
            assert!(!text.contains(t), "{url}: {t} shows in {text:?}");
        }
    };
    for url in [
        "postgres://u:Xq7pa@Zk9ss@127.0.0.1:1/x",
        "postgres://u:Xq7pa@Wm8rr@Zk9ss@127.0.0.1:1/x?sslmode=disable",
        "postgres://u:Xq7pa@Zk9ss/Wm8rr@Yv3qq@127.0.0.1:1/x",
        "postgres://u:Xq7pa/Zk9ss@127.0.0.1:1/x",
        "postgres://u:Xq7pa?Zk9ss@127.0.0.1:1/x?sslmode=disable",
        "postgres://u:Xq7pa%40Zk9ss@127.0.0.1:1/x",
        "postgres://u:Xq7pa%2FZk9ss%3FWm8rr@127.0.0.1:1/x",
        "postgres://u:Xq7pa@Zk9ss@127.0.0.1:1,127.0.0.1:2/x",
        "host=127.0.0.1 port=1 user=u password='Xq7pa@Zk9ss' dbname=x",
        "host=127.0.0.1 port=1 user=u password = 'Xq7pa@Zk9ss/Wm8rr?Yv3qq' dbname=x",
    ] {
        let mut sel = selection(url, "vci", "t");
        sel.connect_timeout = Sourced {
            value: Duration::from_secs(1),
            source: Source::Env("VCI_STORE_CONNECT_TIMEOUT_SECS"),
        };
        let s = PgStore::open(&sel, &cx()).unwrap();
        let first = s.status().unwrap_err();
        let again = s.list_units(&[UNIT_A]).unwrap_err();
        for t in [
            s.location(),
            format!("{s:?}"),
            first.to_string(),
            format!("{first:?}"),
            again.to_string(),
            format!("{again:?}"),
        ] {
            clean(url, &t);
        }
        assert!(
            s.location().starts_with("postgres://***@127.0.0.1:1"),
            "{url}: {}",
            s.location()
        );
    }
    // A string the client library cannot parse, where the option it would
    // name is a piece of the password.
    for url in [
        "postgres://u:Xq7pa@Zk9ss?Yv3qq=1@127.0.0.1:1/x",
        "host=127.0.0.1 user=u password=Xq7pa Zk9ss=1",
    ] {
        match PgStore::open(&selection(url, "vci", "t"), &cx()) {
            Err(StoreError::Config(m)) => clean(url, &m),
            Err(e) => panic!("{url}: expected Config, got {e:?}"),
            Ok(_) => panic!("{url}: expected Config, got a store"),
        }
    }
}

/// Test 2: what vci does to the URL before the client library sees it.
#[test]
fn url_handling() {
    let open = |url: &str| PgStore::open(&selection(url, "vci", "t"), &cx());
    // sslrootcert is vci's to read (the client library refuses it).
    let s = open("postgres://u:pw@db.example:5432/x?sslrootcert=%2Fetc%2Fvci%2Fca.pem").unwrap();
    let c = s.__connection_for_test();
    assert_eq!(
        c.root_cert.as_deref(),
        Some(std::path::Path::new("/etc/vci/ca.pem"))
    );
    assert_eq!(c.ssl_mode, "require");
    // The sslmode default: require, except on this machine.
    for (url, mode) in [
        ("postgres://u@db.example/x", "require"),
        ("postgresql://u@10.0.0.1/x", "require"),
        ("postgres://u@127.0.0.1/x", "prefer"),
        ("postgres://u@localhost:5433/x", "prefer"),
        ("postgres://u@[::1]/x", "prefer"),
        ("postgres://u@db.example/x?sslmode=disable", "disable"),
        ("postgres://u@db.example/x?sslmode=verify-full", "require"),
        ("host=db.example user=u dbname=x", "require"),
        ("host=localhost user=u dbname=x", "prefer"),
    ] {
        assert_eq!(
            open(url).unwrap().__connection_for_test().ssl_mode,
            mode,
            "{url}"
        );
    }
    // vci's session settings follow the URL's own options.
    let c = open("postgres://u@db.example/x?options=-c%20search_path%3Dz")
        .unwrap()
        .__connection_for_test();
    assert!(
        c.options
            .starts_with("-c search_path=z -c statement_timeout=30000 -c lock_timeout=10000"),
        "{}",
        c.options
    );
    // A malformed URL is a Config error that does not show the password.
    for url in [
        "postgres://u:s3cret-c@db.example:notaport/x",
        "postgres://u:s3cret-c@db.example/x?bogus=1",
        "postgres://u:s3cret-c@db.example/x?sslmode=sometimes",
        "postgres://u:s3cret-c@/x",
    ] {
        match open(url) {
            Err(StoreError::Config(m)) => assert!(!m.contains("s3cret-c"), "{m}"),
            Err(e) => panic!("{url}: expected Config, got {e:?}"),
            Ok(_) => panic!("{url}: expected Config, got a store"),
        }
    }
    // A schema that is not a lowercase identifier.
    for schema in ["Vci", "vci-store", "x; DROP TABLE y", "", &"a".repeat(64)] {
        let sel = selection("postgres://u@db.example/x", schema, "t");
        assert!(
            matches!(PgStore::open(&sel, &cx()), Err(StoreError::Config(_))),
            "{schema:?}"
        );
    }
    // A sslrootcert file that cannot be read fails the first call, as a
    // setting does.
    let s =
        open("postgres://u@127.0.0.1:1/x?sslmode=require&sslrootcert=/nonexistent/ca.pem").unwrap();
    match s.status() {
        Err(StoreError::Config(m)) => assert!(m.contains("sslrootcert"), "{m}"),
        other => panic!("expected Config, got {other:?}"),
    }
}

// ---- 3 to 15: with a server ----------------------------------------------------------

/// Several hosts, the first accepting connections and never answering: it
/// is given up on after its share of the connect deadline, and the second,
/// a working server, is connected to within the deadline.
#[test]
fn a_first_host_that_never_answers_does_not_block_the_next() {
    let Some(db) = pg() else { return };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hang = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for c in listener.incoming() {
            held.push(c);
        }
    });
    let (scheme, rest) = db.url.split_once("://").expect("a postgres:// URL");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, server) = match authority.rsplit_once('@') {
        Some((u, h)) => (format!("{u}@"), h),
        None => (String::new(), authority),
    };
    let url = format!("{scheme}://{userinfo}127.0.0.1:{hang},{server}{tail}");
    let s = db.open_with(|sel| {
        sel.url = Some(Sourced {
            value: Secret::new(url),
            source: Source::Env("VCI_STORE_URL"),
        });
        sel.connect_timeout = Sourced {
            value: Duration::from_secs(2),
            source: Source::Env("VCI_STORE_CONNECT_TIMEOUT_SECS"),
        };
    });
    let t = Instant::now();
    assert_eq!(s.list_units(&[UNIT_A]).unwrap(), vec![vec![]]);
    let took = t.elapsed();
    // Its share is 2 s of the 4 s deadline; the rest is the second host's.
    assert!(took >= Duration::from_millis(1900), "{took:?}");
    assert!(took < Duration::from_millis(3900), "{took:?}");
    // The handle keeps that connection: the next call needs no new one.
    let t = Instant::now();
    s.count().unwrap();
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

/// Test 3: values come back byte for byte; one record per slot.
#[test]
fn round_trip_and_slot_replacement() {
    let Some(db) = pg() else { return };
    let s = db.open();
    assert_eq!(s.list_units(&["no/such.test"]).unwrap(), vec![vec![]]);
    let five_k: Vec<u8> = "a\tb\r\nc ".repeat(800).into_bytes();
    let two_hundred_k: Vec<u8> = "x\ty\n".repeat(50_000).into_bytes();
    let a = s
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(10)), &five_k)
        .unwrap();
    let b = s
        .put_for_test(UNIT_B, S1, &hex64(2), Some(&hint(10)), &two_hundred_k)
        .unwrap();
    assert_eq!(a.bytes, five_k);
    assert_eq!(a.target, "path:src/a.test.ts");
    assert_eq!(
        read_bytes(&s, UNIT_A),
        vec![(a.key.clone(), five_k.clone())]
    );
    assert_eq!(
        read_bytes(&db.open(), UNIT_B),
        vec![(b.key.clone(), two_hundred_k)]
    );
    // The provided read_units agrees with list then read.
    let mut units = s.read_units(&[UNIT_A, UNIT_B, UNIT_A]).unwrap();
    assert_eq!(units.len(), 3);
    assert_eq!(units.remove(0)[0].bytes, five_k);
    // An identical put writes nothing.
    let at = |k: &str| -> String {
        db.query(&format!(
            "SELECT stored_at::text FROM {{schema}}.attestations WHERE key = '{k}'"
        ))[0]
            .get(0)
    };
    let before = at(&a.key);
    std::thread::sleep(Duration::from_millis(20));
    let again = s
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(10)), &five_k)
        .unwrap();
    assert_eq!(again.key, a.key);
    assert_eq!(at(&a.key), before, "an identical put is a no-op");
    // New bytes replace.
    s.put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(10)), b"new")
        .unwrap();
    assert_eq!(
        read_bytes(&db.open(), UNIT_A),
        vec![(a.key.clone(), b"new".to_vec())]
    );
    assert_ne!(at(&a.key), before);
    // A newer hint replaces the slot's record.
    let newer = s
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(20)), b"newer")
        .unwrap();
    assert_ne!(newer.key, a.key);
    assert_eq!(
        keys(&db.open().list_units(&[UNIT_A]).unwrap()[0]),
        vec![newer.key.clone()]
    );
    // An unhinted put keeps the slot's key.
    let kept = s
        .put_for_test(UNIT_A, S1, &hex64(1), None, b"unhinted")
        .unwrap();
    assert_eq!(kept.key, newer.key);
    assert_eq!(kept.issued, Some(20));
    assert_eq!(
        read_bytes(&db.open(), UNIT_A),
        vec![(newer.key.clone(), b"unhinted".to_vec())]
    );
    // An unhinted put of a new slot takes the plain key.
    let plain = s
        .put_for_test(UNIT_A, S1, &hex64(3), None, b"plain")
        .unwrap();
    assert_eq!(
        plain.key,
        key::attestation_key(&key::test_key(UNIT_A), S1, &hex64(3))
    );
    // Another signer has its own slot.
    s.put_for_test(UNIT_A, S2, &hex64(1), Some(&hint(20)), b"s2")
        .unwrap();
    assert_eq!(db.open().list_units(&[UNIT_A]).unwrap()[0].len(), 3);
    // 16 handles putting one slot at once leave one row (different keys,
    // then the same key).
    for same_key in [false, true] {
        let handles: Vec<PgStore> = (0..16).map(|_| db.open()).collect();
        let barrier = Barrier::new(handles.len());
        std::thread::scope(|sc| {
            for (i, h) in handles.iter().enumerate() {
                let barrier = &barrier;
                sc.spawn(move || {
                    let issued = if same_key { 7 } else { 100 + i as i64 };
                    barrier.wait();
                    h.put_for_test(
                        UNIT_C,
                        S1,
                        &hex64(9),
                        Some(&hint(issued)),
                        format!("value {i}").as_bytes(),
                    )
                    .unwrap();
                });
            }
        });
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM {{schema}}.attestations WHERE test_key = '{}'",
                key::test_key(UNIT_C)
            )),
            1,
            "same key: {same_key}"
        );
    }
}

/// Test 4: listings are in bytewise order, also in a database whose
/// collation is en_US.
#[test]
fn listings_are_in_bytewise_order() {
    let Some(db) = pg() else { return };
    let check = |s: &PgStore| {
        let tk = key::test_key(UNIT_A);
        // `…:aa:ff.-` sorts before `…:aaf0:1.-` bytewise, after it in en_US
        // (which skips `:`, `.` and `-` at its first level).
        let k1 = s
            .put_for_test(
                UNIT_A,
                S1,
                "aaf0",
                Some(&KeyHint {
                    issued: 1,
                    tree: None,
                }),
                b"1",
            )
            .unwrap();
        let k2 = s
            .put_for_test(
                UNIT_A,
                S1,
                "aa",
                Some(&KeyHint {
                    issued: 0xff,
                    tree: None,
                }),
                b"2",
            )
            .unwrap();
        assert!(k2.key.ends_with(":aa:ff.-") && k1.key.ends_with(":aaf0:1.-"));
        assert_eq!(
            keys(&s.list_units(&[UNIT_A]).unwrap()[0]),
            vec![k2.key.clone(), k1.key.clone()],
            "unit {tk}"
        );
        for (id, sk) in [(UNIT_ROOT, "bb"), (UNIT_C, "cc"), (UNIT_B, "dd")] {
            s.put_for_test(id, S1, sk, Some(&hint(1)), b"x").unwrap();
        }
        let all: Vec<(String, String)> = s
            .list_all()
            .unwrap()
            .into_iter()
            .map(|e| (e.target, e.key))
            .collect();
        let mut sorted = all.clone();
        sorted.sort();
        assert_eq!(all, sorted, "list_all is by (target, key), bytewise");
        assert_eq!(all.len(), 5);
    };
    check(&db.open());
    // A database whose own collation orders these keys the other way. glibc's
    // en_US does; macOS's libc en_US is bytewise for them, so an ICU en-US
    // database that skips punctuation (`ka-shifted`) stands in there.
    let mut exercised = false;
    for (suffix, options) in [
        (
            "en",
            "LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'en_US.UTF-8' TEMPLATE template0",
        ),
        (
            "icu",
            "LOCALE_PROVIDER icu ICU_LOCALE 'en-US-u-ka-shifted' LOCALE 'en_US.UTF-8' TEMPLATE template0",
        ),
    ] {
        if exercised {
            break;
        }
        let url = match db.database(suffix, options) {
            Ok(url) => url,
            Err(e) => {
                eprintln!("skipping the {suffix} database: {e}");
                continue;
            }
        };
        let mut c = postgres::Client::connect(&url, postgres::NoTls).unwrap();
        let linguistic: bool = c
            .query_one("SELECT 'aa:ff.-' > 'aaf0:1.-'", &[])
            .unwrap()
            .get(0);
        drop(c);
        check(&PgStore::open(&selection(&url, &db.schema, "test"), &cx()).unwrap());
        if linguistic {
            exercised = true;
        } else {
            eprintln!("note: the {suffix} database orders these keys bytewise too");
        }
    }
    if !exercised {
        eprintln!("note: no database here orders these keys linguistically");
    }
}

/// Test 5: twenty handles writing first at once create one schema.
#[test]
fn concurrent_first_writes_create_the_schema_once() {
    let Some(db) = pg() else { return };
    let handles: Vec<PgStore> = (0..20).map(|_| db.open()).collect();
    let barrier = Barrier::new(handles.len());
    std::thread::scope(|sc| {
        for (i, h) in handles.iter().enumerate() {
            let barrier = &barrier;
            sc.spawn(move || {
                barrier.wait();
                h.put_for_test(
                    &format!("src/u{i}.test.ts"),
                    S1,
                    &hex64(i),
                    Some(&hint(1)),
                    &envelope(None, 10),
                )
                .unwrap();
            });
        }
    });
    assert!(db.schema_exists());
    assert_eq!(db.count("SELECT count(*) FROM {schema}.schema_version"), 1);
    assert_eq!(db.count("SELECT count(*) FROM {schema}.attestations"), 20);
    assert_eq!(db.open().count().unwrap(), 20);
}

/// Test 6: a role that cannot create the schema reads an absent store and
/// cannot write; a newer schema is incompatible.
#[test]
fn absent_not_initialized_and_incompatible() {
    let Some(db) = pg() else { return };
    let url = db.role("nocreate", "");
    let s = db.open_as(&url);
    match s.status().unwrap() {
        StoreStatus::Absent { advice } => assert!(advice.contains(&db.schema), "{advice}"),
        other => panic!("expected Absent, got {other:?}"),
    }
    assert_eq!(
        s.list_units(&[UNIT_A, UNIT_B]).unwrap(),
        vec![vec![], vec![]]
    );
    assert!(s.list_all().unwrap().is_empty());
    assert!(s.read_all().unwrap().is_empty());
    assert!(s.read_units(&[UNIT_A]).unwrap()[0].is_empty());
    assert_eq!(s.count().unwrap(), 0);
    assert!(s.manifest(&hex64(1)).unwrap().is_none());
    assert_eq!(s.manifests(&[&hex64(1)]).unwrap(), vec![None]);
    assert!(s.manifest_roots().unwrap().is_empty());
    assert_eq!(s.orphan_manifests(&[&hex64(1)]).unwrap(), vec![hex64(1)]);
    s.prefetch(Prefetch::Units {
        test_ids: &[UNIT_A],
        choose: None,
    })
    .unwrap();
    s.prefetch(Prefetch::Manifests {
        roots: &[&hex64(1)],
    })
    .unwrap();
    assert!(s.passing_on(TREE).is_empty());
    assert!(!s.flag("plan:natives:p"));
    s.remember_passing(TREE, &[(key::test_key(UNIT_A), hex64(1))]);
    s.set_flag("plan:natives:p");
    assert_eq!(s.remove(Vec::new()).unwrap(), Vec::new());
    assert!(!db.schema_exists(), "reading created nothing");
    match s.put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), b"x") {
        Err(StoreError::NotInitialized { advice, .. }) => assert!(advice.contains(&db.schema)),
        other => panic!("expected NotInitialized, got {other:?}"),
    }
    match s.put_manifest(&hex64(1), &manifest("m", None)) {
        Err(StoreError::NotInitialized { .. }) => {}
        other => panic!("expected NotInitialized, got {other:?}"),
    }
    assert!(!db.schema_exists());
    // A schema newer than this vci.
    db.open()
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), b"x")
        .unwrap();
    db.sql("UPDATE {schema}.schema_version SET version = 99");
    let fresh = db.open();
    match fresh.status() {
        Err(StoreError::Incompatible {
            found: 99,
            supported: 2,
            ..
        }) => {}
        other => panic!("expected Incompatible, got {other:?}"),
    }
    assert!(matches!(
        fresh.put_for_test(UNIT_A, S1, &hex64(2), Some(&hint(1)), b"x"),
        Err(StoreError::Incompatible { .. })
    ));
    assert!(matches!(
        fresh.list_units(&[UNIT_A]),
        Err(StoreError::Incompatible { .. })
    ));
    let writer = db.open();
    assert!(matches!(
        writer.put_manifest(&hex64(3), &manifest("m", None)),
        Err(StoreError::Incompatible { .. })
    ));
}

/// A schema advisory-lock wait that hits the 10 s timeout names the lock
/// key, and the holder when `pg_locks` can see it. The timeout stays 10 s.
#[test]
fn a_schema_lock_timeout_names_the_key_and_the_holder() {
    let Some(db) = pg() else { return };
    let key = format!("vci-store:{}", db.schema);
    let mut holder = postgres::Client::connect(&db.url, postgres::NoTls).expect("holder");
    holder
        .execute("SELECT pg_advisory_lock(hashtext($1))", &[&key])
        .expect("hold the schema lock");
    let pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("holder pid")
        .get(0);
    let s = db.open();
    let t = Instant::now();
    let err = s
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), b"x")
        .expect_err("the held schema lock");
    let waited = t.elapsed();
    holder
        .execute("SELECT pg_advisory_unlock(hashtext($1))", &[&key])
        .expect("release the schema lock");
    match &err {
        StoreError::Timeout {
            operation: "a lock",
            after,
            detail,
            ..
        } => {
            assert_eq!(*after, Duration::from_secs(10));
            assert!(
                detail.contains(&key),
                "the error names the schema lock key: {detail}"
            );
            assert!(
                detail.contains(&format!("pid {pid}")),
                "the error names the holder: {detail}"
            );
        }
        other => panic!("expected Timeout, got {other:?}"),
    }
    let text = err.to_string();
    assert!(text.contains(&key), "{text}");
    assert!(
        waited >= Duration::from_secs(9) && waited < Duration::from_secs(15),
        "{waited:?}"
    );
}

/// Test 7: a statement over the timeout is a Timeout, and later calls fail
/// at once.
#[test]
fn a_statement_timeout_latches_the_breaker() {
    let Some(db) = pg() else { return };
    let s = db.open_with(|sel| {
        sel.timeout = Sourced {
            value: Duration::from_secs(1),
            source: Source::File,
        }
    });
    assert!(
        s.__connection_for_test()
            .options
            .contains("statement_timeout=1000")
    );
    s.status().unwrap();
    let t = Instant::now();
    match s.__sleep_for_test(3.0) {
        Err(StoreError::Timeout {
            operation: "a statement",
            after,
            ..
        }) => assert_eq!(after, Duration::from_secs(1)),
        other => panic!("expected Timeout, got {other:?}"),
    }
    assert!(
        t.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t.elapsed()
    );
    let t = Instant::now();
    for _ in 0..40 {
        assert!(matches!(
            s.list_units(&[UNIT_A]),
            Err(StoreError::Unavailable { .. })
        ));
    }
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    assert!(s.passing_on(TREE).is_empty());
}

/// Test 8: after the plan's prefetch, its reads cost no statement, and a
/// whole plan-shaped run takes at most 15.
#[test]
fn a_plan_costs_a_bounded_number_of_statements() {
    let Some(db) = pg() else { return };
    const UNITS: usize = 1_200;
    const BASES: usize = 12;
    let ids: Vec<String> = (0..UNITS).map(|i| format!("src/u{i:04}.test.ts")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let base_root = |j: usize| hex64(900_000 + j);
    let root = |i: usize, k: usize| hex64(1_000_000 + i * 3 + k);
    {
        let seed = db.open();
        let b = seed.batch().unwrap();
        for j in 0..BASES {
            seed.put_manifest(&base_root(j), &manifest(&format!("base {j}"), None))
                .unwrap();
        }
        for (i, id) in ids.iter().enumerate() {
            for k in 0..3 {
                let r = root(i, k);
                seed.put_manifest(&r, &manifest(&r, Some(&base_root(i % BASES))))
                    .unwrap();
                seed.put_for_test(
                    id,
                    S1,
                    &hex64(i * 3 + k),
                    Some(&hint(100 + k as i64)),
                    &envelope(Some(&r), 300),
                )
                .unwrap();
            }
        }
        b.finish().unwrap();
        seed.set_flag("plan:natives:p");
    }
    let p = db.open();
    assert_eq!(p.statements(), 0);
    let newest = |c: &[StoredEnvelope]| -> Vec<usize> {
        (0..c.len())
            .max_by_key(|&i| c[i].issued)
            .into_iter()
            .collect()
    };
    let by_age = |c: &[StoredEnvelope], age: i64| -> usize {
        (0..c.len())
            .find(|&i| c[i].issued == Some(100 + age))
            .unwrap()
    };
    assert!(matches!(p.status().unwrap(), StoreStatus::Ready { .. }));
    assert!(p.flag("plan:natives:p"));
    let _ = p.passing_on("aaaaaaaaaaaaaaaa");
    let _ = p.passing_on(TREE);
    p.prefetch(Prefetch::Units {
        test_ids: &ids,
        choose: Some(&newest),
    })
    .unwrap();
    let after_prefetch = p.statements();
    assert!(after_prefetch <= 7, "{after_prefetch}");
    // The plan's lookup and its read of the chosen: cache hits.
    let mut listed = p.list_units(&ids).unwrap();
    assert!(listed.iter().all(|l| l.len() == 3));
    let mut chosen: Vec<&mut StoredEnvelope> = listed
        .iter_mut()
        .map(|l| {
            let i = newest(l)[0];
            &mut l[i]
        })
        .collect();
    p.read_values(&mut chosen).unwrap();
    let roots: Vec<String> = chosen
        .iter()
        .map(|e| {
            assert!(matches!(e.state(), ValueState::Read(_)));
            root_ref(&e.bytes)
        })
        .collect();
    drop(chosen);
    // Every verifying thread reads a manifest and its base.
    let verify = |roots: &[String]| {
        std::thread::scope(|sc| {
            for part in roots.chunks(roots.len().div_ceil(8)) {
                let p = &p;
                sc.spawn(move || {
                    for r in part {
                        let m = p.manifest(r).unwrap().expect("stored");
                        let base = vci_core::InputManifest::compact_base(&m.bytes)
                            .unwrap()
                            .expect("a base");
                        assert!(p.manifest(&base).unwrap().is_some());
                    }
                });
            }
        });
    };
    verify(&roots);
    assert_eq!(
        p.statements(),
        after_prefetch,
        "the plan's reads add no statement"
    );
    // The plan also reads the next newest of each unit: one read, and one
    // read of their manifests ahead of the verifying threads.
    let mut second: Vec<&mut StoredEnvelope> = listed
        .iter_mut()
        .map(|l| {
            let i = by_age(l, 1);
            &mut l[i]
        })
        .collect();
    p.read_values(&mut second).unwrap();
    let roots2: Vec<String> = second.iter().map(|e| root_ref(&e.bytes)).collect();
    drop(second);
    let before = p.statements();
    verify(&roots2);
    assert_eq!(p.statements(), before);
    assert!(before - after_prefetch <= 2, "{}", before - after_prefetch);
    // Round 2: the set-aside candidates of the units not skipped.
    let unread = &ids[..100];
    p.prefetch(Prefetch::Units {
        test_ids: unread,
        choose: None,
    })
    .unwrap();
    let mut oldest: Vec<&mut StoredEnvelope> = listed[..100]
        .iter_mut()
        .map(|l| {
            let i = by_age(l, 0);
            &mut l[i]
        })
        .collect();
    let before = p.statements();
    p.read_values(&mut oldest).unwrap();
    assert_eq!(
        p.statements(),
        before,
        "round 2 reads from what it prefetched"
    );
    let roots3: Vec<String> = oldest.iter().map(|e| root_ref(&e.bytes)).collect();
    drop(oldest);
    let root_refs: Vec<&str> = roots3.iter().map(String::as_str).collect();
    p.prefetch(Prefetch::Manifests { roots: &root_refs })
        .unwrap();
    verify(&roots3);
    assert_eq!(p.statements(), before);
    let passed: Vec<(String, String)> = listed
        .iter()
        .map(|l| (l[0].test_key.clone(), l[0].key.clone()))
        .collect();
    p.remember_passing(TREE, &passed);
    let total = p.statements();
    eprintln!("a plan-shaped run of {UNITS} units took {total} statement(s)");
    assert!(total <= 15, "{total}");
    // The memo is there for the next plan.
    assert_eq!(db.open().passing_on(TREE).len(), UNITS);
}

/// Test 9: after a prefetch, this handle's own writes are seen at once.
#[test]
fn reads_see_this_handles_writes_after_a_prefetch() {
    let Some(db) = pg() else { return };
    let seed = db.open();
    let r1 = hex64(1);
    seed.put_manifest(&r1, &manifest("r1", None)).unwrap();
    let k1 = seed
        .put_for_test(
            UNIT_A,
            S1,
            &hex64(1),
            Some(&hint(1)),
            &envelope(Some(&r1), 10),
        )
        .unwrap();
    let k2 = seed
        .put_for_test(
            UNIT_A,
            S1,
            &hex64(2),
            Some(&hint(1)),
            &envelope(Some(&r1), 10),
        )
        .unwrap();
    let p = db.open();
    let absent = hex64(77);
    p.prefetch(Prefetch::Units {
        test_ids: &[UNIT_A, UNIT_B],
        choose: None,
    })
    .unwrap();
    p.prefetch(Prefetch::Manifests {
        roots: &[&absent, &r1],
    })
    .unwrap();
    assert!(p.manifest(&absent).unwrap().is_none());
    let n = p.statements();
    assert_eq!(keys(&p.list_units(&[UNIT_A]).unwrap()[0]), {
        let mut v = vec![k1.key.clone(), k2.key.clone()];
        v.sort();
        v
    });
    assert_eq!(p.statements(), n, "served from the prefetch");
    // A put of a unit listed empty.
    let b = p
        .put_for_test(UNIT_B, S1, &hex64(5), Some(&hint(2)), b"b")
        .unwrap();
    assert_eq!(read_bytes(&p, UNIT_B), vec![(b.key.clone(), b"b".to_vec())]);
    // A removal.
    assert_eq!(p.remove(vec![k1.clone()]).unwrap().len(), 1);
    assert_eq!(
        keys(&p.list_units(&[UNIT_A]).unwrap()[0]),
        vec![k2.key.clone()]
    );
    let mut gone = k1.clone();
    p.read_values(&mut [&mut gone]).unwrap();
    assert_eq!(gone.error.as_deref(), Some(vci_store::GONE));
    // A replacement of a slot.
    let k2b = p
        .put_for_test(UNIT_A, S1, &hex64(2), Some(&hint(3)), b"k2b")
        .unwrap();
    assert_eq!(
        read_bytes(&p, UNIT_A),
        vec![(k2b.key.clone(), b"k2b".to_vec())]
    );
    // A manifest the prefetch found absent.
    assert!(p.put_manifest(&absent, &manifest("now", None)).unwrap());
    assert_eq!(
        p.manifest(&absent).unwrap().unwrap().bytes,
        manifest("now", None)
    );
    // Writes of a deferred batch, once it finishes.
    let batch = p.batch().unwrap();
    let c = p
        .put_for_test(UNIT_B, S2, &hex64(6), Some(&hint(4)), b"c")
        .unwrap();
    p.remove(vec![b.clone()]).unwrap();
    batch.finish().unwrap();
    assert_eq!(read_bytes(&p, UNIT_B), vec![(c.key.clone(), b"c".to_vec())]);
    assert_eq!(read_bytes(&db.open(), UNIT_B), vec![(c.key, b"c".to_vec())]);
}

/// A later prefetch picks up other writers' changes: a record added, a
/// slot's key replaced, and a manifest that was absent.
#[test]
fn a_second_prefetch_sees_other_writers() {
    let Some(db) = pg() else { return };
    let w = db.open();
    let old = w
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), b"old")
        .unwrap();
    let h = db.open();
    let later = hex64(70);
    let units = Prefetch::Units {
        test_ids: &[UNIT_A],
        choose: None,
    };
    h.prefetch(units).unwrap();
    h.prefetch(Prefetch::Manifests { roots: &[&later] })
        .unwrap();
    assert!(h.manifest(&later).unwrap().is_none());
    assert_eq!(keys(&h.list_units(&[UNIT_A]).unwrap()[0]), vec![old.key]);
    let added = w
        .put_for_test(UNIT_A, S2, &hex64(2), Some(&hint(5)), b"added")
        .unwrap();
    let replaced = w
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(9)), b"replaced")
        .unwrap();
    w.put_manifest(&later, &manifest("later", None)).unwrap();
    h.prefetch(Prefetch::Units {
        test_ids: &[UNIT_A],
        choose: None,
    })
    .unwrap();
    h.prefetch(Prefetch::Manifests { roots: &[&later] })
        .unwrap();
    let mut want = vec![
        (added.key.clone(), b"added".to_vec()),
        (replaced.key.clone(), b"replaced".to_vec()),
    ];
    want.sort();
    let units = h.read_units(&[UNIT_A]).unwrap().remove(0);
    let got: Vec<(String, Vec<u8>)> = units.into_iter().map(|e| (e.key, e.bytes)).collect();
    assert_eq!(got, want);
    assert_eq!(read_bytes(&h, UNIT_A), want);
    assert!(h.manifest(&later).unwrap().is_some());
}

/// A deferred batch ends in the state the same calls reach one by one:
/// a put whose new key is then removed empties its slot, a removal then an
/// unhinted put stores under the plain key, and repeated puts keep the
/// slot's key as plain calls do.
#[test]
fn a_deferred_batch_applies_its_calls_in_order() {
    let Some(db) = pg() else { return };
    let run = |batched: bool| -> Vec<(String, Vec<u8>)> {
        let ns = if batched { "batched" } else { "plain" };
        let s = PgStore::open(&selection(&db.url, &db.schema, ns), &cx()).unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(10), Some(&hint(1)), b"k0")
            .unwrap();
        let k5 = s
            .put_for_test(UNIT_A, S1, &hex64(15), Some(&hint(1)), b"k5")
            .unwrap();
        let batch = batched.then(|| s.batch().unwrap());
        if let Some(b) = &batch {
            assert!(b.defers_writes());
        }
        // Slot 10: a new key, then that key removed.
        let k2 = s
            .put_for_test(UNIT_A, S1, &hex64(10), Some(&hint(2)), b"k2")
            .unwrap();
        s.remove(vec![k2]).unwrap();
        // Slot 11: two keys, the first removed afterwards.
        let x1 = s
            .put_for_test(UNIT_A, S1, &hex64(11), Some(&hint(1)), b"x1")
            .unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(11), Some(&hint(2)), b"x2")
            .unwrap();
        s.remove(vec![x1]).unwrap();
        // Slot 15: the stored key removed, then an unhinted put.
        s.remove(vec![k5]).unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(15), None, b"k5 plain")
            .unwrap();
        // Slot 16: unhinted, hinted, unhinted.
        s.put_for_test(UNIT_A, S1, &hex64(16), None, b"p1").unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(16), Some(&hint(3)), b"p2")
            .unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(16), None, b"p3").unwrap();
        if let Some(b) = batch {
            b.finish().unwrap();
        }
        let mine = read_bytes(&s, UNIT_A);
        let fresh = read_bytes(
            &PgStore::open(&selection(&db.url, &db.schema, ns), &cx()).unwrap(),
            UNIT_A,
        );
        assert_eq!(
            mine, fresh,
            "{ns}: this handle's cache agrees with the server"
        );
        fresh
    };
    let plain = run(false);
    let batched = run(true);
    assert_eq!(batched, plain);
    let values: Vec<&[u8]> = plain.iter().map(|(_, v)| v.as_slice()).collect();
    assert_eq!(values, [&b"x2"[..], b"k5 plain", b"p3"]);
    assert!(
        plain[1].0.ends_with(&format!(":{}", hex64(15))),
        "{plain:?}"
    );
}

/// `remove_manifests` while a deferred batch is open keeps the roots the
/// batch will reference, even with no grace period.
#[test]
fn remove_manifests_keeps_what_an_open_batch_references() {
    let Some(db) = pg() else { return };
    let s = PgStore::open(&db.selection(), &cx_for("prune", true)).unwrap();
    let (r, free) = (hex64(31), hex64(32));
    s.put_manifest(&r, &manifest("r", None)).unwrap();
    s.put_manifest(&free, &manifest("free", None)).unwrap();
    let b = s.batch().unwrap();
    s.put_for_test(
        UNIT_A,
        S1,
        &hex64(1),
        Some(&hint(1)),
        &envelope(Some(&r), 10),
    )
    .unwrap();
    assert_eq!(s.remove_manifests(&[&r]).unwrap(), 0);
    assert_eq!(s.remove_manifests(&[&r, &free]).unwrap(), 1);
    b.finish().unwrap();
    let fresh = db.open();
    assert!(fresh.manifest(&r).unwrap().is_some());
    assert!(fresh.manifest(&free).unwrap().is_none());
    assert_eq!(fresh.list_units(&[UNIT_A]).unwrap()[0].len(), 1);
}

/// Test 10: deferred batches.
#[test]
fn deferred_batches() {
    let Some(db) = pg() else { return };
    db.open()
        .put_manifest(&hex64(1), &manifest("schema", None))
        .unwrap();
    let w = db.open();
    let r = db.open();
    let before = r.count().unwrap();
    let n0 = w.statements();
    let batch = w.batch().unwrap();
    assert!(batch.defers_writes());
    for i in 0..1_000 {
        let root = hex64(10_000 + i);
        assert!(w.put_manifest(&root, &manifest(&root, None)).unwrap());
        w.put_for_test(
            &format!("src/b{i}.test.ts"),
            S1,
            &hex64(i),
            Some(&hint(1)),
            &envelope(Some(&root), 200),
        )
        .unwrap();
    }
    assert_eq!(
        r.count().unwrap(),
        before,
        "nothing is visible before finish"
    );
    assert!(r.manifest(&hex64(10_000)).unwrap().is_none());
    batch.finish().unwrap();
    let used = w.statements() - n0;
    eprintln!("a deferred batch of 1,000 units took {used} statement(s)");
    assert!(used <= 6, "{used} statements");
    assert_eq!(r.count().unwrap(), before + 1_000);
    assert!(r.manifest(&hex64(10_999)).unwrap().is_some());
    // Two puts of one slot in one batch: the last one wins.
    let batch = w.batch().unwrap();
    w.put_for_test(UNIT_A, S1, &hex64(7), Some(&hint(1)), b"one")
        .unwrap();
    let last = w
        .put_for_test(UNIT_A, S1, &hex64(7), Some(&hint(2)), b"two")
        .unwrap();
    w.put_manifest(&hex64(2), b"{\"v\":2}").unwrap();
    assert!(!w.put_manifest(&hex64(2), b"{\"v\":2}").unwrap());
    batch.finish().unwrap();
    let units = r.read_units(&[UNIT_A]).unwrap();
    assert_eq!(units[0].len(), 1);
    assert_eq!(
        (units[0][0].key.clone(), units[0][0].bytes.clone()),
        (last.key, b"two".to_vec())
    );
    // A role that may not insert attestations: finish fails, and the
    // batch's manifests are not written either.
    let url = db.role(
        "noinsert",
        "GRANT USAGE ON SCHEMA {schema} TO {role}; \
         GRANT SELECT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {role}; \
         GRANT INSERT ON {schema}.manifests TO {role}",
    );
    let x = db.open_as(&url);
    let batch = x.batch().unwrap();
    x.put_manifest(&hex64(3), &manifest("x", None)).unwrap();
    x.put_for_test(
        UNIT_B,
        S1,
        &hex64(3),
        Some(&hint(1)),
        &envelope(Some(&hex64(3)), 10),
    )
    .unwrap();
    match batch.finish() {
        Err(StoreError::Denied { .. }) => {}
        other => panic!("expected Denied, got {other:?}"),
    }
    assert!(r.manifest(&hex64(3)).unwrap().is_none());
    assert!(r.list_units(&[UNIT_B]).unwrap()[0].is_empty());
    // A batch dropped without finish still writes (and loses its error).
    let batch = w.batch().unwrap();
    w.put_for_test(UNIT_C, S1, &hex64(8), Some(&hint(1)), b"dropped")
        .unwrap();
    drop(batch);
    assert_eq!(r.list_units(&[UNIT_C]).unwrap()[0].len(), 1);
}

/// Test 11: what `remove_manifests` keeps.
#[test]
fn remove_manifests_keeps_referenced_bases_and_recent_roots() {
    let Some(db) = pg() else { return };
    let z = db.open_with(|s| {
        s.postgres.manifest_grace = Sourced {
            value: Duration::ZERO,
            source: Source::File,
        }
    });
    let (m1, m2, m3, m4) = (hex64(1), hex64(2), hex64(3), hex64(4));
    z.put_manifest(&m1, &manifest("1", None)).unwrap();
    z.put_manifest(&m2, &manifest("2", None)).unwrap();
    z.put_manifest(&m3, &manifest("3", None)).unwrap();
    z.put_manifest(&m4, &manifest("4", Some(&m3))).unwrap();
    z.put_for_test(
        UNIT_A,
        S1,
        &hex64(1),
        Some(&hint(1)),
        &envelope(Some(&m2), 10),
    )
    .unwrap();
    // Every root is checked before anything is removed.
    assert!(matches!(
        z.remove_manifests(&[&m1, "XYZ"]),
        Err(StoreError::Invalid { .. })
    ));
    assert!(z.manifest(&m1).unwrap().is_some());
    // Grace 0: the unreferenced root goes; the referenced one and the base
    // stay, and are not counted.
    assert_eq!(z.remove_manifests(&[&m1, &m2, &m3]).unwrap(), 1);
    assert!(z.manifest(&m1).unwrap().is_none());
    assert!(z.manifest(&m2).unwrap().is_some());
    assert!(z.manifest(&m3).unwrap().is_some());
    assert_eq!(z.remove_manifests(&[&m4]).unwrap(), 1);
    assert_eq!(z.remove_manifests(&[&m3]).unwrap(), 1, "no longer a base");
    // A long-running command (vci prune) removes without grace.
    let prune = PgStore::open(&db.selection(), &cx_for("prune", true)).unwrap();
    assert_eq!(prune.__connection_for_test().manifest_grace, Duration::ZERO);
    let g = db.open();
    assert_eq!(
        g.__connection_for_test().manifest_grace,
        Duration::from_secs(3600)
    );
    let (m5, m6) = (hex64(5), hex64(6));
    g.put_manifest(&m5, &manifest("5", None)).unwrap();
    assert_eq!(prune.remove_manifests(&[&m5]).unwrap(), 1);
    // Grace one hour: a root put just now is kept; putting the same bytes
    // again refreshes its age.
    g.put_manifest(&m6, &manifest("6", None)).unwrap();
    assert_eq!(g.remove_manifests(&[&m6]).unwrap(), 0);
    let age = format!(
        "UPDATE {{schema}}.manifests SET put_at = now() - interval '2 hours' WHERE root = '{m6}'"
    );
    db.sql(&age);
    assert!(!g.put_manifest(&m6, &manifest("6", None)).unwrap());
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM {{schema}}.manifests WHERE root = '{m6}' AND put_at > now() - interval '1 minute'"
        )),
        1,
        "an identical put refreshes put_at"
    );
    assert_eq!(g.remove_manifests(&[&m6]).unwrap(), 0);
    db.sql(&age);
    assert_eq!(g.remove_manifests(&[&m6]).unwrap(), 1);
    assert!(g.manifest(&m6).unwrap().is_none());
}

/// Test 12: `orphan_manifests` answers nothing while what some
/// attestation references is unknown.
#[test]
fn orphan_manifests_with_an_unknown_reference() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let (r1, r3) = (hex64(1), hex64(3));
    s.put_for_test(
        UNIT_A,
        S1,
        &hex64(1),
        Some(&hint(1)),
        &envelope(Some(&r1), 10),
    )
    .unwrap();
    s.put_for_test(UNIT_B, S1, &hex64(2), Some(&hint(1)), &envelope(None, 10))
        .unwrap();
    assert_eq!(
        s.orphan_manifests(&[&r3, &r1, &r3]).unwrap(),
        vec![r3.clone()]
    );
    assert!(s.orphan_manifests(&[]).unwrap().is_empty());
    s.put_for_test(UNIT_C, S1, &hex64(3), Some(&hint(1)), b"not an envelope")
        .unwrap();
    assert_eq!(
        db.count("SELECT count(*) FROM {schema}.attestations WHERE ref_state = 0"),
        1
    );
    assert!(s.orphan_manifests(&[&r3]).unwrap().is_empty());
}

/// Test 13: namespaces in one schema do not see each other.
#[test]
fn namespaces_are_isolated() {
    let Some(db) = pg() else { return };
    let ns = |n: &str| {
        let n = n.to_owned();
        db.open_with(move |s| {
            s.namespace = Some(Sourced {
                value: n,
                source: Source::Env("VCI_STORE_NAMESPACE"),
            })
        })
    };
    let one = ns("one");
    let e = one
        .put_for_test(
            UNIT_A,
            S1,
            &hex64(1),
            Some(&hint(1)),
            &envelope(Some(&hex64(9)), 10),
        )
        .unwrap();
    one.put_manifest(&hex64(9), &manifest("9", None)).unwrap();
    one.remember_passing(TREE, &[(e.test_key.clone(), e.key.clone())]);
    one.set_flag("plan:natives:p");
    let two = ns("two");
    assert!(two.list_units(&[UNIT_A]).unwrap()[0].is_empty());
    assert!(two.list_all().unwrap().is_empty());
    assert_eq!(two.count().unwrap(), 0);
    assert!(two.manifest(&hex64(9)).unwrap().is_none());
    assert!(two.manifest_roots().unwrap().is_empty());
    assert!(two.passing_on(TREE).is_empty());
    assert!(!two.flag("plan:natives:p"));
    assert_eq!(two.remove(vec![e.clone()]).unwrap(), Vec::new());
    assert_eq!(two.orphan_manifests(&[&hex64(9)]).unwrap(), vec![hex64(9)]);
    let one = ns("one");
    assert_eq!(
        keys(&one.list_units(&[UNIT_A]).unwrap()[0]),
        vec![e.key.clone()]
    );
    assert_eq!(one.passing_on(TREE).get(&e.test_key), Some(&e.key));
    assert!(one.flag("plan:natives:p"));
    assert!(one.orphan_manifests(&[&hex64(9)]).unwrap().is_empty());
    // Without a namespace setting, the repository id is the namespace.
    let d = db.open_with(|s| s.namespace = None);
    assert_eq!(
        d.namespace().unwrap(),
        "0123456789abcdef0123456789abcdef01234567"
    );
    assert!(
        d.location()
            .ends_with("namespace 0123456789abcdef0123456789abcdef01234567")
    );
}

/// Test 14: the read-only role of the operator recipe plans, cannot
/// write, and its hints never fail.
#[test]
fn a_read_only_role_reads_and_is_denied_writes() {
    let Some(db) = pg() else { return };
    let owner = db.open();
    let (base, root) = (hex64(1), hex64(2));
    owner.put_manifest(&base, &manifest("base", None)).unwrap();
    owner
        .put_manifest(&root, &manifest("root", Some(&base)))
        .unwrap();
    let e = owner
        .put_for_test(
            UNIT_A,
            S1,
            &hex64(1),
            Some(&hint(1)),
            &envelope(Some(&root), 10),
        )
        .unwrap();
    let url = db.role(
        "reader",
        "GRANT USAGE ON SCHEMA {schema} TO {role}; \
         GRANT SELECT ON ALL TABLES IN SCHEMA {schema} TO {role}; \
         GRANT INSERT, UPDATE ON {schema}.memo, {schema}.flags TO {role}",
    );
    let r = db.open_as(&url);
    assert!(matches!(
        r.status().unwrap(),
        StoreStatus::Ready {
            schema_version: Some(1)
        }
    ));
    r.prefetch(Prefetch::Units {
        test_ids: &[UNIT_A],
        choose: None,
    })
    .unwrap();
    assert_eq!(
        read_bytes(&r, UNIT_A),
        vec![(e.key.clone(), e.bytes.clone())]
    );
    assert!(r.manifest(&root).unwrap().is_some());
    assert!(r.manifest(&base).unwrap().is_some());
    assert_eq!(r.count().unwrap(), 1);
    assert_eq!(r.read_all().unwrap().len(), 1);
    for err in [
        r.put_for_test(UNIT_B, S1, &hex64(2), Some(&hint(1)), b"x")
            .map(|_| ()),
        r.put_manifest(&hex64(3), &manifest("3", None)).map(|_| ()),
        r.remove(vec![e.clone()]).map(|_| ()),
    ] {
        match err {
            Err(StoreError::Denied {
                operation: "write", ..
            }) => {}
            other => panic!("expected Denied, got {other:?}"),
        }
    }
    let batch = r.batch().unwrap();
    r.put_for_test(UNIT_B, S1, &hex64(2), Some(&hint(1)), b"x")
        .unwrap();
    assert!(matches!(batch.finish(), Err(StoreError::Denied { .. })));
    // Denied is not a store that cannot be reached: reads still work.
    assert_eq!(r.list_units(&[UNIT_A]).unwrap()[0].len(), 1);
    // Hints never fail.
    r.remember_passing(TREE, &[(e.test_key.clone(), e.key.clone())]);
    r.set_flag("plan:natives:p");
    assert_eq!(
        db.open_as(&url).passing_on(TREE).get(&e.test_key),
        Some(&e.key)
    );
    assert!(db.open_as(&url).flag("plan:natives:p"));
    assert_eq!(owner.count().unwrap(), 1);
}

/// Test 15: `pg_stat_activity` shows which command a connection serves.
#[test]
fn application_name_names_vci_and_the_command() {
    let Some(db) = pg() else { return };
    let command = format!("apptest{}", std::process::id());
    let s = PgStore::open(&db.selection(), &cx_for(&command, false)).unwrap();
    s.status().unwrap();
    let rows = db.query(&format!(
        "SELECT application_name FROM pg_stat_activity WHERE application_name LIKE '%{command}'"
    ));
    assert!(!rows.is_empty(), "the connection is in pg_stat_activity");
    for row in rows {
        let name: String = row.get(0);
        assert!(name.starts_with("vci "), "{name}");
        assert_eq!(name, format!("vci {} {command}", env!("CARGO_PKG_VERSION")));
    }
    drop(s);
}

// ---- 16 to 22: format 3 (STORE-V2 section 2.1) ----------------------------------------

/// Store a format-3 record of `run` for `unit` with its columns.
fn put3(s: &PgStore, run: &Run3, unit: &str, storage_key: &str, seed: u32) -> StoredEnvelope {
    let (rec, cols) = run.record(unit, 1, seed);
    s.put(&NewAttestation::for_test(unit, S1, storage_key, None, &rec).with_columns(&cols))
        .unwrap()
}

/// Move these objects' `put_at` back by `by`.
fn age(db: &common::PgDb, ids: &[&str], by: Duration) {
    let list = ids
        .iter()
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let rows = db.query(&format!(
        "UPDATE {{schema}}.objects SET put_at = put_at - make_interval(secs => {})
         WHERE ns = 'test' AND id IN ({list}) RETURNING 1",
        by.as_secs_f64()
    ));
    assert_eq!(rows.len(), ids.len());
}

/// The `seq` of these attestation keys, in the order given.
fn seq_of_keys(db: &common::PgDb, keys: &[&str]) -> Vec<i64> {
    keys.iter()
        .map(|k| {
            db.count(&format!(
                "SELECT seq FROM {{schema}}.attestations WHERE ns = 'test' AND key = '{k}'"
            ))
        })
        .collect()
}

/// The `seq` of these object ids, in the order given.
fn seq_of_objects(db: &common::PgDb, ids: &[&str]) -> Vec<i64> {
    ids.iter()
        .map(|id| {
            db.count(&format!(
                "SELECT seq FROM {{schema}}.objects WHERE ns = 'test' AND id = '{id}'"
            ))
        })
        .collect()
}

/// Every `gone` row of namespace `test` as (seq, key, object), by seq.
fn gone_rows(db: &common::PgDb) -> Vec<(i64, Option<String>, Option<String>)> {
    db.query("SELECT seq, key, object FROM {schema}.gone WHERE ns = 'test' ORDER BY seq")
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect()
}

/// Make the schema look as a 2.8 vci left it: no format-3 tables, no
/// format-3 columns.
fn downgrade_to_2_8(db: &common::PgDb) {
    db.sql(
        "DROP TABLE {schema}.objects, {schema}.gone, {schema}.namespaces;
         ALTER TABLE {schema}.attestations
           DROP COLUMN format, DROP COLUMN commit_id, DROP COLUMN platform, DROP COLUMN state,
           DROP COLUMN duration_ms, DROP COLUMN expires, DROP COLUMN hdr, DROP COLUMN tables_id,
           DROP COLUMN shape, DROP COLUMN state_obj, DROP COLUMN seq",
    );
}

fn has_table(db: &common::PgDb, name: &str) -> bool {
    db.count(&format!(
        "SELECT count(*) FROM pg_tables WHERE schemaname = '{{schema}}' AND tablename = '{name}'"
    )) == 1
}

/// Test 16: a schema a 2.8 vci made reads as a store without columns or
/// objects until a write of this vci adds the format-3 tables and columns
/// in a request of its own, under the advisory lock, before the write; a
/// role that cannot alter the schema is told so; a handle that saw the
/// schema before the upgrade uses the additions once they are there.
#[test]
fn a_2_8_schema_is_upgraded_by_the_first_write_in_its_own_request() {
    let Some(db) = pg() else { return };
    let run = Run3::build(&["src/t16/a.ts"]);
    let e1 = db
        .open()
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), &envelope(None, 1))
        .unwrap();
    downgrade_to_2_8(&db);
    assert!(!has_table(&db, "objects"));

    let old = db.open();
    assert_eq!(
        old.status().unwrap(),
        StoreStatus::Ready {
            schema_version: Some(1)
        }
    );
    let l = old.list_units(&[UNIT_A]).unwrap().remove(0);
    assert_eq!(keys(&l), std::slice::from_ref(&e1.key));
    let n = old.statements();
    assert_eq!(old.columns(&[&l[0]]).unwrap(), [Columns::default()]);
    assert!(
        old.get_objects(&run.id_refs()).unwrap().is_empty(),
        "no objects table: none"
    );
    assert!(old.orphan_objects().unwrap().is_empty());
    assert!(
        old.statements() - n <= 3,
        "{} statements: the columns check, the objects read, the orphan read",
        old.statements() - n
    );
    assert!(!has_table(&db, "objects"), "reads add nothing");

    // A role allowed to write the rows but not to alter the tables.
    let url = db.role(
        "rows",
        "GRANT USAGE ON SCHEMA {schema} TO {role}; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {role}",
    );
    let w = db.open_as(&url);
    match w.put_for_test(UNIT_B, S1, &hex64(2), Some(&hint(1)), &envelope(None, 1)) {
        Err(StoreError::NotInitialized { advice, .. }) => {
            assert!(
                advice.contains("format-3") && advice.contains(&db.schema),
                "{advice}"
            )
        }
        other => panic!("expected NotInitialized, got {other:?}"),
    }
    match w.put_objects(&run.new_objects()) {
        Err(StoreError::NotInitialized { .. }) => {}
        other => panic!("expected NotInitialized, got {other:?}"),
    }
    assert!(
        w.remove(vec![e1.clone()]).is_err(),
        "a removal needs the gone table"
    );
    assert_eq!(
        keys(&db.open().list_units(&[UNIT_A]).unwrap()[0]),
        std::slice::from_ref(&e1.key),
        "nothing was removed"
    );
    assert!(!has_table(&db, "objects"));

    // The owner's first write adds them in a request of its own, then
    // writes.
    let s = db.open();
    let n = s.statements();
    let e2 = put3(&s, &run, UNIT_B, &hex64(2), 16);
    let used = s.statements() - n;
    eprintln!("the upgrade and the write took {used} statement(s)");
    assert!(
        (7..=8).contains(&used),
        "{used}: the check, the DDL transaction (BEGIN, lock, DDL, version row, version, COMMIT), the put"
    );
    assert!(has_table(&db, "objects") && has_table(&db, "gone") && has_table(&db, "namespaces"));
    assert_eq!(
        s.status().unwrap(),
        StoreStatus::Ready {
            schema_version: Some(1)
        },
        "the version stays 1 while a format-1 row can exist"
    );
    let l = s.list_units(&[UNIT_B]).unwrap().remove(0);
    assert_eq!(
        s.columns(&[&l[0]]).unwrap()[0].hdr.as_deref(),
        Some(run.ids.hdr.as_str())
    );
    assert_eq!(
        seq_of_keys(&db, &[&e2.key]),
        [1],
        "the namespace's first number"
    );

    // The handle that saw the 2.8 schema learns of the additions at its
    // next check, and the role may write rows once the new tables are
    // granted to it (the docs' recipe: the GRANTs again after the
    // upgrade), without running the DDL again.
    db.sql(&format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {{schema}} TO \"{}_rows\"",
        db.schema
    ));
    assert_eq!(old.put_objects(&run.new_objects()).unwrap(), 4);
    assert_eq!(old.get_objects(&run.id_refs()).unwrap().len(), 4);
    let l = old.list_units(&[UNIT_B]).unwrap().remove(0);
    assert_eq!(
        old.columns(&[&l[0]]).unwrap()[0].state.as_deref(),
        Some("passed")
    );
    w.put_for_test(UNIT_C, S1, &hex64(3), Some(&hint(1)), &envelope(None, 1))
        .unwrap();
    assert_eq!(
        w.remove(vec![e1]).unwrap().len(),
        1,
        "the role removes once the gone table is there"
    );
}

/// Test 17: `seq` is handed out in commit order, each batch a block of its
/// own (its objects, then its attestations, then its gone rows, in that
/// order), two concurrent batches never interleaving; later writes number
/// higher; removals of records and objects number their `gone` rows.
#[test]
fn seq_follows_commit_order_and_a_batch_is_one_block() {
    let Some(db) = pg() else { return };
    let runs: Vec<Run3> = (0..2)
        .map(|i| Run3::build(&[&format!("src/t17/{i}.ts")]))
        .collect();
    let barrier = Arc::new(Barrier::new(2));
    let records: Vec<StoredEnvelope> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|i| {
                let run = &runs[i];
                let barrier = Arc::clone(&barrier);
                let s = db.open();
                scope.spawn(move || {
                    let b = s.batch().unwrap();
                    assert_eq!(s.put_objects(&run.new_objects()).unwrap(), 4);
                    assert_eq!(
                        s.put_objects(&run.new_objects()).unwrap(),
                        0,
                        "queued already"
                    );
                    let e = put3(&s, run, &format!("src/t17/{i}.ts"), &hex64(1), 17);
                    barrier.wait();
                    b.finish().unwrap();
                    e
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // Both runs share the hdr and the tables (Run3 builds the same), so
    // the batch that committed first wrote four objects and the other two.
    let rec_seq = seq_of_keys(&db, &[&records[0].key, &records[1].key]);
    let (first, second) = if rec_seq[0] < rec_seq[1] {
        (0, 1)
    } else {
        (1, 0)
    };
    let mut first_objects = seq_of_objects(&db, &runs[first].id_refs());
    first_objects.sort_unstable();
    assert_eq!(
        first_objects,
        (1..=4).collect::<Vec<_>>(),
        "the first batch's four objects take the namespace's first numbers"
    );
    assert_eq!(rec_seq[first], 5, "then its record");
    let second_objects = seq_of_objects(&db, &[&runs[second].ids.shape, &runs[second].ids.state]);
    let mut sorted = second_objects.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        [6, 7],
        "the second batch's two new objects: {second_objects:?}"
    );
    assert_eq!(
        rec_seq[second], 8,
        "then its record: the blocks do not interleave"
    );
    assert_eq!(
        seq_of_objects(&db, &[&runs[second].ids.hdr, &runs[second].ids.tables]),
        seq_of_objects(&db, &[&runs[first].ids.hdr, &runs[first].ids.tables]),
        "an object stored already keeps its number"
    );

    // A plain put, a removal and the removal of the objects number after.
    let s = db.open();
    let later = s
        .put_for_test(UNIT_C, S1, &hex64(5), Some(&hint(1)), &envelope(None, 1))
        .unwrap();
    assert_eq!(seq_of_keys(&db, &[&later.key]), [9]);
    assert_eq!(s.remove(vec![records[0].clone()]).unwrap().len(), 1);
    let gone = gone_rows(&db);
    assert_eq!(
        gone,
        [(10, Some(records[0].key.clone()), None)],
        "a gone row per removed key"
    );
    let ids = runs[0].id_refs();
    age(&db, &ids, OBJECT_GRACE * 2);
    assert_eq!(
        s.remove_objects(&ids).unwrap(),
        2,
        "the shape and the state; the other record names the hdr and the tables"
    );
    let gone = gone_rows(&db);
    assert_eq!(gone.len(), 3);
    let mut objects: Vec<String> = gone[1..].iter().map(|g| g.2.clone().unwrap()).collect();
    objects.sort();
    let mut want = vec![runs[0].ids.shape.clone(), runs[0].ids.state.clone()];
    want.sort();
    assert_eq!(objects, want, "a gone row per removed object");
    assert_eq!(gone[1..].iter().map(|g| g.0).collect::<Vec<_>>(), [11, 12]);
    assert_eq!(
        db.count("SELECT seq FROM {schema}.namespaces WHERE ns = 'test'"),
        12
    );
    assert_eq!(
        db.count("SELECT count(*) FROM {schema}.objects WHERE ns = 'test' AND seq IS NULL"),
        0,
        "no row is left unnumbered"
    );
}

/// Test 18: inside a deferred batch, objects are queued and written first
/// at finish and an object removal is queued and applied last, after the
/// batch's removals, so the objects of a record the batch removes go in
/// the same transaction; `prune_state_objects` is applied at once and
/// leaves a gone row; the whole takes a bounded number of statements.
#[test]
fn a_batch_queues_objects_first_and_object_removals_last() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let r = db.open();
    let old = Run3::build(&["src/t18/old.ts"]);
    let new = Run3::build(&["src/t18/new.ts"]);
    assert_eq!(s.put_objects(&old.new_objects()).unwrap(), 4);
    let e_old = put3(&s, &old, UNIT_A, &hex64(1), 18);
    let old_ids = old.id_refs();
    age(&db, &old_ids, OBJECT_GRACE * 2);
    assert_eq!(
        s.remove_objects(&old_ids).unwrap(),
        0,
        "referenced by the stored record"
    );

    // The two runs share the hdr and the tables; the new run's own
    // objects are its shape and its state.
    let own: Vec<&str> = vec![&new.ids.shape, &new.ids.state];
    let n0 = s.statements();
    let b = s.batch().unwrap();
    assert_eq!(s.put_objects(&new.new_objects()).unwrap(), 4, "queued");
    assert!(
        r.get_objects(&own).unwrap().is_empty(),
        "queued objects are not visible before finish"
    );
    let e_new = put3(&s, &new, UNIT_A, &hex64(2), 19);
    assert_eq!(s.remove(vec![e_old.clone()]).unwrap().len(), 1);
    assert_eq!(
        s.remove_objects(&old_ids).unwrap(),
        0,
        "queued: nothing is counted"
    );
    assert_eq!(
        r.get_objects(&old_ids).unwrap().len(),
        4,
        "nothing is removed before finish"
    );
    b.finish().unwrap();
    let used = s.statements() - n0;
    eprintln!("the batch took {used} statement(s)");
    assert!(
        used <= 8,
        "{used}: the unhinted put's slot read, then BEGIN, objects, attestations, removals, \
         object removals, the stamp, COMMIT"
    );
    assert_eq!(r.get_objects(&new.id_refs()).unwrap().len(), 4);
    let left = r.get_objects(&old_ids).unwrap();
    assert_eq!(
        left.iter().map(|o| o.id.as_str()).collect::<Vec<_>>(),
        [old.ids.hdr.as_str(), old.ids.tables.as_str()],
        "the removed record's aged shape and state went with it; the new record names the rest"
    );
    let l = r.list_units(&[UNIT_A]).unwrap().remove(0);
    assert_eq!(keys(&l), std::slice::from_ref(&e_new.key));
    let new_seq = seq_of_objects(&db, &own);
    let rec_seq = seq_of_keys(&db, &[&e_new.key])[0];
    let gone = gone_rows(&db);
    assert_eq!(gone.len(), 3, "the key and the two objects");
    assert!(
        new_seq.iter().all(|o| *o < rec_seq) && gone.iter().all(|g| g.0 > rec_seq),
        "objects {new_seq:?} before the record {rec_seq} before the gone rows {gone:?}"
    );
    assert_eq!(gone[0].1.as_deref(), Some(e_old.key.as_str()));

    // The state TTL, applied at once inside a batch too.
    let b = s.batch().unwrap();
    age(&db, &[&new.ids.state], Duration::from_secs(3 * 86_400));
    assert_eq!(
        s.prune_state_objects(Duration::from_secs(2 * 86_400))
            .unwrap(),
        1
    );
    assert_eq!(r.get_objects(&[&new.ids.state]).unwrap().len(), 0);
    b.finish().unwrap();
    let gone = gone_rows(&db);
    assert_eq!(gone.len(), 4);
    assert_eq!(gone[3].2.as_deref(), Some(new.ids.state.as_str()));
    assert_eq!(gone[3].0, rec_seq + 4);
}

/// Test 19: `upgrade_finish` is refused with the count while a row that is
/// not a format-3 record exists in any namespace, and otherwise drops
/// `manifests` and sets version 2, which this vci reads (and a 2.8 vci
/// refuses); a manifest cannot be stored after it.
#[test]
fn upgrade_finish_closes_the_migration_window() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let other = PgStore::open(&selection(&db.url, &db.schema, "other"), &cx()).unwrap();
    let run = Run3::build(&["src/t19/a.ts"]);
    s.put_objects(&run.new_objects()).unwrap();
    let e3 = put3(&s, &run, UNIT_A, &hex64(3), 19);
    let e1 = s
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), &envelope(None, 1))
        .unwrap();
    let e_other = other
        .put_for_test(UNIT_A, S1, &hex64(1), Some(&hint(1)), &envelope(None, 1))
        .unwrap();
    s.put_manifest(&hex64(9), &manifest("m", None)).unwrap();
    assert_eq!(s.upgrade_finish().unwrap(), Finish::FormatOneRows(2));
    assert!(has_table(&db, "manifests"));
    s.remove(vec![e1]).unwrap();
    assert_eq!(
        s.upgrade_finish().unwrap(),
        Finish::FormatOneRows(1),
        "the other namespace's row counts too"
    );
    other.remove(vec![e_other]).unwrap();
    assert_eq!(s.upgrade_finish().unwrap(), Finish::Done);
    assert!(!has_table(&db, "manifests"));
    assert_eq!(
        s.status().unwrap(),
        StoreStatus::Ready {
            schema_version: Some(2)
        }
    );
    let fresh = db.open();
    assert_eq!(
        fresh.status().unwrap(),
        StoreStatus::Ready {
            schema_version: Some(2)
        }
    );
    let got = read_bytes(&fresh, UNIT_A);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, e3.key);
    assert_eq!(fresh.get_objects(&run.id_refs()).unwrap().len(), 4);
    assert!(fresh.manifest(&hex64(9)).unwrap().is_none());
    assert!(fresh.manifest_roots().unwrap().is_empty());
    assert_eq!(fresh.remove_manifests(&[&hex64(9)]).unwrap(), 0);
    match fresh.put_manifest(&hex64(9), &manifest("m", None)) {
        Err(StoreError::NotInitialized { .. }) => {}
        other => panic!("expected NotInitialized, got {other:?}"),
    }
    put3(&fresh, &run, UNIT_B, &hex64(4), 20);
    assert_eq!(fresh.count().unwrap(), 2);
    assert_eq!(
        fresh.upgrade_finish().unwrap(),
        Finish::Already,
        "idempotent: at version 2 already"
    );
    assert_eq!(fresh.upgrade_begin().map_err(|e| e.to_string()), Ok(()));
}

/// Test 23: `upgrade_finish` counts a format-1 row by its value's first
/// byte, not by the `format` column: a 2.8 writer's upsert sets the key
/// and the value alone (section 9 of vci-cli's store_backends: the frame's
/// columns stay), so a format-1 value in a slot whose columns still say 3
/// is counted, and a frame put without columns (what a copy out of
/// git-meta passes) is not.
#[test]
fn upgrade_finish_counts_rows_by_their_value() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let run = Run3::build(&["src/t23/a.ts"]);
    s.put_objects(&run.new_objects()).unwrap();
    let e3 = put3(&s, &run, UNIT_A, &hex64(3), 23);
    let format = |key: &str| -> Option<i16> {
        db.query(&format!(
            "SELECT format FROM {{schema}}.attestations WHERE key = '{key}'"
        ))[0]
            .get(0)
    };
    assert_eq!(format(&e3.key), Some(3));
    // What 2.8 does to the frame's slot: the key and the value alone.
    let hex: String = envelope(None, 1)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    db.query(&format!(
        "UPDATE {{schema}}.attestations SET value = decode('{hex}', 'hex') WHERE key = '{}'",
        e3.key
    ));
    assert_eq!(format(&e3.key), Some(3), "the frame's columns stay");
    assert_eq!(
        s.upgrade_finish().unwrap(),
        Finish::FormatOneRows(1),
        "a format-1 value under a 3"
    );
    assert!(has_table(&db, "manifests"));
    // Without it, a frame put without columns does not hold the window.
    s.remove(vec![e3]).unwrap();
    let (rec, _cols) = run.record(UNIT_B, 1, 24);
    let e4 = s
        .put(&NewAttestation::for_test(
            UNIT_B,
            S1,
            &hex64(4),
            Some(&hint(4)),
            &rec,
        ))
        .unwrap();
    assert_eq!(format(&e4.key), None);
    assert_eq!(s.upgrade_finish().unwrap(), Finish::Done);
    assert!(!has_table(&db, "manifests"));
}

/// Test 20: an objects answer past `MAX_OBJECTS_ANSWER` is refused on its
/// first row, nothing of it kept; the same ids one at a time are answered.
#[test]
fn an_objects_answer_past_the_bound_is_refused() {
    let Some(db) = pg() else { return };
    let s = db.open();
    s.put_objects(&Run3::build(&["src/t20/a.ts"]).new_objects())
        .unwrap();
    // Two 34 MB objects, made on the server: 68 MB together, over 64 MiB.
    for seed in [20, 21] {
        db.sql(&format!(
            "INSERT INTO {{schema}}.objects (ns, id, kind, bytes)
             VALUES ('test', '{}', 1, decode(repeat('00', 34000000), 'hex'))",
            hex64(seed)
        ));
    }
    match s.get_objects(&[&hex64(20), &hex64(21)]) {
        Err(StoreError::Invalid {
            what: "objects", ..
        }) => {}
        other => panic!("expected Invalid objects, got {:?}", other.map(|v| v.len())),
    }
    let one = s.get_objects(&[&hex64(21)]).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].bytes.len(), 34_000_000);
}

/// Test 21: `columns` and the object reads cost one statement whatever the
/// length; a put of objects costs one; objects are per namespace.
#[test]
fn columns_and_objects_cost_one_statement_each() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let run = Run3::build(&["src/t21/a.ts", "src/t21/b.ts"]);
    let units: Vec<String> = (0..300).map(|i| format!("src/t21/u{i}.test.ts")).collect();
    {
        let b = s.batch().unwrap();
        s.put_objects(&run.new_objects()).unwrap();
        for (i, u) in units.iter().enumerate() {
            put3(&s, &run, u, &hex64(1), i as u32);
        }
        b.finish().unwrap();
    }
    let ids: Vec<&str> = units.iter().map(String::as_str).collect();
    let listed: Vec<StoredEnvelope> = s.list_units(&ids).unwrap().into_iter().flatten().collect();
    assert_eq!(listed.len(), 300);
    let refs: Vec<&StoredEnvelope> = listed.iter().collect();
    let n = s.statements();
    let cols = s.columns(&refs).unwrap();
    assert_eq!(s.statements() - n, 1, "columns of 300 entries");
    assert_eq!(cols.len(), 300);
    assert_eq!(cols[299].duration_ms, Some(2990));
    assert_eq!(cols[0].commit.as_deref(), Some(&"00000000".repeat(5)[..]));
    let n = s.statements();
    assert_eq!(s.get_objects(&run.id_refs()).unwrap().len(), 4);
    assert!(s.orphan_objects().unwrap().is_empty());
    assert_eq!(s.statements() - n, 2, "one read each");
    let n = s.statements();
    assert_eq!(
        s.put_objects(&Run3::build(&["src/t21/c.ts"]).new_objects())
            .unwrap(),
        2,
        "its shape and state; the hdr and the tables are every run's"
    );
    assert_eq!(s.statements() - n, 1, "one put");

    let other = PgStore::open(&selection(&db.url, &db.schema, "other"), &cx()).unwrap();
    assert!(
        other.get_objects(&run.id_refs()).unwrap().is_empty(),
        "objects are per namespace"
    );
    assert_eq!(other.put_objects(&run.new_objects()).unwrap(), 4);
    assert_eq!(
        other.columns(&refs).unwrap(),
        vec![Columns::default(); 300],
        "another namespace's keys have no columns here"
    );
}

/// Test 22: a put without columns clears them and one with other columns
/// replaces them while the bytes stay, in a batch as outside one, and a
/// row written behind the store's back with values no column can hold
/// reads as having none of those.
#[test]
fn columns_follow_the_last_put_in_and_outside_batches() {
    let Some(db) = pg() else { return };
    let s = db.open();
    let run = Run3::build(&["src/t22/a.ts"]);
    let (rec, cols) = run.record(UNIT_A, 1, 22);
    let e = s
        .put(&NewAttestation::for_test(UNIT_A, S1, &hex64(1), None, &rec).with_columns(&cols))
        .unwrap();
    let l = s.list_units(&[UNIT_A]).unwrap().remove(0);
    assert_eq!(s.columns(&[&l[0]]).unwrap()[0], cols);
    let seq0 = seq_of_keys(&db, &[&e.key])[0];
    {
        let b = s.batch().unwrap();
        s.put_for_test(UNIT_A, S1, &hex64(1), None, &rec).unwrap();
        b.finish().unwrap();
    }
    assert_eq!(
        s.columns(&[&l[0]]).unwrap()[0],
        Columns::default(),
        "a batched put of the same bytes without columns clears them"
    );
    let seq1 = seq_of_keys(&db, &[&e.key])[0];
    assert!(seq1 > seq0, "a changed row is numbered again");
    let mut cols2 = cols.clone();
    cols2.duration_ms = Some(7);
    {
        let b = s.batch().unwrap();
        s.put(&NewAttestation::for_test(UNIT_A, S1, &hex64(1), None, &rec).with_columns(&cols2))
            .unwrap();
        b.finish().unwrap();
    }
    assert_eq!(s.columns(&[&l[0]]).unwrap()[0], cols2);
    assert_eq!(read_bytes(&s, UNIT_A)[0].1, rec, "the bytes stayed");
    db.sql(&format!(
        "UPDATE {{schema}}.attestations SET format = -1, duration_ms = -5 WHERE key = '{}'",
        e.key
    ));
    let got = s.columns(&[&l[0]]).unwrap()[0].clone();
    assert_eq!((got.format, got.duration_ms), (None, None));
    assert_eq!(got.commit, cols2.commit);
}

/// Build a valid format-3 `State` object payload of at least `min_bytes`
/// bytes, keyed by `tag`.
fn sized_state_object(tag: u32, min_bytes: usize) -> (String, Vec<u8>) {
    let mut bytes = Vec::with_capacity(min_bytes.max(32));
    bytes.extend_from_slice(&[b'v', b'o', ObjectKind::State as u8, 1]);
    bytes.extend_from_slice(&tag.to_le_bytes());
    let fill = (tag as u8).wrapping_mul(37).wrapping_add(13);
    if bytes.len() < min_bytes {
        bytes.resize(min_bytes, fill);
    }
    let id = vci_core::objects::hex32(&vci_core::object_id(&bytes));
    (id, bytes)
}

/// Test 23: REAPI `FindMissingBlobs` + `put_at` touch on `vci-store-postgres`:
/// - `touch_existing_objects` validates ids, avoids creating tables on an
///   absent schema, returns existing ids, refreshes `put_at`, and keeps `seq`.
/// - Standalone and in-batch `put_objects` (>= 4 KiB) skip re-transmitting
///   payload bytes for existing objects while refreshing `put_at` so `prune`
///   (`remove_objects`) does not evict active objects.
/// - Mixed batches transmit only missing payloads.
/// - Small batches (< 4 KiB) and cold/fresh schemas skip the pre-flight touch.
/// - Concurrent writers and pruners race safely without losing objects.
#[test]
fn find_missing_blobs_touches_existing_objects_and_skips_reupload() {
    let Some(db) = pg() else { return };
    let s = db.open();

    // Absent schema: empty list costs 0 statements, invalid id refused before
    // I/O, valid id returns empty without creating tables.
    let n0 = s.statements();
    assert!(s.touch_existing_objects(&[]).unwrap().is_empty());
    assert_eq!(s.statements(), n0, "empty touch sends no statement");
    assert!(matches!(
        s.touch_existing_objects(&["not-a-valid-id"]),
        Err(StoreError::Invalid { .. })
    ));
    assert_eq!(s.statements(), n0, "invalid id refused before I/O");
    let (id_a, bytes_a) = sized_state_object(1, 16 * 1024);
    let (id_b, bytes_b) = sized_state_object(2, 16 * 1024);
    let (id_c, bytes_c) = sized_state_object(3, 16 * 1024);
    assert!(
        s.touch_existing_objects(&[id_a.as_str()])
            .unwrap()
            .is_empty(),
        "absent schema answers empty"
    );
    assert!(
        matches!(s.status().unwrap(), StoreStatus::Absent { .. }),
        "touch_existing_objects does not create the schema"
    );

    // Cold/fresh schema with large objects (>= 4 KiB): creates schema and
    // uploads directly without running a pre-flight touch statement.
    assert_eq!(
        s.put_objects(&[
            NewObject::new(ObjectKind::State, &bytes_a),
            NewObject::new(ObjectKind::State, &bytes_b),
        ])
        .unwrap(),
        2
    );
    assert_eq!(
        s.object_bytes_sent(),
        (bytes_a.len() + bytes_b.len()) as u64,
        "cold put transmitted both objects"
    );
    let seq_a_before = db.count(&format!(
        "SELECT seq FROM {{schema}}.objects WHERE id = '{id_a}'"
    ));

    // Direct touch_existing_objects: refreshes put_at (so aged objects are not
    // pruned), returns only existing ids, and leaves seq untouched.
    db.sql(&format!(
        "UPDATE {{schema}}.objects SET put_at = now() - interval '2 hours' \
         WHERE id IN ('{id_a}', '{id_b}')"
    ));
    assert_eq!(s.orphan_objects().unwrap().len(), 2);
    let touched = s
        .touch_existing_objects(&[id_a.as_str(), id_c.as_str(), id_a.as_str()])
        .unwrap();
    assert_eq!(touched.len(), 1);
    assert!(touched.contains(&id_a));
    assert_eq!(
        s.remove_objects(&[id_a.as_str()]).unwrap(),
        0,
        "touched object's put_at was refreshed"
    );
    let seq_a_after = db.count(&format!(
        "SELECT seq FROM {{schema}}.objects WHERE id = '{id_a}'"
    ));
    assert_eq!(seq_a_after, seq_a_before, "touch does not bump object seq");

    // Warm standalone put_objects (>= 4 KiB): 1 statement, 0 object bytes
    // transmitted, returns 0, refreshes put_at.
    db.sql(&format!(
        "UPDATE {{schema}}.objects SET put_at = now() - interval '2 hours' \
         WHERE id IN ('{id_a}', '{id_b}')"
    ));
    let n0 = s.statements();
    let sent0 = s.object_bytes_sent();
    assert_eq!(
        s.put_objects(&[
            NewObject::new(ObjectKind::State, &bytes_a),
            NewObject::new(ObjectKind::State, &bytes_b),
        ])
        .unwrap(),
        0
    );
    assert_eq!(
        s.statements() - n0,
        1,
        "all-existing standalone put_objects costs 1 touch statement"
    );
    assert_eq!(
        s.object_bytes_sent() - sent0,
        0,
        "all-existing standalone put_objects transmits 0 object payload bytes"
    );
    assert_eq!(
        s.remove_objects(&[id_a.as_str(), id_b.as_str()]).unwrap(),
        0,
        "standalone re-put refreshed put_at on both objects"
    );

    // Mixed standalone put_objects (existing A + missing C): returns 1,
    // transmits ONLY C's payload bytes, refreshes A's put_at.
    db.sql(&format!(
        "UPDATE {{schema}}.objects SET put_at = now() - interval '2 hours' WHERE id = '{id_a}'"
    ));
    let sent0 = s.object_bytes_sent();
    assert_eq!(
        s.put_objects(&[
            NewObject::new(ObjectKind::State, &bytes_a),
            NewObject::new(ObjectKind::State, &bytes_c),
        ])
        .unwrap(),
        1
    );
    assert_eq!(
        s.object_bytes_sent() - sent0,
        bytes_c.len() as u64,
        "mixed standalone put_objects transmits only the missing object's bytes"
    );
    assert_eq!(
        s.remove_objects(&[id_a.as_str()]).unwrap(),
        0,
        "mixed put_objects refreshed put_at on the existing object"
    );

    // Warm in-batch put_objects (>= 4 KiB) + attestation: 0 object bytes
    // transmitted, put_at refreshed atomically inside the batch transaction.
    let run = Run3::build(&["src/t23/fmb.ts"]);
    let (rec, cols) = run.record(UNIT_A, 1, 23);
    db.sql(&format!(
        "UPDATE {{schema}}.objects SET put_at = now() - interval '2 hours' \
         WHERE id IN ('{id_a}', '{id_b}', '{id_c}')"
    ));
    let sent0 = s.object_bytes_sent();
    let b = s.batch().unwrap();
    s.put_objects(&[
        NewObject::new(ObjectKind::State, &bytes_a),
        NewObject::new(ObjectKind::State, &bytes_b),
        NewObject::new(ObjectKind::State, &bytes_c),
    ])
    .unwrap();
    s.put(&NewAttestation::for_test(UNIT_A, S1, &hex64(23), None, &rec).with_columns(&cols))
        .unwrap();
    b.finish().unwrap();
    assert_eq!(
        s.object_bytes_sent() - sent0,
        0,
        "warm in-batch put_objects transmits 0 object payload bytes"
    );
    assert_eq!(
        s.remove_objects(&[id_a.as_str(), id_b.as_str(), id_c.as_str()])
            .unwrap(),
        0,
        "in-batch touch refreshed put_at on all three objects"
    );

    // Mixed in-batch put_objects (existing A + missing D): transmits ONLY D's
    // payload bytes.
    let (id_d, bytes_d) = sized_state_object(4, 16 * 1024);
    let sent0 = s.object_bytes_sent();
    let b = s.batch().unwrap();
    s.put_objects(&[
        NewObject::new(ObjectKind::State, &bytes_a),
        NewObject::new(ObjectKind::State, &bytes_d),
    ])
    .unwrap();
    b.finish().unwrap();
    assert_eq!(
        s.object_bytes_sent() - sent0,
        bytes_d.len() as u64,
        "mixed in-batch put_objects transmits only the missing object's bytes"
    );

    // Sub-threshold batch (< 4 KiB): skips touch and runs direct upsert (1
    // statement for standalone put_objects).
    let (_id_tiny, bytes_tiny) = sized_state_object(5, 256);
    let n0 = s.statements();
    assert_eq!(
        s.put_objects(&[NewObject::new(ObjectKind::State, &bytes_tiny)])
            .unwrap(),
        1
    );
    assert_eq!(
        s.statements() - n0,
        1,
        "sub-threshold standalone put_objects skips pre-flight touch"
    );

    // Concurrent writers + pruner race on overlapping large objects.
    let (id_race, bytes_race) = sized_state_object(6, 12 * 1024);
    let ns = s.namespace().unwrap();
    std::thread::scope(|sc| {
        for worker in 0..4u32 {
            let db_url = db.url.clone();
            let schema = db.schema.clone();
            let ns = ns.clone();
            let a = bytes_a.clone();
            let race = bytes_race.clone();
            sc.spawn(move || {
                let st = PgStore::open(&selection(&db_url, &schema, &ns), &cx()).unwrap();
                let (_uniq_id, uniq_bytes) = sized_state_object(50 + worker, 8 * 1024);
                let b = st.batch().unwrap();
                st.put_objects(&[
                    NewObject::new(ObjectKind::State, &a),
                    NewObject::new(ObjectKind::State, &race),
                    NewObject::new(ObjectKind::State, &uniq_bytes),
                ])
                .unwrap();
                b.finish().unwrap();
            });
        }
        let db_url = db.url.clone();
        let schema = db.schema.clone();
        let ns = ns.clone();
        let id_a_s = id_a.clone();
        let id_r_s = id_race.clone();
        sc.spawn(move || {
            let st = PgStore::open(&selection(&db_url, &schema, &ns), &cx()).unwrap();
            for _ in 0..3 {
                let _ = st.remove_objects(&[id_a_s.as_str(), id_r_s.as_str()]);
            }
        });
    });

    let got = s
        .get_objects(&[id_a.as_str(), id_d.as_str(), id_race.as_str()])
        .unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].bytes, bytes_a);
    assert_eq!(got[1].bytes, bytes_d);
    assert_eq!(got[2].bytes, bytes_race);
}
