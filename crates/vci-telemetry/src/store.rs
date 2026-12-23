//! [`AttestationStore`] wrapper that records traces on hot paths.

use std::sync::Arc;

use vci_store::{
    AttestationStore, Caps, Collected, Columns, Exchange, Hydration, KeyHint, NewAttestation,
    NewObject, ObjectSize, Prefetch, RunOf, StoreError, StoreStatus, StoredEnvelope,
    StoredManifest, StoredObject, WriteBatch,
};

/// Wrap `inner` with store-level tracing when the `otel` feature is on.
pub fn instrument(inner: Arc<dyn AttestationStore>) -> Arc<dyn AttestationStore> {
    Arc::new(InstrumentedStore { inner })
}

/// Delegates to an inner store and emits `vci.store` spans.
pub struct InstrumentedStore {
    inner: Arc<dyn AttestationStore>,
}

impl AttestationStore for InstrumentedStore {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn location(&self) -> String {
        self.inner.location()
    }

    fn caps(&self) -> Caps {
        self.inner.caps()
    }

    fn status(&self) -> Result<StoreStatus, StoreError> {
        store_op(
            self.inner.kind(),
            "status",
            0,
            || self.inner.status(),
            |_, _| {},
        )
    }

    fn list_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
        store_op(
            self.inner.kind(),
            "list_units",
            test_ids.len(),
            || self.inner.list_units(test_ids),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.iter().map(|u| u.len()).sum());
                }
            },
        )
    }

    fn list_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
        store_op(
            self.inner.kind(),
            "list_all",
            0,
            || self.inner.list_all(),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.len());
                }
            },
        )
    }

    fn read_values(&self, envs: &mut [&mut StoredEnvelope]) -> Result<(), StoreError> {
        store_op(
            self.inner.kind(),
            "read_values",
            envs.len(),
            || self.inner.read_values(envs),
            |_, _| {},
        )
        .inspect(|_| {
            #[cfg(feature = "otel")]
            {
                let bytes: usize = envs.iter().map(|e| e.bytes.len()).sum();
                tracing::Span::current().record("bytes", bytes as u64);
            }
        })
    }

    fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, StoreError> {
        store_op(
            self.inner.kind(),
            "manifest",
            1,
            || self.inner.manifest(root),
            |r, span| {
                if let Ok(Some(m)) = r {
                    record_bytes(span, m.bytes.len());
                }
            },
        )
    }

    fn manifest_roots(&self) -> Result<Vec<String>, StoreError> {
        store_op(
            self.inner.kind(),
            "manifest_roots",
            0,
            || self.inner.manifest_roots(),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.len());
                }
            },
        )
    }

    fn put(&self, att: &NewAttestation<'_>) -> Result<StoredEnvelope, StoreError> {
        store_op(
            self.inner.kind(),
            "put",
            1,
            || self.inner.put(att),
            |_, _| {},
        )
    }

    fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, StoreError> {
        store_op(
            self.inner.kind(),
            "put_manifest",
            1,
            || self.inner.put_manifest(root, bytes),
            |_, span| record_bytes(span, bytes.len()),
        )
    }

    fn remove(&self, doomed: Vec<StoredEnvelope>) -> Result<Vec<StoredEnvelope>, StoreError> {
        let n = doomed.len();
        store_op(
            self.inner.kind(),
            "remove",
            n,
            || self.inner.remove(doomed),
            |_, _| {},
        )
    }

    fn remove_manifests(&self, roots: &[&str]) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "remove_manifests",
            roots.len(),
            || self.inner.remove_manifests(roots),
            |_, _| {},
        )
    }

    fn get_objects(&self, ids: &[&str]) -> Result<Vec<StoredObject>, StoreError> {
        store_op(
            self.inner.kind(),
            "get_objects",
            ids.len(),
            || self.inner.get_objects(ids),
            |r, span| {
                if let Ok(objs) = r {
                    record_count(span, objs.len());
                    record_bytes(span, objs.iter().map(|o| o.bytes.len()).sum());
                }
            },
        )
    }

    fn object_sizes(&self, ids: &[&str]) -> Result<Vec<ObjectSize>, StoreError> {
        store_op(
            self.inner.kind(),
            "object_sizes",
            ids.len(),
            || self.inner.object_sizes(ids),
            |_, _| {},
        )
    }

    fn touch_existing_objects(
        &self,
        ids: &[&str],
    ) -> Result<std::collections::BTreeSet<String>, StoreError> {
        store_op(
            self.inner.kind(),
            "touch_existing_objects",
            ids.len(),
            || self.inner.touch_existing_objects(ids),
            |r, span| {
                if let Ok(found) = r {
                    record_count(span, found.len());
                }
            },
        )
    }

    fn put_objects(&self, objects: &[NewObject<'_>]) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "put_objects",
            objects.len(),
            || self.inner.put_objects(objects),
            |_, span| record_bytes(span, objects.iter().map(|o| o.bytes.len()).sum()),
        )
    }

    fn remove_objects(&self, ids: &[&str]) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "remove_objects",
            ids.len(),
            || self.inner.remove_objects(ids),
            |_, _| {},
        )
    }

    fn orphan_objects(&self) -> Result<Vec<String>, StoreError> {
        store_op(
            self.inner.kind(),
            "orphan_objects",
            0,
            || self.inner.orphan_objects(),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.len());
                }
            },
        )
    }

    fn prune_state_objects(&self, older_than: std::time::Duration) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "prune_state_objects",
            0,
            || self.inner.prune_state_objects(older_than),
            |_, _| {},
        )
    }

    fn compact(&self) -> Result<Option<(u64, u64)>, StoreError> {
        store_op(
            self.inner.kind(),
            "compact",
            0,
            || self.inner.compact(),
            |_, _| {},
        )
    }

    fn columns(&self, envs: &[&StoredEnvelope]) -> Result<Vec<Columns>, StoreError> {
        store_op(
            self.inner.kind(),
            "columns",
            envs.len(),
            || self.inner.columns(envs),
            |_, _| {},
        )
    }

    fn run_state_objects(&self, runs: &[RunOf<'_>]) -> Result<Vec<Option<String>>, StoreError> {
        store_op(
            self.inner.kind(),
            "run_state_objects",
            runs.len(),
            || self.inner.run_state_objects(runs),
            |_, _| {},
        )
    }

    fn run_objects(
        &self,
        records: &[&StoredEnvelope],
    ) -> Result<Vec<Vec<(vci_core::ObjectKind, String)>>, StoreError> {
        store_op(
            self.inner.kind(),
            "run_objects",
            records.len(),
            || self.inner.run_objects(records),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.iter().map(Vec::len).sum());
                }
            },
        )
    }

    fn put_run_state(
        &self,
        shape: &str,
        hints: &[KeyHint],
        state: &str,
    ) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "put_run_state",
            hints.len(),
            || self.inner.put_run_state(shape, hints, state),
            |_, _| {},
        )
    }

    fn put_run_objects(
        &self,
        hints: &[KeyHint],
        signer: &str,
        objects: &[(vci_core::ObjectKind, &str)],
    ) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "put_run_objects",
            objects.len(),
            || self.inner.put_run_objects(hints, signer, objects),
            |_, _| {},
        )
    }

    fn collect_objects(
        &self,
        state_older_than: std::time::Duration,
    ) -> Result<Collected, StoreError> {
        store_op(
            self.inner.kind(),
            "collect_objects",
            0,
            || self.inner.collect_objects(state_older_than),
            |_, _| {},
        )
    }

    fn read_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
        store_op(
            self.inner.kind(),
            "read_units",
            test_ids.len(),
            || self.inner.read_units(test_ids),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.iter().map(Vec::len).sum());
                    let bytes: usize = v.iter().flatten().map(|e| e.bytes.len()).sum();
                    record_bytes(span, bytes);
                }
            },
        )
    }

    fn read_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
        store_op(
            self.inner.kind(),
            "read_all",
            0,
            || self.inner.read_all(),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.len());
                    let bytes: usize = v.iter().map(|e| e.bytes.len()).sum();
                    record_bytes(span, bytes);
                }
            },
        )
    }

    fn count(&self) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "count",
            0,
            || self.inner.count(),
            |r, span| {
                if let Ok(n) = r {
                    record_count(span, *n);
                }
            },
        )
    }

    fn manifests(&self, roots: &[&str]) -> Result<Vec<Option<StoredManifest>>, StoreError> {
        store_op(
            self.inner.kind(),
            "manifests",
            roots.len(),
            || self.inner.manifests(roots),
            |r, span| {
                if let Ok(v) = r {
                    let bytes: usize = v.iter().flatten().map(|m| m.bytes.len()).sum();
                    record_bytes(span, bytes);
                }
            },
        )
    }

    fn orphan_manifests(&self, roots: &[&str]) -> Result<Vec<String>, StoreError> {
        store_op(
            self.inner.kind(),
            "orphan_manifests",
            roots.len(),
            || self.inner.orphan_manifests(roots),
            |r, span| {
                if let Ok(v) = r {
                    record_count(span, v.len());
                }
            },
        )
    }

    fn batch(&self) -> Result<WriteBatch, StoreError> {
        self.inner.batch()
    }

    fn prefetch(&self, what: Prefetch<'_>) -> Result<Hydration, StoreError> {
        let kind = self.inner.kind();
        #[cfg(feature = "otel")]
        {
            let pk = crate::prefetch_kind(&what);
            let n = crate::prefetch_unit_count(&what);
            let span = tracing::info_span!(
                target: "vci",
                "vci.store",
                op = "prefetch",
                kind,
                prefetch_kind = pk,
                items = n,
                resolved = tracing::field::Empty,
                unresolved = tracing::field::Empty,
                fetched = tracing::field::Empty,
            );
            let _g = span.enter();
            let r = self.inner.prefetch(what);
            if let Ok(ref h) = r {
                span.record("resolved", h.resolved as u64);
                span.record("unresolved", h.unresolved as u64);
                span.record("fetched", h.fetched as u64);
            }
            r
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = kind;
            self.inner.prefetch(what)
        }
    }

    fn prefetch_ahead(&self) -> Result<Hydration, StoreError> {
        // The trait default is a no-op. The otel binary wraps the store, so
        // a plan on that binary would skip the download beside listing
        // unless this call reaches the inner store.
        store_op(
            self.inner.kind(),
            "prefetch_ahead",
            0,
            || self.inner.prefetch_ahead(),
            |r, span| {
                if let Ok(h) = r {
                    record_count(span, h.fetched);
                }
            },
        )
    }

    fn prefetch_ahead_notifying(
        &self,
        started: &(dyn Fn() + Sync),
    ) -> Result<Hydration, StoreError> {
        store_op(
            self.inner.kind(),
            "prefetch_ahead",
            0,
            || self.inner.prefetch_ahead_notifying(started),
            |r, span| {
                if let Ok(h) = r {
                    record_count(span, h.fetched);
                }
            },
        )
    }

    fn begin_prefetch_advertisement(&self) {
        self.inner.begin_prefetch_advertisement()
    }

    fn warm(&self) {
        self.inner.warm()
    }

    fn set_max_ttl(&self, max_ttl: std::time::Duration) {
        self.inner.set_max_ttl(max_ttl)
    }

    fn passing_on(&self, tree16: &str) -> std::collections::BTreeMap<String, String> {
        let _s = vci_core::span!(
            info,
            "vci.store",
            op = "passing_on",
            kind = self.inner.kind()
        );
        self.inner.passing_on(tree16)
    }

    fn remember_passing(&self, tree16: &str, items: &[(String, String)]) {
        let _s = vci_core::span!(
            info,
            "vci.store",
            op = "remember_passing",
            kind = self.inner.kind(),
            items = items.len()
        );
        self.inner.remember_passing(tree16, items)
    }

    fn flag(&self, name: &str) -> bool {
        self.inner.flag(name)
    }

    fn set_flag(&self, name: &str) {
        self.inner.set_flag(name)
    }

    fn timing_report(&self) -> Vec<String> {
        self.inner.timing_report()
    }

    fn exchange(&self) -> Option<&dyn Exchange> {
        self.inner.exchange()
    }
}

#[cfg(feature = "otel")]
type SpanRef<'a> = &'a tracing::Span;
#[cfg(not(feature = "otel"))]
type SpanRef<'a> = &'a ();

#[inline]
fn record_count(span: SpanRef<'_>, n: usize) {
    #[cfg(feature = "otel")]
    span.record("entries", n as u64);
    #[cfg(not(feature = "otel"))]
    let _ = (span, n);
}

#[inline]
fn record_bytes(span: SpanRef<'_>, n: usize) {
    #[cfg(feature = "otel")]
    span.record("bytes", n as u64);
    #[cfg(not(feature = "otel"))]
    let _ = (span, n);
}

/// Run `f` inside a `vci.store` span (`items`: how many things the call
/// names; `after` records what came back).
fn store_op<T, F, R>(
    kind: &'static str,
    op: &'static str,
    items: usize,
    f: F,
    after: R,
) -> Result<T, StoreError>
where
    F: FnOnce() -> Result<T, StoreError>,
    R: FnOnce(&Result<T, StoreError>, SpanRef<'_>),
{
    #[cfg(feature = "otel")]
    {
        let span = tracing::info_span!(
            target: "vci",
            "vci.store",
            op,
            kind,
            items,
            entries = tracing::field::Empty,
            bytes = tracing::field::Empty,
        );
        let _g = span.enter();
        let r = f();
        after(&r, &span);
        r
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = (kind, op, items, after);
        f()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vci_store::NewAttestation;

    /// A backend that only answers `prefetch_ahead`, so the wrapper is
    /// tested without a git-meta store.
    struct Ahead;

    impl AttestationStore for Ahead {
        fn kind(&self) -> &'static str {
            "ahead"
        }
        fn list_units(&self, ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
            Ok(ids.iter().map(|_| Vec::new()).collect())
        }
        fn list_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
            Ok(Vec::new())
        }
        fn read_values(&self, _envs: &mut [&mut StoredEnvelope]) -> Result<(), StoreError> {
            Ok(())
        }
        fn manifest(&self, _root: &str) -> Result<Option<StoredManifest>, StoreError> {
            Ok(None)
        }
        fn manifest_roots(&self) -> Result<Vec<String>, StoreError> {
            Ok(Vec::new())
        }
        fn put(&self, att: &NewAttestation<'_>) -> Result<StoredEnvelope, StoreError> {
            att.validate()?;
            Ok(att.stored(att.plain_key()))
        }
        fn put_manifest(&self, _root: &str, _bytes: &[u8]) -> Result<bool, StoreError> {
            Ok(true)
        }
        fn remove(&self, doomed: Vec<StoredEnvelope>) -> Result<Vec<StoredEnvelope>, StoreError> {
            Ok(doomed)
        }
        fn remove_manifests(&self, _roots: &[&str]) -> Result<usize, StoreError> {
            Ok(0)
        }
        fn prefetch_ahead(&self) -> Result<Hydration, StoreError> {
            Ok(Hydration {
                fetched: 7,
                ..Hydration::default()
            })
        }
        fn run_objects(
            &self,
            records: &[&StoredEnvelope],
        ) -> Result<Vec<Vec<(vci_core::ObjectKind, String)>>, StoreError> {
            Ok(records
                .iter()
                .map(|_| vec![(vci_core::ObjectKind::Hdr, "a".repeat(64))])
                .collect())
        }
        fn touch_existing_objects(
            &self,
            ids: &[&str],
        ) -> Result<std::collections::BTreeSet<String>, StoreError> {
            Ok(ids.iter().map(|id| (*id).to_owned()).collect())
        }
        fn read_units(&self, ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
            // Distinct from list_units (which returns empty vecs) so the test
            // confirms InstrumentedStore does not fall back to the default impl.
            Ok(ids
                .iter()
                .map(|_| {
                    let mut e = StoredEnvelope::from_key(
                        "project",
                        &format!(
                            "vci:attestation:{}:{}:{}",
                            "1".repeat(64),
                            "2".repeat(16),
                            "3".repeat(64)
                        ),
                    )
                    .unwrap();
                    e.set_value(b"direct".to_vec());
                    vec![e]
                })
                .collect())
        }
    }

    #[test]
    fn instrumented_store_forwards_prefetch_ahead() {
        let wrapped = instrument(Arc::new(Ahead));
        let h = wrapped.prefetch_ahead().unwrap();
        assert_eq!(h.fetched, 7);
    }

    #[test]
    fn instrumented_store_forwards_run_objects_and_read_units() {
        let wrapped = instrument(Arc::new(Ahead));
        let units = wrapped.read_units(&["a.test"]).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].len(), 1);
        assert_eq!(units[0][0].bytes, b"direct");
        let refs: Vec<&StoredEnvelope> = units[0].iter().collect();
        let objs = wrapped.run_objects(&refs).unwrap();
        assert_eq!(
            objs,
            vec![vec![(vci_core::ObjectKind::Hdr, "a".repeat(64))]]
        );
        let id = "b".repeat(64);
        let touched = wrapped.touch_existing_objects(&[id.as_str()]).unwrap();
        assert!(touched.contains(&id));
    }
}
