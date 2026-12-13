//! [`AttestationStore`] wrapper that records traces on hot paths.

use std::sync::Arc;

use vci_store::{
    AttestationStore, Caps, Columns, Exchange, Hydration, NewAttestation, NewObject, ObjectSize,
    Prefetch, StoreError, StoreStatus, StoredEnvelope, StoredManifest, StoredObject, WriteBatch,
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
        self.inner.status()
    }

    fn list_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
        store_op(
            self.inner.kind(),
            "list_units",
            || self.inner.list_units(test_ids),
            |r| {
                #[cfg(feature = "otel")]
                if let Ok(v) = r {
                    let entries: usize = v.iter().map(|u| u.len()).sum();
                    tracing::debug!(unit_count = test_ids.len(), entry_count = entries);
                }
            },
        )
    }

    fn list_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
        store_op(
            self.inner.kind(),
            "list_all",
            || self.inner.list_all(),
            |r| {
                if let Ok(v) = r {
                    tracing::debug!(entry_count = v.len());
                }
            },
        )
    }

    fn read_values(&self, envs: &mut [&mut StoredEnvelope]) -> Result<(), StoreError> {
        #[cfg(feature = "otel")]
        {
            let kind = self.inner.kind();
            let span = tracing::info_span!(
                "vci.store",
                op = "read_values",
                kind,
                envelope_count = envs.len(),
            );
            let _g = span.enter();
            let r = self.inner.read_values(envs);
            let bytes: u64 = envs.iter().map(|e| e.bytes.len() as u64).sum();
            tracing::debug!(bytes_read = bytes);
            return r;
        }
        #[cfg(not(feature = "otel"))]
        self.inner.read_values(envs)
    }

    fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, StoreError> {
        store_op(
            self.inner.kind(),
            "manifest",
            || self.inner.manifest(root),
            |_| {},
        )
    }

    fn manifest_roots(&self) -> Result<Vec<String>, StoreError> {
        self.inner.manifest_roots()
    }

    fn put(&self, att: &NewAttestation<'_>) -> Result<StoredEnvelope, StoreError> {
        store_op(self.inner.kind(), "put", || self.inner.put(att), |_| {})
    }

    fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, StoreError> {
        store_op(
            self.inner.kind(),
            "put_manifest",
            || self.inner.put_manifest(root, bytes),
            |_| {
                tracing::debug!(byte_len = bytes.len());
            },
        )
    }

    fn remove(&self, doomed: Vec<StoredEnvelope>) -> Result<Vec<StoredEnvelope>, StoreError> {
        let n = doomed.len();
        store_op(
            self.inner.kind(),
            "remove",
            || self.inner.remove(doomed),
            |_| {
                tracing::debug!(envelope_count = n);
            },
        )
    }

    fn remove_manifests(&self, roots: &[&str]) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "remove_manifests",
            || self.inner.remove_manifests(roots),
            |_| {
                tracing::debug!(root_count = roots.len());
            },
        )
    }

    fn get_objects(&self, ids: &[&str]) -> Result<Vec<StoredObject>, StoreError> {
        store_op(
            self.inner.kind(),
            "get_objects",
            || self.inner.get_objects(ids),
            |r| {
                if let Ok(objs) = r {
                    let bytes: u64 = objs.iter().map(|o| o.bytes.len() as u64).sum();
                    tracing::debug!(object_count = ids.len(), bytes_read = bytes);
                }
            },
        )
    }

    fn object_sizes(&self, ids: &[&str]) -> Result<Vec<ObjectSize>, StoreError> {
        self.inner.object_sizes(ids)
    }

    fn put_objects(&self, objects: &[NewObject<'_>]) -> Result<usize, StoreError> {
        store_op(
            self.inner.kind(),
            "put_objects",
            || self.inner.put_objects(objects),
            |_| {
                tracing::debug!(object_count = objects.len());
            },
        )
    }

    fn remove_objects(&self, ids: &[&str]) -> Result<usize, StoreError> {
        self.inner.remove_objects(ids)
    }

    fn orphan_objects(&self) -> Result<Vec<String>, StoreError> {
        self.inner.orphan_objects()
    }

    fn prune_state_objects(&self, older_than: std::time::Duration) -> Result<usize, StoreError> {
        self.inner.prune_state_objects(older_than)
    }

    fn compact(&self) -> Result<Option<(u64, u64)>, StoreError> {
        self.inner.compact()
    }

    fn columns(&self, envs: &[&StoredEnvelope]) -> Result<Vec<Columns>, StoreError> {
        store_op(
            self.inner.kind(),
            "columns",
            || self.inner.columns(envs),
            |_| {
                tracing::debug!(envelope_count = envs.len());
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
                "vci.store",
                op = "prefetch",
                kind,
                prefetch_kind = pk,
                unit_count = n,
            );
            let _g = span.enter();
            let r = self.inner.prefetch(what);
            if let Ok(ref h) = r {
                tracing::debug!(
                    hydration_resolved = h.resolved,
                    hydration_unresolved = h.unresolved,
                    hydration_fetched = h.fetched,
                );
            }
            return r;
        }
        #[cfg(not(feature = "otel"))]
        {
            let _ = kind;
            self.inner.prefetch(what)
        }
    }

    fn warm(&self) {
        self.inner.warm()
    }

    fn set_max_ttl(&self, max_ttl: std::time::Duration) {
        self.inner.set_max_ttl(max_ttl)
    }

    fn passing_on(&self, tree16: &str) -> std::collections::BTreeMap<String, String> {
        self.inner.passing_on(tree16)
    }

    fn remember_passing(&self, tree16: &str, items: &[(String, String)]) {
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

fn store_op<T, F, R>(kind: &'static str, op: &'static str, f: F, after: R) -> Result<T, StoreError>
where
    F: FnOnce() -> Result<T, StoreError>,
    R: FnOnce(&Result<T, StoreError>),
{
    #[cfg(feature = "otel")]
    {
        let span = tracing::info_span!("vci.store", op, kind);
        let _g = span.enter();
        let r = f();
        after(&r);
        return r;
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = (kind, op, after);
        f()
    }
}
