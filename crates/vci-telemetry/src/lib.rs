//! Optional OpenTelemetry for vci (`otel` cargo feature).
//!
//! Without `otel`, every entry point is a no-op and adds no dependencies.
//! With `otel`, enable export via the standard environment variables
//! (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, …) and call
//! [`init_from_env`] once at process start; call [`shutdown`] on exit.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod store;

#[cfg(feature = "otel")]
mod otel_init;

pub use store::{InstrumentedStore, instrument};

/// Handles returned by [`init_from_env`]; drop or call [`shutdown`] to flush.
#[must_use]
pub struct Guard(());

/// Whether OTEL was initialized in this process (`otel` feature and export configured).
pub fn enabled() -> bool {
    #[cfg(feature = "otel")]
    {
        return INIT_OK.load(std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(feature = "otel"))]
    false
}

#[cfg(feature = "otel")]
static INIT_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Start tracing export when `otel` is enabled and the SDK is not disabled.
/// Returns a guard to flush on shutdown; `None` when telemetry is off or
/// initialization failed (vci keeps running).
#[cfg(feature = "otel")]
pub fn init_from_env() -> Option<Guard> {
    let (guard, providers) = otel_init::try_init()?;
    PROVIDERS.with(|c| *c.borrow_mut() = Some(providers));
    Some(guard)
}

/// Stub when the `otel` feature is off (always returns `None`).
#[cfg(not(feature = "otel"))]
pub fn init_from_env() -> Option<Guard> {
    None
}

#[cfg(feature = "otel")]
thread_local! {
    static PROVIDERS: std::cell::RefCell<Option<otel_init::Providers>> =
        const { std::cell::RefCell::new(None) };
}

/// Flush and shut down exporters (call from `main` before exit).
pub fn shutdown(_guard: Option<Guard>) {
    #[cfg(feature = "otel")]
    {
        INIT_OK.store(false, std::sync::atomic::Ordering::Relaxed);
        PROVIDERS.with(|c| {
            if let Some(p) = c.borrow_mut().take() {
                otel_init::shutdown_providers(p);
            }
        });
    }
}

/// Human-readable label for a [`Prefetch`] variant (span attribute).
pub fn prefetch_kind(what: &vci_store::Prefetch<'_>) -> &'static str {
    use vci_store::Prefetch;
    match what {
        Prefetch::Units { .. } => "units",
        Prefetch::Manifests { .. } => "manifests",
        Prefetch::Attestations => "attestations",
        Prefetch::Objects { .. } => "objects",
        Prefetch::UnitsWithObjects { .. } => "units_with_objects",
        _ => "other",
    }
}

/// Count units in a units-style prefetch.
pub fn prefetch_unit_count(what: &vci_store::Prefetch<'_>) -> usize {
    use vci_store::Prefetch;
    match what {
        Prefetch::Units { test_ids, .. } | Prefetch::UnitsWithObjects { test_ids, .. } => {
            test_ids.len()
        }
        Prefetch::Manifests { roots } => roots.len(),
        Prefetch::Objects { ids } => ids.len(),
        Prefetch::Attestations => 0,
        _ => 0,
    }
}

/// Guard that keeps a `vci.backend` span open until dropped.
pub struct BackendGuard {
    /// Active span (only when `otel` is enabled).
    #[cfg(feature = "otel")]
    _entered: tracing::span::EnteredSpan,
}

/// Start a `vci.backend` span for the rest of the scope. Returns a guard.
#[inline]
pub fn backend_scope(name: &'static str, u64_fields: &[(&'static str, u64)]) -> BackendGuard {
    #[cfg(feature = "otel")]
    {
        let (stmt_count, sql_bytes) = u64_fields.iter().fold((0u64, 0u64), |(s, b), (k, v)| {
            if *k == "vci.backend.statement_count" {
                (s + *v, b)
            } else if *k == "vci.backend.sql_bytes" {
                (s, b + *v)
            } else {
                (s, b)
            }
        });
        let span = tracing::info_span!(
            "vci.backend",
            backend.op = name,
            statement_count = stmt_count,
            sql_bytes,
        );
        BackendGuard {
            _entered: span.entered(),
        }
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = (name, u64_fields);
        BackendGuard {}
    }
}

/// Plan-phase span around a closure. No-op without `otel`.
#[inline]
pub fn plan_phase<F, R>(phase: &'static str, f: F) -> R
where
    F: FnOnce() -> R,
{
    #[cfg(feature = "otel")]
    {
        return tracing::info_span!("vci.plan", plan.phase = phase).in_scope(f);
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = phase;
        f()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_init_is_none_without_otel() {
        #[cfg(not(feature = "otel"))]
        assert!(init_from_env().is_none());
    }
}
