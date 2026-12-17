//! Function-level tracing spans for vci's hot paths.
//!
//! Without the `trace` cargo feature every item here compiles to nothing:
//! [`span!`] expands to a zero-sized [`Scope`], [`record!`] to nothing, and
//! no field expression is evaluated, so there is no overhead and no
//! dependency. The `otel` feature of `vci-cli` (through `vci-telemetry`)
//! turns `trace` on; spans then reach whatever `tracing` subscriber
//! `vci-telemetry` installed (none installed: a callsite check per span).
//!
//! All spans use the `vci` tracing target, so `RUST_LOG=info,vci=debug`
//! selects them, `info` for coarse operations and `debug` for per-object
//! ones. Names are `vci.<area>.<operation>`.
//!
//! ```ignore
//! let s = vci_core::span!(debug, "vci.hash.object", bytes = len, hash = vci_core::trace::Empty);
//! let id = object_id(bytes);
//! vci_core::record!(s, "hash", id.as_str());
//! ```

#[cfg(feature = "trace")]
#[doc(hidden)]
pub use tracing as __tracing;

#[cfg(feature = "trace")]
pub use tracing::field::Empty;

/// The entered span; leaves it on drop.
#[cfg(feature = "trace")]
pub type Scope = tracing::span::EnteredSpan;

/// The entered span (a no-op without the `trace` feature).
#[cfg(not(feature = "trace"))]
#[derive(Debug, Clone, Copy)]
pub struct Scope;

/// The span that was current when [`capture`] ran, to re-enter on another
/// thread (rayon workers do not inherit it).
#[derive(Clone)]
pub struct Ctx {
    #[cfg(feature = "trace")]
    span: tracing::Span,
}

/// Remember the current span for [`Ctx::enter`] on another thread.
#[inline]
pub fn capture() -> Ctx {
    Ctx {
        #[cfg(feature = "trace")]
        span: tracing::Span::current(),
    }
}

impl Ctx {
    /// Make the captured span current for the rest of the scope.
    #[inline]
    pub fn enter(&self) -> Scope {
        #[cfg(feature = "trace")]
        {
            self.span.clone().entered()
        }
        #[cfg(not(feature = "trace"))]
        Scope
    }
}

/// Open a `vci` span for the rest of the scope: `span!(level, "name", a = x, ...)`.
/// `level` is `info` or `debug`. Field values are only evaluated when the
/// span is enabled; declare a field to fill in later with
/// `vci_core::trace::Empty` and call [`record!`].
#[cfg(feature = "trace")]
#[macro_export]
macro_rules! span {
    (info, $name:literal $(, $($fields:tt)*)?) => {
        $crate::trace::__tracing::info_span!(target: "vci", $name $(, $($fields)*)?).entered()
    };
    (debug, $name:literal $(, $($fields:tt)*)?) => {
        $crate::trace::__tracing::debug_span!(target: "vci", $name $(, $($fields)*)?).entered()
    };
}

/// Open a `vci` span (disabled: a zero-sized no-op).
#[cfg(not(feature = "trace"))]
#[macro_export]
macro_rules! span {
    ($level:ident, $name:literal $(, $($fields:tt)*)?) => {
        $crate::trace::Scope
    };
}

/// Fill in a field declared `Empty` on a span from [`span!`].
#[cfg(feature = "trace")]
#[macro_export]
macro_rules! record {
    ($scope:expr, $field:literal, $value:expr) => {
        $scope.record($field, $value)
    };
}

/// Fill in a span field (disabled: nothing, the value is not evaluated).
#[cfg(not(feature = "trace"))]
#[macro_export]
macro_rules! record {
    ($scope:expr, $field:literal, $value:expr) => {{
        let _ = &$scope;
    }};
}

/// A finished step of `secs` seconds, as a `vci.step` event on the current
/// span: what the `VCI_TIMING` lines turn into in a trace.
#[inline]
pub fn step(label: &str, secs: f64) {
    #[cfg(feature = "trace")]
    tracing::info!(target: "vci", step = label, secs, "vci.step");
    #[cfg(not(feature = "trace"))]
    let _ = (label, secs);
}
