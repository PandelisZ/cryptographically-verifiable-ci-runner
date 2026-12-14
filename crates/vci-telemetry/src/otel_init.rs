//! OpenTelemetry subscriber setup (`otel` feature).

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::trace::TracerProvider;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::Guard;

pub(crate) struct Providers {
    tracer: TracerProvider,
    /// Keeps the Tokio runtime alive for the OTLP batch exporter / tonic.
    _runtime: tokio::runtime::Runtime,
}

pub(crate) fn try_init() -> Option<(Guard, Providers)> {
    if matches!(
        std::env::var("OTEL_SDK_DISABLED").as_deref(),
        Ok("true") | Ok("1")
    ) {
        return None;
    }
    let export = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").is_ok()
        || std::env::var("OTEL_TRACES_EXPORTER").is_ok_and(|v| v != "none")
        || std::env::var("OTEL_METRICS_EXPORTER").is_ok_and(|v| v != "none");
    if !export {
        return None;
    }

    // OTLP tonic + BatchSpanProcessor need a Tokio reactor. vci's main is
    // otherwise sync, so own a multi-thread runtime for the process lifetime.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("vci-otel")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("vci: warning: OpenTelemetry trace export disabled: {e}");
            return None;
        }
    };
    // BatchSpanProcessor's Tokio runtime uses Handle::current() on this
    // thread; keep the enter guard for the process (runtime lives in Providers).
    std::mem::forget(runtime.enter());

    let service_name = std::env::var("OTEL_SERVICE_NAME").unwrap_or_else(|_| "vci".to_owned());
    let resource = opentelemetry_sdk::Resource::new_with_defaults([KeyValue::new(
        "service.name",
        service_name,
    )]);

    let tracer_provider = match opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .build()
    {
        Ok(exporter) => TracerProvider::builder()
            .with_batch_exporter(exporter, opentelemetry_sdk::runtime::Tokio)
            .with_resource(resource)
            .build(),
        Err(e) => {
            eprintln!("vci: warning: OpenTelemetry trace export disabled: {e}");
            return None;
        }
    };

    let tracer = tracer_provider.tracer("vci");
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    if tracing_subscriber::registry()
        .with(filter)
        .with(otel_layer)
        .try_init()
        .is_err()
    {
        eprintln!("vci: warning: tracing subscriber already initialized; OTEL layer not installed");
        return None;
    }

    crate::INIT_OK.store(true, std::sync::atomic::Ordering::Relaxed);
    Some((
        Guard(()),
        Providers {
            tracer: tracer_provider,
            _runtime: runtime,
        },
    ))
}

pub(crate) fn shutdown_providers(p: Providers) {
    let _ = p.tracer.shutdown();
}
