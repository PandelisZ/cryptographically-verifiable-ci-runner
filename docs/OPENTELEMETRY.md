# OpenTelemetry (optional)

vci can emit **distributed traces** for plan and attestation-store work when built
with the `otel` cargo feature and standard OpenTelemetry environment variables are
set. Default release binaries and CI builds do **not** enable this; nothing is
exported unless you opt in.

## Build with OTEL

```bash
cargo build --release -p vci-cli --features otel
```

Published binaries are still built without `otel` until the project chooses to
ship an OTEL-enabled build (for example a second artifact name).

## Enable export at runtime

Set the usual [OTEL environment variables](https://opentelemetry.io/docs/languages/sdk-configuration/):

| Variable | Role |
|----------|------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP collector URL (gRPC), e.g. `http://127.0.0.1:4317` |
| `OTEL_SERVICE_NAME` | Service name in traces (default `vci`) |
| `OTEL_SDK_DISABLED=true` | Force OTEL off even when the feature is compiled in |
| `RUST_LOG` / `OTEL_LOG_LEVEL` | Filter tracing output (via `tracing-subscriber` `EnvFilter`) |

Export starts only when an endpoint or a non-`none` traces exporter is
configured. If initialization fails, vci prints a warning and continues
(fail-open, same as store errors). The `otel` build owns a small Tokio
runtime for OTLP gRPC / the batch span processor; default (non-`otel`)
builds still do not pull Tokio in for telemetry.

Example with a local [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/):

```bash
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4317
export OTEL_SERVICE_NAME=vci-dev
vci plan --base-ref main
```

Traces flush when the `vci` process exits.

## What is instrumented

Spans use the `tracing` crate and map to OTLP via `tracing-opentelemetry`.

### Plan (`vci plan`, and plan phases inside `vci ci`)

| Span name | Fields | When |
|-----------|--------|------|
| `vci.plan` | `plan.phase` (e.g. `total`) | Top-level plan wrapper |

### Attestation store (all backends)

Wrapped at open time when OTEL is active. Span name: **`vci.store`**.

| `op` | Extra fields / debug events |
|------|-----------------------------|
| `list_units` | `unit_count`, `entry_count` |
| `list_all` | `entry_count` |
| `read_values` | `envelope_count`, `bytes_read` |
| `prefetch` | `prefetch_kind`, `unit_count`, hydration counts |
| `get_objects` | `object_count`, `bytes_read` |
| `manifest`, `put`, `put_manifest`, `remove`, `remove_manifests`, `put_objects`, `columns` | operation timing + sizes where relevant |

Every store span includes `kind` (`git-meta`, `sqlite`, `postgres`, `libsql`).

### libSQL remote wire path

| Span name | Fields |
|-----------|--------|
| `vci.backend` | `backend.op = libsql.send_batch`, `statement_count`, `sql_bytes` |

Use these signals to compare before/after storage PRs: plan total time,
`read_values` / `prefetch` latency and `bytes_read`, libSQL batch size and
duration, and per-backend `list_units` fan-out.

### Function-level spans (profiling vci itself)

An `otel` build also carries spans for the hot paths of vci's own code. They
are compiled to nothing without the feature (a zero-sized guard, no
allocation), and use the `vci` tracing target at two levels:

- `info` (the default `RUST_LOG=info`): coarse operations, tens of spans a
  command. `vci.cmd.*`, `vci.plan.*` phases (`probe_project`, and under it
  `resolve_toolchain` and `native_hint`, one thread each, attribute
  `project`; `hydrate_*`, `preload_objects`, `load_objects`,
  `passing_memos`), `vci.run.*`,
  `vci.adapter.tool` (one per toolchain process vci starts: `go`, `cargo`, `rustc`, the ruby probe and RSpec listing, the uv probe; attribute `tool`), `vci.adapter.*` (listing, `list_native`, `cargo_warm` (the first cargo of a
  project: a rustup toolchain install shows here), tool versions, running a file), `vci.git.spawn`
  (one per `git` process, attribute `subcommand`), `vci.git_meta` (`op`:
  `push`, `fetch`, `serialize_checked`, `serialize.git_meta_lib`,
  `reader.all`, `reader.objects`, ...), `vci.treestat.snapshot`,
  `vci.treestat.changes`.
- `debug` (`RUST_LOG=info,vci=debug`): one span per unit or object. About 20
  spans per attested unit in a plan: `vci.plan.verdict`,
  `vci.plan.check_candidate`, `vci.plan.global_check`,
  `vci.manifest.{capture,observe_shape,root_of}`, `vci.hash.file`,
  `vci.attest.{verify_envelope,verify_signature}`,
  `vci.object.{encode,decode}` and `vci.frame.{encode,decode}` (attribute
  `kind`, `bytes`), `vci.sqlite.*` and `vci.postgres.*` (connections, statements, commits).

The `VCI_TIMING` lines are also emitted as `vci.step` events (attributes
`step`, `secs`), so a trace carries the phase timings that `VCI_TIMING=1`
prints.

`scripts/profile/` holds the tooling built on them:

| Script | Use |
|--------|-----|
| `bench.sh` | Repeatable wall-time benchmark of vci itself (plan, run, store, prune, push, fetch, verify) over a synthetic attested repository on `git-meta`, `sqlite`, `libsql` and `postgres`; `--otel` also exports traces per workload (service name `vci.<backend>.<workload>`) |
| `analyze.py` | Aggregates a collector file-exporter dump into self and total time per span, and per `VCI_TIMING` step |
| `compare.py` | Before/after table of two `bench.sh` outputs |
| `record.py` | Extracts one attestation record for the `verify` workload |

## Complementary: `VCI_TIMING` and `vci metrics`

[`VCI_TIMING`](ENV.md) and the `vci metrics` JSONL log remain the
supported way to profile a single machine without a collector. OpenTelemetry is
aimed at shared collectors, dashboards, and comparing runs across CI agents.

## Development

- Crate: `crates/vci-telemetry` (feature `otel`).
- CLI feature: `vci-cli/otel` enables `vci-telemetry/otel`.
- CI builds default features; a separate job (`otel-build`) compiles
  `--features otel` to guard the optional dependency graph. The job installs
  the demo toolchains while that release build runs (Ruby 3.4.9 and Bundler
  for the Rails and RSpec apps, the same Go pin as `.github/actions/demo-setup`
  with the module cache, uv for pytest, the cargo app's pinned 1.95.0), waits
  for the binary, fetches attestations read-only from
  `origin` (`vci fetch --remote origin`, no write to `refs/meta/main`), then
  captures one `vci plan --base-ref HEAD^1` as the `vci-otel-traces` artifact
  so the plan measures skip decisions with the probes actually running.
  The plan must succeed and report every demo unit skipped (`N to skip, 0 to
  run`); the artifact is still uploaded when that check fails.
