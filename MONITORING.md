# Monitoring

NORA exposes Prometheus metrics at `/metrics`. This page documents all available metrics and provides a ready-to-import Grafana dashboard.

## Quick Start

```yaml
# prometheus.yml
scrape_configs:
  - job_name: nora
    static_configs:
      - targets: ['nora:4000']
    scrape_interval: 15s
```

Import `dist/grafana-dashboard.json` into Grafana (Dashboards > Import > Upload JSON file).

## Metrics Reference

### HTTP (RED signals)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_http_requests_total` | counter | registry, method, status | Total HTTP requests |
| `nora_http_request_duration_seconds` | histogram | registry, method | Request latency (buckets: 1ms–10s) |

### Cache

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_cache_requests_total` | counter | registry, result | Cache lookups (`result`: hit / miss) |
| `nora_cache_write_errors_total` | counter | registry, operation | Background cache writes that failed: the response was served, nothing was cached |
| `nora_spool_failures_total` | counter | registry, reason | Transfers the disk spool refused or lost (`reason`: `busy` 503, `too_large` 507, `no_space` 507, `io` 500; `publish_busy` 503 = a buffered publish body over `server.publish_inflight_mb`); never upstream's fault |
| `nora_proxy_stale_served_total` | counter | registry | Answers served from a stored copy the upstream could not revalidate (failed, timed out, breaker open); each carries `X-Nora-Stale: true`. Counted by Terraform metadata (#1230) |

### Upstream Proxy

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_upstream_request_duration_seconds` | histogram | registry, status | Upstream proxy latency (buckets: 1ms–30s) |

### Artifacts & Traffic

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_artifacts_total` | gauge | registry | Repositories with stored files, the count `/api/ui/stats` shows (not files or versions). Set every 60 s from the dashboard index, which a read of the dashboard or the stats rebuilds after a change |
| `nora_downloads_total` | counter | registry | Total artifact downloads |
| `nora_uploads_total` | counter | registry | Total artifact uploads |

### Storage

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_storage_bytes` | gauge | registry | Storage size in bytes per registry |
| `nora_storage_reachable` | gauge | — | 1 when the storage backend is reachable, 0 when `/ready` answers 503 |
| `nora_hash_pin_log_incomplete` | gauge | — | Local storage only: 1 when the start could not read the whole hash-pin log (`.nora-pins.ndjson` unreadable, or a line in it does not parse). The server runs, and a read of a key without a loaded pin is refused as an integrity violation until a start reads the whole log. Repair the log (the ERROR line at start names it) and restart |
| `nora_config_deprecated` | gauge | reason | 1 while the running configuration relies on a default that a later release refuses. `curation_mode_implicit`: proxy registries are enabled and `curation.mode` is not set, which stops startup from 1.5.0 |
| `nora_storage_operations_total` | counter | operation, status | Every backend round-trip: `put`, `get`, `get_range`, `get_reader`, `copy`, `delete`, `stat`, `pin`, `list`, `list_with_meta`. On an object store each one is a network request, so the rate of this counter against the request rate is what shows a handler paying a round-trip per file. `status="miss"` on `stat`/`pin` is an absent object or an unpinned one — not an error. `status="integrity_fail"`/`"verify_error"` on `operation="get"` mean a stored artifact failed hash-pin verification and was refused (fail-closed, #582) — see [Integrity recovery](#integrity-recovery). |
| `nora_storage_conditional_fallback_total` | counter | operation | Conditional writes (`put_if_version`: the hosted NuGet state document; `put_from_path_if_absent`: a hosted NuGet package, a PyPI upload or a cached proxy download) the object store answered "not implemented" for, or could not version, and that were written unconditionally instead so the push still succeeds. A create-only copy is done by R2's copy header on an R2 endpoint only; on any other S3 endpoint (AWS S3, MinIO, Ceph RGW) every `put_from_path_if_absent` is counted here, after a HEAD right before the copy. Expected 0 on R2 and GCS. Not zero means two processes over the bucket (a rolling update, `nora import` beside the server) can overwrite each other's writes on this store in the gap between that HEAD and the copy. |

### Circuit Breaker

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_circuit_breaker_state` | gauge | registry | 0 = closed, 1 = open, 2 = half_open |
| `nora_circuit_breaker_rejections_total` | counter | registry | Requests rejected by open circuit breaker |

`registry` on both is the breaker key: the format name (`cargo`, `go`, …), or
`<format>:<upstream URL>` for formats with a breaker per configured upstream (Docker,
PyPI, npm and Maven), credentials stripped — e.g. `pypi:https://pypi.org/simple`. Match a format
with `registry=~"pypi(:.*)?"`, not `registry="pypi"`.

### Security

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_response_upstream_url_leak_total` | counter | registry | Upstream hostname detected in outgoing response body |

### Retention

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_retention_versions_deleted_total` | counter | — | Versions removed by retention policy |
| `nora_retention_bytes_freed_total` | counter | — | Bytes freed by retention |
| `nora_retention_duration_seconds` | histogram | — | Retention sweep duration |
| `nora_retention_last_run_timestamp` | gauge | — | Unix timestamp of last retention run |
| `nora_retention_skipped_unknown_total` | counter | — | Listings retention could not read, plus versions whose age it could not read. All of them were kept; nonzero means the rules are not enforced there |
| `nora_retention_delete_failures_total` | counter | — | Planned versions with at least one delete the store refused: the version stays whole when its artifact could not be deleted, else a sidecar is left behind; the log names the keys |

### Garbage Collection

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_gc_blobs_removed_total` | counter | — | Orphan blobs removed by GC |
| `nora_gc_bytes_freed_total` | counter | — | Bytes freed by GC |
| `nora_gc_duration_seconds` | histogram | — | GC sweep duration |
| `nora_gc_last_run_timestamp` | gauge | — | Unix timestamp of last GC run |
| `nora_gc_metadata_phantoms_total` | counter | — | Metadata entries without corresponding blobs |
| `nora_gc_stat_failures_total` | counter | — | Orphans GC could not stat; kept, age unknown |
| `nora_gc_docker_mark_failures_total` | counter | — | Docker manifests GC could not use: one that is not a JSON object keeps its repository, a listing or read error keeps every Docker object for the pass |
| `nora_gc_list_failures_total` | counter | — | Listings GC could not read; everything they cover was kept for the pass. Nonzero means that space is not reclaimed |
| `nora_gc_delete_failures_total` | counter | — | Deletes GC or proxy-cache eviction attempted that the store refused; the object is still there |

### Background tasks

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_task_panics_total` | counter | task | Panics of a long-lived background task: `maintenance` (session expiry, storage reachability), `token_flush` (token `last_used` to disk), `storage_size` (the store's size and the per-registry gauges), `pull_stats`, `cleanup` (GC and retention), `sighup` (curation reload), `quarantine_exceptions` (re-read of the break-glass list), `audit` (audit writer). Each one is logged as `background task panicked` with the task's name. A task is restarted after a backoff; one that keeps panicking, or a maintenance loop that has not finished a tick for `server.maintenance_stall_secs`, makes `/health` answer 503 with `failing_task`. `token_flush` and `storage_size` are started by the maintenance loop, one run at a time; a panic ends only that run, and the next tick starts another. A panic of `audit` ends the process (exit 70): NORA does not serve without its audit trail. Any increase is a bug |
| `nora_maintenance_timeouts_total` | counter | — | Maintenance ticks cut at their deadline, a third of what `server.maintenance_stall_secs` leaves after one 30 s tick (90 s by default), because the storage did not answer its reachability request (the first page of a listing on an object store, a write probe on the local disk) in time; each one is logged as `maintenance tick cut at its deadline`. The loop goes on, so this does not fail `/health`: whether the storage answers is `/ready`'s business, and a restart would not fix it. The size of the store is counted apart from the tick, so a large bucket does not cut ticks |
| `nora_connections_stalled_total` | counter | — | Client connections closed because the client moved nothing for `server.body_idle_timeout` (120 s by default) past the request head: it sent no byte of a request body the handler was reading, or read no byte of a response NORA was sending. Each one is logged at info as `connection closed: its client moved nothing for server.body_idle_timeout` with the peer. Time NORA takes itself (a handler, an upstream fetch, a spool fill) is never counted. A steady rise from one peer is a client or proxy that stops reading; raise the value, or set 0 to turn the limit off |

### Docker quarantine exceptions

Break-glass entries from `[docker] quarantine_exceptions` ([procedure](docs/docker-proxy.md)).

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `nora_docker_quarantine_exception_used_total` | counter | digest, reason | Held digests admitted past the quarantine, per listed digest and the entry's `reason`, children counted against the entry that named them. The series appears at 0 when the entry loads |
| `nora_docker_quarantine_exceptions_active` | gauge | — | Listed entries that have not expired, refreshed on every re-read |
| `nora_docker_quarantine_exceptions_invalid` | gauge | — | 1 while the last read of the file was refused and the last good list is in force, else 0 |
| `nora_docker_quarantine_exempt_total` | counter | repository | Reads of a `[[docker.quarantine_exempt]]` repository while the quarantine is on, never held by it ([policy](docs/docker-proxy.md)) |

### Health probes

`/health` and `/ready` do no storage I/O, on either backend. They serve the verdict the maintenance loop took on its last 30 s tick: one request for the first page of a listing on an object store, a write probe on the local disk (create, write, fsync and remove a file in the storage directory).

- A read-only remount or a full disk turns `/ready` to 503 at the next tick, within one tick period (30 s) of the change. `/health` stays 200.
- A disk or bucket that stops answering leaves the tick's request waiting: the tick is cut at its deadline (`nora_maintenance_timeouts_total`), and `/ready` turns 503 at the next tick. On the local disk, a probe still waiting is not started again. `/health` stays 200.
- A verdict older than 150 s (five ticks) counts as unreachable, so a maintenance loop that stops probing un-readies the instance too. Until the first tick has run, right after start, `/ready` answers 503.
- `storage.total_size_bytes` on `/health` and `nora_storage_bytes{registry="total"}` are the size the `storage_size` task last counted, every second tick (60 s). The count walks the whole store, so on a large store it lags behind writes.

## Grafana Dashboard

The included dashboard (`dist/grafana-dashboard.json`) provides:

- **Row 1** — Key stats: request rate, error rate, p50/p99 latency, cache hit rate, storage used
- **Row 2** — Request rate by registry, HTTP latency percentiles (p50/p95/p99)
- **Row 3** — Error rate by registry, upstream proxy latency by registry
- **Row 4** — Cache hit/miss rate, downloads/uploads by registry
- **Row 5** — Storage by registry, circuit breaker state table, security alerts (URL leaks, CB rejections)
- **Row 6** — Retention & GC bytes freed, last run timestamps, storage operations

The dashboard includes a `registry` template variable to filter by specific protocol.

## Alerting Recommendations

[`deploy/prometheus-rules.yml`](deploy/prometheus-rules.yml) ships these alerts ready to load; point Prometheus at it via `rule_files:`.

| Alert | Fires when | Severity |
|-------|------------|----------|
| `NoraHighErrorRate` | 5xx share of `nora_http_requests_total` above 5% for 5m | warning |
| `NoraHighLatency` | p99 of `nora_http_request_duration_seconds` above 5s for 10m, while traffic is above 5 rps | warning |
| `NoraStorageSlow` | p99 of `nora_storage_operation_duration_seconds{operation="stat"}` above 1.5s for 15m, while the store sees more than 0.5 stat/s: the object store itself is slow. Keeps firing 15m after it clears, so a dip of the rate guard does not split one episode | warning |
| `NoraCircuitBreakerOpen` | `nora_circuit_breaker_state != 0` (open or half-open) for 15m: one upstream fails fast while the cache keeps serving | warning |
| `NoraCacheLowHitRate` | hit share of `nora_cache_requests_total` below 50% for 15m, while cache lookups are above 0.5/s | warning |
| `NoraUpstreamUrlLeak` | any `nora_response_upstream_url_leak_total` increase for 5m (NuGet catalog0 `@id`s are not counted) | high |
| `NoraCacheWriteErrors` | any `nora_cache_write_errors_total` increase in 15m | warning |
| `NoraSpoolFailures` | any `nora_spool_failures_total` increase in 15m | warning |
| `NoraStorageWriteErrors` | `nora_storage_operations_total{operation=~"put\|copy",status="error"}` increasing for 5m | warning |
| `NoraStorageUnreachable` | `nora_storage_reachable == 0` for 2m (readiness failing) | high |
| `NoraIntegrityFailure` | any `get` with `status=~"integrity_fail\|verify_error"` | high |
| `NoraGcDockerMarkFailed` | any `nora_gc_docker_mark_failures_total` increase in 1d: GC kept Docker objects it could not prove unused (a manifest that is not a JSON object keeps its repository; a listing or read error keeps all) | warning |
| `NoraTaskPanic` | any `nora_task_panics_total` increase in 15m (a background task panicked and was restarted) | warning |
| `NoraQuarantineExceptionUsed` | any `nora_docker_quarantine_exception_used_total` increase in 15m, by listed `digest` and `reason` (the summary shows the reason, which names the image): a break-glass entry of `[docker] quarantine_exceptions` admitted a held image (Maestra fork) | warning |
| `NoraQuarantineExceptionsInvalid` | `nora_docker_quarantine_exceptions_invalid == 1` for 5m: the exceptions file is refused, the last good list stays (Maestra fork) | warning |

## Integrity recovery

When `nora_storage_operations_total{operation="get",status="integrity_fail"}`
fires, a stored artifact's bytes no longer match its hash pin (bit rot or
tampering) and `Storage::get()` returns 5xx on every read (fail-closed, #582).
The offending key is in the `integrity violation` error log line.

- **Cache/proxy artifacts** self-heal: the next request treats the failure as a
  cache miss, re-fetches from upstream, and re-pins. Only a provable proxy copy is
  dropped: a NuGet flat-container package, or an npm tarball / PyPI file whose
  provenance record (`.nora-origins/<key>`) carries the object's pin. A published,
  uploaded or imported npm tarball or PyPI file is kept and answers 500 (error log
  `hosted artifact failed integrity verification`); restore it as below.
- **Locally-authored artifacts** (e.g. uploaded `raw` blobs) have no upstream.
  Verify the on-disk bytes against a hash you trust, then:

  ```sh
  # Dry run — shows old → new pin without writing:
  nora re-pin raw/myorg/app-1.0.0.bin --expected <sha256>
  # Apply once you've confirmed:
  nora re-pin raw/myorg/app-1.0.0.bin --expected <sha256> --yes
  ```

  `--expected` is **mandatory**: re-pin updates the pin only if the on-disk
  bytes already hash to it. If they do not, the disk is genuinely corrupt — the
  command refuses (re-pin cannot heal corruption); restore from backup first.
