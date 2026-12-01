# NORA Helm Chart

A Helm chart for deploying [NORA](https://github.com/getnora-io/nora) — a container registry proxy with caching and garbage collection.

## Installation

```bash
helm repo add nora https://getnora-io.github.io/helm-charts
helm repo update
helm install nora nora/nora
```

Or from source:

```bash
git clone https://github.com/getnora-io/helm-charts
helm install nora ./helm-charts/charts/nora/
```

## Configuration

### Image

| Parameter | Description | Default |
|-----------|-------------|---------|
| `image.repository` | Container image | `515260921971.dkr.ecr.us-west-2.amazonaws.com/nora` |
| `image.tag` | Image tag (defaults to `appVersion`) | `""` |
| `image.digest` | Pin the image: renders `repository:tag@digest` | `""` |
| `image.pullPolicy` | Pull policy | `IfNotPresent` |

### Rollout

nora is a single writer (in-process publish locks, upload sessions, quarantine ledger; `/data` is ReadWriteOnce), so the chart runs one replica and replaces it with `Recreate`: the old pod is gone before the new one starts.
On shutdown the pod sleeps `preStopSleepSeconds` (the ingress drops the endpoint meanwhile), then nora gets SIGTERM, drains in-flight requests for `config.server.shutdown_timeout` (default 15 s), waits up to 10 s for its background schedulers, drains the audit log and flushes token `last_used`.
`terminationGracePeriodSeconds` must cover all of it; the chart fails to render when it does not.

No PodDisruptionBudget: with one replica, `minAvailable: 1` / `maxUnavailable: 0` would block every node drain forever, and anything looser is a no-op. An eviction is the same short outage as a rollout.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `strategy` | Deployment strategy | `{type: Recreate}` |
| `terminationGracePeriodSeconds` | Grace period; >= preStop + shutdown_timeout + 10 | `40` |
| `preStopSleepSeconds` | preStop `sleep` before SIGTERM (0 disables) | `5` |
| `deploymentAnnotations` | Annotations on the Deployment object | `{}` |

### Service

| Parameter | Description | Default |
|-----------|-------------|---------|
| `service.type` | Service type | `ClusterIP` |
| `service.port` | Service port | `4000` |

### Ingress

| Parameter | Description | Default |
|-----------|-------------|---------|
| `ingress.enabled` | Enable Ingress | `false` |
| `ingress.className` | Ingress class | `""` |
| `ingress.hosts` | Ingress hosts | see values.yaml |
| `ingress.tls` | TLS configuration | `[]` |

### Persistence

| Parameter | Description | Default |
|-----------|-------------|---------|
| `persistence.enabled` | Enable PVC for local storage | `true` |
| `persistence.size` | PVC size | `10Gi` |
| `persistence.storageClass` | Storage class | `""` |
| `persistence.accessModes` | Access modes | `[ReadWriteOnce]` |
| `persistence.allowEphemeral` | Allow `storage.mode: local` (or `audit.mode` file/both) without a PVC | `false` |

`storage.mode: s3` needs no PVC: artifacts, API tokens (`.nora-tokens/`) and the digest-quarantine ledger (`.nora-quarantine/`) are in the bucket, and `/data` (an emptyDir with `persistence.enabled: false`) keeps only scratch: upload temp dirs, the spools unless `spool.enabled`, and legacy `auth.token_storage` / `<storage.path>/quarantine.jsonl` files, imported at every start. `storage.mode: local` keeps the artifacts (and `audit.mode` file/both the audit file) on `/data`, so the chart refuses those without persistence unless `persistence.allowEphemeral: true`.

### NORA Configuration

The `config` section maps directly to NORA's `config.toml`:

```yaml
config:
  server:
    host: "0.0.0.0"
    port: 4000
  storage:
    mode: local       # or "s3"
    path: /data/storage
    # S3 settings (used when mode: s3)
    s3_url: ""
    bucket: ""
    s3_region: "us-east-1"
  gc:
    enabled: true
    interval: 86400
    # proxy_cache_max_bytes: 107374182400   # cap on proxy-cached artifacts, see below
  retention:
    enabled: false
    interval: 86400
    rules: []
  rate_limit:
    enabled: true
    auth_rps: 1
    auth_burst: 5
    upload_rps: 200
    upload_burst: 500
    general_rps: 100
    general_burst: 200
```

### GC, audit, circuit breaker, NuGet / npm / PyPI, extra server keys

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.gc.*` | Every `[gc]` key: `enabled`, `interval`, `dry_run`, `grace_secs`, `proxy_cache_max_bytes` | `true`, `86400`, unset |
| `config.audit.*` | `mode`: `file` (`{storage.path}/audit.jsonl`, downloads in `audit-reads.jsonl` at half the size, rotated at `max_size_mb`, `max_files` kept, files 0600), `stdout` (pod log), `both`, `off` | `stdout` |
| `config.circuit_breaker.*` | `enabled`, `failure_threshold`, `reset_timeout`: fail fast (503) on an upstream that keeps failing | `true`, `5`, `30` |
| `config.nuget.*` | Any `[nuget]` key, e.g. `proxy_timeout`, `metadata_proxy_timeout` | `30`, `15` |
| `config.npm.*`, `config.pypi.*` | Any scalar `[npm]` / `[pypi]` key (e.g. `metadata_ttl`); rendered only when set | unset |
| `config.server.internal_port` | Port of detailed `/health` and `/metrics`: containerPort and Service port `internal`. The `http` port then serves the status-only `/health`, `/ready`, and a 404 for `/metrics`. `null` serves both on `http` | `9100` |
| `config.server.*` | Keys besides host/port/public_url are rendered as is, e.g. `body_limit_mb`, `shutdown_timeout`, `trust_upstream_dates` | unset |
| `config.extraToml` | TOML appended verbatim, for sections the chart does not render | `""` |

The proxy cache (npm tarballs, PyPI files, NuGet `.nupkg`/`.nuspec` fetched from upstream, rpm/deb) is bounded only by `gc.proxy_cache_max_bytes`, and eviction runs inside the gc pass: with `gc.enabled: false` or a cap of 0 it grows without bound. Hosted packages and `curation.internal_namespaces` are never evicted. `kubectl exec deploy/nora -- nora gc` previews a pass (dry run).

nora's own defaults differ: gc off, audit `file`, circuit breaker off, NuGet metadata timeout 10 s per attempt.

### Authentication

Maps to `[auth]` (and optionally `[auth.oidc]`) in `config.toml`.

#### Basic auth (htpasswd)

Create a bcrypt htpasswd file locally, then store it in a Secret:

```bash
htpasswd -Bc /tmp/users.htpasswd admin
kubectl create secret generic nora-htpasswd \
  --from-file=users.htpasswd=/tmp/users.htpasswd
```

```yaml
config:
  auth:
    enabled: true
    token_storage: /data/tokens
    anonymous_read: false
    htpasswd:
      existingSecret: nora-htpasswd
```

The chart mounts the Secret at `/etc/nora/users.htpasswd` and sets `htpasswd_file` in `config.toml` automatically. Override the path with `config.auth.htpasswd_file` if needed.

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.auth.enabled` | Enable authentication | `false` |
| `config.auth.htpasswd_file` | Explicit htpasswd path in the container | `""` (auto when Secret is set) |
| `config.auth.anonymous_read` | Allow unauthenticated reads | `false` |
| `config.auth.token_storage` | Legacy API token directory: tokens live in the storage backend (`.nora-tokens/`) and each boot imports the token files found here once | `/data/tokens` |
| `config.auth.htpasswd.existingSecret` | Secret with htpasswd file | `""` |
| `config.auth.htpasswd.secretKey` | Key in the Secret | `users.htpasswd` |
| `config.auth.htpasswd.mountPath` | Mount directory | `/etc/nora` |
| `config.auth.trusted_proxies` | IPs/CIDRs whose `X-Forwarded-For` is honoured (list or comma-separated string) | `[]` (nora: loopback) |
| `config.auth.admin_users` | htpasswd users allowed to mint admin tokens | `[]` |
| `config.auth.read_only_users` | htpasswd users that authenticate as `read` (Maestra fork) | `[]` |
| `config.auth.htpasswd_allowed_peers` | TCP peers whose htpasswd password is checked, list or string (Maestra fork) | `[]` (every peer) |
| `config.auth.teleport.*` | `[auth.teleport]`: web UI identity from a Teleport app agent's JWT (Maestra fork, see `MAESTRA.md`); `trusted_proxies` may be a list; `accept_on_main_port: false` honours it only on `config.server.teleport_port` | unset |
| `config.auth.docker_anon_pull`, `public_web_ui`, `public_metrics`, `token_cache_ttl` | Rendered only when set | nora defaults |

**Behind an ingress set `trusted_proxies`** to the ingress pods'/nodes' addresses. nora keys the brute-force lockout and every rate limiter on the client IP it resolves; with the default (loopback only) every request resolves to the ingress IP, so five bad logins from any client lock out everyone. nora reads `X-Forwarded-For` right to left, so the ingress must not pass client-supplied entries through unchecked.

#### OIDC

Role rules use glob patterns on the JWT `sub` claim; first match wins. A `*` at the end of a pattern matches the rest of the subject; any other `*` matches within one `:`-separated field. `issuer` and `jwks_uri` must be `https://` URLs (`http://` only on a loopback host).

```yaml
config:
  auth:
    enabled: true
    anonymous_read: false
    oidc:
      enabled: true
      leeway_secs: 60
      jwks_cache_secs: 300
      providers:
        - name: github-actions
          issuer: https://token.actions.githubusercontent.com
          audience: nora
          algorithms:
            - RS256
            - ES256
          max_token_lifetime_secs: 900
          enabled: true
          role_rules:
            - pattern: "repo:myorg/*:ref:refs/heads/main"
              role: write
            - pattern: "repo:myorg/*"
              role: read
```

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.auth.oidc.enabled` | Enable OIDC JWT auth | `false` |
| `config.auth.oidc.leeway_secs` | Clock skew tolerance (seconds) | `60` |
| `config.auth.oidc.jwks_cache_secs` | JWKS cache TTL (seconds) | `300` |
| `config.auth.oidc.providers` | OIDC provider list | `[]` |

Per provider: `name`, `issuer`, `audience`, `algorithms`, `max_token_lifetime_secs`, `session_lifetime_secs` (lifetime of the `nrs_` token `POST /api/oidc/session` trades a JWT for; 0 or unset = no sessions, max 21600), `enabled`, optional `jwks_uri`, `namespace_scope`, `namespace_scope_enforcement` (`enforce` | `audit`), and `role_rules` (`pattern`, `role`, optional `namespace_scope` that narrows the provider scope).

Without `namespace_scope` (nora's default `["*"]`) every identity a `write` rule matches can publish any package:

```yaml
        - name: github-actions
          # ...
          namespace_scope: ["mindbox.*", "@mindbox-cloud/*"]
          namespace_scope_enforcement: enforce
          role_rules:
            - pattern: "repo:myorg/*:pull_request"
              role: write
              namespace_scope: ["ci-transport/**"]
```

You can still use `NORA_AUTH_*` env vars via `extraEnv`; they take precedence over `config.toml` when set.

### Rate limiting

Maps to NORA’s `[rate_limit]` in `config.toml`. Tuning guide: [Rate limits configuration](https://getnora.dev/configuration/rate-limits/).

When `config.rate_limit.enabled` is `false`, the chart only writes `enabled = false` under `[rate_limit]`; RPS/burst keys are omitted (NORA uses built-in defaults for unused fields).

You can still override with `NORA_RATE_LIMIT_*` env vars via `extraEnv` (they take precedence over `config.toml`).

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.rate_limit.enabled` | Enable HTTP rate limiting | `true` |
| `config.rate_limit.auth_rps` | Auth endpoint sustained RPS | `1` |
| `config.rate_limit.auth_burst` | Auth endpoint burst | `5` |
| `config.rate_limit.upload_rps` | Upload (push) sustained RPS | `200` |
| `config.rate_limit.upload_burst` | Upload burst | `500` |
| `config.rate_limit.general_rps` | General traffic sustained RPS | `100` |
| `config.rate_limit.general_burst` | General traffic burst | `200` |

### Curation (blocklist / allowlist)

Maps to `[curation]` in `config.toml`. See the [curation guide](https://getnora.dev/configuration/curation/).

Store the blocklist (or allowlist) JSON in a Secret or ConfigMap, then reference it — the chart mounts the file and wires `blocklist_path` / `allowlist_path` automatically:

```bash
kubectl create configmap nora-blocklist --from-file=blocklist.json=blocklist.json
# or, to keep it opaque:
kubectl create secret generic nora-blocklist --from-file=blocklist.json=blocklist.json
```

```yaml
config:
  curation:
    mode: enforce            # off | audit | enforce (default off)
    blocklist:
      existingConfigMap: nora-blocklist   # or existingSecret
      # key: blocklist.json               # default
```

The chart mounts the key at `<mountPath>/<key>` (default `/etc/nora-curation/blocklist/blocklist.json`, a sibling of the htpasswd mount) and sets `blocklist_path` in `config.toml` — no need to specify the path twice. The `[curation]` section is only rendered when curation is actually configured, so defaults leave existing installs unchanged. `existingSecret` wins if both sources are set; set `blocklist.path` directly if the file is supplied another way (baked into the image, `extraVolumes`).

Example `blocklist.json`:

```json
{
  "version": 1,
  "rules": [
    { "registry": "npm", "name": "event-stream", "version": "3.3.6", "reason": "CVE-2018-16396" },
    { "registry": "*", "name": "log4j*", "version": "2.*", "reason": "CVE-2021-44228 Log4Shell" }
  ]
}
```

| Parameter | Description | Default |
|-----------|-------------|---------|
| `config.curation.mode` | `off`, `audit`, or `enforce` | `off` |
| `config.curation.on_failure` | Filter-error behavior: `closed` or `open` | `closed` |
| `config.curation.require_integrity` | Require integrity metadata on allowlisted artifacts | `false` |
| `config.curation.min_release_age` | Minimum release age gate (e.g. `7d`, `24h`); needs a quarantine, the chart refuses it otherwise (as nora does) | `""` |
| `config.curation.quarantine` | Digest quarantine: `observe` or `enforce` | `""` (off) |
| `config.curation.quarantine_ttl` | Quarantine hold (e.g. `7d`) | `""` |
| `config.curation.internal_namespaces` | Name globs never proxied upstream, enforced in every mode | `[]` |
| `config.curation.registries.<registry>` | `[curation.<registry>]`: `min_release_age`, `quarantine`, `quarantine_ttl`, `allow` (entries exempt from the age gate only: `name@version`, `name` or `name@*` for every version, `prefix*` for every version of every name starting with `prefix`; Maestra fork, see MAESTRA.md) | `{}` |
| `config.curation.blocklist.existingSecret` | Secret holding the blocklist JSON | `""` |
| `config.curation.blocklist.existingConfigMap` | ConfigMap holding the blocklist JSON | `""` |
| `config.curation.blocklist.key` | Key in the Secret/ConfigMap | `blocklist.json` |
| `config.curation.blocklist.mountPath` | Mount directory | `/etc/nora-curation/blocklist` |
| `config.curation.blocklist.path` | Explicit `blocklist_path` (when not mounted) | `""` |
| `config.curation.allowlist.*` | Same fields as `blocklist` | `allowlist.json`, `/etc/nora-curation/allowlist` |

You can still override with `NORA_CURATION_*` env vars via `extraEnv` (they take precedence over `config.toml`).

### Environment Variables

Use `extraEnv` for plain values or references to Secrets/ConfigMaps:

```yaml
extraEnv:
  - name: NORA_AUTH_ENABLED
    value: "true"
  - name: NORA_STORAGE_S3_ACCESS_KEY
    valueFrom:
      secretKeyRef:
        name: nora-s3-credentials
        key: access-key
  - name: NORA_STORAGE_S3_SECRET_KEY
    valueFrom:
      secretKeyRef:
        name: nora-s3-credentials
        key: secret-key
```

Or inject all keys from a Secret at once with `extraEnvFrom`:

```yaml
extraEnvFrom:
  - secretRef:
      name: nora-s3-credentials
```

### Secrets as environment

nora reads one `config.toml` plus `NORA_*` environment variables; it has no secrets file. Put credentials in a Secret whose keys are `NORA_*` names and reference it with `existingSecret` (shorthand for one `envFrom` entry) or `extraEnvFrom`:

```yaml
existingSecret: my-nora-upstreams
```

```bash
kubectl create secret generic my-nora-upstreams \
  --from-literal=NORA_DOCKER_PROXIES='https://private.registry.io|user:token'
```

Older chart versions mounted `existingSecret` as `/config/secrets/secrets.toml`, which nora never opened: upstream auth placed there was silently ignored.

### Extra volumes

`extraVolumes` / `extraVolumeMounts` add pod volumes and container mounts (CA bundles, curation files, credential files).

### Resources

Memory request equals the limit. nora holds a buffered publish body (npm, Maven, Cargo) and proxied artifacts up to `config.server.stream_threshold_mb` in RAM, so size memory for the largest such package and cap `config.server.publish_body_limit_mb` accordingly.

Bigger proxied artifacts, NuGet pushes and PyPI uploads go to the disk spool. `spool.enabled: true` puts it on an emptyDir of `spool.sizeLimitMb` (4096) at `spool.mountPath`, sets `server.spool_dir` and a budget `server.spool_max_mb` of 7/8 of the size (a transfer over it is a 503 + `Retry-After`; the render fails on a budget that reaches the size), and adds an `ephemeral-storage` request of the size and limit of the size + 1Gi. Size it for the largest artifact times expected concurrency; `config.server.proxy_max_artifact_mb` (2048) caps one proxied artifact (507 above it).

```yaml
resources:
  requests:
    cpu: 100m
    memory: 512Mi
  limits:
    memory: 512Mi
```

### Network policy (Maestra)

`networkPolicy.enabled` renders a policy on the nora pods with `ingress` / `egress` rules taken verbatim. `kind: NetworkPolicy` (default) or `CiliumNetworkPolicy`; the latter is the one that can admit a hostNetwork ingress controller (Cilium entities `host` / `remote-node`). Use it whenever `auth.trusted_proxies` has to be wider than the ingress itself (a pod CIDR): every peer in it may set `X-Forwarded-For`, i.e. pick its own lockout and rate-limit key, so only the ingress (and agents you trust) should reach the pod. An agent inside that range (the Teleport app agent) gets its own port instead: `config.server.teleport_port` adds containerPort `teleport`, a listener with the same routes that never trusts `X-Forwarded-For` / `X-Real-IP`; admit the agent there and point its Service at `teleport`. The chart's `helm test` pod is not admitted.

### Monitoring (Maestra)

| Parameter | Description | Default |
|-----------|-------------|---------|
| `metrics.serviceMonitor.enabled` | ServiceMonitor on `/metrics` of the `internal` port (`http` when `config.server.internal_port` is null) | `false` |
| `metrics.serviceMonitor.labels`, `interval`, `scrapeTimeout` | | `{}`, `30s`, `10s` |
| `metrics.prometheusRule.enabled` | PrometheusRule with nora's alerts (`files/prometheus-rules.yml`) | `false` |
| `metrics.prometheusRule.labels`, `annotations` | On the object (e.g. the label your rule selector wants) | `{}` |
| `metrics.prometheusRule.additionalRuleLabels` | Added to every rule's labels; a rule's own label wins | `{}` |
| `metrics.prometheusRule.extraGroups` | More rule groups, verbatim | `[]` |

`files/prometheus-rules.yml` is a copy of the repository's `deploy/prometheus-rules.yml` (helm cannot read outside the chart); CI fails when they differ, and the metrics test checks every metric in both against the code. `/metrics` needs `auth.public_metrics` (default true) or scrape credentials. A scraper of your own reaches it on port `internal` (9100), which a NetworkPolicy has to admit for it; route only `http` to the ingress.

### Backup and restore (Maestra)

With `storage.mode: s3` everything durable is in the bucket. A backup is `kubectl exec deploy/nora -- nora backup --output /tmp/nora.tar.gz` copied out of the pod (`kubectl cp`); `nora restore --input <archive>` brings it back, `.nora-tokens/` and `.nora-quarantine/` included. A plain restore never brings back a token revoked on the bucket (a revoke leaves `.nora-tokens/revoked/<id>`); `--include-tokens` can, see below. Tokens come back only onto a bucket with no token records: a bucket that holds some keeps its own set, so a token revoked since the backup stays revoked, and the restore prints how many archive records it left out. A restore that started on a bucket without token records and was cut short writes the rest when rerun with the same archive (a token revoked in between stays revoked; a revoke by a release before this one, which leaves no mark, is kept only for records the restore had recorded as done, and the rerun marks them); rerun with an archive whose token state differs (record keys, revocation mark keys and whether a mark is lifted, in order; a new revoke of an already revoked token does not count), or after a cut-short restore by an older release, the records it had written make the bucket keep its own set while any is left (with none left it is a bucket without token records again, and revocation marks still hold), and `--include-tokens` brings the rest. `nora restore --include-tokens` restores them all (disaster recovery after token records were lost; it also brings back tokens revoked since the backup, and a later plain restore keeps them; a token revoked while it runs is left out, except one revoked while it reads its starting mark versions; the skipped count covers the records it found marked revoked at their write, and a revoke after that holds without being counted; run it with no revokes going on, and with `storage.mode: local` with nora stopped, as the local store's conditional write is atomic only within one process). Legacy archives of the removed backup CronJob (`s3://<bucket>/.nora-backup/<ts>.tar.gz`, `data/tokens/*.json` + `data/storage/quarantine.jsonl`) still restore: extract them into `auth.token_storage` / `storage.path` in the pod and restart the container (an emptyDir survives that); the next start imports them.

## S3 Storage

```yaml
persistence:
  enabled: false     # s3 mode keeps only scratch on /data: see Persistence

config:
  storage:
    mode: s3
    s3_url: "https://s3.amazonaws.com"
    bucket: "my-registry"
    s3_region: "eu-west-1"

extraEnv:
  - name: NORA_STORAGE_S3_ACCESS_KEY
    valueFrom:
      secretKeyRef:
        name: nora-s3-credentials
        key: access-key
  - name: NORA_STORAGE_S3_SECRET_KEY
    valueFrom:
      secretKeyRef:
        name: nora-s3-credentials
        key: secret-key
```

Without both keys nora sends unsigned requests and the bucket answers 403; check the boot log for `has_credentials=true`.

Rotating credentials (Maestra fork, `[storage] s3_credentials_dir`): a Secret with keys `access_key_id`, `secret_access_key` and optional `session_token` (e.g. written by a VaultDynamicSecret) is mounted as a directory and re-read every 60 s, so a rotation needs no restart. Exclude that Secret from reloader.

```yaml
config:
  storage:
    mode: s3
    s3Credentials:
      existingSecret: nora-r2-creds
      mountPath: /etc/nora-s3     # rendered as s3_credentials_dir
```

Audit: see `config.audit.mode`.

## Registries

Enable all registries:
```yaml
config:
  registries:
    enable: "all"
```

Enable all except specific ones:
```yaml
config:
  registries:
    enable:
      - "all"
      - "-maven"
```

Enable only what you need:
```yaml
config:
  registries:
    enable:
      - "docker"
      - "pypi"     
```

### Supported registries:
- `docker`
- `maven`
- `npm`
- `pypi`
- `cargo`
- `go`
- `raw`
- `rubygems`
- `terraform`
- `ansible`
- `nuget`
- `pub`
- `conan`

## Testing

### Unit tests (helm-unittest)

```bash
helm plugin install https://github.com/helm-unittest/helm-unittest --version v1.1.0 --verify=false
helm unittest charts/nora
```

Tests live in `charts/nora/tests/`:

| Suite | Coverage |
|-------|----------|
| `configmap_test.yaml` | `config.toml`: auth, OIDC, S3, docker upstreams, retention, rate limits, `public_url` |
| `deployment_test.yaml` | image, probes, volumes, env, scheduling, service account |
| `service_test.yaml` | Service type, port, naming |
| `ingress_test.yaml` | Ingress rules, TLS, annotations |
| `httproute_test.yaml` | Gateway API HTTPRoute |
| `pvc_test.yaml` | persistence on/off, storage class |
| `serviceaccount_test.yaml` | create/skip, annotations |
| `test_connection_test.yaml` | `helm test` hook pod |
| `maestra_values_test.yaml` | `ci/maestra-values.yaml` renders every key of the live packages.maestra.io `config.toml` |
| `networkpolicy_test.yaml`, `monitoring_test.yaml` | Maestra templates |

### Post-install hook

After deploying to a cluster:

```bash
helm test nora
```
