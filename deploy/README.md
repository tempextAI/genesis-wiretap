# Genesis Wiretap Deployment Templates

Date: 2026-12-28

Ready-to-use container, sidecar, CI gate, and OpenTelemetry export templates for `genesis-wiretap`.

## Contents

| Path | Purpose |
|---|---|
| `deploy/Dockerfile` | Multi-stage static musl build onto `gcr.io/distroless/static-debian12:nonroot` (no shell, UID `65532`). |
| `deploy/compose/axum-webui.yml` | Web UI to Axum/Tower API with a shared-loopback Wiretap sidecar (`webui-axum-tower` connector). |
| `deploy/compose/apache-reverse-proxy.yml` | Apache `httpd` reverse-proxy sidecar template (`webui-apache` connector). |
| `deploy/compose/nginx-reverse-proxy.yml` | Nginx reverse-proxy sidecar template (`webui-nginx` connector). |
| `deploy/k8s/sidecar-deployment.yaml` | Hardened Kubernetes pod sidecar sharing `127.0.0.1` loopback with an application container. |
| `deploy/github-action/action.yml` | Reusable composite GitHub Action template with SHA-256 archive verification for `connectors check`, `run`, `compare`, and `export --format otlp`. |

## Security posture

Every sidecar template binds Wiretap strictly to `127.0.0.1:4097` inside a shared container or pod network namespace. Loopback binding keeps `/__wiretap/` off external interfaces without weakening off-loopback TLS or capability-lease requirements.

- For Docker Compose sidecars, run with `WIRETAP_UID=$(id -u) WIRETAP_GID=$(id -g)` so mode-`0600` captures in `./wiretap-captures` are owned by your user, then follow live from the host:
  `genesis-wiretap workbench --log ./wiretap-captures/axum-session.jsonl --follow`
- For Kubernetes sidecars, loopback `127.0.0.1:4097` serves in-pod containers and `kubectl port-forward`:
  `kubectl port-forward deploy/app-with-wiretap 4097:4097`

If you expose a proxy listener beyond loopback, supply TLS certificates (`GENESIS_WIRETAP_TLS_CERT` and `GENESIS_WIRETAP_TLS_KEY`) and a lease key (`GENESIS_WIRETAP_LEASE_KEY`).

## Build the container image

Run from the repository root:

```sh
docker build -f deploy/Dockerfile -t genesis-wiretap:local .
docker run --rm genesis-wiretap:local version --format json
```

## Export captures as OpenTelemetry traces (OTLP/JSON)

Convert any Wiretap JSONL capture (HTTP/1.1, HTTP/2, WebSocket, GraphQL, gRPC, MCP stdio, or any of the 15 passive LLM provider streams) into an `ExportTraceServiceRequest` JSON file:

```sh
genesis-wiretap export --log session.jsonl --format otlp --out traces.otlp.json
```

Push the resulting file to an OpenTelemetry Collector, Langfuse, Grafana Tempo, or Jaeger v2 HTTP OTLP endpoint:

```sh
curl -fsS -X POST http://127.0.0.1:4318/v1/traces \
  -H 'content-type: application/json' \
  --data-binary @traces.otlp.json
```

OTLP export strips query strings, fragments, URL userinfo, raw headers, and raw bodies before emitting attributes. W3C `traceparent` headers are preserved as `traceId` and `parentSpanId`; exchanges without `traceparent` receive deterministic non-zero `blake3` IDs.
