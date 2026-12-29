# Security Policy

## Reporting a vulnerability

Do not open a public GitHub issue or pull request for a security vulnerability.

Report security flaws privately through one of these channels:

1. **GitHub Private Vulnerability Reporting:** Open a private security advisory on the repository's **Security** tab.
2. **Direct notice contact:** Send details to `no-reply@tempext.com`.

Include the exact `genesis-wiretap --version` output, operating system and architecture, affected subcommand or mode, minimal reproduction steps, and observed impact. Remove unrelated secrets from sample captures before sending them.

## Response targets

- **P0 reproducible security flaws:** Initial receipt confirmation within 4 hours.
- **Triage and remediation:** Confirmed flaws are patched, verified with fail-before-pass regression tests, and coordinated for release before public disclosure.

## Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `1.1.x` | Yes | Current release line with post-quantum TLS (`rustls-graviola`), passive LLM provider streams, 18 built-in connectors, live Workbench Edit & Replay, and OTLP/PDF/Mermaid exports |
| `1.0.x` | Yes | Initial public 1.0 release line |
| `0.12.x` | Yes | Private checkpoint release prior to `1.0.0` staging |
| `0.8.2` | Security patch | Legacy patch addressing loopback origin and lease validation flaws |
| `<= 0.8.1` | No | Upgrade immediately; `<= 0.8.0` exposed local consoles and sidecar routes to foreign origins |

## Security model

Genesis Wiretap enforces these default boundaries:

- **Loopback by default:** Proxy, intercept, console, workbench, and stdio console listeners bind to loopback (`127.0.0.1` / `localhost` / `[::1]`) unless configured otherwise.
- **Same-origin protection:** Console log, WebSocket, replay, and invoke endpoints enforce exact host-and-port `Origin` checks (`not_same_origin`), `X-Frame-Options: SAMEORIGIN`, and `Content-Security-Policy: frame-ancestors 'self'`.
- **TLS required off loopback:** Non-loopback console, workbench, proxy, and `up` listeners require TLS (`GENESIS_WIRETAP_TLS_CERT` and `GENESIS_WIRETAP_TLS_KEY`).
- **Single-use capability leases:** Off-loopback control endpoints require an `X-Genesis-Lease` token validated before request body reads, capped at a 15-minute TTL, and invalidated after one use.
- **SSRF and DNS-rebinding guards:** Active HTTP and MCP client paths pin resolved `SocketAddr` targets, disable automatic redirects, reject private or non-HTTP(S) targets by default, and scrub echoed bearer tokens.
- **Private file permissions and local reads:** Capture logs and private exports are written atomically at `0600` mode (`O_NOFOLLOW`) with symlink and path-aliasing checks. Ephemeral CA directories use `0700` mode. Child processes strip `GENESIS_WIRETAP_*` environment variables.
- **Deterministic sanitization:** Capture redacts credential headers and secret query parameters. The `sanitize` subcommand produces a deterministic scrubbed export with an unsigned integrity receipt.

## Scope boundaries

- Genesis Wiretap is a bounded application-level protocol analyzer, not a packet- or TLS-record-faithful tap.
- Captured request and response bodies can still contain sensitive data. Treat raw capture files as untrusted and sensitive.
- `sanitize` reduces credential exposure deterministically, but it does not prove universal secret absence across arbitrary custom payload formats.
