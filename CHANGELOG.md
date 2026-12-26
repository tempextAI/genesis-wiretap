# Changelog

## 1.0.0

Clean-room public source snapshot of Genesis Wiretap.

- **Capture and interception:** Bounded HTTP/1.1, HTTP/2 (ALPN `h2` and `http/1.1` with H2-to-H1 fallback), WebSocket, TLS MITM (`intercept`), one-shot `exec`, reverse `proxy`/`up`, and stdio protocol tap.
- **Protocol decoders and query filters:** Pure-Rust GraphQL and gRPC/Protobuf wire inspection (`proto:h2`, `proto:ws`, `proto:graphql`, `proto:grpc`), structured query filtering, and deterministic `sanitize` export with unsigned integrity receipts.
- **Declarative rules and active MCP client:** TOML rewrite, mock, Map Local (`O_NOFOLLOW`), and fault-injection rules; active MCP 2026 Streamable HTTP and stdio client with RFC 9728/8414 OAuth diagnostics and pinned-`SocketAddr` SSRF guards.
- **Transfer and web workbench:** Atomic `0600` HAR, cURL, OpenAPI, and JSONL export/import plus an embedded 7-screen web workbench using WCAG 2.1 AA Flexoki tokens.
- **Security defaults:** Loopback-by-default binding, exact same-origin checks (`not_same_origin`), TLS required off loopback, single-use capability leases, and `GENESIS_WIRETAP_*` child environment stripping.
