//! Responses larger than the proxy's capture buffer.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::routing::get;
use futures::StreamExt;
use genesis_wiretap::http_client;
use genesis_wiretap::log::{BODY_LOG_LIMIT, WireEvent, WireFeed, WireLog, is_truncated_marker};
use genesis_wiretap::proxy::{ProxyState, router};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CEILING: usize = 1024;
const WAIT: Duration = Duration::from_secs(5);
const MAX_FEED_EVENTS: usize = 4096;
const MAX_SLOT_POLLS: usize = 50;
const MAX_BODY_CHUNKS: usize = 1_000_000;

async fn serve(app: Router) -> std::io::Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(format!("http://{address}"))
}

struct Tap {
    url: String,
    log: Arc<WireLog>,
    feed: WireFeed,
}

async fn tap(
    upstream: Router,
    adjust: impl FnOnce(ProxyState) -> ProxyState,
) -> std::io::Result<Tap> {
    let log = Arc::new(WireLog::new(None)?);
    let feed = log.subscribe();
    let state = ProxyState::new(serve(upstream).await?, log.clone(), None)
        .map_err(std::io::Error::other)?
        .with_max_response_bytes(CEILING);
    let url = serve(router(adjust(state))).await?;
    Ok(Tap { url, log, feed })
}

/// Send two chunks past the ceiling, then stay open.
fn stalled() -> Router {
    Router::new()
        .route(
            "/big",
            get(|| async {
                let sent = futures::stream::iter(vec![Bytes::from(vec![b'x'; CEILING]); 2]);
                let open = futures::stream::pending::<Bytes>();
                Body::from_stream(sent.chain(open).map(Ok::<_, std::io::Error>))
            }),
        )
        .route("/small", get(|| async { "ok" }))
}

async fn note_with(feed: &mut WireFeed, text: &str) -> TestResult {
    for _ in 0..MAX_FEED_EVENTS {
        let line = tokio::time::timeout(WAIT, feed.recv()).await??;
        if line.contains(text) {
            return Ok(());
        }
    }
    Err(format!("note containing {text:?} did not arrive within {MAX_FEED_EVENTS} events").into())
}

#[tokio::test]
async fn large_body_reaches_the_client_and_is_marked_cut() -> TestResult {
    // Streaming starts past the buffer. The log cuts only past its own limit.
    for length in [
        CEILING,
        CEILING + 1,
        BODY_LOG_LIMIT,
        BODY_LOG_LIMIT + 1,
        5_800_759,
    ] {
        let body: Vec<u8> = (0..length).map(|at| b'a' + (at % 23) as u8).collect();
        let sent = body.clone();
        let upstream = Router::new().route(
            "/big",
            get(move || async move { ([("x-upstream", "kept")], sent) }),
        );
        let mut tap = tap(upstream, |state| state).await?;
        let response = http_client::get(format!("{}/big", tap.url)).await?;
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(response.content_length(), Some(length as u64));
        assert_eq!(
            response.headers().get("x-upstream").map(|v| v.as_bytes()),
            Some(b"kept".as_slice())
        );
        assert!(response.bytes().await? == body, "{length} bytes changed");

        let mut responses = Vec::new();
        for _ in 0..MAX_FEED_EVENTS {
            let Ok(line) = tap.feed.try_recv() else {
                break;
            };
            if let WireEvent::Response { body, streamed, .. } = serde_json::from_str(&line)? {
                responses.push((body.unwrap_or_default(), streamed));
            }
        }
        let [(logged, streamed)] = responses.as_slice() else {
            return Err(format!("{} response events", responses.len()).into());
        };
        let cut = length > BODY_LOG_LIMIT;
        assert!(!streamed, "only SSE counts as streamed");
        assert_eq!(is_truncated_marker(logged), cut);
        assert_eq!(logged.ends_with(&format!("({length} bytes)")), cut);
        assert!(logged.len() < BODY_LOG_LIMIT + 64);
        let kept = length.min(BODY_LOG_LIMIT);
        assert_eq!(logged.as_bytes().get(..kept), body.get(..kept));
    }
    Ok(())
}

#[tokio::test]
async fn failed_capture_breaks_the_transfer() -> TestResult {
    for known_length in [false, true] {
        lose_capture(known_length).await?;
    }
    Ok(())
}

async fn lose_capture(known_length: bool) -> TestResult {
    let (release, wait) = tokio::sync::oneshot::channel::<()>();
    let wait = Arc::new(std::sync::Mutex::new(Some(wait)));
    let upstream = Router::new().route(
        "/big",
        get(move || async move {
            let wait = wait.lock().ok().and_then(|mut wait| wait.take());
            let first = futures::stream::iter([Bytes::from(vec![b'x'; CEILING + 1])]);
            let last = futures::stream::once(async move {
                if let Some(wait) = wait {
                    wait.await.unwrap_or_default();
                }
                Bytes::from_static(b"end")
            });
            let body = Body::from_stream(first.chain(last).map(Ok::<_, std::io::Error>));
            let mut response = axum::response::Response::new(body);
            if known_length {
                let length = axum::http::HeaderValue::from(CEILING + 4);
                response.headers_mut().insert("content-length", length);
            }
            response
        }),
    );
    let tap = tap(upstream, |state| state).await?;
    let response = http_client::get(format!("{}/big", tap.url)).await?;
    assert_eq!(response.status().as_u16(), 200);
    tap.log.fail_persist();
    release.send(()).map_err(|()| "upstream finished early")?;
    let body = tokio::time::timeout(WAIT, response.bytes()).await?;
    assert!(body.is_err(), "a lost capture ended like a complete body");
    Ok(())
}

#[tokio::test]
async fn streaming_body_holds_its_slot_until_the_client_leaves() -> TestResult {
    let mut tap = tap(stalled(), |state| state.with_concurrency(1)).await?;
    let big = http_client::get(format!("{}/big", tap.url)).await?;
    let small = format!("{}/small", tap.url);
    assert_eq!(http_client::get(&small).await?.status().as_u16(), 429);
    drop(big);
    note_with(&mut tap.feed, "client closed the response after 2048 bytes").await?;
    // The slot returns just after the note.
    let mut recovered = false;
    for _ in 0..MAX_SLOT_POLLS {
        if http_client::get(&small).await?.status().as_u16() == 200 {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(recovered, "the slot never returned");
    Ok(())
}

#[tokio::test]
async fn client_that_stops_reading_loses_its_slot() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // More than the socket buffers between the proxy and this client hold.
    let endless = Router::new()
        .route(
            "/big",
            get(|| async {
                let chunk = Bytes::from(vec![b'x'; 64 * 1024]);
                Body::from_stream(futures::stream::repeat_with(move || {
                    Ok::<_, std::io::Error>(chunk.clone())
                }))
            }),
        )
        .route("/small", get(|| async { "ok" }));
    let limit = Duration::from_millis(300);
    let mut tap = tap(endless, |state| {
        state.with_concurrency(1).with_request_timeout(limit)
    })
    .await?;
    let address = tap.url.strip_prefix("http://").ok_or("proxy address")?;
    let mut client = tokio::net::TcpStream::connect(address).await?;
    client
        .write_all(b"GET /big HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await?;
    client.read_exact(&mut [0; 12]).await?;
    note_with(&mut tap.feed, "client read nothing for 300 ms").await?;
    let small = http_client::get(format!("{}/small", tap.url)).await?;
    assert_eq!(small.status().as_u16(), 200, "the slot is still held");
    drop(client);
    Ok(())
}

#[tokio::test]
async fn slow_client_that_keeps_reading_gets_every_byte() -> TestResult {
    const BUFFER: usize = 8 * 1024 * 1024;
    let length = BUFFER + BUFFER / 2;
    let upstream = Router::new().route("/big", get(move || async move { vec![b'x'; length] }));
    let limit = Duration::from_millis(500);
    let tap = tap(upstream, |state| {
        state
            .with_max_response_bytes(BUFFER)
            .with_request_timeout(limit)
    })
    .await?;
    let started = std::time::Instant::now();
    let mut body = http_client::get(format!("{}/big", tap.url))
        .await?
        .bytes_stream();
    let mut received = 0;
    let mut finished = false;
    for _ in 0..MAX_BODY_CHUNKS {
        match body.next().await {
            Some(chunk) => {
                let chunk = chunk?;
                received += chunk.len();
                // About 6 MB per second, whatever sizes the transport delivers.
                tokio::time::sleep(Duration::from_micros(chunk.len() as u64 / 6)).await;
            }
            None => {
                finished = true;
                break;
            }
        }
    }
    assert!(finished, "response body exceeded {MAX_BODY_CHUNKS} chunks");
    assert_eq!(received, length);
    // The first buffer alone took longer than the limit for one stalled read.
    assert!(started.elapsed() > limit * 2);
    Ok(())
}

#[tokio::test]
async fn conflicting_upstream_length_does_not_cut_the_body() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0; 1024];
        let _read = stream.read(&mut request).await?;
        let chunk = format!("400\r\n{}\r\n", "x".repeat(CEILING));
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 1500\r\ntransfer-encoding: chunked\r\n\r\n";
        let response = format!("{head}{}0\r\n\r\n", chunk.repeat(3));
        stream.write_all(response.as_bytes()).await
    });
    let state = ProxyState::new(upstream, Arc::new(WireLog::new(None)?), None)?
        .with_max_response_bytes(CEILING);
    let url = serve(router(state)).await?;
    let body = http_client::get(format!("{url}/big"))
        .await?
        .bytes()
        .await?;
    assert_eq!(body.len(), 3 * CEILING);
    Ok(())
}

#[tokio::test]
async fn command_line_sets_the_buffer() -> TestResult {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let upstream = serve(Router::new().route("/big", get(|| async { vec![b'x'; 2048] }))).await?;
    let binary = env!("CARGO_BIN_EXE_genesis-wiretap");
    let command = |limit: &str| {
        let mut command = tokio::process::Command::new(binary);
        command
            .args(["proxy", "--listen", "0", "--upstream", &upstream])
            .args(["--max-body-bytes", limit])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        command
    };
    let refused = tokio::time::timeout(WAIT, command("4M").output()).await??;
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--max-body-bytes"));

    let log = std::env::temp_dir().join(format!("wiretap-flag-{}.jsonl", std::process::id()));
    let mut proxy = command("1024").arg("--log").arg(&log).spawn()?;
    let mut lines = BufReader::new(proxy.stdout.take().ok_or("stdout")?).lines();
    let line = tokio::time::timeout(WAIT, lines.next_line())
        .await??
        .ok_or("no address")?;
    let url = line
        .split_whitespace()
        .find(|word| word.starts_with("http://"))
        .ok_or("no address")?;
    let body = http_client::get(format!("{url}/big"))
        .await?
        .bytes()
        .await?;
    proxy.kill().await?;
    let captured = std::fs::read_to_string(&log)?;
    std::fs::remove_file(&log)?;
    assert_eq!(body.len(), 2048);
    assert!(
        captured.contains("the capture buffer holds 1024"),
        "{captured}"
    );
    Ok(())
}

#[tokio::test]
async fn stalled_upstream_breaks_the_transfer() -> TestResult {
    let limit = Duration::from_millis(300);
    let mut tap = tap(stalled(), |state| state.with_request_timeout(limit)).await?;
    let response = http_client::get(format!("{}/big", tap.url)).await?;
    let body = tokio::time::timeout(WAIT, response.bytes()).await?;
    assert!(body.is_err(), "a stalled body ended like a complete one");
    note_with(
        &mut tap.feed,
        "no upstream data for 300 ms after 2048 bytes",
    )
    .await
}
