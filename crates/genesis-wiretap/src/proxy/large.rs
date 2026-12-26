//! Pass-through for a response larger than the capture buffer.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::StatusCode;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::time::timeout;

use super::ProxyState;
use crate::log::{BODY_LOG_LIMIT, WireEvent, WireLog, bounded_prefix};

const SLICE_BYTES: usize = 64 * 1024;
const CLIENT_CLOSED: &str = "client closed the response";

/// The channel closes without `End` whenever an exchange is incomplete.
enum Part {
    Data(Bytes),
    End,
}

pub(super) struct Exchange {
    pub id: u64,
    pub status: StatusCode,
    pub headers: BTreeMap<String, String>,
    pub raw_headers: Option<Vec<(String, String)>>,
    pub started: Instant,
    /// The client receives a `Content-Length` with this body.
    pub known_length: bool,
}

/// Counts a body while it streams. Its log entry needs the true length, so it
/// is written after the last upstream byte and before the client's body ends.
pub(super) struct LargeResponse {
    log: Arc<WireLog>,
    exchange: Exchange,
    prefix: Vec<u8>,
    total: usize,
    ceiling: usize,
    idle: Duration,
    _permit: OwnedSemaphorePermit,
}

impl LargeResponse {
    pub(super) fn new(
        state: &ProxyState,
        permit: OwnedSemaphorePermit,
        exchange: Exchange,
    ) -> Self {
        Self {
            log: state.log.clone(),
            exchange,
            prefix: Vec::new(),
            total: 0,
            ceiling: state.max_response_bytes,
            idle: state.request_timeout,
            _permit: permit,
        }
    }

    /// The whole-exchange deadline ends once the body is known to be large.
    /// From here each wait for the upstream or the client has that limit.
    ///
    /// A separate task moves the data. A body stream alone is not polled while
    /// the client refuses to read, so it could never end such an exchange.
    pub(super) fn relay<E>(
        self,
        upstream: impl Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    ) -> Body
    where
        E: std::fmt::Display + Send + 'static,
    {
        let (client, parts) = mpsc::channel(1);
        tokio::spawn(self.pump(upstream, client));
        Body::from_stream(futures::stream::unfold(Some(parts), |parts| async move {
            let mut parts = parts?;
            match parts.recv().await {
                Some(Part::Data(chunk)) => Some((Ok(chunk), Some(parts))),
                Some(Part::End) => None,
                // Break the transfer. A clean end would claim a whole body.
                None => Some((Err(io::Error::other("incomplete exchange")), None)),
            }
        }))
    }

    async fn pump<E: std::fmt::Display>(
        mut self,
        mut upstream: impl Stream<Item = Result<Bytes, E>> + Unpin,
        client: mpsc::Sender<Part>,
    ) {
        let last = match self.forward(&mut upstream, &client).await {
            Ok(last) => last,
            Err(reason) => {
                self.record_failure(&reason).unwrap_or_else(report_lost);
                return;
            }
        };
        if let Err(error) = self.record() {
            report_lost(error);
            return;
        }
        let sent = match last {
            Some(chunk) => self.send_data(&client, chunk).await,
            None => Ok(()),
        };
        if let Err(reason) = sent {
            self.record_failure(&reason).unwrap_or_else(report_lost);
            return;
        }
        // A client that knows the length may leave once it has every byte. A
        // stalled client, or one that needs the end marker, is a failure.
        if let Err(reason) = self.send(&client, Part::End).await
            && !(self.exchange.known_length && reason == CLIENT_CLOSED)
        {
            self.record_failure(&reason).unwrap_or_else(report_lost);
        }
    }

    /// Returns the final chunk unsent. A client that knows the length treats
    /// the last byte as success, so the log entry must exist before it.
    async fn forward<E: std::fmt::Display>(
        &mut self,
        upstream: &mut (impl Stream<Item = Result<Bytes, E>> + Unpin),
        client: &mpsc::Sender<Part>,
    ) -> Result<Option<Bytes>, String> {
        let mut held: Option<Bytes> = None;
        while let Some(chunk) = self.receive(upstream, client).await? {
            self.count(&chunk);
            if let Some(ready) = held.replace(chunk) {
                self.send_data(client, ready).await?;
            }
        }
        Ok(held)
    }

    /// The next upstream chunk, or `None` at the end of the body.
    async fn receive<E: std::fmt::Display>(
        &self,
        upstream: &mut (impl Stream<Item = Result<Bytes, E>> + Unpin),
        client: &mpsc::Sender<Part>,
    ) -> Result<Option<Bytes>, String> {
        let next = tokio::select! {
            next = timeout(self.idle, upstream.next()) => next,
            () = client.closed() => return Err(CLIENT_CLOSED.to_string()),
        };
        match next {
            Ok(chunk) => chunk
                .transpose()
                .map_err(|error| format!("upstream body read failed: {error}")),
            Err(_) => Err(format!("no upstream data for {} ms", self.idle.as_millis())),
        }
    }

    /// Send small slices so the limit measures progress. A slow client that
    /// keeps reading must not lose a large chunk to one deadline.
    async fn send_data(&self, client: &mpsc::Sender<Part>, mut chunk: Bytes) -> Result<(), String> {
        while !chunk.is_empty() {
            let slice = chunk.split_to(chunk.len().min(SLICE_BYTES));
            self.send(client, Part::Data(slice)).await?;
        }
        Ok(())
    }

    async fn send(&self, client: &mpsc::Sender<Part>, part: Part) -> Result<(), String> {
        match timeout(self.idle, client.send(part)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(CLIENT_CLOSED.to_string()),
            Err(_) => Err(format!(
                "client read nothing for {} ms",
                self.idle.as_millis()
            )),
        }
    }

    fn count(&mut self, chunk: &[u8]) {
        let room = BODY_LOG_LIMIT.saturating_sub(self.prefix.len());
        self.prefix
            .extend_from_slice(chunk.get(..room).unwrap_or(chunk));
        self.total = self.total.saturating_add(chunk.len());
    }

    fn record(&mut self) -> io::Result<()> {
        self.note(format!(
            "exchange {}: streamed a {} byte response; the capture buffer holds {}",
            self.exchange.id, self.total, self.ceiling
        ))?;
        self.log.try_emit(&WireEvent::Response {
            seq: self.log.next_seq(),
            t: self.log.now_ms(),
            id: self.exchange.id,
            side: "upstream".to_string(),
            status: self.exchange.status.as_u16(),
            headers: std::mem::take(&mut self.exchange.headers),
            raw_headers: self.exchange.raw_headers.take(),
            http_version: None,
            body_base64: None,
            body: bounded_prefix(&self.prefix, self.total, BODY_LOG_LIMIT),
            ms: self.exchange.started.elapsed().as_secs_f64() * 1000.0,
            // `streamed` means SSE. This body is whole or carries a marker.
            streamed: false,
        })?;
        self.log.flush_barrier()
    }

    fn record_failure(&mut self, reason: &str) -> io::Result<()> {
        self.note(format!(
            "incomplete exchange {}: {reason} after {} bytes",
            self.exchange.id, self.total
        ))
    }

    fn note(&self, text: String) -> io::Result<()> {
        self.log.try_emit(&WireEvent::Note {
            seq: self.log.next_seq(),
            t: self.log.now_ms(),
            text,
        })
    }
}

/// The log keeps its own failure state, so `check_health` also reports this.
fn report_lost(error: io::Error) {
    crate::child_io::report_cleanup("proxy capture", &format!(": {error}"));
}
