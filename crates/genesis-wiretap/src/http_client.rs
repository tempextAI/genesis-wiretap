//! Shared bounded internal HTTP/1.1 + HTTP/2 client over hyper and tokio-rustls.
//!
//! Layer A (`a-io`): depends only on Layer A modules (`contracts`, `security`)
//! and locked transport crates. Never follows HTTP redirects and never reads
//! ambient proxy environment variables automatically.

pub mod connector;
pub mod url;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures::{Stream, StreamExt};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Version};
use http_body::{Body as _, Frame};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Empty, Full, StreamBody};
use hyper::body::Incoming;
use tokio::time::{Instant, Sleep, timeout_at};

use crate::contracts::REQUEST_TIMEOUT_MS;

pub use connector::{
    AsyncIo, BoxedStream, ConnectMeta, ConnectedStream, Connector, ConnectorConfig,
};
pub use url::{ParsedUrl, parse_http_url};

const MAX_BODY_FRAMES: usize = 1_000_000;
const MAX_SKIP_FRAMES: usize = 64;
const MAX_UNBOUNDED_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Concrete boxed HTTP request body type shared by HTTP/1.1 and HTTP/2 dispatch.
pub type HttpBody = UnsyncBoxBody<Bytes, HttpError>;

/// Errors returned by [`HttpClient`], [`HttpRequestBuilder`], and [`HttpResponse`].
#[derive(Debug)]
pub enum HttpError {
    InvalidUrl(String),
    InvalidMethod(String),
    InvalidHeader(String),
    TlsConfig(String),
    Connect { url: String, detail: String },
    Timeout { url: String },
    Request { url: String, detail: String },
    Status { status: StatusCode, url: String },
    Body(String),
    BodyTooLarge { limit: usize },
    InvalidUtf8(std::string::FromUtf8Error),
}

impl HttpError {
    /// True when the error represents a connect, request, or body read timeout.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout { .. })
    }

    /// True when the error occurred while establishing TCP, proxy tunnel, or TLS.
    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Connect { .. })
    }

    /// HTTP status code when this error came from [`HttpResponse::error_for_status`].
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Underlying error detail string for diagnostics and logs.
    pub fn detail(&self) -> &str {
        match self {
            Self::InvalidUrl(detail)
            | Self::InvalidMethod(detail)
            | Self::InvalidHeader(detail)
            | Self::TlsConfig(detail)
            | Self::Connect { detail, .. }
            | Self::Request { detail, .. }
            | Self::Body(detail) => detail.as_str(),
            Self::Timeout { .. } => "request timed out",
            Self::Status { .. } => "HTTP error status",
            Self::BodyTooLarge { .. } => "response body exceeded limit",
            Self::InvalidUtf8(_) => "response body is not valid UTF-8",
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(detail) => write!(f, "invalid HTTP URL: {detail}"),
            Self::InvalidMethod(detail) => write!(f, "invalid HTTP method: {detail}"),
            Self::InvalidHeader(detail) => write!(f, "invalid HTTP header: {detail}"),
            Self::TlsConfig(detail) => write!(f, "TLS configuration failed: {detail}"),
            Self::Connect { url, .. } => write!(f, "error sending request for url ({url})"),
            Self::Timeout { url } => write!(f, "request timed out for url ({url})"),
            Self::Request { url, detail } => {
                write!(f, "HTTP request failed for url ({url}): {detail}")
            }
            Self::Status { status, url } => write!(f, "HTTP status {status} for url ({url})"),
            Self::Body(detail) => write!(f, "HTTP body error: {detail}"),
            Self::BodyTooLarge { limit } => {
                write!(f, "HTTP response exceeds the {limit} byte limit")
            }
            Self::InvalidUtf8(error) => write!(f, "HTTP response is not UTF-8: {error}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Conversions into an [`HttpBody`] for [`HttpRequestBuilder::body`].
pub trait IntoRequestBody {
    fn into_request_body(self) -> HttpBody;
}

fn empty_body() -> HttpBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn full_body(bytes: Bytes) -> HttpBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

impl IntoRequestBody for HttpBody {
    fn into_request_body(self) -> HttpBody {
        self
    }
}

impl IntoRequestBody for Bytes {
    fn into_request_body(self) -> HttpBody {
        full_body(self)
    }
}

impl IntoRequestBody for Vec<u8> {
    fn into_request_body(self) -> HttpBody {
        full_body(Bytes::from(self))
    }
}

impl IntoRequestBody for String {
    fn into_request_body(self) -> HttpBody {
        full_body(Bytes::from(self))
    }
}

impl IntoRequestBody for &str {
    fn into_request_body(self) -> HttpBody {
        full_body(Bytes::copy_from_slice(self.as_bytes()))
    }
}

impl IntoRequestBody for &String {
    fn into_request_body(self) -> HttpBody {
        full_body(Bytes::copy_from_slice(self.as_bytes()))
    }
}

impl IntoRequestBody for &[u8] {
    fn into_request_body(self) -> HttpBody {
        full_body(Bytes::copy_from_slice(self))
    }
}

/// Builder for [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpClientBuilder {
    connect_timeout: Duration,
    timeout: Option<Duration>,
    allow_http2: bool,
    https_proxy: Option<String>,
    overrides: HashMap<String, SocketAddr>,
    extra_root_pems: Vec<Vec<u8>>,
}

impl Default for HttpClientBuilder {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_millis(REQUEST_TIMEOUT_MS),
            timeout: None,
            allow_http2: true,
            https_proxy: None,
            overrides: HashMap::new(),
            extra_root_pems: Vec::new(),
        }
    }
}

impl HttpClientBuilder {
    /// Set the TCP, proxy tunnel, and TLS connect deadline.
    pub fn connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    /// Set an optional overall request deadline covering connect, headers, and body reads.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Enable or disable HTTP/2 ALPN negotiation on HTTPS connections.
    pub fn allow_http2(mut self, allow: bool) -> Self {
        self.allow_http2 = allow;
        self
    }

    /// Clear any configured HTTPS proxy. Ambient proxy environment variables are never read.
    pub fn no_proxy(mut self) -> Self {
        self.https_proxy = None;
        self
    }

    /// Route HTTPS requests through an HTTP `CONNECT` proxy at `url`.
    pub fn https_proxy(mut self, url: impl AsRef<str>) -> Self {
        self.https_proxy = Some(url.as_ref().to_string());
        self
    }

    /// Trust one or more PEM-encoded root CA certificates in addition to `webpki-roots`.
    pub fn add_root_pem(mut self, pem: &[u8]) -> Self {
        self.extra_root_pems.push(pem.to_vec());
        self
    }

    /// Pin DNS resolution for `host` (case-insensitive, trailing-dot normalized) to `addr`.
    pub fn resolve(mut self, host: impl AsRef<str>, addr: SocketAddr) -> Self {
        self.overrides.insert(
            host.as_ref().trim_end_matches('.').to_ascii_lowercase(),
            addr,
        );
        self
    }

    /// Finalize TLS configuration and construct an [`HttpClient`].
    pub fn build(self) -> Result<HttpClient, HttpError> {
        let https_proxy = match self.https_proxy {
            Some(raw) => {
                let parsed = parse_http_url(&raw)?;
                if parsed.is_https() {
                    return Err(HttpError::InvalidUrl(
                        "HTTPS proxy tunnel endpoint must use http://".to_string(),
                    ));
                }
                Some(parsed)
            }
            None => None,
        };
        let connector = Connector::new(ConnectorConfig {
            connect_timeout: self.connect_timeout,
            allow_http2: self.allow_http2,
            https_proxy,
            overrides: self.overrides,
            extra_root_pems: self.extra_root_pems,
        })?;
        Ok(HttpClient {
            connector,
            pool: Arc::new(connector::ConnPool::default()),
            timeout: self.timeout,
        })
    }
}

/// Shared bounded HTTP/1.1 + HTTP/2 client.
///
/// Cloning shares the connector and bounded connection pool. Redirects are
/// never followed.
#[derive(Clone)]
pub struct HttpClient {
    connector: Connector,
    pool: Arc<connector::ConnPool>,
    timeout: Option<Duration>,
}

impl HttpClient {
    /// Construct a client with default connect timeout, HTTP/2 ALPN enabled,
    /// `webpki-roots`, and no proxy.
    pub fn new() -> Result<Self, HttpError> {
        Self::builder().build()
    }

    /// Return a builder to configure timeouts, ALPN, root PEMs, proxies, or DNS overrides.
    pub fn builder() -> HttpClientBuilder {
        HttpClientBuilder::default()
    }

    /// Access the underlying TCP/TLS connector.
    pub fn connector(&self) -> &Connector {
        &self.connector
    }

    /// Open a direct TCP or TLS stream to `parsed`.
    pub async fn connect_stream(&self, parsed: &ParsedUrl) -> Result<BoxedStream, HttpError> {
        self.connector.connect_stream(parsed).await
    }

    /// Start building a request with `method` and `url`.
    pub fn request(&self, method: Method, url: impl AsRef<str>) -> HttpRequestBuilder {
        HttpRequestBuilder {
            client: self.clone(),
            method,
            url: url.as_ref().to_string(),
            headers: HeaderMap::new(),
            header_error: None,
            body: empty_body(),
            timeout_override: None,
        }
    }

    /// Start building a `GET` request.
    pub fn get(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::GET, url)
    }

    /// Start building a `POST` request.
    pub fn post(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::POST, url)
    }

    /// Start building a `PUT` request.
    pub fn put(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::PUT, url)
    }

    /// Start building a `DELETE` request.
    pub fn delete(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::DELETE, url)
    }

    /// Start building a `HEAD` request.
    pub fn head(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::HEAD, url)
    }

    /// Start building a `PATCH` request.
    pub fn patch(&self, url: impl AsRef<str>) -> HttpRequestBuilder {
        self.request(Method::PATCH, url)
    }
}

/// Issue a one-shot `GET` request with default client settings.
pub async fn get(url: impl AsRef<str>) -> Result<HttpResponse, HttpError> {
    HttpClient::new()?.get(url).send().await
}

/// Builder for one outbound HTTP request.
pub struct HttpRequestBuilder {
    client: HttpClient,
    method: Method,
    url: String,
    headers: HeaderMap,
    header_error: Option<String>,
    body: HttpBody,
    timeout_override: Option<Duration>,
}

impl HttpRequestBuilder {
    /// Append one header pair, preserving repeated header names in order.
    pub fn header<K, V>(mut self, name: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: fmt::Display,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: fmt::Display,
    {
        if self.header_error.is_none() {
            match HeaderName::try_from(name) {
                Ok(parsed_name) => match HeaderValue::try_from(value) {
                    Ok(parsed_value) => {
                        self.headers.append(parsed_name, parsed_value);
                    }
                    Err(error) => {
                        self.header_error =
                            Some(format!("header value for {parsed_name}: {error}"));
                    }
                },
                Err(error) => {
                    self.header_error = Some(format!("header name: {error}"));
                }
            }
        }
        self
    }

    /// Set the request body from bytes, text, or a boxed [`HttpBody`].
    pub fn body(mut self, body: impl IntoRequestBody) -> Self {
        self.body = body.into_request_body();
        self
    }

    /// Set a streaming request body yielding byte chunks.
    pub fn body_stream<S, B, E>(mut self, stream: S) -> Self
    where
        S: Stream<Item = Result<B, E>> + Send + 'static,
        B: Into<Bytes> + Send + 'static,
        E: fmt::Display + Send + 'static,
    {
        let mapped = stream.map(|item| match item {
            Ok(chunk) => Ok(Frame::data(chunk.into())),
            Err(error) => Err(HttpError::Body(error.to_string())),
        });
        self.body = StreamBody::new(mapped).boxed_unsync();
        self
    }

    /// Override the overall request deadline for this call.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout_override = Some(timeout);
        self
    }

    /// Execute the HTTP request and return the response head with a streaming body.
    pub async fn send(self) -> Result<HttpResponse, HttpError> {
        if let Some(detail) = self.header_error {
            return Err(HttpError::InvalidHeader(detail));
        }
        let parsed = parse_http_url(&self.url)?;
        let deadline = self
            .timeout_override
            .or(self.client.timeout)
            .map(|limit| Instant::now() + limit);
        let dispatch = connector::DispatchRequest {
            method: self.method,
            headers: self.headers,
            body: self.body,
        };
        let send_future = connector::send_pooled(
            &self.client.connector,
            &self.client.pool,
            &parsed,
            &self.url,
            dispatch,
        );
        let response = match deadline {
            Some(until) => match timeout_at(until, send_future).await {
                Ok(result) => result?,
                Err(_elapsed) => {
                    return Err(HttpError::Timeout {
                        url: self.url.clone(),
                    });
                }
            },
            None => send_future.await?,
        };
        let (parts, body) = response.into_parts();
        Ok(HttpResponse {
            url: self.url,
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            body,
            deadline,
        })
    }
}

/// Inbound HTTP response with streaming and bounded-read helpers.
pub struct HttpResponse {
    url: String,
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    body: Incoming,
    deadline: Option<Instant>,
}

impl HttpResponse {
    /// HTTP status code.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Negotiated HTTP protocol version (`HTTP/1.1`, `HTTP/2.0`, etc.).
    pub fn version(&self) -> Version {
        self.version
    }

    /// Response headers as received on the wire.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Known exact content length from transport framing, if present.
    pub fn content_length(&self) -> Option<u64> {
        self.body.size_hint().exact()
    }

    /// Return `Err(HttpError::Status)` when status is 4xx or 5xx.
    pub fn error_for_status(self) -> Result<Self, HttpError> {
        if self.status.is_client_error() || self.status.is_server_error() {
            return Err(HttpError::Status {
                status: self.status,
                url: self.url,
            });
        }
        Ok(self)
    }

    /// Read the next non-empty data chunk from the response stream.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        for _ in 0..MAX_SKIP_FRAMES {
            let next = match self.deadline {
                Some(until) => match timeout_at(until, self.body.frame()).await {
                    Ok(frame) => frame,
                    Err(_elapsed) => {
                        return Err(HttpError::Timeout {
                            url: self.url.clone(),
                        });
                    }
                },
                None => self.body.frame().await,
            };
            match next {
                None => return Ok(None),
                Some(Err(error)) => return Err(HttpError::Body(error.to_string())),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
            }
        }
        Err(HttpError::Body(format!(
            "HTTP response emitted more than {MAX_SKIP_FRAMES} empty or non-data frames"
        )))
    }

    /// Collect the full response body, failing closed with [`HttpError::BodyTooLarge`]
    /// as soon as the observed or declared length exceeds `limit`.
    pub async fn bytes_bounded(mut self, limit: usize) -> Result<Bytes, HttpError> {
        if self.body.size_hint().lower() > u64::try_from(limit).unwrap_or(u64::MAX) {
            return Err(HttpError::BodyTooLarge { limit });
        }
        let mut out = Vec::new();
        for _ in 0..MAX_BODY_FRAMES {
            let Some(chunk) = self.chunk().await? else {
                return Ok(Bytes::from(out));
            };
            if out.len().saturating_add(chunk.len()) > limit {
                return Err(HttpError::BodyTooLarge { limit });
            }
            out.extend_from_slice(&chunk);
        }
        Err(HttpError::Body(format!(
            "HTTP response exceeded {MAX_BODY_FRAMES} body frames"
        )))
    }

    /// Collect and UTF-8 decode a response body bounded by `limit` bytes.
    pub async fn text_bounded(self, limit: usize) -> Result<String, HttpError> {
        let bytes = self.bytes_bounded(limit).await?;
        String::from_utf8(bytes.to_vec()).map_err(HttpError::InvalidUtf8)
    }

    /// Collect the response body under the internal safety ceiling.
    pub async fn bytes(self) -> Result<Bytes, HttpError> {
        self.bytes_bounded(MAX_UNBOUNDED_RESPONSE_BYTES).await
    }

    /// Collect and UTF-8 decode the response body under the internal safety ceiling.
    pub async fn text(self) -> Result<String, HttpError> {
        self.text_bounded(MAX_UNBOUNDED_RESPONSE_BYTES).await
    }

    /// Convert the response body into a concrete `Unpin` stream of byte chunks.
    pub fn bytes_stream(self) -> ResponseBytesStream {
        ResponseBytesStream {
            url: self.url,
            body: self.body,
            deadline: self
                .deadline
                .map(|until| Box::pin(tokio::time::sleep_until(until))),
        }
    }
}

/// Concrete byte-chunk stream backed by `hyper::body::Incoming`.
pub struct ResponseBytesStream {
    url: String,
    body: Incoming,
    deadline: Option<Pin<Box<Sleep>>>,
}

impl Stream for ResponseBytesStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(sleep) = self.deadline.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            return Poll::Ready(Some(Err(HttpError::Timeout {
                url: self.url.clone(),
            })));
        }
        for _ in 0..MAX_SKIP_FRAMES {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Some(Err(HttpError::Body(error.to_string()))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
            }
        }
        Poll::Ready(Some(Err(HttpError::Body(
            "HTTP response exceeded maximum consecutive non-data frames".to_string(),
        ))))
    }
}
