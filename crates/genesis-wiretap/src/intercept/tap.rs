//! Upstream HTTP/1.1 response-head wire tap preserving raw header order and octets.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::http::MAX_HEAD_BYTES;

#[derive(Default)]
pub(super) struct ResponseHeadTap {
    pub(super) bytes: Vec<u8>,
    head_start: usize,
    scan_from: usize,
    leading_len: usize,
    head_started: bool,
    pub(super) complete: bool,
    pub(super) failure: Option<String>,
    #[cfg(test)]
    pub(super) parse_count: usize,
    #[cfg(test)]
    pub(super) compaction_count: usize,
    #[cfg(test)]
    pub(super) compacted_bytes: usize,
}

impl ResponseHeadTap {
    fn compact_consumed_prefix(&mut self) {
        if self.head_start == 0 {
            return;
        }
        let consumed = self.head_start.min(self.bytes.len());
        let retained = self.bytes.len().saturating_sub(consumed);
        self.bytes.copy_within(consumed.., 0);
        self.bytes.truncate(retained);
        self.scan_from = self.scan_from.saturating_sub(consumed);
        self.head_start = 0;
        #[cfg(test)]
        {
            self.compaction_count += 1;
            self.compacted_bytes = self.compacted_bytes.saturating_add(retained);
        }
    }

    pub(super) fn record(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.complete {
            return Ok(());
        }
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.bytes.extend_from_slice(bytes);
        loop {
            if !self.head_started {
                let mut skipped = 0usize;
                while self.head_start.saturating_add(skipped) < self.bytes.len() {
                    let index = self.head_start + skipped;
                    match self.bytes[index] {
                        b'\n' => skipped += 1,
                        b'\r' if self.bytes.get(index + 1) == Some(&b'\n') => skipped += 2,
                        b'\r' if index + 1 == self.bytes.len() => break,
                        _ => {
                            self.head_started = true;
                            break;
                        }
                    }
                }
                if skipped > 0 {
                    self.leading_len = self.leading_len.saturating_add(skipped);
                    self.head_start = self.head_start.saturating_add(skipped);
                    self.scan_from = self.head_start;
                }
                if self
                    .leading_len
                    .saturating_add(self.bytes.len().saturating_sub(self.head_start))
                    > MAX_HEAD_BYTES
                {
                    let error = "upstream response head exceeds 64 KiB".to_string();
                    self.failure = Some(error.clone());
                    return Err(error);
                }
                if !self.head_started {
                    self.compact_consumed_prefix();
                    return Ok(());
                }
            }
            if !has_response_head_terminator(&self.bytes, self.scan_from) {
                if self
                    .leading_len
                    .saturating_add(self.bytes.len().saturating_sub(self.head_start))
                    > MAX_HEAD_BYTES
                {
                    let error = "upstream response head exceeds 64 KiB".to_string();
                    self.failure = Some(error.clone());
                    return Err(error);
                }
                self.scan_from = self.bytes.len().saturating_sub(3).max(self.head_start);
                self.compact_consumed_prefix();
                return Ok(());
            }
            #[cfg(test)]
            {
                self.parse_count += 1;
            }
            match first_response_head(&self.bytes[self.head_start..]) {
                Ok(Some((consumed, _)))
                    if self.leading_len.saturating_add(consumed) > MAX_HEAD_BYTES =>
                {
                    let error = "upstream response head exceeds 64 KiB".to_string();
                    self.failure = Some(error.clone());
                    return Err(error);
                }
                Ok(Some((_, 101))) => {
                    let error = "upstream HTTP upgrade responses are unsupported".to_string();
                    self.failure = Some(error.clone());
                    return Err(error);
                }
                Ok(Some((end, code))) if (100..200).contains(&code) => {
                    self.head_start = self.head_start.saturating_add(end);
                    self.scan_from = self.head_start;
                    self.leading_len = 0;
                    self.head_started = false;
                }
                Ok(Some((end, _))) => {
                    self.bytes.truncate(self.head_start.saturating_add(end));
                    self.compact_consumed_prefix();
                    self.complete = true;
                    return Ok(());
                }
                Ok(None) => {
                    if self
                        .leading_len
                        .saturating_add(self.bytes.len().saturating_sub(self.head_start))
                        > MAX_HEAD_BYTES
                    {
                        let error = "upstream response head exceeds 64 KiB".to_string();
                        self.failure = Some(error.clone());
                        return Err(error);
                    }
                    self.scan_from = self.bytes.len().saturating_sub(3).max(self.head_start);
                    self.compact_consumed_prefix();
                    return Ok(());
                }
                Err(error) => {
                    self.failure = Some(error.clone());
                    return Err(error);
                }
            }
        }
    }
}

fn has_response_head_terminator(bytes: &[u8], start: usize) -> bool {
    let start = start.min(bytes.len());
    let bytes = &bytes[start..];
    bytes.windows(3).any(|window| window == b"\n\r\n")
        || bytes.windows(2).any(|window| window == b"\n\n")
}

pub(super) struct TappedIo<T> {
    pub(super) inner: T,
    pub(super) tap: Arc<std::sync::Mutex<ResponseHeadTap>>,
    pub(super) done: AtomicBool,
}

impl<T: AsyncRead + Unpin> AsyncRead for TappedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let added = &buf.filled()[before..];
                if !added.is_empty() && !self.done.load(Ordering::Acquire) {
                    let mut tap = self.tap.lock().map_err(|error| {
                        io::Error::other(format!(
                            "upstream response-head tap lock poisoned: {error}"
                        ))
                    })?;
                    if !tap.complete
                        && tap.failure.is_none()
                        && let Err(error) = tap.record(added)
                    {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error)));
                    }
                    if let Some(error) = &tap.failure {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            error.clone(),
                        )));
                    }
                    if tap.complete {
                        self.done.store(true, Ordering::Release);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TappedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) struct TappedResponseHead {
    pub(super) status: u16,
    pub(super) reason: String,
    pub(super) headers: Vec<(String, Vec<u8>)>,
}

pub(super) fn parse_tapped_response_heads(
    bytes: &[u8],
) -> Result<Option<TappedResponseHead>, String> {
    let mut offset = 0usize;
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 256];
        let mut response = httparse::Response::new(&mut headers);
        let status = response
            .parse(&bytes[offset..])
            .map_err(|error| format!("malformed upstream response head: {error}"))?;
        let httparse::Status::Complete(consumed) = status else {
            return Ok(None);
        };
        let code = response
            .code
            .ok_or_else(|| "upstream response omitted status".to_string())?;
        let end = offset
            .checked_add(consumed)
            .ok_or_else(|| "upstream response head length overflow".to_string())?;
        if consumed > MAX_HEAD_BYTES {
            return Err("upstream response head exceeds 64 KiB".to_string());
        }
        if code == 101 {
            return Err("upstream HTTP upgrade responses are unsupported".to_string());
        }
        if (100..200).contains(&code) {
            offset = end;
            continue;
        }
        return Ok(Some(TappedResponseHead {
            status: code,
            reason: response.reason.unwrap_or_default().to_string(),
            headers: response
                .headers
                .iter()
                .map(|header| (header.name.to_string(), header.value.to_vec()))
                .collect(),
        }));
    }
}

fn first_response_head(bytes: &[u8]) -> Result<Option<(usize, u16)>, String> {
    let mut headers = [httparse::EMPTY_HEADER; 256];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(consumed) = response
        .parse(bytes)
        .map_err(|error| format!("malformed upstream response head: {error}"))?
    else {
        return Ok(None);
    };
    let code = response
        .code
        .ok_or_else(|| "upstream response omitted status".to_string())?;
    Ok(Some((consumed, code)))
}

pub(super) fn validate_tapped_response<B>(
    tapped: &TappedResponseHead,
    response: &hyper::Response<B>,
) -> Result<(), String> {
    if tapped.status != response.status().as_u16() {
        return Err("tapped response status disagrees with Hyper".to_string());
    }
    let mut tapped_groups: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, value) in &tapped.headers {
        tapped_groups
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.clone());
    }
    let mut hyper_groups: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, value) in response.headers() {
        hyper_groups
            .entry(name.as_str().to_ascii_lowercase())
            .or_default()
            .push(value.as_bytes().to_vec());
    }
    if tapped_groups != hyper_groups {
        return Err("tapped response header values disagree with Hyper".to_string());
    }
    Ok(())
}

pub(super) fn checked_response_head(
    tap: &std::sync::Mutex<ResponseHeadTap>,
    response: &hyper::Response<Incoming>,
) -> Result<TappedResponseHead, String> {
    let tapped = {
        let tap = tap
            .lock()
            .map_err(|error| format!("upstream response-head tap lock poisoned: {error}"))?;
        if let Some(error) = &tap.failure {
            return Err(error.clone());
        }
        if !tap.complete {
            return Err("upstream final response head was not tapped".to_string());
        }
        parse_tapped_response_heads(&tap.bytes)?
            .ok_or_else(|| "upstream final response head was incomplete".to_string())?
    };
    validate_tapped_response(&tapped, response)?;
    Ok(tapped)
}
