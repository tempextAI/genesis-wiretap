//! Offline HTTP/1 metadata only. A packet number is an event sequence, not
//! an exchange ID: responses point back to their request via http.request_in.

use super::{Capture, MAX_EVENTS, split_target};
use crate::log::WireEvent;
use std::io;
use std::time::Duration;

pub(super) fn import(text: &str, capture: &mut Capture) -> io::Result<()> {
    let mut previous = 0;
    // Include the sentinel row so Capture::add reports overflow instead of truncating.
    for (offset, row) in text.lines().take(MAX_EVENTS + 1).enumerate() {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid TShark HTTP fields or unmatched response on line {}",
                    offset + 1
                ),
            )
        };
        let event = parse(row, previous).ok_or_else(invalid)?;
        previous = match &event {
            WireEvent::Request { seq, .. } => *seq,
            WireEvent::Response { seq, id, .. } if capture.latest.contains_key(id) => *seq,
            _ => return Err(invalid()),
        };
        capture.add(event)?;
        // Keep query keys in the inventory, never values in imported rows.
        if let Some(WireEvent::Request { path, .. }) = capture.events.last_mut() {
            path.truncate(split_target(path).0.len());
        }
    }
    if previous == 0 {
        return Err(io::Error::other("no HTTP frames in TShark export"));
    }
    Ok(())
}

fn parse(row: &str, previous: u64) -> Option<WireEvent> {
    let mut fields = row.split('\t');
    let seq: u64 = fields.next()?.parse().ok()?;
    let method = fields.next()?;
    let uri = fields.next()?;
    let status = fields.next()?;
    let request_in = fields.next()?;
    let elapsed = fields.next()?;
    let t = u64::try_from(seconds(fields.next()?)?.as_millis()).ok()?;
    if fields.next().is_some() || seq <= previous {
        return None;
    }
    if !method.is_empty() {
        if !status.is_empty()
            || !request_in.is_empty()
            || !elapsed.is_empty()
            || !uri.starts_with('/')
            || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            return None;
        }
        return Some(WireEvent::Request {
            seq,
            t,
            id: seq,
            method: method.into(),
            path: uri.into(),
            headers: Default::default(),
            raw_headers: None,
            http_version: None,
            body_base64: None,
            body: None,
            side: "tshark".into(),
        });
    }
    let status = status.parse().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    Some(WireEvent::Response {
        seq,
        t,
        id: request_in.parse().ok()?,
        status,
        ms: seconds(elapsed)?.as_secs_f64() * 1000.0,
        headers: Default::default(),
        raw_headers: None,
        http_version: None,
        body_base64: None,
        body: None,
        streamed: false,
        side: "tshark".into(),
    })
}

fn seconds(input: &str) -> Option<Duration> {
    Duration::try_from_secs_f64(input.parse().ok()?).ok()
}
