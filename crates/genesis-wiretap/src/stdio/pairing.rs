//! Matches responses to their requests.

use super::*;

pub(super) struct Pairing {
    /// Request direction + JSON-RPC id -> (wiretap exchange id, admission order).
    /// Admission order drives oldest-first eviction at capacity, so stale
    /// never-answered entries degrade pairing only transiently, not forever.
    pub(super) map: Mutex<HashMap<(bool, String), (u64, u64)>>,
    pub(super) fallback: AtomicU64,
    pub(super) admissions: AtomicU64,
}

impl Pairing {
    pub(super) fn new() -> Pairing {
        Pairing {
            map: Mutex::new(HashMap::new()),
            fallback: AtomicU64::new(1_000_000),
            admissions: AtomicU64::new(0),
        }
    }
    pub(super) fn key(id: &serde_json::Value) -> String {
        id.to_string()
    }
    pub(super) fn open(&self, log: &WireLog, id: &serde_json::Value, from_client: bool) -> u64 {
        let wid = log.next_id();
        let key = (from_client, Self::key(id));
        let mut issue = None;
        if let Ok(mut map) = self.map.lock() {
            if map.contains_key(&key) {
                issue = Some(format!(
                    "[pairing] duplicate outstanding request id {}; new request left unpaired",
                    key.1
                ));
            } else {
                if map.len() >= MAX_OUTSTANDING_REQUESTS {
                    let oldest = map
                        .iter()
                        .min_by_key(|(_, (_, order))| *order)
                        .map(|(key, _)| key.clone());
                    if let Some(oldest) = oldest {
                        map.remove(&oldest);
                        issue = Some(format!(
                            "[pairing] outstanding request limit {MAX_OUTSTANDING_REQUESTS} reached; evicted oldest unanswered request id {} to admit id {}",
                            oldest.1, key.1
                        ));
                    }
                }
                let order = self.admissions.fetch_add(1, Ordering::Relaxed);
                map.insert(key, (wid, order));
            }
        }
        if let Some(text) = issue {
            log.emit(&WireEvent::Note {
                seq: log.next_seq(),
                t: log.now_ms(),
                text,
            });
        }
        wid
    }
    pub(super) fn close(&self, id: &serde_json::Value, response_from_client: bool) -> Option<u64> {
        self.map
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&(!response_from_client, Self::key(id))))
            .map(|(wid, _)| wid)
    }
    pub(super) fn cancel(&self, id: &serde_json::Value, request_from_client: bool) -> Option<u64> {
        self.map
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&(request_from_client, Self::key(id))))
            .map(|(wid, _)| wid)
    }
    pub(super) fn anon(&self) -> u64 {
        self.fallback.fetch_add(1, Ordering::Relaxed)
    }
}
