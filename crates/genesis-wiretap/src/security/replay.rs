//! Bounded single-use tracking for authenticated capability leases.

use std::collections::{BTreeSet, HashSet};
use std::sync::Mutex;

use super::LeaseError;

type NonceId = [u8; 32];

#[derive(Default)]
struct Consumed {
    nonces: HashSet<NonceId>,
    by_expiry: BTreeSet<(u64, NonceId)>,
    /// Latest expiry already forgotten. If the wall clock steps back, a lease
    /// at or before this point may have been used, so it stays rejected.
    forgotten_through: u64,
}

/// Remembers each used nonce until its lease expires. A full guard rejects new
/// leases instead of forgetting a live one.
pub(super) struct ReplayGuard {
    consumed: Mutex<Consumed>,
    capacity: usize,
}

impl ReplayGuard {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            consumed: Mutex::new(Consumed::default()),
            capacity,
        }
    }

    /// Call only after every other check passed. An unauthenticated or
    /// insufficient lease must not occupy a slot.
    pub(super) fn consume(&self, nonce: &str, expiry: u64, now: u64) -> Result<(), LeaseError> {
        // A digest bounds memory no matter how long the signed nonce is.
        let id = *blake3::hash(nonce.as_bytes()).as_bytes();
        let Ok(mut consumed) = self.consumed.lock() else {
            return Err(LeaseError::Unavailable("replay state is damaged"));
        };
        consumed.forget_expired(now);
        if expiry <= consumed.forgotten_through {
            return Err(LeaseError::Expired);
        }
        if consumed.nonces.contains(&id) {
            return Err(LeaseError::Replayed);
        }
        if consumed.nonces.len() >= self.capacity {
            return Err(LeaseError::Unavailable("too many unexpired leases"));
        }
        consumed.nonces.insert(id);
        consumed.by_expiry.insert((expiry, id));
        Ok(())
    }
}

impl Consumed {
    fn forget_expired(&mut self, now: u64) {
        while let Some((expiry, id)) = self.by_expiry.pop_first() {
            if expiry > now {
                self.by_expiry.insert((expiry, id));
                break;
            }
            self.nonces.remove(&id);
            self.forgotten_through = expiry;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn len(guard: &ReplayGuard) -> Result<(usize, usize), String> {
        let consumed = guard.consumed.lock().map_err(|error| error.to_string())?;
        Ok((consumed.nonces.len(), consumed.by_expiry.len()))
    }

    #[test]
    fn full_guard_rejects_new_leases_and_keeps_live_ones() -> TestResult {
        let guard = ReplayGuard::new(2);
        guard.consume("early", 110, 100)?;
        guard.consume("late", 120, 100)?;
        assert!(matches!(
            guard.consume("third", 130, 109),
            Err(LeaseError::Unavailable(_))
        ));
        // Refusing the third lease must not have evicted either live nonce.
        for (nonce, expiry) in [("early", 110), ("late", 120)] {
            assert!(matches!(
                guard.consume(nonce, expiry, 109),
                Err(LeaseError::Replayed)
            ));
        }
        // Only the expired entry makes room. The rejected lease was never spent.
        guard.consume("third", 130, 110)?;
        assert!(matches!(
            guard.consume("late", 120, 110),
            Err(LeaseError::Replayed)
        ));
        assert_eq!(len(&guard)?, (2, 2));
        Ok(())
    }

    #[test]
    fn expired_entries_do_not_accumulate() -> TestResult {
        let guard = ReplayGuard::new(4);
        for now in 100..1_100 {
            guard.consume(&format!("nonce-{now}"), now + 3, now)?;
        }
        assert_eq!(len(&guard)?, (3, 3));
        Ok(())
    }

    #[test]
    fn clock_rollback_cannot_revive_a_forgotten_lease() -> TestResult {
        let guard = ReplayGuard::new(4);
        guard.consume("used", 110, 100)?;
        guard.consume("other", 130, 115)?;
        assert!(matches!(
            guard.consume("used", 110, 100),
            Err(LeaseError::Expired)
        ));
        guard.consume("fresh", 111, 100)?;
        Ok(())
    }

    #[test]
    fn concurrent_use_admits_exactly_one_caller() {
        let guard = ReplayGuard::new(4);
        let admitted = std::thread::scope(|scope| {
            let callers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| guard.consume("shared", 200, 100).is_ok()))
                .collect();
            callers
                .into_iter()
                .filter_map(|caller| caller.join().ok())
                .filter(|admitted| *admitted)
                .count()
        });
        assert_eq!(admitted, 1);
    }

    #[test]
    fn damaged_state_fails_closed() {
        let guard = ReplayGuard::new(4);
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _held = guard.consumed.lock();
                    panic!("fixture");
                })
                .join()
        });
        assert!(poisoned.is_err());
        assert!(matches!(
            guard.consume("new", 200, 100),
            Err(LeaseError::Unavailable(_))
        ));
    }
}
