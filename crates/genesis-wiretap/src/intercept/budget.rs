//! Shared in-flight capture byte budgets and SSE frame reassembly buffer.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::capture::find_sse_frame_end;

/// Global in-flight capture buffer ceiling across all concurrent intercept exchanges.
pub const MAX_INFLIGHT_CAPTURE_BYTES: usize = 128 * 1024 * 1024;
/// Granularity of permits tracked by [`CaptureByteBudget`].
pub(super) const CAPTURE_PERMIT_QUANTUM: usize = 64 * 1024;
/// Idle capacity floor for the SSE pending-frame reassembly buffer.
pub(super) const SSE_PENDING_FLOOR: usize = 64 * 1024;

/// Shared byte budget capping concurrent in-flight capture buffers across all
/// intercept connections. Permits are released automatically on drop.
#[derive(Clone)]
pub struct CaptureByteBudget {
    permits: Arc<tokio::sync::Semaphore>,
    max_bytes: usize,
}

impl Default for CaptureByteBudget {
    fn default() -> Self {
        Self::new(MAX_INFLIGHT_CAPTURE_BYTES)
    }
}

impl CaptureByteBudget {
    pub fn new(max_bytes: usize) -> Self {
        let total_permits = max_bytes / CAPTURE_PERMIT_QUANTUM;
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(total_permits)),
            max_bytes: total_permits.saturating_mul(CAPTURE_PERMIT_QUANTUM),
        }
    }

    pub fn try_reserve(&self, bytes: usize) -> Option<CaptureReservation> {
        if bytes == 0 {
            return Some(CaptureReservation::default());
        }
        let mut reservation = CaptureReservation::default();
        reservation.try_grow_to(self, bytes).then_some(reservation)
    }

    pub fn available_bytes(&self) -> usize {
        self.permits
            .available_permits()
            .saturating_mul(CAPTURE_PERMIT_QUANTUM)
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// Owned reservation against a [`CaptureByteBudget`]; dropping releases permits.
#[derive(Default)]
pub struct CaptureReservation {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    reserved_bytes: usize,
}

impl CaptureReservation {
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    pub(super) fn try_grow_to(&mut self, budget: &CaptureByteBudget, target_bytes: usize) -> bool {
        if target_bytes <= self.reserved_bytes {
            return true;
        }
        let delta = target_bytes.saturating_sub(self.reserved_bytes);
        let extra_permits = delta.div_ceil(CAPTURE_PERMIT_QUANTUM);
        let Ok(extra_u32) = u32::try_from(extra_permits) else {
            return false;
        };
        let Ok(new_permit) = budget.permits.clone().try_acquire_many_owned(extra_u32) else {
            return false;
        };
        match &mut self.permit {
            Some(existing) => existing.merge(new_permit),
            None => self.permit = Some(new_permit),
        }
        self.reserved_bytes = self
            .reserved_bytes
            .saturating_add(extra_permits.saturating_mul(CAPTURE_PERMIT_QUANTUM));
        true
    }

    fn shrink_to(&mut self, needed_bytes: usize) {
        let keep_permits = needed_bytes.div_ceil(CAPTURE_PERMIT_QUANTUM);
        let keep_bytes = keep_permits.saturating_mul(CAPTURE_PERMIT_QUANTUM);
        if keep_bytes >= self.reserved_bytes {
            return;
        }
        if keep_permits == 0 {
            self.permit = None;
            self.reserved_bytes = 0;
            return;
        }
        if let Some(permit) = self.permit.as_mut() {
            let excess = (self.reserved_bytes - keep_bytes) / CAPTURE_PERMIT_QUANTUM;
            if let Some(released) = permit.split(excess) {
                drop(released);
                self.reserved_bytes = keep_bytes;
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct InterceptBudget {
    pub(super) capture_bytes: CaptureByteBudget,
    pub(super) connect_timeout: Duration,
    pub(super) idle_timeout: Duration,
}

impl InterceptBudget {
    pub(super) fn new(connect_timeout: Duration, idle_timeout: Duration) -> Self {
        Self {
            capture_bytes: CaptureByteBudget::default(),
            connect_timeout,
            idle_timeout,
        }
    }
}

/// Incremental O(N) Server-Sent Events frame reassembler with idle shrink.
pub struct SseFrameBuffer {
    pending: Vec<u8>,
    scan_pos: usize,
    max_frame_bytes: usize,
    budget: Option<CaptureByteBudget>,
    reservation: CaptureReservation,
}

impl SseFrameBuffer {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            scan_pos: 0,
            max_frame_bytes,
            budget: None,
            reservation: CaptureReservation::default(),
        }
    }

    pub(super) fn with_budget(max_frame_bytes: usize, budget: CaptureByteBudget) -> Self {
        Self {
            pending: Vec::new(),
            scan_pos: 0,
            max_frame_bytes,
            budget: Some(budget),
            reservation: CaptureReservation::default(),
        }
    }

    pub fn pending_capacity(&self) -> usize {
        self.pending.capacity()
    }

    pub fn trim_idle(&mut self) {
        let target = self.pending.len().max(SSE_PENDING_FLOOR);
        if self.pending.capacity() > target {
            self.pending.shrink_to(target);
        }
        if self.pending.is_empty() {
            self.reservation = CaptureReservation::default();
        }
    }

    fn maybe_shrink(&mut self) {
        if self.pending.is_empty() {
            if self.pending.capacity() > SSE_PENDING_FLOOR {
                self.pending.shrink_to(SSE_PENDING_FLOOR);
            }
            self.reservation = CaptureReservation::default();
            return;
        }
        let target = self.pending.len().max(SSE_PENDING_FLOOR);
        if self.pending.capacity() > target.saturating_mul(4) {
            self.pending.shrink_to(target);
        }
        self.reservation.shrink_to(self.pending.len());
    }

    fn clear_pending(&mut self) {
        self.pending.clear();
        self.scan_pos = 0;
        if self.pending.capacity() > SSE_PENDING_FLOOR {
            self.pending.shrink_to(SSE_PENDING_FLOOR);
        }
        self.reservation = CaptureReservation::default();
    }

    /// Append a transport chunk and emit each complete SSE frame (with `overflowed = false`)
    /// or a flushed partial frame that exceeded `max_frame_bytes` or global capture budget
    /// (with `overflowed = true`).
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
        mut emit: impl FnMut(&[u8], bool) -> io::Result<()>,
    ) -> io::Result<()> {
        self.push_chunk_dyn(chunk, &mut emit)
    }

    fn push_chunk_dyn(
        &mut self,
        chunk: &[u8],
        emit: &mut dyn FnMut(&[u8], bool) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(budget) = self.budget.clone() {
            let needed = self.pending.len().saturating_add(chunk.len());
            if !self.reservation.try_grow_to(&budget, needed) {
                if !self.pending.is_empty() {
                    let flushed = emit(&self.pending, true);
                    self.clear_pending();
                    flushed?;
                }
                if !self.reservation.try_grow_to(&budget, chunk.len()) {
                    if !chunk.is_empty() {
                        emit(chunk, true)?;
                    }
                    return Ok(());
                }
            }
        }
        self.pending.extend_from_slice(chunk);
        let mut consumed = 0usize;
        let mut cursor = self.scan_pos.saturating_sub(3);
        let mut emit_error = None;
        while let Some((frame_end, next_start)) =
            find_sse_frame_end(&self.pending, cursor.max(consumed))
        {
            if let Err(error) = emit(&self.pending[consumed..frame_end], false) {
                emit_error = Some(error);
                break;
            }
            consumed = next_start;
            cursor = next_start;
        }
        if consumed > 0 {
            let remaining = self.pending.len().saturating_sub(consumed);
            self.pending.copy_within(consumed.., 0);
            self.pending.truncate(remaining);
            self.scan_pos = 0;
            self.maybe_shrink();
        }
        if let Some(error) = emit_error {
            return Err(error);
        }
        self.scan_pos = self.pending.len();
        // Bound a partial frame even if the upstream never sends a delimiter.
        if self.pending.len() > self.max_frame_bytes {
            let flushed = emit(&self.pending, true);
            self.clear_pending();
            flushed?;
        }
        Ok(())
    }

    /// Flush any remaining unterminated SSE bytes at end-of-stream and shrink idle capacity.
    pub fn finish(&mut self, mut emit: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        self.finish_dyn(&mut emit)
    }

    fn finish_dyn(&mut self, emit: &mut dyn FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if !self.pending.is_empty() {
            let flushed = emit(&self.pending);
            self.clear_pending();
            flushed?;
        } else {
            self.trim_idle();
        }
        Ok(())
    }
}
