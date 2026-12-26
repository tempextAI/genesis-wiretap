//! Process-group identity, bounded reaping and admission after shutdown.

use super::report_cleanup;
use std::io;
use std::process::Child;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;

// Fail closed on thread creation or wait failure. Never offer the slot to a
// new child unless the previous one is known to have been reaped.
struct DeferredSlot(Option<OwnedSemaphorePermit>);

impl DeferredSlot {
    fn release(mut self) {
        drop(self.0.take());
    }
}

impl Drop for DeferredSlot {
    fn drop(&mut self) {
        if let Some(permit) = self.0.take() {
            permit.forget();
        }
    }
}

/// A denied signal must not block a server stop or a guard's destructor.
pub(crate) fn wait_for_exit(
    mut child: Child,
    resource: &mut Option<OwnedSemaphorePermit>,
    group: io::Result<()>,
) -> (io::Result<()>, io::Result<()>) {
    const MAX_REAP_POLLS: usize = 25;
    let mut failure = io::Error::new(io::ErrorKind::TimedOut, "child reap deadline exceeded");
    for attempt in 0..=MAX_REAP_POLLS {
        match child.try_wait() {
            Ok(Some(_)) => return (Ok(()), settle_group(child.id(), group, resource)),
            Ok(None) if attempt < MAX_REAP_POLLS => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => break,
            Err(error) => {
                failure = error;
                break;
            }
        }
    }
    // A deferred wait owns the original admission slot, including on failed
    // startup. The caller cannot reuse it for an automatic port retry.
    let slot = DeferredSlot(resource.take());
    let group_stopped = group.is_ok();
    let reaper = std::thread::Builder::new()
        .name("wiretap-reap".into())
        .spawn(move || match child.wait() {
            Ok(_) if group_stopped => slot.release(),
            Ok(_) => drop(slot), // No proof of group cleanup. Retire the slot.
            Err(error) => report_cleanup("deferred child wait; slot retired", Err(error)),
        });
    if let Err(error) = reaper {
        failure = io::Error::other(format!("{failure}; cannot start reaper: {error}"));
    }
    (Err(failure), group)
}

/// A reaped leader alone does not prove that its descendants received the signal.
pub(crate) fn settle_group(
    id: u32,
    group: io::Result<()>,
    resource: &mut Option<OwnedSemaphorePermit>,
) -> io::Result<()> {
    let result = after_reap(id, group);
    if result.is_err()
        && let Some(slot) = resource.take()
    {
        slot.forget();
    }
    result
}

#[cfg(unix)]
fn leader_pid(id: u32) -> io::Result<rustix::process::Pid> {
    // Zero and one have special group signaling semantics. Never use either.
    i32::try_from(id)
        .ok()
        .filter(|id| *id > 1)
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

/// Observe, but do not reap. The child must still reserve its process ID
/// when we signal its private group, even if all descendants already exited.
#[cfg(unix)]
pub(crate) fn leader_exited(id: u32) -> io::Result<bool> {
    use rustix::process::{WaitId, WaitIdOptions as Options, waitid};
    let flags = Options::EXITED | Options::NOHANG | Options::NOWAIT;
    Ok(waitid(WaitId::Pid(leader_pid(id)?), flags)?.is_some())
}

#[cfg(unix)]
pub(crate) async fn await_leader(id: u32) -> io::Result<()> {
    // Doctor, OSM and plugin callers impose shorter per-command deadlines.
    const MAX_GROUP_POLLS: usize = 12_000;
    for _ in 0..MAX_GROUP_POLLS {
        if leader_exited(id)? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(unix)]
pub(crate) fn kill_child_group(pid: Option<u32>) -> io::Result<()> {
    use rustix::process::{Signal, kill_process_group};
    let Some(id) = pid else {
        // Tokio forgets the ID after reaping. Never signal a saved ID.
        return Ok(());
    };
    // Refuse a stale ID even on error paths. Both live and waitable children
    // still own their IDs; waitid fails if the caller no longer owns the child.
    leader_exited(id)?;
    match kill_process_group(leader_pid(id)?, Signal::KILL) {
        Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_child_group(_pid: Option<u32>) -> io::Result<()> {
    Ok(())
}

/// macOS reports EPERM for a group containing only a waitable leader. After
/// reaping, accept that error only if signal zero confirms the group is gone.
/// Never send a terminating signal using an ID after releasing the leader.
pub(crate) fn after_reap(_id: u32, result: io::Result<()>) -> io::Result<()> {
    #[cfg(unix)]
    if std::env::consts::OS == "macos"
        && matches!(&result, Err(error) if error.raw_os_error() == Some(libc::EPERM))
        && rustix::process::test_kill_process_group(leader_pid(_id)?)
            == Err(rustix::io::Errno::SRCH)
    {
        return Ok(());
    }
    result
}
