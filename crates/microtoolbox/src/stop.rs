//! Stopping a shell and everything below it, by ancestry (the design's
//! mito-1: `fx-agents-arch/docs/2026-12-03-agent-owns-its-shells-design.md`,
//! "The process tree").
//!
//! - **Why:** a process group kill misses a command that started its own
//!   group or session (`nohup`, `setsid`, a server)
//! - **The order** (`stop_tree`):
//!   1. snapshot the shell's descendants, each pid with its start time, while
//!      the shell still holds them
//!   2. hang the shell up (SIGHUP)
//!   3. after `GRACE`, SIGKILL the shell's group
//!   4. SIGKILL every snapshot pid still alive with the same start time, so a
//!      reused pid is never hit
//! - **What escapes:** a double-forked daemon, whose parent is already gone
//!   before the snapshot: macOS can't find it once it has left the tree
//! - **Shared:** `descendants`, `still_alive` and `snapshot` come from `microprotocol-util`

use std::time::Duration;

// the process table walk lives in microprotocol-util, shared with the hubs (093432)
use microprotocol_util::process::{descendants, snapshot, still_alive};

/// how long a hung-up shell has before its group is killed
pub const GRACE: Duration = Duration::from_secs(1);

/// stop the shell `pid` (a process group leader) and everything below it:
/// the order in the module's notes. Blocks for about `GRACE`
pub fn stop_tree(pid: i32) {
    let below = descendants(&snapshot(), pid);
    unsafe {
        libc::kill(pid, libc::SIGHUP);
    }
    std::thread::sleep(GRACE);
    unsafe {
        libc::killpg(pid, libc::SIGKILL);
        libc::kill(pid, libc::SIGKILL);
    }
    for process in still_alive(&below, &snapshot()) {
        unsafe {
            libc::kill(process.pid, libc::SIGKILL);
        }
    }
}

