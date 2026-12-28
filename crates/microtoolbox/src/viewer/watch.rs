//! Watching a viewer's files with kqueue: each file, and the folder holding
//! it. The folder matters most: an editor, and MICA's `write-file`, save by
//! writing a new file and swapping it in, which the old file's watch never
//! sees; the folder's does. A watch only says "look again": what changed is
//! found by comparing signatures (read.rs).
//!
//! The thread can die (a `kevent` error): it then logs, sets a flag and wakes
//! the session once, so the session sees `alive()` is false and polls.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// everything that can happen to a watched file or folder
const VNODE_EVENTS: u32 = libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_ATTRIB | libc::NOTE_DELETE | libc::NOTE_RENAME
    | libc::NOTE_LINK | libc::NOTE_REVOKE;

/// the user event that wakes the waiting thread to stop it
const STOP_IDENT: usize = 1;
/// tests only: a user event the thread treats as a failed `kevent`, to see a watcher die
#[cfg(test)]
const FAULT_IDENT: usize = 2;

pub struct Watcher {
    kq: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    /// set by the thread when it ends on an error (never on a stop): nothing is watched any more
    dead: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// the watched files and folders: closing one ends its watch
    held: Vec<File>,
}

fn kevent(ident: usize, filter: i16, flags: u16, fflags: u32) -> libc::kevent {
    libc::kevent { ident, filter, flags, fflags, data: 0, udata: std::ptr::null_mut() }
}

/// apply one change to the queue
fn register(kq: &OwnedFd, change: libc::kevent) -> std::io::Result<()> {
    // SAFETY: one valid change, no event list
    let n = unsafe { libc::kevent(kq.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// the thread's end on an error: log it, mark the watcher dead, wake the session once
pub(super) fn die(dead: &AtomicBool, notify: &dyn Fn(), errno: i32) {
    tracing::error!(target: "viewer", "the file watcher stopped: kevent failed (errno {errno}); the viewer polls instead");
    dead.store(true, Ordering::SeqCst);
    notify();
}

impl Watcher {
    /// a watcher that calls `notify` (on its own thread) whenever something
    /// watched changes, and once more if it dies
    pub fn new(notify: impl Fn() + Send + 'static) -> std::io::Result<Watcher> {
        // SAFETY: kqueue() returns a new descriptor or -1
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is ours, just made
        let kq = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        register(&kq, kevent(STOP_IDENT, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0))?;
        #[cfg(test)]
        register(&kq, kevent(FAULT_IDENT, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0))?;
        let stop = Arc::new(AtomicBool::new(false));
        let dead = Arc::new(AtomicBool::new(false));
        let (thread_kq, thread_stop, thread_dead) = (kq.clone(), stop.clone(), dead.clone());
        let thread = std::thread::spawn(move || {
            let mut event = kevent(0, 0, 0, 0);
            while !thread_stop.load(Ordering::SeqCst) {
                // SAFETY: room for one event; no timeout, so it waits
                let n = unsafe { libc::kevent(thread_kq.as_raw_fd(), std::ptr::null(), 0, &mut event, 1, std::ptr::null()) };
                if n > 0 && event.filter == libc::EVFILT_VNODE {
                    notify();
                }
                #[cfg(test)]
                if n > 0 && event.filter == libc::EVFILT_USER && event.ident == FAULT_IDENT {
                    die(&thread_dead, &notify, 0);
                    break;
                }
                if n < 0 {
                    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if errno != libc::EINTR {
                        die(&thread_dead, &notify, errno);
                        break;
                    }
                }
            }
        });
        Ok(Watcher { kq, stop, dead, thread: Some(thread), held: Vec::new() })
    }

    /// whether the thread still runs: false once it ended on an error
    pub fn alive(&self) -> bool {
        !self.dead.load(Ordering::SeqCst)
    }

    /// tests only: a handle that makes the thread see a failed `kevent`
    #[cfg(test)]
    pub fn fault_handle(&self) -> impl Fn() + Send + 'static {
        let kq = self.kq.clone();
        move || {
            let _ = register(&kq, kevent(FAULT_IDENT, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER));
        }
    }

    /// watch these files and their folders, in place of whatever was watched.
    /// True when every one is covered: its folder is watched, and so is the
    /// file unless it doesn't exist. False means some change could go unseen
    /// (a missing or unreadable folder): the caller should also look now and then
    pub fn watch(&mut self, files: &[PathBuf]) -> bool {
        self.held.clear();
        let mut covered = true;
        let mut folders: Vec<&Path> = Vec::new();
        for file in files {
            // the folder first: a file that appears after its own open failed is then seen
            let folder = file.parent().unwrap_or(Path::new("/"));
            if !folders.contains(&folder) {
                match self.add(folder) {
                    Ok(()) => folders.push(folder),
                    Err(_) => covered = false,
                }
            }
            match self.add(file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => covered = false,
            }
        }
        covered
    }

    fn add(&mut self, path: &Path) -> std::io::Result<()> {
        // O_EVTONLY: for watching only; it doesn't hold a volume mounted
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_EVTONLY).open(path)?;
        register(&self.kq, kevent(file.as_raw_fd() as usize, libc::EVFILT_VNODE, libc::EV_ADD | libc::EV_CLEAR, VNODE_EVENTS))?;
        self.held.push(file);
        Ok(())
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = register(&self.kq, kevent(STOP_IDENT, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
