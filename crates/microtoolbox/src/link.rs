//! The shell link, toward maha (the design's mito-5): the toolbox's end of the socket pair maha made at MICA's spawn.
//!
//! - **The fd:** inherited from MICA and named by `MICA_SHELLS_FD`; it must be a socket above stderr; the toolbox
//!   sets close-on-exec on it, so no shell or command inherits it
//! - **Up** ([`LinkUp`], JSON lines): `shells-reset` first, at every start; then, per shell, opened, output, command,
//!   done, info and closed
//! - **One writer thread:** a frame is queued from anywhere (under the holder's lock too) and never blocks
//!   on a full socket
//! - **A bounded queue:** the output frames waiting for the socket hold at most [`QUEUE_CAP`] bytes
//!   - Over it, `shell-output` frames are dropped; state frames never are
//!   - A stalled maha is not a dead link: the writer waits on the socket and goes on
//!   - Dropped bytes are counted per shell; the shell's next frame of any kind (an output frame that fits, or a
//!     state frame such as `shell-done` or `shell-closed`) is preceded by one `shell-output` frame,
//!     `[N bytes of output dropped]`
//!   - The agent's tool result does not depend on the link: the queue of the shell keeps the output itself
//! - **A dead link:** the first failed write ends the writer; later frames are dropped, and the shells go on
//! - **Down** ([`LinkDown`], JSON lines): [`Link::listen`] reads them on a thread of its own, from a copy of the fd,
//!   and hands each known frame to the holder; a line that isn't JSON, or a frame this build doesn't know, is
//!   dropped; the end of the stream ends the thread, and the shells go on

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};

use base64::Engine as _;
use microprotocol::shell_link::{LinkDown, LinkUp};

/// the most bytes of frames waiting for the socket, before output frames are dropped
pub const QUEUE_CAP: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct State {
    lines: VecDeque<String>,
    bytes: usize,
    /// per shell: the bytes of output dropped since its last frame that went in
    dropped: BTreeMap<String, usize>,
    /// the writer has ended (a failed write, or every [`Link`] gone)
    ended: bool,
}

struct Inner {
    state: Mutex<State>,
    wake: Condvar,
    cap: usize,
    /// the link down's stream, until [`Link::listen`] takes it
    reader: Mutex<Option<Box<dyn Read + Send>>>,
}

impl Inner {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// ends the writer when the last [`Link`] is dropped
struct End(Arc<Inner>);

impl Drop for End {
    fn drop(&mut self) {
        self.0.lock().ended = true;
        self.0.wake.notify_all();
    }
}

/// the sending side of the link; cloned freely
#[derive(Clone)]
pub struct Link {
    inner: Arc<Inner>,
    _end: Arc<End>,
}

/// the bytes `data` (base64) holds
fn decoded_len(data: &str) -> usize {
    let padding = data.bytes().rev().take_while(|b| *b == b'=').count();
    (data.len() / 4 * 3).saturating_sub(padding)
}

/// the shell a frame is about
fn shell_of(frame: &LinkUp) -> Option<&str> {
    match frame {
        LinkUp::Output { shell, .. }
        | LinkUp::Opened { shell, .. }
        | LinkUp::Command { shell, .. }
        | LinkUp::Done { shell, .. }
        | LinkUp::Info { shell, .. }
        | LinkUp::Closed { shell, .. } => Some(shell),
        _ => None,
    }
}

impl Link {
    /// the link on `fd` (the toolbox's own copy: it is closed with the process), with the reset frame sent;
    /// none when `fd` is not an open socket above stderr
    pub fn from_fd(fd: i32) -> Option<Link> {
        if fd <= 2 {
            return None;
        }
        // SAFETY: fcntl on a number only reads or sets flags; a closed fd answers -1
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return None;
        }
        // SAFETY: fstat fills the struct it is given, for any number
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above
        if unsafe { libc::fstat(fd, &mut stat) } != 0 || stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return None;
        }
        // SAFETY: as above; no shell or command is to inherit the link
        unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        // SAFETY: the fd is an open socket (checked) and this process owns its copy; nothing else here closes it
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let reader = stream.try_clone().ok();
        let link = Link::to_writer(stream);
        if let Some(reader) = reader {
            link.set_reader(Box::new(reader));
        }
        Some(link)
    }

    /// the stream the link down reads
    pub fn set_reader(&self, reader: Box<dyn Read + Send>) {
        *self.inner.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader);
    }

    /// read the link down on a thread of its own, once: `handle` gets each frame; a second call does nothing
    pub fn listen(&self, handle: impl Fn(LinkDown) + Send + 'static) {
        let Some(reader) = self.inner.reader.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Ok(line) = line else { return };
                match serde_json::from_str::<LinkDown>(&line) {
                    Ok(LinkDown::Unknown) | Err(_) => {}
                    Ok(down) => handle(down),
                }
            }
        });
    }

    /// a link that writes to `out`, with the reset frame sent
    pub fn to_writer(out: impl Write + Send + 'static) -> Link {
        Link::to_writer_capped(out, QUEUE_CAP)
    }

    /// [`Link::to_writer`] with the queue held to `cap` bytes
    pub fn to_writer_capped(mut out: impl Write + Send + 'static, cap: usize) -> Link {
        let inner = Arc::new(Inner { state: Mutex::new(State::default()), wake: Condvar::new(), cap, reader: Mutex::new(None) });
        let writing = Arc::clone(&inner);
        std::thread::spawn(move || loop {
            let line = {
                let mut state = writing.lock();
                loop {
                    if let Some(line) = state.lines.pop_front() {
                        state.bytes -= line.len();
                        break line;
                    }
                    if state.ended {
                        return;
                    }
                    state = writing.wake.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            };
            if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
                let mut state = writing.lock();
                state.ended = true;
                state.lines.clear();
                state.bytes = 0;
                return;
            }
        });
        let link = Link { _end: Arc::new(End(Arc::clone(&inner))), inner };
        link.send(&LinkUp::Reset);
        link
    }

    /// queue one frame for maha: never blocks; an output frame over the cap is dropped, and counted
    pub fn send(&self, frame: &LinkUp) {
        let line = serde_json::to_string(frame).expect("a link frame is JSON");
        let mut state = self.inner.lock();
        if state.ended {
            return;
        }
        if let LinkUp::Output { shell, data } = frame {
            if state.bytes + line.len() > self.inner.cap {
                *state.dropped.entry(shell.clone()).or_default() += decoded_len(data);
                return;
            }
        }
        // the note of what was dropped goes first, before the shell's next frame of any kind (the gap is
        // where it is, and it is never lost to a `closed`); a state frame is never over the cap
        if let Some((shell, count)) = shell_of(frame).and_then(|shell| state.dropped.remove(shell).map(|count| (shell, count))) {
            let note = format!("[{count} bytes of output dropped]");
            let data = base64::engine::general_purpose::STANDARD.encode(note);
            let note = serde_json::to_string(&LinkUp::Output { shell: shell.to_owned(), data }).expect("a link frame is JSON");
            state.bytes += note.len();
            state.lines.push_back(note);
        }
        state.bytes += line.len();
        state.lines.push_back(line);
        self.inner.wake.notify_one();
    }
}

#[cfg(test)]
pub(crate) mod tests;
