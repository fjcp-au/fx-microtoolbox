//! Runner protocol 2's live output: a command's output, as it arrives, in
//! `output` frames written on the runner's stdout before its reply line.
//!
//! ```text
//! {"type": "output", "stream": "stdout", "text": "   Compiling foo\n"}
//! {"type": "output", "stream": "stderr", "text": "warning: ...\n", "dropped": 8192}
//! {"ok": true, "result": "..."}            the reply, last, as without streaming
//! ```
//!
//! The spawn's sink (`microprotocol_util::spawn_child_with_sink`) feeds a
//! forwarder thread, which coalesces the chunks and flushes at most every
//! `FLUSH_EVERY`, or as soon as `FLUSH_BYTES` are waiting (the first output
//! after a quiet spell goes at once). A flush writes the waiting output in
//! arrival order, one frame per run of one stream, each frame at most
//! `FLUSH_BYTES` of text; a frame never ends inside a UTF-8 character (the
//! rest waits for the next chunk), and bytes that are not UTF-8 are decoded
//! lossily. A writer thread puts the frames on stdout through a bounded
//! queue: a frame that finds it full is dropped, and its bytes are counted in
//! the next frame of its stream as `dropped`. Nothing here ever blocks the
//! child's pipes. Display only: the reply is the same bytes as without it.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use microprotocol_util::pyfmt::dumps;
use microprotocol_util::{utf8_complete_len, OutputChunk, OutputSink, OutputStream};
use serde_json::{json, Value};

/// the runner protocol that may carry `stream: true`
pub const STREAM_PROTOCOL: i64 = 2;
/// the shortest gap between two flushes
pub const FLUSH_EVERY: Duration = Duration::from_millis(100);
/// a flush's trigger, and a frame's largest text
pub const FLUSH_BYTES: usize = 8 * 1024;
/// frames waiting for the writer; one more is dropped
const QUEUE: usize = 64;
/// how long the reply waits for the last frames once the child is done
const GRACE: Duration = Duration::from_secs(2);

/// one output frame
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream: OutputStream,
    pub text: String,
    /// bytes dropped before `text`, of this stream
    pub dropped: u64,
}

impl Frame {
    pub fn to_json(&self) -> Value {
        let mut frame = json!({"type": "output", "stream": stream_name(self.stream), "text": self.text});
        if self.dropped > 0 {
            frame["dropped"] = json!(self.dropped);
        }
        frame
    }
}

pub fn stream_name(stream: OutputStream) -> &'static str {
    match stream {
        OutputStream::Stdout => "stdout",
        OutputStream::Stderr => "stderr",
    }
}

fn slot(stream: OutputStream) -> usize {
    match stream {
        OutputStream::Stdout => 0,
        OutputStream::Stderr => 1,
    }
}

/// the output waiting for a flush, in arrival order
#[derive(Default)]
pub struct Coalescer {
    runs: VecDeque<(OutputStream, Vec<u8>)>,
    /// each stream's unfinished UTF-8 character
    carry: [Vec<u8>; 2],
    /// each stream's bytes dropped since its last frame
    dropped: [u64; 2],
    waiting: usize,
}

impl Coalescer {
    /// the bytes waiting (an unfinished character not counted)
    pub fn waiting(&self) -> usize {
        self.waiting
    }

    pub fn push(&mut self, chunk: OutputChunk) {
        let carry = &mut self.carry[slot(chunk.stream)];
        carry.extend_from_slice(&chunk.bytes);
        let complete = utf8_complete_len(carry);
        let rest = carry.split_off(complete);
        let bytes = std::mem::replace(carry, rest);
        self.add(chunk.stream, bytes);
    }

    fn add(&mut self, stream: OutputStream, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        self.waiting += bytes.len();
        match self.runs.back_mut() {
            Some((last, run)) if *last == stream => run.extend_from_slice(&bytes),
            _ => self.runs.push_back((stream, bytes)),
        }
    }

    /// a frame of `stream` could not be written
    pub fn count_dropped(&mut self, frame: &Frame) {
        self.dropped[slot(frame.stream)] += frame.text.len() as u64;
    }

    /// everything waiting, as frames; at the end, the unfinished characters too
    pub fn take(&mut self, end: bool) -> Vec<Frame> {
        if end {
            for stream in [OutputStream::Stdout, OutputStream::Stderr] {
                let carry = std::mem::take(&mut self.carry[slot(stream)]);
                self.add(stream, carry);
            }
        }
        self.waiting = 0;
        let mut frames = Vec::new();
        for (stream, bytes) in std::mem::take(&mut self.runs) {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            for piece in split_text(&text, FLUSH_BYTES) {
                let dropped = std::mem::take(&mut self.dropped[slot(stream)]);
                frames.push(Frame { stream, text: piece.to_string(), dropped });
            }
        }
        frames
    }
}

/// `text` in pieces of at most `max` bytes, cut only between characters (a
/// character longer than `max` is a piece of its own)
pub fn split_text(text: &str, max: usize) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut cut = max;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            cut = rest.chars().next().map_or(rest.len(), char::len_utf8);
        }
        let (piece, tail) = rest.split_at(cut);
        pieces.push(piece);
        rest = tail;
    }
    if !rest.is_empty() {
        pieces.push(rest);
    }
    pieces
}

/// the coalescing loop: chunks in until every sender is gone, frames out
fn forward(chunks: Receiver<OutputChunk>, frames: SyncSender<Frame>) {
    let mut waiting = Coalescer::default();
    // the first output goes at once
    let mut last = Instant::now().checked_sub(FLUSH_EVERY).unwrap_or_else(Instant::now);
    let emit = |waiting: &mut Coalescer, end: bool| {
        for frame in waiting.take(end) {
            if let Err(TrySendError::Full(frame) | TrySendError::Disconnected(frame)) = frames.try_send(frame) {
                waiting.count_dropped(&frame);
            }
        }
    };
    loop {
        let got = match waiting.waiting() {
            0 => chunks.recv().map_err(|_| RecvTimeoutError::Disconnected),
            _ => chunks.recv_timeout((last + FLUSH_EVERY).saturating_duration_since(Instant::now())),
        };
        match got {
            Ok(chunk) => waiting.push(chunk),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                emit(&mut waiting, true);
                return;
            }
        }
        let now = Instant::now();
        if waiting.waiting() >= FLUSH_BYTES || (waiting.waiting() > 0 && now >= last + FLUSH_EVERY) {
            emit(&mut waiting, false);
            last = now;
        }
    }
}

/// cuts run-shell's final-directory report (`marker`, a path, `marker`, on
/// stderr: `session::shell_script`) out of the live output, as
/// `session::take_report` does out of the result. What might be the start of
/// a report waits for the rest, up to `MARKER_HOLD` bytes
pub struct MarkerFilter {
    marker: Vec<u8>,
    held: Vec<u8>,
}

/// the most a filter holds back waiting for a report's end: a path is far
/// shorter, so more is the command's own output
const MARKER_HOLD: usize = 8 * 1024;

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

impl MarkerFilter {
    pub fn new(marker: &str) -> Self {
        MarkerFilter { marker: marker.as_bytes().to_vec(), held: Vec::new() }
    }

    /// the bytes to pass on now
    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(bytes);
        let len = self.marker.len();
        let mut start = 0;
        while let Some(open) = find(&buf, &self.marker, start) {
            match find(&buf, &self.marker, open + len) {
                Some(close) => {
                    buf.drain(open..close + len);
                    start = open;
                }
                None if buf.len() - open <= MARKER_HOLD => {
                    self.held = buf.split_off(open);
                    return buf;
                }
                None => start = open + len,
            }
        }
        // a tail that may be a marker's start waits for the next bytes
        let keep = (1..len.min(buf.len() + 1)).rev().find(|&k| buf.ends_with(&self.marker[..k])).unwrap_or(0);
        self.held = buf.split_off(buf.len() - keep);
        buf
    }

    /// the output has ended: whatever was held
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.held)
    }
}

/// `sink`, with run-shell's report cut out of its stderr (`MarkerFilter`)
pub fn without_report(sink: OutputSink, marker: &str) -> OutputSink {
    let (filtered, chunks) = mpsc::channel::<OutputChunk>();
    let mut filter = MarkerFilter::new(marker);
    std::thread::spawn(move || {
        for chunk in chunks {
            let bytes = match chunk.stream {
                OutputStream::Stdout => chunk.bytes,
                OutputStream::Stderr => filter.push(&chunk.bytes),
            };
            if !bytes.is_empty() {
                let _ = sink.send(OutputChunk { stream: chunk.stream, bytes });
            }
        }
        let rest = filter.finish();
        if !rest.is_empty() {
            let _ = sink.send(OutputChunk { stream: OutputStream::Stderr, bytes: rest });
        }
    });
    filtered
}

/// the live output of one runner: the sink to hand the spawn, and the
/// threads that put its frames on `out`
pub struct Streamer {
    sink: Option<OutputSink>,
    done: Receiver<()>,
    out: Arc<Mutex<Box<dyn Write + Send>>>,
    closed: Arc<AtomicBool>,
    writer: Option<JoinHandle<()>>,
}

impl Streamer {
    pub fn start(out: Box<dyn Write + Send>) -> Self {
        let (sink, chunks) = mpsc::channel();
        let (frames_in, frames) = mpsc::sync_channel::<Frame>(QUEUE);
        let (finished, done) = mpsc::channel();
        let out = Arc::new(Mutex::new(out));
        let closed = Arc::new(AtomicBool::new(false));
        std::thread::spawn(move || forward(chunks, frames_in));
        let (writing, closing) = (Arc::clone(&out), Arc::clone(&closed));
        let writer = std::thread::spawn(move || {
            for frame in frames {
                let mut out = writing.lock().unwrap_or_else(|e| e.into_inner());
                if closing.load(Ordering::SeqCst) {
                    break;
                }
                let _ = writeln!(out, "{}", dumps(&frame.to_json()));
                let _ = out.flush();
            }
            let _ = finished.send(());
        });
        Streamer { sink: Some(sink), done, out, closed, writer: Some(writer) }
    }

    /// the sink for the spawn
    pub fn sink(&self) -> Option<OutputSink> {
        self.sink.clone()
    }

    /// the child is done: wait (a little) for the last frames, then write no
    /// more, so the reply that follows is the last line
    pub fn finish(mut self) {
        self.sink = None;
        if self.done.recv_timeout(GRACE).is_ok() {
            if let Some(writer) = self.writer.take() {
                let _ = writer.join();
            }
        }
        let _out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests;
