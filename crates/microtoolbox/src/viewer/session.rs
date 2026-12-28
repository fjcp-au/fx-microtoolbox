//! One viewer's conversation: the frames it sends down and the ones it
//! answers (docs/viewer-protocol.md in fx-microprotocol).
//!
//! - `viewer-state` comes first, and again whenever the state changes
//! - `viewer-content` follows while the state is `ok`: the file in chunks,
//!   under a `seq` that goes up with each change sent
//! - a watched change (the document, or a linked file served since the last
//!   `seq`) is looked at once it has settled, and sent
//! - `viewer-refresh` and `viewer-resource-request` are answered with their `tag`

use std::collections::VecDeque;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use microprotocol_util as tpu;
use microprotocol::viewer::{self, Detail, Event, Input, State};
use microprotocol_sandbox::policy::SandboxRule;

use super::read::{self, Failure, Reading, Signature};
use super::watch::Watcher;
use super::wiki::{self, Answer};

/// a change is looked at once nothing more has happened for this long ...
const QUIET: Duration = Duration::from_millis(50);
/// ... or this long after its first sign, whichever is sooner
const SETTLE_LIMIT: Duration = Duration::from_millis(150);
/// how often to look when a watch couldn't cover everything
const POLL: Duration = Duration::from_secs(1);
/// how often to look when the watch is healthy, in case it missed something (an unchanged file costs a `stat`)
const SAFETY_POLL: Duration = Duration::from_secs(30);
/// how often an info line sums up what the viewer has done
const SUMMARY_EVERY: Duration = Duration::from_secs(600);

/// what a viewer shows, and under which rules
pub struct Document {
    /// the microspace root, canonical
    pub root: PathBuf,
    /// the file, relative to the root
    pub path: String,
    /// the chain the sandbox was compiled from: it names the rule in a `refused`
    pub rules: Vec<SandboxRule>,
    /// a failure that no reading can change (the rules didn't load, the path
    /// leaves the microspace): the state, whatever the file does
    pub fixed: Option<Failure>,
}

impl Document {
    /// the document for a path as the command line gave it: relative to the
    /// root, staying inside it
    pub fn new(root: &str, path: &str, rules: Vec<SandboxRule>, load_error: Option<String>) -> Document {
        let root = PathBuf::from(root);
        let inside = inside(&root, &root, path);
        let fixed = match (&load_error, &inside) {
            (Some(message), _) => Some(Failure::new(State::Error, message)),
            (None, None) => Some(outside()),
            (None, Some(_)) => None,
        };
        let path = match inside.as_deref().and_then(|p| p.strip_prefix(&root).ok()) {
            Some(relative) => relative.to_string_lossy().into_owned(),
            None => path.to_string(),
        };
        Document { root, path, rules, fixed }
    }

    fn file(&self) -> PathBuf {
        self.root.join(&self.path)
    }
}

/// `path`, relative to `folder`, as an absolute path: None when it isn't
/// relative, or when it leaves the root (`..` parts are followed as written)
pub(crate) fn inside(root: &Path, folder: &Path, path: &str) -> Option<PathBuf> {
    if path.is_empty() || path.starts_with('/') {
        return None;
    }
    let target = tpu::normpath(&folder.join(path));
    target.starts_with(root).then_some(target)
}

fn outside() -> Failure {
    Failure::new(State::Refused, "outside the microspace")
}

enum Shown {
    /// before the first look
    Nothing,
    Ok(Reading),
    Failed(Failure),
}

pub struct Session<W: Write> {
    document: Document,
    out: W,
    watcher: Option<Watcher>,
    /// whether the watches cover everything (watch.rs); if not, `run` also polls
    covered: bool,
    shown: Shown,
    /// the current reading's number: 0 before the first
    seq: u64,
    /// whether the document has ever been read: a missing file was removed
    seen: bool,
    signature: Signature,
    /// the linked files served since the current `seq` began
    resources: Vec<(PathBuf, Signature)>,
    /// the wiki links' files, built at a reading's first link request; dropped on a new reading or a refresh
    wiki: Option<wiki::Index>,
    /// what has happened since the start, for the periodic summary
    stats: Stats,
}

/// why a look was made
#[derive(Clone, Copy, PartialEq)]
pub enum Why {
    /// the first look, or a frame from a front end
    Other,
    /// the watcher said something changed
    Event,
    /// the timer: the poll of an uncovered watch, or the safety-net poll
    Poll,
}

#[derive(Default)]
struct Stats {
    events: u64,
    event_looks: u64,
    poll_looks: u64,
    changes: u64,
}

fn emit(out: &mut impl Write, event: &Event) -> std::io::Result<()> {
    let line = serde_json::to_string(event).map_err(std::io::Error::other)?;
    writeln!(out, "{line}")?;
    out.flush()
}

/// a file's bytes as the `data` of its frames: one for an empty file
fn chunks(bytes: &[u8]) -> impl Iterator<Item = (u64, String)> + '_ {
    let empty = bytes.is_empty().then(String::new);
    bytes.chunks(viewer::CHUNK_BYTES as usize).map(read::base64).chain(empty).enumerate().map(|(i, data)| (i as u64, data))
}

impl<W: Write> Session<W> {
    pub fn new(document: Document, out: W, watcher: Option<Watcher>) -> Self {
        Session { document, out, watcher, covered: false, shown: Shown::Nothing, seq: 0, seen: false, signature: None,
                  resources: Vec::new(), wiki: None, stats: Stats::default() }
    }

    /// the info line that sums up the viewer so far
    fn summary(&self) {
        let s = &self.stats;
        tracing::info!(target: "viewer", "{}: watch events {}, looks by event {}, looks by poll {}, changes sent {}, last seq {}",
                       self.document.path, s.events, s.event_looks, s.poll_looks, s.changes, self.seq);
    }

    /// watch the document and the served resources: before they are read,
    /// so a change after the reading is seen
    fn rewatch(&mut self) {
        let mut files = vec![self.document.file()];
        files.extend(self.resources.iter().map(|(path, _)| path.clone()));
        let covered = self.watcher.as_mut().is_some_and(|w| w.alive() && w.watch(&files));
        if covered != self.covered {
            let why = match &self.watcher {
                None => "no watcher",
                Some(w) if !w.alive() => "the watcher died",
                Some(_) if covered => "every file is watched",
                Some(_) => "a file or folder could not be watched",
            };
            tracing::info!(target: "viewer", "{}: watch covered {covered}: {why}", self.document.path);
            self.covered = covered;
        }
    }

    fn read_document(&self) -> Result<Reading, Failure> {
        if let Some(fixed) = &self.document.fixed {
            return Err(fixed.clone());
        }
        read::read(&self.document.file(), &self.document.rules).map_err(|mut failure| {
            if failure.state == State::Missing {
                failure.detail.message = if self.seen { "File removed" } else { "No such file" }.into();
            }
            failure
        })
    }

    /// look at the files again, and send what changed
    pub fn look(&mut self) -> std::io::Result<()> {
        self.look_because(Why::Other)
    }

    pub fn look_because(&mut self, why: Why) -> std::io::Result<()> {
        match why {
            Why::Event => self.stats.event_looks += 1,
            Why::Poll => self.stats.poll_looks += 1,
            Why::Other => {}
        }
        let before = self.seq;
        let result = self.look_inner();
        let changed = self.seq != before;
        self.stats.changes += u64::from(changed);
        let why = match why {
            Why::Other => "frame",
            Why::Event => "event",
            Why::Poll => "poll",
        };
        let outcome = if changed { "changed" } else { "unchanged" };
        let path = self.document.file();
        match &self.shown {
            Shown::Ok(reading) => tracing::debug!(target: "viewer", "look ({why}) {}: {outcome}, seq {}, {} bytes, sha {}", path.display(),
                                                  self.seq, reading.bytes.len(), reading.sha256.chars().take(8).collect::<String>()),
            Shown::Failed(_) => tracing::debug!(target: "viewer", "look ({why}) {}: {outcome}, seq {}, the file can't be shown", path.display(), self.seq),
            Shown::Nothing => {}
        }
        result
    }

    fn look_inner(&mut self) -> std::io::Result<()> {
        self.rewatch();
        let signature = read::signature(&self.document.file());
        if matches!(self.shown, Shown::Nothing) || signature != self.signature {
            self.signature = signature;
            let result = self.read_document();
            return self.show(result);
        }
        let resource_changed = self.resources.iter().any(|(path, signature)| read::signature(path) != *signature);
        if resource_changed && matches!(self.shown, Shown::Ok(_)) {
            // the document again, under a new seq: the front end asks for its resources afresh
            self.seq += 1;
            self.resources.clear();
            self.wiki = None;
            return self.send_content("");
        }
        Ok(())
    }

    /// take a new reading of the document: send its state if that changed,
    /// and its content if that did
    fn show(&mut self, result: Result<Reading, Failure>) -> std::io::Result<()> {
        match result {
            Ok(reading) => {
                let unchanged = matches!(&self.shown, Shown::Ok(old) if old.sha256 == reading.sha256 && old.media_type == reading.media_type);
                let was_ok = matches!(self.shown, Shown::Ok(_));
                self.shown = Shown::Ok(reading);
                self.seen = true;
                if unchanged {
                    return Ok(());
                }
                self.seq += 1;
                self.resources.clear();
                self.wiki = None;
                if !was_ok {
                    self.send_state("")?;
                }
                self.send_content("")
            }
            Err(failure) => {
                let unchanged = matches!(&self.shown, Shown::Failed(old) if *old == failure);
                self.shown = Shown::Failed(failure);
                self.resources.clear();
                if unchanged { Ok(()) } else { self.send_state("") }
            }
        }
    }

    fn send_state(&mut self, tag: &str) -> std::io::Result<()> {
        let (state, detail) = match &self.shown {
            Shown::Failed(failure) => (failure.state, failure.detail.clone()),
            _ => (State::Ok, Detail::default()),
        };
        emit(&mut self.out, &Event::State { state, detail, tag: tag.into() })
    }

    fn send_content(&mut self, tag: &str) -> std::io::Result<()> {
        let Shown::Ok(reading) = &self.shown else { return Ok(()) };
        let count = viewer::chunk_count(reading.bytes.len() as u64);
        for (chunk, data) in chunks(&reading.bytes) {
            emit(&mut self.out, &Event::Content {
                seq: self.seq,
                path: self.document.path.clone(),
                media_type: reading.media_type.clone(),
                size: reading.bytes.len() as u64,
                sha256: reading.sha256.clone(),
                modified: reading.modified.clone(),
                chunk,
                chunks: count,
                data,
                tag: tag.into(),
            })?;
        }
        Ok(())
    }

    /// answer one frame from a front end; anything else is refused, on stderr
    pub fn input(&mut self, line: &str) -> std::io::Result<()> {
        match serde_json::from_str::<Input>(line) {
            Ok(Input::Refresh { tag }) => {
                // first whatever changed, for every watcher; then the answer
                self.wiki = None;
                self.look()?;
                self.send_state(&tag)?;
                self.send_content(&tag)
            }
            Ok(Input::ResourceRequest { id, path, tag }) => self.resource(id, path, tag),
            Ok(Input::LinkRequest { id, target, tag }) => self.link(id, target, tag),
            Err(e) => {
                if !line.trim().is_empty() {
                    tracing::warn!(target: "viewer", "refused a frame: {e}");
                }
                Ok(())
            }
        }
    }

    /// answer a wiki link: the one file whose path ends as `target` does (viewer/wiki.rs)
    fn link(&mut self, id: String, target: String, tag: String) -> std::io::Result<()> {
        let document = self.document.file();
        let microspace = &self.document.root;
        let index = self.wiki.get_or_insert_with(|| wiki::Index::build(microspace, &document));
        let (path, matches) = match index.resolve(&target) {
            Answer::File(path) => (path, Vec::new()),
            Answer::Ambiguous(matches) => (String::new(), matches),
            Answer::Missing => (String::new(), Vec::new()),
        };
        emit(&mut self.out, &Event::Link { id, target, path, matches, tag })
    }

    /// serve a file the document links to: relative to the document's
    /// folder, inside the microspace, under the same rules
    fn resource(&mut self, id: String, path: String, tag: String) -> std::io::Result<()> {
        let document = self.document.file();
        let folder = document.parent().unwrap_or(&self.document.root);
        let result = match inside(&self.document.root, folder, &path) {
            None => Err(outside()),
            Some(target) => {
                let signature = read::signature(&target);
                read::read(&target, &self.document.rules).map(|reading| (target, signature, reading))
            }
        };
        let (target, signature, reading) = match result {
            Ok(served) => served,
            Err(failure) => {
                return emit(&mut self.out, &Event::ResourceFailed { id, reason: failure.state, detail: failure.detail, tag });
            }
        };
        self.resources.retain(|(served, _)| *served != target);
        self.resources.push((target, signature));
        let count = viewer::chunk_count(reading.bytes.len() as u64);
        for (chunk, data) in chunks(&reading.bytes) {
            emit(&mut self.out, &Event::Resource {
                id: id.clone(),
                path: path.clone(),
                media_type: reading.media_type.clone(),
                chunk,
                chunks: count,
                data,
                tag: tag.clone(),
            })?;
        }
        // it is watched from here: this look places the watch, and catches a
        // change made since the signature was taken
        self.look()
    }
}

enum Message {
    Line(String),
    Eof,
    Changed,
}

/// after a change's first sign: wait for the changes to stop (or the limit),
/// keeping the frames that arrive meanwhile; true when the input ended
fn settle(messages: &Receiver<Message>, lines: &mut VecDeque<String>) -> bool {
    let start = Instant::now();
    loop {
        let left = SETTLE_LIMIT.saturating_sub(start.elapsed());
        match messages.recv_timeout(QUIET.min(left)) {
            Ok(Message::Changed) if !left.is_zero() => continue,
            Ok(Message::Line(line)) => lines.push_back(line),
            Ok(Message::Eof) => return true,
            Ok(Message::Changed) | Err(_) => return false,
        }
    }
}

/// run a viewer until its input ends: frames up on `input`, down on `out`
pub fn run<W: Write>(document: Document, input: impl BufRead + Send + 'static, out: W) -> std::io::Result<()> {
    run_with(document, input, out, SAFETY_POLL, |notify| Watcher::new(notify).ok())
}

/// `run` with the safety-net poll's interval and the watcher's making given (for tests)
pub(crate) fn run_with<W: Write>(document: Document, input: impl BufRead + Send + 'static, out: W, safety_poll: Duration,
                                 make_watcher: impl FnOnce(Box<dyn Fn() + Send>) -> Option<Watcher>) -> std::io::Result<()> {
    let (sender, messages) = mpsc::channel();
    let changed = sender.clone();
    let watcher = make_watcher(Box::new(move || {
        let _ = changed.send(Message::Changed);
    }));
    match &watcher {
        Some(_) => tracing::info!(target: "viewer", "{}: file watcher started", document.path),
        None => tracing::warn!(target: "viewer", "{}: no file watcher; polling every {POLL:?}", document.path),
    }
    std::thread::spawn(move || {
        for line in input.lines().map_while(Result::ok) {
            if sender.send(Message::Line(line)).is_err() {
                return;
            }
        }
        let _ = sender.send(Message::Eof);
    });
    let mut session = Session::new(document, out, watcher);
    session.look()?;
    let mut lines = VecDeque::new();
    let mut last_summary = Instant::now();
    loop {
        // a healthy watch still gets a slow poll; a watch that doesn't cover, or died, a fast one
        let wait = if session.covered { safety_poll } else { POLL };
        let message = match messages.recv_timeout(wait) {
            Ok(message) => Some(message),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Message::Eof),
        };
        let ended = match message {
            Some(Message::Eof) => true,
            Some(Message::Line(line)) => {
                lines.push_back(line);
                false
            }
            Some(Message::Changed) => {
                session.stats.events += 1;
                let ended = settle(&messages, &mut lines);
                session.look_because(Why::Event)?;
                ended
            }
            None => {
                session.look_because(Why::Poll)?;
                false
            }
        };
        if last_summary.elapsed() >= SUMMARY_EVERY {
            session.summary();
            last_summary = Instant::now();
        }
        while let Some(line) = lines.pop_front() {
            session.input(&line)?;
        }
        if ended {
            return Ok(());
        }
    }
}
