//! One editor's conversation: the text it holds, the frames it sends down
//! and the ones it answers (docs/editor-protocol.md in fx-microprotocol).
//!
//! - `editor-state` comes first, and again whenever the state changes;
//!   `editor-content` follows while there is a text (`rev` above 0)
//! - the writer's `editor-edit` steps are applied in order, each a new `rev`,
//!   and sent back to every watcher as `editor-changes`; the file's
//!   conversation's (`origin` `conversation`, set by the harness alone) are
//!   applied the same way, whoever writes, and go out with that origin
//! - the selection (`editor-selection`, the writer's or the conversation's)
//!   is kept, mapped through every later edit, sent to every watcher when
//!   set, and last in a refresh's answer (docs/file-sessions.md)
//! - autosave: 1 second after the last edit; `editor-save` at once
//! - a change on disk: taken in as edits when nothing waits to be saved;
//!   a merge (`editor-merge`, then `editor-resolve`) when something does
//! - `editor-retarget` (the harness's own: the file moved): the process
//!   can't widen its own sandbox to the new path, so it hands everything on
//!   in one internal `editor-handoff` line and stops; editor.rs's supervisor
//!   starts the next process at the new path with it (`Editor::resume`),
//!   which answers `editor-retargeted` and goes on where this one left off

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use microprotocol_sandbox as tps;
use microprotocol_util::clock::LocalTime;
use microprotocol_util::nofollow;
use microprotocol::editor::{self, Change, Detail, Difference, Event, Input, Origin, Refusal, Span, State};
use microprotocol::viewer;
use microprotocol_sandbox::policy::SandboxRule;
use serde::{Deserialize, Serialize};

use super::text::{self, Format, NotText};
use crate::viewer::read::{self, Signature};
use crate::viewer::session::inside;
use crate::viewer::watch::Watcher;

/// a change is looked at once nothing more has happened for this long ...
const QUIET: Duration = Duration::from_millis(50);
/// ... or this long after its first sign, whichever is sooner
const SETTLE_LIMIT: Duration = Duration::from_millis(150);
/// how often to look when a watch couldn't cover everything
const POLL: Duration = Duration::from_secs(1);
/// the steps of edits kept, so a selection set against an older revision
/// can be mapped to the latest; one older than these is dropped
const HISTORY: usize = 64;

/// a state that isn't `ok`, and why
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub state: State,
    pub detail: Detail,
}

impl Problem {
    pub fn new(state: State, message: &str) -> Self {
        Problem { state, detail: Detail { message: message.into(), ..Detail::default() } }
    }
}

/// what the editor may write, worked out from the chain the profile is
/// compiled from (editor.rs compiles the same answer into the sandbox)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// the file the path leads to (symlinks followed: a save replaces the
    /// file, never the link)
    pub target: PathBuf,
    /// the temporary file beside it, when the rules let it be written: a
    /// save is then atomic, and otherwise in place
    pub temp: Option<PathBuf>,
    /// whether the rules let the microspace's AI write the file; the
    /// `read-only` state's detail when not
    pub writable: Result<(), Detail>,
}

/// the temporary file's name beside `target`: one per editor, `id` the
/// supervisor's pid (editor.rs passes it to each sandboxed process as
/// `--temp-id`, so the profile and the process name the same file)
pub fn temp_path(target: &Path, id: u32) -> PathBuf {
    let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    target.with_file_name(format!(".{name}.{id}.fx-editor.tmp"))
}

/// whether the chain lets the microspace write `path`, as the tools' sandbox
/// would decide it: the read-only detail when it doesn't
fn may_write(rules: &[SandboxRule], path: &Path) -> Result<(), Detail> {
    let named = path.to_string_lossy();
    if tps::policy::seatbelt_safe(&named).is_err() {
        return Err(Detail { message: "this file's path can't be named in the sandbox".into(), ..Detail::default() });
    }
    match read::deciding_rule_for(rules, &named, "files-write") {
        Some(rule) if rule.action == "allow" => Ok(()),
        Some(rule) => Err(Detail { message: "the sandbox rules don't let this microspace write it".into(),
                                   rule: read::rule_wording(rule), ..Detail::default() }),
        None => Err(Detail { message: "no sandbox rule lets this microspace write it".into(), ..Detail::default() }),
    }
}

impl Access {
    #[cfg(test)]
    pub fn new(file: &Path, rules: &[SandboxRule]) -> Access {
        Access::with_temp_id(file, rules, std::process::id())
    }

    pub fn with_temp_id(file: &Path, rules: &[SandboxRule], temp_id: u32) -> Access {
        let target = std::fs::canonicalize(file).unwrap_or_else(|_| {
            match (file.parent().and_then(|p| std::fs::canonicalize(p).ok()), file.file_name()) {
                (Some(folder), Some(name)) => folder.join(name),
                _ => file.to_path_buf(),
            }
        });
        let writable = may_write(rules, &target);
        let temp = temp_path(&target, temp_id);
        let temp = (writable.is_ok() && may_write(rules, &temp).is_ok()).then_some(temp);
        Access { target, temp, writable }
    }

    /// the paths the sandbox lets it write: none when it is read only
    pub fn writes(&self) -> Vec<&Path> {
        match self.writable {
            Ok(()) => std::iter::once(self.target.as_path()).chain(self.temp.as_deref()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// what an editor edits, and under which rules
pub struct Document {
    /// the file, relative to the microspace root
    pub path: String,
    /// the file, absolute (as named: `access.target` is where it leads)
    pub file: PathBuf,
    /// the chain the sandbox was compiled from: it names the rule in a
    /// `refused` or `read-only`
    pub rules: Vec<SandboxRule>,
    /// a problem no reading can change (the rules didn't load, the path
    /// leaves the microspace)
    pub fixed: Option<Problem>,
    pub access: Access,
}

impl Document {
    #[cfg(test)]
    pub fn new(root: &str, path: &str, rules: Vec<SandboxRule>, load_error: Option<String>) -> Document {
        Document::with_temp_id(root, path, rules, load_error, std::process::id())
    }

    pub fn with_temp_id(root: &str, path: &str, rules: Vec<SandboxRule>, load_error: Option<String>, temp_id: u32) -> Document {
        let root = PathBuf::from(root);
        let inside = inside(&root, &root, path);
        let fixed = match (&load_error, &inside) {
            (Some(message), _) => Some(Problem::new(State::Error, message)),
            (None, None) => Some(Problem::new(State::Refused, "outside the microspace")),
            (None, Some(_)) => None,
        };
        let file = inside.clone().unwrap_or_else(|| root.join(path));
        let path = match inside.as_deref().and_then(|p| p.strip_prefix(&root).ok()) {
            Some(relative) => relative.to_string_lossy().into_owned(),
            None => path.to_string(),
        };
        let access = match fixed {
            None => Access::with_temp_id(&file, &rules, temp_id),
            Some(_) => Access { target: file.clone(), temp: None,
                                writable: Err(Detail { message: "not opened".into(), ..Detail::default() }) },
        };
        Document { path, file, rules, fixed, access }
    }
}

/// the file on disk, as last read or written
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct OnDisk {
    size: u64,
    sha256: String,
    modified: String,
}

/// one reading of the file as an editor's text
struct Reading {
    text: String,
    format: Format,
    disk: OnDisk,
}

fn modified(path: &Path) -> String {
    std::fs::metadata(path).and_then(|m| m.modified()).map(|t| LocalTime::at(t).iso_seconds()).unwrap_or_default()
}

fn too_large(size: u64) -> Problem {
    Problem {
        state: State::TooLarge,
        detail: Detail {
            message: format!("{:.1} MB is over the editor's 5 MiB cap: open it in a viewer", size as f64 / 1e6),
            size: Some(size),
            cap: Some(editor::SIZE_CAP_BYTES),
            ..Detail::default()
        },
    }
}

/// read the file as an editor's text: under the cap, UTF-8, no NUL
fn read_text(document: &Document) -> Result<Reading, Problem> {
    let path = &document.file;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && meta.len() > editor::SIZE_CAP_BYTES {
            return Err(too_large(meta.len()));
        }
    }
    let reading = read::read(path, &document.rules).map_err(|failure| Problem {
        state: match failure.state {
            viewer::State::Missing => State::Missing,
            viewer::State::Refused => State::Refused,
            viewer::State::TooLarge => State::TooLarge,
            _ => State::Error,
        },
        detail: failure.detail,
    })?;
    if reading.bytes.len() as u64 > editor::SIZE_CAP_BYTES {
        return Err(too_large(reading.bytes.len() as u64));
    }
    let (text, format) = text::decode(&reading.bytes).map_err(|why| Problem::new(State::NotText, match why {
        NotText::Encoding => "not UTF-8 text: open it in a viewer",
        NotText::Binary => "a binary file: open it in a viewer",
    }))?;
    Ok(Reading { text, format, disk: OnDisk { size: reading.bytes.len() as u64, sha256: reading.sha256, modified: reading.modified } })
}

/// a merge waiting for the writer's `editor-resolve`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Merge {
    /// the disk's text, and how its file writes it
    text: String,
    format: Format,
    disk: OnDisk,
    differences: Vec<Difference>,
}

/// the selection, in the current revision's offsets, and who set it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Selection {
    span: Span,
    origin: Origin,
}

/// the internal frame's `type`: never past editor.rs's supervisor
pub const HANDOFF: &str = "editor-handoff";

/// the editor's state, handed from the process at the old path to the one
/// at the new (`editor-retarget`). A resolve arriving in chunks and the
/// autosave's timer are not handed on: the next process saves at once
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    /// always `editor-handoff`
    #[serde(rename = "type")]
    kind: String,
    /// the new path, relative to the microspace root, as the harness named it
    pub path: String,
    /// the old path, relative to the microspace root
    from: String,
    /// the `editor-retarget`'s
    tag: String,
    text: Option<String>,
    format: Format,
    rev: u64,
    saved_rev: u64,
    disk: Option<OnDisk>,
    seen: bool,
    problem: Option<Problem>,
    merge: Option<Merge>,
    sent: Option<(State, Detail)>,
    selection: Option<Selection>,
    history: VecDeque<(u64, Vec<Change>)>,
}

/// a line's handoff, if it is one
/// a line that claims to be a handoff, whole or not
pub fn claims_handoff(line: &str) -> bool {
    line.contains(HANDOFF)
        && serde_json::from_str::<serde_json::Value>(line).is_ok_and(|v| v["type"] == HANDOFF)
}

pub fn handoff_of(line: &str) -> Option<Handoff> {
    if !line.contains(HANDOFF) {
        return None;
    }
    serde_json::from_str::<Handoff>(line).ok().filter(|h| h.kind == HANDOFF)
}

/// an `editor-resolve` arriving in chunks
struct Resolving {
    sha256: String,
    chunks: u64,
    next: u64,
    data: String,
}

pub struct Editor<W: Write> {
    document: Document,
    out: W,
    watcher: Option<Watcher>,
    /// whether the watches cover everything; if not, `run` also polls
    covered: bool,
    /// the text, while there is one
    text: Option<String>,
    format: Format,
    rev: u64,
    saved_rev: u64,
    /// the file as last read or written: None while it's missing
    disk: Option<OnDisk>,
    signature: Signature,
    /// whether the file has ever been read: a missing file was removed
    seen: bool,
    /// whether it has looked at the file yet
    looked: bool,
    /// what keeps the state from `ok` (or `read-only`), but a merge
    problem: Option<Problem>,
    merge: Option<Merge>,
    resolving: Option<Resolving>,
    /// when autosave is due
    due: Option<Instant>,
    /// the state last sent, so a change of state is sent once
    sent: Option<(State, Detail)>,
    /// the selection, while one is set
    selection: Option<Selection>,
    /// the latest steps of edits, `(rev, changes)`: each takes `rev - 1` to
    /// `rev`. A new whole text (a resolve) starts it again
    history: VecDeque<(u64, Vec<Change>)>,
    /// whether it has handed the editor on: it stops at once, saving nothing
    handed_off: bool,
}

fn emit(out: &mut impl Write, event: &Event) -> std::io::Result<()> {
    let line = serde_json::to_string(event).map_err(std::io::Error::other)?;
    writeln!(out, "{line}")?;
    out.flush()
}

/// the text written to `access`: atomically through the temporary file
/// when there is one, otherwise in place; the file's permissions kept
fn write_file(access: &Access, bytes: &[u8]) -> std::io::Result<OnDisk> {
    let target = &access.target;
    let permissions = std::fs::metadata(target).ok().map(|m| m.permissions());
    match &access.temp {
        Some(temp) => {
            // through the walk: no link on the way is followed, and the stage is made new
            // (`O_EXCL | O_NOFOLLOW`), then renamed within its folder
            let none = nofollow::Declared::none();
            let (parent, leaf, stage) = match (target.parent(), target.file_name(), temp.file_name()) {
                (Some(p), Some(l), Some(s)) => (p, l, s),
                _ => return Err(std::io::Error::other("this file's path has no folder or name")),
            };
            let dir = nofollow::Dir::open(parent, &none)?;
            let mode = permissions.map_or(0o600, |p| p.mode() & 0o777);
            let written = (|| {
                // a stage left by a crashed editor: unlinked, never followed
                let _ = dir.remove_entry(stage);
                dir.write_new_with_mode(stage, bytes, mode)?;
                dir.rename_into(stage, &dir, leaf)
            })();
            if written.is_err() {
                let _ = dir.remove_entry(stage);
            }
            written?;
        }
        None => {
            let mut file = OpenOptions::new().write(true).create(true).truncate(true).open(target)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
    }
    Ok(OnDisk { size: bytes.len() as u64, sha256: read::sha256_hex(bytes), modified: modified(target) })
}

/// an io error's text without Rust's ` (os error N)` tail
fn plain_message(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.find(" (os error") {
        Some(at) => text[..at].to_string(),
        None => text,
    }
}

impl<W: Write> Editor<W> {
    pub fn new(document: Document, out: W, watcher: Option<Watcher>) -> Self {
        Editor { document, out, watcher, covered: false, text: None, format: Format::default(), rev: 0, saved_rev: 0, disk: None,
                 signature: None, seen: false, looked: false, problem: None, merge: None, resolving: None, due: None, sent: None,
                 selection: None, history: VecDeque::new(), handed_off: false }
    }

    /// the editor handed on from the process at the old path, now at
    /// `document` (the new path); `arrive` takes it on from there
    pub fn resume(document: Document, out: W, watcher: Option<Watcher>, handoff: Handoff) -> (Self, String, String) {
        let mut editor = Editor::new(document, out, watcher);
        (editor.text, editor.format, editor.rev, editor.saved_rev) = (handoff.text, handoff.format, handoff.rev, handoff.saved_rev);
        (editor.disk, editor.seen, editor.problem, editor.merge) = (handoff.disk, handoff.seen, handoff.problem, handoff.merge);
        (editor.sent, editor.selection, editor.history) = (handoff.sent, handoff.selection, handoff.history);
        (editor, handoff.from, handoff.tag)
    }

    /// the first steps at the new path: `editor-retargeted` to every
    /// watcher, then the file there looked at (a different one is a change
    /// from elsewhere: a merge if edits wait), the edits waiting saved to
    /// it, and the state sent if the rules there change it
    pub fn arrive(&mut self, from: String, tag: String) -> std::io::Result<()> {
        emit(&mut self.out, &Event::Retargeted { from, path: self.document.path.clone(), rev: self.rev, tag })?;
        self.look()?;
        if self.text.is_some() && self.rev > self.saved_rev && self.merge.is_none() && self.writable() {
            self.save("")?;
        }
        self.sync_state()
    }

    /// whether it has handed the editor on (`editor-retarget`)
    pub fn handed_off(&self) -> bool {
        self.handed_off
    }

    /// the file moved: hand everything on, for the process at `path`
    fn hand_off(&mut self, path: String, tag: String) -> std::io::Result<()> {
        let handoff = Handoff {
            kind: HANDOFF.into(),
            path,
            from: self.document.path.clone(),
            tag,
            text: self.text.clone(),
            format: self.format,
            rev: self.rev,
            saved_rev: self.saved_rev,
            disk: self.disk.clone(),
            seen: self.seen,
            problem: self.problem.clone(),
            merge: self.merge.clone(),
            sent: self.sent.clone(),
            selection: self.selection,
            history: self.history.clone(),
        };
        let line = serde_json::to_string(&handoff).map_err(std::io::Error::other)?;
        writeln!(self.out, "{line}")?;
        self.out.flush()?;
        self.handed_off = true;
        Ok(())
    }

    /// one step of edits taken in (`self.rev` is its revision already): the
    /// selection follows it, and the history keeps it
    fn stepped(&mut self, changes: &[Change]) {
        if let Some(selection) = self.selection.as_mut() {
            selection.span = editor::map_span(selection.span, changes);
        }
        self.history.push_back((self.rev, changes.to_vec()));
        while self.history.len() > HISTORY {
            self.history.pop_front();
        }
    }

    fn send_selection(&mut self, tag: &str) -> std::io::Result<()> {
        let Some(selection) = self.selection else { return Ok(()) };
        emit(&mut self.out, &Event::Selection { rev: self.rev, selection: selection.span, origin: selection.origin, tag: tag.into() })
    }

    /// set the selection: `span` is in `rev`'s offsets, mapped to the latest
    /// revision first; one with no text, for a revision ahead or too far
    /// behind, or outside the text, is dropped
    fn select(&mut self, rev: u64, span: Span, origin: Origin, tag: String) -> std::io::Result<()> {
        let Some(text) = &self.text else {
            tracing::warn!(target: "editor", "dropped a selection with no text");
            return Ok(());
        };
        let oldest = self.history.front().map_or(self.rev, |(first, _)| first - 1);
        if rev > self.rev || rev < oldest {
            tracing::warn!(target: "editor", "dropped a selection for revision {rev} (the text is at {})", self.rev);
            return Ok(());
        }
        let span = self.history.iter().filter(|(step, _)| *step > rev).fold(span, |span, (_, changes)| editor::map_span(span, changes));
        let length = editor::utf16_len(text);
        if span.from > span.to || span.to > length || editor::byte_index(text, span.from).is_none()
            || editor::byte_index(text, span.to).is_none() {
            tracing::warn!(target: "editor", "dropped a selection outside the text");
            return Ok(());
        }
        self.selection = Some(Selection { span, origin });
        self.send_selection(&tag)
    }

    /// when autosave is due, if it is
    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    fn writable(&self) -> bool {
        self.document.access.writable.is_ok()
    }

    /// the state now, and why
    fn state(&self) -> (State, Detail) {
        if self.merge.is_some() {
            return (State::Merging, Detail { message: "Changed on disk while your edits waited".into(), ..Detail::default() });
        }
        if let Some(problem) = &self.problem {
            return (problem.state, problem.detail.clone());
        }
        match &self.document.access.writable {
            Err(detail) if self.text.is_some() => (State::ReadOnly, detail.clone()),
            _ => (State::Ok, Detail::default()),
        }
    }

    fn editable(&self) -> bool {
        self.text.is_some() && self.writable() && self.state().0.editable()
    }

    fn send_state(&mut self, tag: &str) -> std::io::Result<()> {
        let (state, detail) = self.state();
        self.sent = Some((state, detail.clone()));
        emit(&mut self.out, &Event::State { state, detail, rev: self.rev, saved_rev: self.saved_rev, tag: tag.into() })
    }

    /// send the state if it changed since it was last sent
    fn sync_state(&mut self) -> std::io::Result<()> {
        match self.sent.as_ref() == Some(&self.state()) {
            true => Ok(()),
            false => self.send_state(""),
        }
    }

    fn send_content(&mut self, tag: &str) -> std::io::Result<()> {
        let Some(text) = &self.text else { return Ok(()) };
        let disk = self.disk.clone().unwrap_or_default();
        let parts = editor::chunks(text);
        let (length, count) = (editor::utf16_len(text), parts.len() as u64);
        let media_type = text::media_type(&self.document.file).to_string();
        let frames: Vec<Event> = parts.into_iter().enumerate().map(|(chunk, data)| Event::Content {
            rev: self.rev,
            path: self.document.path.clone(),
            media_type: media_type.clone(),
            length,
            size: disk.size,
            sha256: disk.sha256.clone(),
            modified: disk.modified.clone(),
            chunk: chunk as u64,
            chunks: count,
            data: data.to_string(),
            tag: tag.into(),
        }).collect();
        frames.iter().try_for_each(|frame| emit(&mut self.out, frame))
    }

    fn send_merge(&mut self, tag: &str) -> std::io::Result<()> {
        let Some(merge) = &self.merge else { return Ok(()) };
        let parts = editor::chunks(&merge.text);
        let count = parts.len() as u64;
        let frames: Vec<Event> = parts.into_iter().enumerate().map(|(chunk, data)| Event::Merge {
            yours_rev: self.rev,
            sha256: merge.disk.sha256.clone(),
            modified: merge.disk.modified.clone(),
            length: editor::utf16_len(&merge.text),
            differences: merge.differences.clone(),
            chunk: chunk as u64,
            chunks: count,
            data: data.to_string(),
            tag: tag.into(),
        }).collect();
        frames.iter().try_for_each(|frame| emit(&mut self.out, frame))
    }

    fn send_saved(&mut self, tag: &str) -> std::io::Result<()> {
        let disk = self.disk.clone().unwrap_or_default();
        emit(&mut self.out, &Event::Saved { rev: self.saved_rev, sha256: disk.sha256, modified: disk.modified, tag: tag.into() })
    }

    /// watch the file and its folder: before it is read, so a change after
    /// the reading is seen
    fn rewatch(&mut self) {
        let files = vec![self.document.file.clone(), self.document.access.target.clone()];
        self.covered = self.watcher.as_mut().is_some_and(|w| w.alive() && w.watch(&files));
    }

    #[cfg(test)]
    pub fn watcher_alive(&self) -> bool {
        self.watcher.as_ref().is_some_and(|w| w.alive())
    }

    /// whether the watch covers the file (a dead watcher doesn't)
    #[cfg(test)]
    pub fn is_covered(&self) -> bool {
        self.covered
    }

    /// look at the file again, and take in what changed
    pub fn look(&mut self) -> std::io::Result<()> {
        self.rewatch();
        let signature = read::signature(&self.document.file);
        if self.looked && signature == self.signature {
            return Ok(());
        }
        self.looked = true;
        self.signature = signature;
        if let Some(fixed) = &self.document.fixed {
            self.problem = Some(fixed.clone());
            return self.sync_state();
        }
        match read_text(&self.document) {
            Ok(reading) => self.take(reading),
            Err(mut problem) => {
                if problem.state == State::Missing {
                    problem.detail.message = if self.seen { "File removed" } else { "No such file" }.into();
                    // the last disk stays: the file may only have moved (a retarget
                    // is on its way), and the same content back is no change
                    // nothing left on disk to merge with
                    self.merge = None;
                    self.resolving = None;
                }
                self.problem = Some(problem);
                self.sync_state()
            }
        }
    }

    /// take in a reading of the file
    fn take(&mut self, reading: Reading) -> std::io::Result<()> {
        self.seen = true;
        let Some(text) = &self.text else {
            // the first text: revision 1 (or the next, if one was dropped)
            self.rev += 1;
            self.saved_rev = self.rev;
            (self.text, self.format, self.disk, self.problem) = (Some(reading.text), reading.format, Some(reading.disk), None);
            self.send_state("")?;
            return self.send_content("");
        };
        let known = match &self.merge {
            Some(merge) => Some(&merge.disk.sha256),
            None => self.disk.as_ref().map(|d| &d.sha256),
        };
        if known == Some(&reading.disk.sha256) {
            // its own save, or no change: whatever kept it from reading is over
            if self.problem.as_ref().is_some_and(|p| p.state != State::SaveFailed) {
                self.problem = None;
            }
            return self.sync_state();
        }
        // a change from elsewhere
        let differences = text::differences(text, &reading.text);
        let waiting = self.rev > self.saved_rev || self.merge.is_some();
        if waiting && !differences.is_empty() {
            self.due = None;
            self.resolving = None;
            self.problem = None;
            self.merge = Some(Merge { text: reading.text, format: reading.format, disk: reading.disk, differences });
            self.sync_state()?;
            return self.send_merge("");
        }
        // nothing waits, or the disk holds the editor's text already: taken in as edits
        let changes = text::changes(text, &reading.text);
        if !changes.is_empty() {
            self.rev += 1;
            self.stepped(&changes);
            emit(&mut self.out, &Event::Changes { rev: self.rev, base_rev: self.rev - 1, changes, origin: Origin::Disk })?;
        }
        (self.text, self.format, self.disk) = (Some(reading.text), reading.format, Some(reading.disk));
        (self.saved_rev, self.merge, self.problem, self.due) = (self.rev, None, None, None);
        self.send_saved("")?;
        self.sync_state()
    }

    /// write the text: the file then holds `rev`
    fn write(&mut self) -> Result<(), String> {
        let Some(text) = &self.text else { return Err("no text to save".into()) };
        let bytes = text::encode(text, self.format);
        let disk = write_file(&self.document.access, &bytes).map_err(|e| format!("Couldn't save: {}", plain_message(&e)))?;
        (self.disk, self.saved_rev, self.due) = (Some(disk), self.rev, None);
        // its own change: the watch's news of it is no news
        self.signature = read::signature(&self.document.file);
        self.seen = true;
        if self.problem.as_ref().is_some_and(|p| matches!(p.state, State::SaveFailed | State::Missing)) {
            self.problem = None;
        }
        Ok(())
    }

    /// whether the file is on disk now: checked at the moment of writing, so it holds
    /// whatever the watch has or hasn't seen yet
    fn on_disk_now(&self) -> bool {
        std::fs::symlink_metadata(&self.document.file).is_ok() && std::fs::symlink_metadata(&self.document.access.target).is_ok()
    }

    /// save now, answering an `editor-save` (`tag`), writing a removed file back (Save Again)
    pub fn save(&mut self, tag: &str) -> std::io::Result<()> {
        self.save_with(tag, false)
    }

    /// save now, answering an `editor-save` (`tag`) or for autosave (no tag); with `if_present`
    /// a file that is gone at this moment is not written back: the text and the revision are
    /// kept, and the answer is the state, `missing`
    pub fn save_with(&mut self, tag: &str, if_present: bool) -> std::io::Result<()> {
        if self.merge.is_some() {
            // nothing is saved while a merge waits: the answer is the state
            return self.send_state(tag);
        }
        let missing = self.problem.as_ref().is_some_and(|p| p.state == State::Missing);
        if self.text.is_none() || !self.writable() {
            // nothing may be written: the current revision again
            return self.send_saved(tag);
        }
        if if_present && !self.on_disk_now() {
            if !missing {
                self.problem = Some(Problem::new(State::Missing, "File removed"));
            }
            return self.send_state(tag);
        }
        if self.rev == self.saved_rev && !missing {
            // nothing waits: the current revision again
            return self.send_saved(tag);
        }
        match self.write() {
            Ok(()) => {
                self.send_saved(tag)?;
                self.sync_state()
            }
            Err(message) => {
                self.problem = Some(Problem::new(State::SaveFailed, &message));
                self.send_state(tag)
            }
        }
    }

    /// autosave, if it is due
    pub fn tick(&mut self, now: Instant) -> std::io::Result<()> {
        if !self.due.is_some_and(|due| due <= now) {
            return Ok(());
        }
        self.due = None;
        // a removed file comes back only when asked (Save Again): autosave and the save at the
        // end of the input save `if_present`, even when the watch hasn't seen the removal yet
        let missing = self.problem.as_ref().is_some_and(|p| p.state == State::Missing);
        if self.rev > self.saved_rev && !missing {
            return self.save_with("", true);
        }
        Ok(())
    }

    /// the input ends: save what waits, as autosave would
    pub fn finish(&mut self) -> std::io::Result<()> {
        if self.due.is_some() || self.problem.as_ref().is_some_and(|p| p.state == State::SaveFailed) {
            self.due = Some(Instant::now());
            return self.tick(Instant::now());
        }
        Ok(())
    }

    /// a step of edits: the writer's, or (`origin` `conversation`) the file's
    /// conversation's, applied the same way whoever writes: the harness
    /// passes only the writer's and the conversation's, and the revision
    /// orders them
    fn edit(&mut self, base_rev: u64, changes: Vec<Change>, origin: Origin, tag: String) -> std::io::Result<()> {
        let refuse = |reason| Event::EditRefused { reason, base_rev, rev: self.rev, tag: tag.clone() };
        if !self.editable() {
            return emit(&mut self.out, &refuse(Refusal::NotEditable));
        }
        if base_rev != self.rev {
            return emit(&mut self.out, &refuse(Refusal::Stale));
        }
        let text = self.text.as_deref().unwrap_or_default();
        let Ok(edited) = editor::apply_changes(text, &changes) else {
            return emit(&mut self.out, &refuse(Refusal::Invalid));
        };
        self.text = Some(edited);
        self.rev += 1;
        self.stepped(&changes);
        self.due = Some(Instant::now() + Duration::from_millis(editor::AUTOSAVE_DELAY_MS));
        emit(&mut self.out, &Event::Changes { rev: self.rev, base_rev, changes, origin })
    }

    fn resolve(&mut self, sha256: String, chunk: u64, chunks: u64, data: String) -> std::io::Result<()> {
        let Some(merge) = &self.merge else {
            tracing::warn!(target: "editor", "dropped a resolve with no merge waiting");
            return Ok(());
        };
        if sha256 != merge.disk.sha256 {
            // an older merge's: the newer one is on its way
            return Ok(());
        }
        if chunk == 0 {
            self.resolving = Some(Resolving { sha256, chunks, next: 0, data: String::new() });
        }
        let Some(resolving) = self.resolving.as_mut().filter(|r| r.sha256 == merge.disk.sha256 && r.next == chunk) else {
            tracing::warn!(target: "editor", "dropped a resolve chunk out of order");
            self.resolving = None;
            return Ok(());
        };
        resolving.data.push_str(&data);
        resolving.next += 1;
        if resolving.next < resolving.chunks {
            return Ok(());
        }
        let resolved = self.resolving.take().map(|r| r.data).unwrap_or_default();
        let merge = self.merge.take().expect("a merge waits");
        // the selection follows the text to the merged one, as edits would
        // move it; a whole new text, so the history starts again
        let mapped = self.text.as_deref().map(|text| text::changes(text, &resolved));
        // the merged text is the next revision, written as the disk's file writes
        (self.text, self.format, self.disk) = (Some(resolved), merge.format, Some(merge.disk));
        self.rev += 1;
        if let (Some(selection), Some(changes)) = (self.selection.as_mut(), mapped) {
            selection.span = editor::map_span(selection.span, &changes);
        }
        self.history.clear();
        self.problem = None;
        let saved = self.write();
        self.send_content("")?;
        // a new whole text: every watcher is told where the selection went
        self.send_selection("")?;
        match saved {
            Ok(()) => self.send_saved("")?,
            Err(message) => self.problem = Some(Problem::new(State::SaveFailed, &message)),
        }
        self.sync_state()
    }

    /// answer one frame from the harness; anything else is refused, on stderr
    pub fn input(&mut self, line: &str) -> std::io::Result<()> {
        if self.handed_off {
            tracing::warn!(target: "editor", "dropped a frame after the handoff");
            return Ok(());
        }
        match serde_json::from_str::<Input>(line) {
            Ok(Input::Edit { base_rev, changes, origin, tag }) => {
                self.edit(base_rev, changes, whose(origin), tag)
            }
            Ok(Input::Selection { rev, selection, origin, tag }) => self.select(rev, selection, whose(origin), tag),
            Ok(Input::Save { tag, if_present }) => self.save_with(&tag, if_present),
            Ok(Input::Resolve { sha256, chunk, chunks, data, .. }) => self.resolve(sha256, chunk, chunks, data),
            Ok(Input::Refresh { tag }) => {
                // first whatever changed, for every watcher; then the answer
                self.look()?;
                self.send_state(&tag)?;
                self.send_content(&tag)?;
                self.send_merge(&tag)?;
                self.send_selection(&tag)?;
                // the answer's end, so the asker knows it is whole
                emit(&mut self.out, &Event::Refreshed { rev: self.rev, tag })
            }
            Ok(Input::Retarget { path, tag }) => self.hand_off(path, tag),
            Ok(Input::TakeOver { .. }) => {
                tracing::warn!(target: "editor", "refused editor-take-over: the harness's own frame");
                Ok(())
            }
            Err(e) => {
                if !line.trim().is_empty() {
                    tracing::warn!(target: "editor", "refused a frame: {e}");
                }
                Ok(())
            }
        }
    }
}

/// whose frame: the conversation's when the harness marked it so, the
/// writer's otherwise (the harness passes no one else's)
fn whose(origin: Option<Origin>) -> Origin {
    match origin {
        Some(Origin::Conversation) => Origin::Conversation,
        _ => Origin::Writer,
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

/// run an editor until its input ends, or it hands the editor on: frames up
/// on `input`, down on `out`; from a `handoff` when it is the next process
/// after a retarget
pub fn run<W: Write>(document: Document, handoff: Option<Handoff>, input: impl BufRead + Send + 'static, out: W)
    -> std::io::Result<()> {
    let (sender, messages) = mpsc::channel();
    let changed = sender.clone();
    let watcher = Watcher::new(move || {
        let _ = changed.send(Message::Changed);
    }).ok();
    std::thread::spawn(move || {
        for line in input.lines().map_while(Result::ok) {
            if sender.send(Message::Line(line)).is_err() {
                return;
            }
        }
        let _ = sender.send(Message::Eof);
    });
    let mut editor = match handoff {
        None => {
            let mut editor = Editor::new(document, out, watcher);
            editor.look()?;
            editor
        }
        Some(handoff) => {
            let (mut editor, from, tag) = Editor::resume(document, out, watcher, handoff);
            editor.arrive(from, tag)?;
            editor
        }
    };
    let mut lines = VecDeque::new();
    loop {
        let now = Instant::now();
        let poll = (!editor.covered).then(|| now + POLL);
        let wake = [poll, editor.due()].into_iter().flatten().min();
        let message = match wake {
            None => messages.recv().ok().or(Some(Message::Eof)),
            Some(at) => match messages.recv_timeout(at.saturating_duration_since(now)) {
                Ok(message) => Some(message),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => Some(Message::Eof),
            },
        };
        let ended = match message {
            Some(Message::Eof) => true,
            Some(Message::Line(line)) => {
                lines.push_back(line);
                false
            }
            Some(Message::Changed) => {
                let ended = settle(&messages, &mut lines);
                editor.look()?;
                ended
            }
            None => {
                if poll.is_some_and(|p| p <= Instant::now()) {
                    editor.look()?;
                }
                false
            }
        };
        while let Some(line) = lines.pop_front() {
            editor.input(&line)?;
            if editor.handed_off() {
                // the next process goes on from here: nothing more is done
                return Ok(());
            }
        }
        editor.tick(Instant::now())?;
        if ended {
            return editor.finish();
        }
    }
}
