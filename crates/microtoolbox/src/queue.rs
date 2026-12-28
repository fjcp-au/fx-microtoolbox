//! One shell's command queue, its marks and its filter: the pure part of
//! what the toolbox does once it owns the agent's shells (the design's
//! mito-2 step; `fx-agents-arch/docs/2026-12-03-agent-owns-its-shells-design.md`).
//!
//! - **Copied from fx-macroharness's `shells.rs`:** maha keeps its own copy,
//!   and this crate never depends on it
//! - **Left out:** the terminal emulator, the process handle and the
//!   watchers, which belong to the caller; `place` too, so a result takes its
//!   directory already placed
//! - **The queue:** a shell's commands (queued, running, and the agent's
//!   ended ones not yet collected), each with the call waiting on it, its
//!   deadline and the second call of an interrupt
//! - **The marks:** the frames of the `--shell` process (`Event`) change
//!   the queue (`Queue::event`)
//! - **The filter:** the output lines the process marked `sent`, the first
//!   `head` and last `tail` of them, the count of the rest, and a failure's
//!   last lines (`text_of`)
//! - **Not used yet:** the shell tools that call it come in a later step

#![allow(dead_code)]

use std::time::{Duration, Instant, SystemTime};

/// where a shell's command ended: `(inside, outside)`
type Place<'a> = &'a dyn Fn(&str) -> (Option<String>, Option<String>);

use microprotocol::shell::{
    self as wire, CommandState, Event, Input, Origin, Refusal, RunState, ShellCommandInfo, ShellInfo,
    COMMAND_TEXT_MAX,
};
use microprotocol::ui_events::Request;
use microprotocol::worker::WorkerStatus;
use microprotocol_util::clock::LocalTime;
use serde_json::{json, Value};

/// where a command stands
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Queued,
    Running(Instant),
    Done { status: i64, cwd: String },
}

/// one command sent to a shell
#[derive(Debug)]
pub struct Command {
    pub id: String,
    pub command: String,
    pub origin: Origin,
    /// the agent's tool call that sent it (empty for the human's)
    pub call: String,
    pub state: State,
    /// the wall-clock time it was queued, then the time it started
    pub started: SystemTime,
    /// the wall-clock time it ended
    pub ended: Option<SystemTime>,
    /// its output since it was last answered
    pub output: Vec<u8>,
    /// the agent's: the call answered next, and when its timeout comes
    pub waiting: Option<(String, Instant)>,
    /// the agent's: answered `running` or `queued`, its rest for `shell-wait`
    pub uncollected: bool,
    /// the agent's: a `shell-interrupt` by `of_call`, answered right after
    /// the waiting call
    pub then: Option<String>,
    /// the agent's: the regex its `shell-run` gave, so only the output lines
    /// the shell process marked `sent` go to the model
    pub filter: Option<String>,
    /// the agent's `head` and `tail`: the first and last lines of what the
    /// model would get; a run with either is filtered even with no `filter`
    pub head: Option<u64>,
    pub tail: Option<u64>,
    /// a ^C went to it while it ran: its shell is `stopping` until it ends
    pub stopping: bool,
    /// the agent's, sent with `resume`: its absolute `cwd`, so the shell can
    /// be brought back when the macrospace reopens
    pub resume: Option<String>,
    /// the agent's, sent with `whole`: its result is not cut to the cap
    pub whole: bool,
    /// the command said it is sleeping (`shell-sleep`): `Some(None)` for no length, `Some(Some(t))` for
    /// a wake time `t`; cleared by a wake, its output, its end or a ^C (docs/technical-design.md, "Sleeping")
    pub sleep: Option<Option<SystemTime>>,
}

/// how long past its wake time a command still counts as sleeping: it may be a moment late
const WAKE_GRACE: Duration = Duration::from_secs(1);

impl Command {
    /// a command queued now, with nothing waiting on it yet
    pub fn new(id: &str, command: &str, origin: Origin, call: &str) -> Self {
        Command {
            id: id.into(),
            command: command.into(),
            origin,
            call: call.into(),
            state: State::Queued,
            started: SystemTime::now(),
            ended: None,
            output: Vec::new(),
            waiting: None,
            uncollected: false,
            then: None,
            filter: None,
            head: None,
            tail: None,
            stopping: false,
            resume: None,
            whole: false,
            sleep: None,
        }
    }

    /// it runs, and said it is sleeping, and its wake time (when it gave one) has not passed by more than the grace
    pub fn sleeping(&self, now: SystemTime) -> bool {
        self.running()
            && match self.sleep {
                None => false,
                Some(None) => true,
                Some(Some(wake)) => now < wake + WAKE_GRACE,
            }
    }

    pub fn agents(&self) -> bool {
        self.origin == Origin::Agent
    }

    pub fn ended(&self) -> bool {
        matches!(self.state, State::Done { .. })
    }

    pub fn running(&self) -> bool {
        matches!(self.state, State::Running(_))
    }

    pub fn queued(&self) -> bool {
        self.state == State::Queued
    }

    /// how the summary shows it: `background` once the agent's call was
    /// answered `running` and nothing waits on it; an ended one by its status
    pub fn info(&self) -> ShellCommandInfo {
        let (state, status) = match &self.state {
            State::Queued => (CommandState::Queued, None),
            State::Running(_) if self.uncollected && self.waiting.is_none() => {
                (CommandState::Background, None)
            }
            State::Running(_) => (CommandState::Running, None),
            State::Done { status, .. } => {
                let state = match status {
                    0 => CommandState::Finished,
                    130 => CommandState::Stopped,
                    _ => CommandState::Failed,
                };
                (state, Some(*status))
            }
        };
        ShellCommandInfo {
            id: self.id.clone(),
            text: first_line(&self.command),
            origin: self.origin,
            state,
            started: wall_clock(self.started),
            ended: self.ended.map(wall_clock),
            status,
            wakes: None,
        }
    }
}

/// a command's first line, cut to `COMMAND_TEXT_MAX` characters
pub fn first_line(command: &str) -> String {
    let line = command.lines().next().unwrap_or_default();
    line.chars().take(COMMAND_TEXT_MAX).collect()
}

/// RFC 3339, the Mac's local offset, to the second
pub fn wall_clock(at: SystemTime) -> String {
    LocalTime::at(at).iso_seconds()
}

/// what a shell's queue wants done after a mark: lines for the caller to
/// send up to MICA (each a `shell-result` request line), and notes
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Told {
    pub results: Vec<String>,
    pub notes: Vec<String>,
    /// the labels of the shells whose `resume` command reached its end (called or not, waited on or not):
    /// each is over, so its record in `shells.json` is dropped
    pub ended: Vec<String>,
}

/// one open shell's commands and state, without its process or its screen
#[derive(Debug)]
pub struct Queue {
    pub name: String,
    /// the label the agent gave it, never on `!`
    pub label: Option<String>,
    /// its worker id (`ShellInfo::worker`)
    pub worker: String,
    /// at its first prompt: until then the lines to send wait in `held`
    pub ready: bool,
    pub held: Vec<String>,
    /// queued, running, and the agent's ended but uncollected
    pub commands: Vec<Command>,
}

impl Queue {
    pub fn new(name: &str, label: Option<&str>, worker: &str) -> Self {
        Queue {
            name: name.into(),
            label: label.map(str::to_owned),
            worker: worker.into(),
            ready: false,
            held: Vec::new(),
            commands: Vec::new(),
        }
    }

    pub fn sandboxed(&self) -> bool {
        self.name != wire::UNSANDBOXED
    }

    /// a command runs or waits
    pub fn busy(&self) -> bool {
        self.commands.iter().any(|command| !command.ended())
    }

    /// nothing runs or waits, and nothing waits to be collected
    pub fn free(&self) -> bool {
        self.commands.is_empty()
    }

    /// a line for the process: now, or once the shell is ready
    pub fn send(&mut self, line: String, out: &mut Vec<String>) {
        if self.ready {
            out.push(line);
        } else {
            self.held.push(line);
        }
    }

    /// a ^C to its process group: its running command is stopping; the
    /// line to send is given back
    pub fn interrupt(&mut self) -> Option<String> {
        for command in self.commands.iter_mut().filter(|command| command.running()) {
            command.stopping = true;
        }
        let mut out = Vec::new();
        self.send(interrupt_line(), &mut out);
        out.pop()
    }

    /// its worker status (fx-microprotocol's docs/workers.md, States):
    /// starting until its first prompt, stopping from a ^C until its command
    /// ends, sleeping while its command sleeps, running while busy, else idle
    pub fn status(&self) -> WorkerStatus {
        self.status_at(SystemTime::now())
    }

    /// [`Queue::status`] at a given time (a sleep ends at its wake time and a second's grace)
    pub fn status_at(&self, now: SystemTime) -> WorkerStatus {
        if !self.ready {
            WorkerStatus::Starting
        } else if self
            .commands
            .iter()
            .any(|command| command.stopping && command.running())
        {
            WorkerStatus::Stopping
        } else if self.commands.iter().any(|command| command.sleeping(now)) {
            WorkerStatus::Sleeping
        } else if self.busy() {
            WorkerStatus::Running
        } else {
            WorkerStatus::Idle
        }
    }

    /// its summary: the running command, else the first queued, else the
    /// oldest ended one left for `shell-wait`; the rest counted
    pub fn info(&self) -> ShellInfo {
        self.info_at(SystemTime::now())
    }

    /// [`Queue::info`] at a given time
    pub fn info_at(&self, now: SystemTime) -> ShellInfo {
        let commands = &self.commands;
        let status = self.status_at(now);
        let shown = commands
            .iter()
            .position(Command::running)
            .or_else(|| commands.iter().position(Command::queued))
            .or_else(|| commands.iter().position(Command::ended));
        let besides = |which: fn(&Command) -> bool| {
            let n = commands
                .iter()
                .enumerate()
                .filter(|(at, command)| Some(*at) != shown && which(command))
                .count();
            u32::try_from(n).ok().filter(|n| *n > 0)
        };
        ShellInfo {
            worker: Some(self.worker.clone()),
            name: self.name.clone(),
            label: self.label.clone(),
            sandboxed: self.sandboxed(),
            busy: self.busy(),
            command: shown.map(|at| {
                let mut info = commands[at].info();
                // the wake time shows only while the shell is sleeping, and only when a length was given
                if status == WorkerStatus::Sleeping && commands[at].sleeping(now) {
                    info.wakes = commands[at].sleep.flatten().map(wall_clock);
                }
                info
            }),
            // counted only behind a running command, never beside a queued one
            queued: shown
                .filter(|at| commands[*at].running())
                .and_then(|_| besides(Command::queued)),
            uncollected: besides(Command::ended),
            status: Some(status),
        }
    }

    /// one frame of the shell's process. `place` turns the directory a
    /// command ended in into the result's `(cwd, cwd_outside)`. The lines
    /// the shell process should now get come back too (the held ones, at
    /// its first prompt)
    pub fn event(
        &mut self,
        event: Event,
        now: Instant,
        place: Place,
    ) -> (Told, Vec<String>) {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let mut told = Told::default();
        let mut up = Vec::new();
        match event {
            Event::Ready { .. } => {
                self.ready = true;
                up = std::mem::take(&mut self.held);
            }
            Event::Output { id, data } => {
                // a human's output goes up the link only: nothing collects it here
                if let Some(command) = self.commands.iter_mut().find(|command| command.id == id) {
                    if let Ok(bytes) = STANDARD.decode(&data) {
                        // its own output (stdout or stderr) wakes it; the marks go under no command's id
                        if !bytes.is_empty() {
                            command.sleep = None;
                        }
                        if command.agents() {
                            command.output.extend(bytes);
                        }
                    }
                }
            }
            Event::Sleep { id, seconds } => {
                if let Some(command) = self.commands.iter_mut().find(|command| command.id == id && command.running()) {
                    command.sleep = Some(seconds.map(|s| SystemTime::now() + Duration::from_secs(s)));
                }
            }
            Event::Wake { id } => {
                if let Some(command) = self.commands.iter_mut().find(|command| command.id == id) {
                    command.sleep = None;
                }
            }
            Event::Started { id } => {
                if let Some(command) = self.commands.iter_mut().find(|command| command.id == id) {
                    command.state = State::Running(now);
                    command.started = SystemTime::now();
                    command.sleep = None;
                }
            }
            Event::Done { id, status, cwd } => {
                let Some(at) = self.commands.iter().position(|command| command.id == id) else {
                    return (told, up);
                };
                // the shell's record stays while another resume command is queued or running on it:
                // that one was kept after this one, under the same label
                let another = self.commands.iter().any(|c| c.id != id && c.resume.is_some() && (c.queued() || c.running()));
                let command = &mut self.commands[at];
                command.state = State::Done {
                    status,
                    cwd: cwd.clone(),
                };
                command.ended = Some(SystemTime::now());
                if command.resume.is_some() && !another {
                    told.ended.extend(self.label.clone());
                }
                if !command.agents() {
                    // a human's command is not the agent's to collect: it leaves the queue at once
                    self.commands.remove(at);
                } else if let Some((call, _)) = command.waiting.clone() {
                    let mut command = self.commands.remove(at);
                    let which = || (self.name.as_str(), self.label.clone());
                    told.results
                        .push(result_in(place, which(), &mut command, &call));
                    if let Some(then) = command.then.take() {
                        told.results
                            .push(result_in(place, which(), &mut command, &then));
                    }
                }
            }
            Event::Exited { status } => {
                let note = format!("shell {} ended (status {status})", self.name);
                told.results.extend(self.gone(&note).results);
                told.notes.push(note);
            }
            Event::Unknown => {}
        }
        (told, up)
    }

    /// the agent's calls whose timeout has come: answered with the output so
    /// far, the command running on
    pub fn due(&mut self, now: Instant) -> Told {
        let mut told = Told::default();
        let (name, label) = (self.name.clone(), self.label.clone());
        for command in &mut self.commands {
            let Some((call, at)) = command.waiting.clone() else {
                continue;
            };
            if now < at {
                continue;
            }
            command.waiting = None;
            command.uncollected = true;
            told.results
                .push(partial((&name, label.clone()), command, &call));
            if let Some(then) = command.then.take() {
                told.results
                    .push(partial((&name, label.clone()), command, &then));
            }
        }
        told
    }

    /// the shell has ended (or is being stopped): every call waiting on it,
    /// and each interrupt's second call, is refused `failed`, so none of
    /// them waits forever; the commands go with the shell
    pub fn gone(&mut self, detail: &str) -> Told {
        let mut told = Told::default();
        for command in &mut self.commands {
            let calls = [command.waiting.take().map(|(call, _)| call), command.then.take()];
            for call in calls.into_iter().flatten() {
                told.results.push(refused_line(&call, Refusal::Failed, detail));
            }
        }
        self.commands.clear();
        self.held.clear();
        told
    }

    /// when the next of the agent's timeouts comes
    pub fn next_deadline(&self) -> Option<Instant> {
        self.commands
            .iter()
            .filter_map(|command| command.waiting.as_ref().map(|(_, at)| *at))
            .min()
    }
}

/// the `shell-interrupt` line for a shell process
pub fn interrupt_line() -> String {
    serde_json::to_string(&Input::Interrupt {}).expect("a shell frame is JSON")
}

/// a command's output since it was last answered, as text for the model:
/// the tail within the cap, and the bytes dropped before it; a result over
/// `RESULT_CAP_CHARS` (unless `whole`) is then cut to its head and tail. A filtered
/// command's (a `filter`, `head` or `tail`) is the lines its shell marked
/// `sent`, the first `head` and last `tail` of them, the count of the rest,
/// and, when `failed` (a non-zero exit, or a timeout), its last lines
pub fn text_of(command: &mut Command, failed: bool) -> (String, u64) {
    let bytes = std::mem::take(&mut command.output);
    let text = match (&command.filter, command.head, command.tail) {
        (None, None, None) => wire::plain_text(&bytes),
        (filter, head, tail) => filtered_text(&bytes, filter.as_deref(), (head, tail), failed),
    };
    if command.whole {
        return (text.to_string(), 0);
    }
    let (tail, dropped) = wire::capped(&text);
    let trimmed = trim_middle(tail);
    let cut = tail.len() > RESULT_CAP_CHARS && tail.chars().count() > RESULT_CAP_CHARS;
    if dropped > 0 || cut {
        log_trimmed(&command.id, text.len(), trimmed.len());
    }
    (trimmed, dropped)
}

/// the `result-trimmed` event (105113): a result cut to its head and tail
fn log_trimmed(id: &str, before: usize, after: usize) {
    tracing::info!(target: "queue", "result-trimmed: tool=run-shell command={id} bytes_before={before} bytes_after={after}");
}

/// a result longer than this is cut to its head and tail (161443)
pub const RESULT_CAP_CHARS: usize = 6000;
const HEAD_CHARS: usize = 1500;
const TAIL_CHARS: usize = 4500;

/// `text` as is when within `RESULT_CAP_CHARS`, else its first 1,500 and
/// last 4,500 characters (cut at line ends where there is one) and a note
/// of what was left out in between
pub fn trim_middle(text: &str) -> String {
    let total = text.chars().count();
    if total <= RESULT_CAP_CHARS {
        return text.to_owned();
    }
    let at = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    let mut head_end = at(HEAD_CHARS);
    if let Some(newline) = text[..head_end].rfind('\n') {
        head_end = newline + 1;
    }
    let mut tail_start = at(total - TAIL_CHARS);
    if !text[..tail_start].ends_with('\n') {
        if let Some(newline) = text[tail_start..].find('\n') {
            if tail_start + newline + 1 < text.len() {
                tail_start += newline + 1;
            }
        }
    }
    let tail_start = tail_start.max(head_end);
    let left_out = &text[head_end..tail_start];
    format!(
        "{}[... {} characters ({} lines) left out; rerun with filter, head or tail, or send the output to a file and read it with read-file lines ...]\n{}",
        &text[..head_end],
        left_out.chars().count(),
        left_out.matches('\n').count(),
        &text[tail_start..]
    )
}

/// a filtered command's output as the model gets it: each line (to its
/// `\n`) is sent if the shell wrote the sent mark in it
pub fn filtered_text(
    bytes: &[u8],
    filter: Option<&str>,
    (head, tail): (Option<u64>, Option<u64>),
    failed: bool,
) -> String {
    let (mut sent, mut all) = (Vec::new(), Vec::new());
    for raw in bytes.split_inclusive(|byte| *byte == b'\n') {
        let mark = wire::SENT_MARK;
        let marked = raw.windows(mark.len()).any(|window| window == mark);
        let line = wire::plain_text(raw);
        let line = line.strip_suffix('\n').unwrap_or(&line).to_owned();
        all.push(line.clone());
        if marked {
            sent.push(line);
        }
    }
    let not_sent = (all.len() - sent.len()) as u64;
    let sent: Vec<&str> = sent.iter().map(String::as_str).collect();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let last = failed.then(|| &all[all.len().saturating_sub(wire::FAILURE_TAIL_LINES)..]);
    // `head` and `tail` pick from the marked lines; the unmarked are counted
    // (with the filter named, when there is one)
    let mut text = wire::limited_output(&sent, head, tail);
    match filter {
        Some(filter) => text.push_str(&wire::filtered_output(&[], not_sent, filter, last)),
        None => {
            if not_sent > 0 {
                text.push_str(&wire::skipped_note(not_sent));
                text.push('\n');
            }
            text.push_str(&wire::filtered_output(&[], 0, "", last));
        }
    }
    text
}

/// the answer to an agent's call whose command runs on (or waits)
pub fn partial((shell, label): (&str, Option<String>), command: &mut Command, call: &str) -> String {
    // a timeout answers it: the failure's last lines go too
    let (output, dropped) = text_of(command, true);
    let state = match command.state {
        State::Queued => RunState::Queued,
        _ => RunState::Running,
    };
    result_line(json!({
        "type": "shell-result",
        "call": call,
        "shell": shell,
        "label": label,
        "id": command.id,
        "state": state,
        "output": output,
        "dropped": dropped,
    }))
}

/// the answer to an agent's call whose command has ended; `place` gives the
/// directory it ended in as the result names it: `(inside, outside)`
pub fn result_in(
    place: Place,
    (shell, label): (&str, Option<String>),
    command: &mut Command,
    call: &str,
) -> String {
    let failed = matches!(command.state, State::Done { status, .. } if status != 0);
    let (output, dropped) = text_of(command, failed);
    let State::Done { status, cwd } = &command.state else {
        unreachable!("an ended command")
    };
    let (cwd, cwd_outside) = place(cwd);
    result_line(json!({
        "type": "shell-result",
        "call": call,
        "shell": shell,
        "label": label,
        "id": command.id,
        "state": RunState::Done,
        "output": output,
        "dropped": dropped,
        "status": status,
        "cwd": cwd,
        "cwd_outside": cwd_outside,
    }))
}

/// a `shell-refused` line for MICA: nothing more comes for `call`
pub fn refused_line(call: &str, reason: Refusal, detail: &str) -> String {
    let request = Request::ShellRefused {
        call: call.into(),
        reason,
        detail: detail.into(),
    };
    serde_json::to_string(&request).expect("a shell-refused is JSON")
}

/// a `shell-result` line for MICA, its absent fields left out as the
/// request leaves them
pub fn result_line(mut line: Value) -> String {
    if let Some(fields) = line.as_object_mut() {
        fields.retain(|key, value| !value.is_null() && !(key == "dropped" && *value == 0));
    }
    debug_assert!(
        serde_json::from_value::<Request>(line.clone()).is_ok(),
        "a shell-result is a request"
    );
    line.to_string()
}

#[cfg(test)]
mod tests;
