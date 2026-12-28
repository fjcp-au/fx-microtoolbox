//! One shell's conversation with the harness: the frames it sends down and
//! the ones it answers (docs/shells.md in fx-microprotocol), apart from the
//! pseudo-terminal itself (`Terminal`: shell.rs's real one, the tests' fake)
//!
//! - the terminal's bytes go down as `shell-output`, all of them, in order;
//!   those between a command's output-start and end marks (OSC 133 C and D)
//!   carry its `id`
//! - the shell integration's marks (`INIT`, run by bash) say where each
//!   part is: at the end of every command, OSC 7 (the working directory),
//!   then D with the exit status, then A, the prompt's start; B ends the
//!   prompt; C starts a command's output
//! - `shell-ready` at the first prompt; until then the commands wait
//! - one command at a time: a `shell-run` waits in the queue while another
//!   runs, and starts once the prompt is drawn (B)

use std::collections::VecDeque;
use std::io::Write;

use microprotocol as tp;
use microprotocol_util as tpu;
use microprotocol::shell::{command_mark_bytes, mark_bytes, Event, Input, Kind, Origin, Stdin, AGENT_COMMAND_SGR, SENT_MARK};

use super::colour::Decolour;
use super::filter::Judge;
use super::split::split_commands;
use crate::viewer::read::base64;

/// what goes before and after a command's text, by who ran it
fn command_sgr(origin: Origin) -> (&'static str, &'static str) {
    match origin {
        Origin::Agent => (AGENT_COMMAND_SGR, "\x1b[0m"),
        _ => ("", ""),
    }
}

/// the most bytes of an unfinished escape sequence held back for the next
/// read; past it they go down as they are
const CARRY_LIMIT: usize = 4096;

/// the shell integration, run by bash on its first line (shell.rs sends it
/// on the command pipe, fd 3): the user's own login config first, as a
/// terminal's login bash reads it, then the marks. Commands come the same
/// way: `RUN_LINE` on the terminal, their fields on the pipe (folder, stdin,
/// the agent's identity as a count then a name and value each, the first
/// command, how many more follow, those). The identity is set for that
/// command and unset when a run has none (`__fx_env`): values are data, read
/// whole and exported, never evaluated, and never shown
pub const INIT: &str = r#"export -n PS1 PROMPT_COMMAND 2>/dev/null
__fx_path=$PATH
if [ -r /etc/profile ]; then . /etc/profile; fi
# /etc/profile runs path_helper, which puts the system folders first: the
# harness's PATH is what the shell starts with, and the user's own profile
# (next) adds to it from there
PATH=$__fx_path; unset __fx_path
if [ -r ~/.bash_profile ]; then . ~/.bash_profile
elif [ -r ~/.bash_login ]; then . ~/.bash_login
elif [ -r ~/.profile ]; then . ~/.profile
fi
HISTIGNORE="${HISTIGNORE:+$HISTIGNORE:}[ ]__fx_*"
__fx_prompt() {
  case $PS1 in *'133;B'*) ;; *) PS1="$PS1"'\[\033]133;B\007\]' ;; esac
  { printf '\033]7719;end\007' >&4; } 2>/dev/null
  printf '\033]7;file://%s%s\007\033]133;D;%s\007\033]133;A\007' "${HOSTNAME:-localhost}" "$(builtin pwd -P)" "$__fx_status"
}
__fx_more=0
__fx_env() {
  unset MICA_AGENT MICA_CONVERSATION MICA_AGENT_TMP MICA_CONVERSATION_TMP MICA_HOME MICA_MICROAGENT_CONFIG
  IFS= read -r -d '' __fx_n <&3 || return 70
  while [ "$__fx_n" -gt 0 ]; do
    IFS= read -r -d '' __fx_k <&3 && IFS= read -r -d '' __fx_v <&3 || return 70
    export "$__fx_k=$__fx_v"
    __fx_n=$((__fx_n - 1))
  done
}
__fx_take() {
  while [ "$__fx_more" -gt 0 ]; do IFS= read -r -d '' __fx_junk <&3; __fx_more=$((__fx_more - 1)); done
  IFS= read -r -d '' __fx_dir <&3 && IFS= read -r -d '' __fx_in <&3 && __fx_env && IFS= read -r -d '' __fx_cmd <&3 && IFS= read -r -d '' __fx_more <&3 || return 70
  history -s "$__fx_cmd"
  printf '\033]133;C\007'
  if [ -n "$__fx_dir" ]; then builtin cd -- "$__fx_dir" || return; fi
}
__fx_next() {
  IFS= read -r -d '' __fx_cmd <&3 || return 70
  __fx_more=$((__fx_more - 1))
  { printf '\033]7719;end\007' >&4; } 2>/dev/null
  printf '\033]7718;next\007'
}
__fx_ret() { return "$1"; }
PROMPT_COMMAND="__fx_status=\${__fx_rc:-\$?}; __fx_rc=${PROMPT_COMMAND:+; $PROMPT_COMMAND}; __fx_prompt"
"#;

/// the same integration for zsh: the same marks and the same command pipe.
/// zsh with `--no-rcs` reads nothing but /etc/zshenv, so the user's login
/// config is read here, in a login shell's order (less /etc/zshrc, which
/// only binds keys for a line editor this shell doesn't have); /etc/zprofile
/// runs `path_helper` as /etc/profile does, so `PATH` is put back after it
pub const INIT_ZSH: &str = r#"__fx_path=$PATH
if [ -r /etc/zprofile ]; then . /etc/zprofile; fi
PATH=$__fx_path; unset __fx_path
if [ -r ${ZDOTDIR:-$HOME}/.zshenv ]; then . ${ZDOTDIR:-$HOME}/.zshenv; fi
for __fx_file in .zprofile .zshrc .zlogin; do
  if [ -r ${ZDOTDIR:-$HOME}/$__fx_file ]; then . ${ZDOTDIR:-$HOME}/$__fx_file; fi
done; unset __fx_file
PROMPT_EOL_MARK=''
__fx_first() { __fx_status=$? }
__fx_prompt() {
  case $PROMPT in *'133;B'*) ;; *) PROMPT="$PROMPT"$'%{\e]133;B\a%}' ;; esac
  { printf '\033]7719;end\007' >&4; } 2>/dev/null
  printf '\033]7;file://%s%s\007\033]133;D;%s\007\033]133;A\007' "${HOST:-localhost}" "$(builtin pwd -P)" "$__fx_status"
}
__fx_more=0
__fx_env() {
  unset MICA_AGENT MICA_CONVERSATION MICA_AGENT_TMP MICA_CONVERSATION_TMP MICA_HOME MICA_MICROAGENT_CONFIG
  IFS= read -r -d '' __fx_n <&3 || return 70
  while [ "$__fx_n" -gt 0 ]; do
    IFS= read -r -d '' __fx_k <&3 && IFS= read -r -d '' __fx_v <&3 || return 70
    export "$__fx_k=$__fx_v"
    __fx_n=$((__fx_n - 1))
  done
}
__fx_take() {
  while [ "$__fx_more" -gt 0 ]; do IFS= read -r -d '' __fx_junk <&3; __fx_more=$((__fx_more - 1)); done
  IFS= read -r -d '' __fx_dir <&3 && IFS= read -r -d '' __fx_in <&3 && __fx_env && IFS= read -r -d '' __fx_cmd <&3 && IFS= read -r -d '' __fx_more <&3 || return 70
  print -s -- "$__fx_cmd"
  printf '\033]133;C\007'
  if [ -n "$__fx_dir" ]; then builtin cd -- "$__fx_dir" || return; fi
}
__fx_next() {
  IFS= read -r -d '' __fx_cmd <&3 || return 70
  __fx_more=$((__fx_more - 1))
  { printf '\033]7719;end\007' >&4; } 2>/dev/null
  printf '\033]7718;next\007'
}
__fx_ret() { return "$1"; }
precmd_functions=(__fx_first $precmd_functions __fx_prompt)
"#;

/// whether this shell is a zsh (by its file name)
pub fn is_zsh(shell: &str) -> bool {
    std::path::Path::new(shell).file_name().is_some_and(|n| n == "zsh")
}

/// the integration, and the arguments that start the shell interactive on a
/// terminal with no line editor and no rc files of its own
pub fn integration_for(shell: &str) -> (&'static str, &'static [&'static str]) {
    match is_zsh(shell) {
        true => (INIT_ZSH, &["--no-rcs", "-o", "no_zle", "-o", "histignorespace", "-o", "no_prompt_sp", "-o", "no_prompt_cr", "-i"]),
        false => (INIT, &["--noprofile", "--norc", "--noediting", "-i"]),
    }
}

/// the line that starts bash's integration (its first, with nothing yet
/// drawn: `PS1` and `PROMPT_COMMAND` start empty); its leading space keeps
/// it out of the history (`HISTCONTROL=ignorespace`)
pub const BOOT_LINE: &[u8] = b" IFS= read -r -d '' __fx_init <&3 && eval \"$__fx_init\"\n";

/// the line that runs the next command: its fields from the pipe, then the
/// command itself at the top level, so a `cd`, a variable or an activated
/// venv carries to the next; the agent's with no keyboard (`</dev/null`).
/// Never echoed, never in the history (`HISTIGNORE`, `INIT`).
/// The command's stderr goes to fd 4, the second terminal's slave (and fd 4
/// is closed for the command itself)
pub const RUN_LINE: &[u8] = b" __fx_take && { while :; do __fx_rc=130; if [ \"$__fx_in\" = none ]; then eval \"$__fx_cmd\" </dev/null 2>&4 3<&- 4>&-; else eval \"$__fx_cmd\" 2>&4 3<&- 4>&-; fi; __fx_rc=$?; [ \"$__fx_rc\" -eq 0 ] && [ \"$__fx_more\" -gt 0 ] && __fx_next || break; done; __fx_ret \"$__fx_rc\"; }\n";

/// the shell's fd for the second terminal, where each command's stderr goes
pub const ERR_FD: i32 = 4;

/// what the prompt writes on the second terminal, before its end mark: all
/// the command's stderr is before it
pub const ERR_END: &[u8] = b"\x1b]7719;end\x07";

/// the pseudo-terminal, as the session drives it
pub trait Terminal {
    /// bytes to the terminal, as typed
    fn write(&mut self, bytes: &[u8]);
    /// a command's fields, on the command pipe
    fn send(&mut self, record: Vec<u8>);
    /// the terminal's echo: off at the prompt (the session shows the
    /// command), on while a command runs (for the human's keys)
    fn set_echo(&mut self, on: bool);
    /// drop what was typed and not read: keys left over from a command
    /// must never reach the prompt as a command line
    fn flush_input(&mut self);
    /// the human's keys: to the terminal, and where a program reads them
    fn type_keys(&mut self, bytes: &[u8]) {
        self.write(bytes);
    }
    fn resize(&mut self, rows: u16, cols: u16);
    /// a signal to the foreground process group, unless it is the shell's own;
    /// whether one was sent
    fn signal_foreground(&mut self, signal: i32) -> bool;
}

/// a shell integration mark
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mark {
    /// OSC 133 A: the prompt starts
    Prompt,
    /// OSC 133 B: the prompt ends
    PromptEnd,
    /// OSC 133 C: the command's output starts
    Output,
    /// OSC 133 D: the command ended, with its status
    End(Option<i64>),
    /// OSC 7: the working directory
    Cwd(String),
    /// OSC 7718: the next top-level command of a run is about to start
    Next,
    /// OSC 7717 sleep: the command says it will sleep, for this many seconds if it said
    Sleep(Option<u64>),
    /// OSC 7717 wake
    Wake,
}

/// a piece of the terminal's stream: bytes, or a mark (its own bytes kept)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Bytes(Vec<u8>),
    Mark(Mark, Vec<u8>),
    /// (made by the session) show the run's next command here
    Show,
}

/// what an OSC's payload marks, if anything
fn mark_of(payload: &[u8]) -> Option<Mark> {
    let text = std::str::from_utf8(payload).ok()?;
    if text == "7718;next" {
        return Some(Mark::Next);
    }
    if let Some(rest) = text.strip_prefix("7717;") {
        return match microprotocol::shell::parse_sleep_text(rest)? {
            microprotocol::shell::Sleep::Sleeping { seconds } => Some(Mark::Sleep(seconds)),
            microprotocol::shell::Sleep::Wake => Some(Mark::Wake),
        };
    }
    if let Some(rest) = text.strip_prefix("133;") {
        let mut parts = rest.split(';');
        return match parts.next()? {
            "A" => Some(Mark::Prompt),
            "B" => Some(Mark::PromptEnd),
            "C" => Some(Mark::Output),
            "D" => Some(Mark::End(parts.next().and_then(|s| s.trim().parse().ok()))),
            _ => None,
        };
    }
    let url = text.strip_prefix("7;file://")?;
    // the host, then the path (percent-encoded, as some shells send it)
    let path = &url[url.find('/')?..];
    Some(Mark::Cwd(percent_decoded(path)))
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match (bytes[i], bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// splits the terminal's stream into bytes and marks, an escape sequence
/// cut between two reads held back until the rest comes
#[derive(Default)]
pub struct Scanner {
    carry: Vec<u8>,
}

impl Scanner {
    pub fn feed(&mut self, data: &[u8]) -> Vec<Piece> {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(data);
        let mut pieces = Vec::new();
        let mut text_start = 0;
        let mut i = 0;
        while i < buf.len() {
            if buf[i] != 0x1b {
                i += 1;
                continue;
            }
            // an ESC: an OSC (ESC ]) ends at BEL or ESC \
            match buf.get(i + 1) {
                None => {
                    self.hold(&mut pieces, &buf, text_start, i);
                    return pieces;
                }
                Some(b']') => {}
                Some(_) => {
                    i += 1;
                    continue;
                }
            }
            let body = i + 2;
            let end = (body..buf.len()).find_map(|j| match buf[j] {
                0x07 => Some(Some((j, j + 1))),
                0x1b => Some(match buf.get(j + 1) {
                    Some(b'\\') => Some((j, j + 2)),
                    // cut short: ESC at the end may be the start of its ST
                    None => None,
                    // another sequence: this one was never ended
                    Some(_) => Some((j, j)),
                }),
                _ => None,
            });
            let (payload_end, after) = match end {
                Some(Some(found)) => found,
                _ => {
                    self.hold(&mut pieces, &buf, text_start, i);
                    return pieces;
                }
            };
            if let Some(mark) = (after > payload_end).then(|| mark_of(&buf[body..payload_end])).flatten() {
                if text_start < i {
                    pieces.push(Piece::Bytes(buf[text_start..i].to_vec()));
                }
                pieces.push(Piece::Mark(mark, buf[i..after].to_vec()));
                text_start = after;
            }
            i = after.max(i + 1);
        }
        if text_start < buf.len() {
            pieces.push(Piece::Bytes(buf[text_start..].to_vec()));
        }
        pieces
    }

    /// the bytes up to `from` go down; from it on, they wait for the rest
    /// of their sequence (unless too many wait)
    fn hold(&mut self, pieces: &mut Vec<Piece>, buf: &[u8], text_start: usize, from: usize) {
        let cut = if buf.len() - from > CARRY_LIMIT { buf.len() } else { from };
        if text_start < cut {
            pieces.push(Piece::Bytes(buf[text_start..cut].to_vec()));
        }
        self.carry = buf[cut..].to_vec();
    }
}

/// base64 (the standard alphabet, padded or not) to bytes; None if it isn't
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let digits = text.trim_end_matches('=').as_bytes();
    if digits.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() * 3 / 4);
    for group in digits.chunks(4) {
        let mut n = 0u32;
        for (k, c) in group.iter().enumerate() {
            n |= value(*c)? << (18 - 6 * k);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..group.len() - 1]);
    }
    Some(out)
}

struct Run {
    id: String,
    command: String,
    origin: Origin,
    stdin: Stdin,
    cwd: String,
    /// the regex of a filtered run, as given
    filter: Option<String>,
    /// the lines the model gets, first and last N (0 or none: no limit); a run with either is filtered
    head: Option<u64>,
    tail: Option<u64>,
    /// the agent's identity for this command (only the names in `IDENTITY_VARS`), in name order
    env: Vec<(String, String)>,
}

/// the variables a `Run`'s `env` may set; the integration unsets all of them before each command
pub const IDENTITY_VARS: [&str; 6] =
    [tpu::AGENT_ENV_VAR, tpu::CONVERSATION_ENV_VAR, tpu::AGENT_TMP_ENV_VAR, tpu::CONVERSATION_TMP_ENV_VAR, HOME_ENV_VAR,
     tpu::locations::MICROAGENT_CONFIG_ENV_VAR];

/// the agent's home directory, an absolute path (docs/2026-11-27-agent-home-design.md in fx-agents-arch): sent per command like the
/// rest of the identity, so `cd "$MICA_HOME"` goes home from any shell
pub const HOME_ENV_VAR: &str = "MICA_HOME";

/// the command running now
struct Running {
    id: String,
    /// its output-start mark came: the bytes are its
    output: bool,
    /// its end mark came, with this status: done at the next prompt
    status: Option<i64>,
    /// where it came from, for the marks of its later commands
    origin: Origin,
    /// its top-level commands not yet started (each shown as it starts)
    rest: VecDeque<String>,
    /// a filtered command's judge of its output lines
    judge: Option<Judge>,
    /// the agent's command has `$/` at the start of a word: its output ends with the hint line
    hint: bool,
}

pub struct Shell<W: Write, T: Terminal> {
    out: W,
    term: T,
    scanner: Scanner,
    /// at its first prompt yet
    ready: bool,
    /// the working directory, as the shell last said (OSC 7)
    cwd: String,
    queue: VecDeque<Run>,
    running: Option<Running>,
    /// the prompt is being drawn (between A and B): no command starts
    drawing: bool,
    /// the last prompt's bytes, to draw again when a `cd` comes first
    prompt: Vec<u8>,
    /// the output waiting to go down: its id, its bytes
    pending: (String, Vec<u8>),
    /// what the last mark said the rows are
    kind: Option<Kind>,
    /// the terminal's pieces not acted on yet (held while `awaiting`)
    backlog: VecDeque<Piece>,
    /// the second terminal is read: a command's end holds the first until
    /// its stderr is in (`ERR_END`)
    sync: bool,
    /// the ends of stderr that came, and those the first terminal's marks
    /// (a command's end, the next command's start) need before going on
    err_seen: usize,
    err_need: usize,
    /// stderr read ahead of the first terminal's marks: each piece with the number of ends before it (the command it belongs to is the one after)
    err_held: VecDeque<(usize, Vec<u8>)>,
    /// the start of an end cut between two reads, waiting for the rest
    err_tail: Vec<u8>,
    /// holding the first terminal's pieces for the second's end
    awaiting: bool,
    /// the colour out of each terminal's bytes, before anything else sees them
    out_colour: Decolour,
    err_colour: Decolour,
    /// a ^C went to the running command, and the process loop has not yet
    /// started its clock for it
    interrupted: bool,
    /// the signals sent since, for a command that ignored ^C
    escalated: usize,
}

impl<W: Write, T: Terminal> Shell<W, T> {
    pub fn new(out: W, term: T, cwd: &str) -> Self {
        Shell { out, term, scanner: Scanner::default(), ready: false, cwd: cwd.into(), queue: VecDeque::new(), running: None,
                drawing: true, prompt: Vec::new(), pending: (String::new(), Vec::new()), kind: None, backlog: VecDeque::new(),
                sync: false, err_seen: 0, err_need: 0, err_held: VecDeque::new(), err_tail: Vec::new(), awaiting: false,
                out_colour: Decolour::default(), err_colour: Decolour::default(), interrupted: false, escalated: 0 }
    }

    /// a second terminal carries the commands' stderr: keep the order with
    /// the first
    pub fn with_stderr(mut self) -> Self {
        self.sync = true;
        self
    }

    /// holding the terminal's output for the second's
    pub fn waiting(&self) -> bool {
        self.awaiting
    }

    /// a ^C went down since this was last asked (the loop starts its clock)
    pub fn take_interrupted(&mut self) -> bool {
        std::mem::take(&mut self.interrupted)
    }

    /// a command is running and not yet ended
    pub fn running(&self) -> bool {
        self.running.as_ref().is_some_and(|r| r.status.is_none())
    }

    /// the command ignored ^C: SIGTERM to the foreground group, then SIGKILL;
    /// whether to try again later
    pub fn escalate(&mut self) -> std::io::Result<bool> {
        let (signal, name) = match self.escalated {
            0 => (libc::SIGTERM, "SIGTERM"),
            _ => (libc::SIGKILL, "SIGKILL"),
        };
        self.escalated += 1;
        if self.term.signal_foreground(signal) {
            let note = format!("\r\n[shell-interrupt: the command did not end on ^C: sent {name}]\r\n");
            let id = self.owner();
            self.push(&id, note.as_bytes())?;
            self.flush()?;
        }
        Ok(self.escalated < 2)
    }

    /// the second terminal's end never came: go on without it
    pub fn stop_waiting(&mut self) -> std::io::Result<()> {
        self.awaiting = false;
        self.err_seen = self.err_need;
        let tail = std::mem::take(&mut self.err_tail);
        self.err_text(&tail)?;
        self.process()
    }

    /// a mark of what the rows are now, when that changes
    fn set_kind(&mut self, id: &str, kind: Kind) -> std::io::Result<()> {
        if self.kind == Some(kind) {
            return Ok(());
        }
        self.kind = Some(kind);
        self.push(id, &mark_bytes(kind))
    }

    fn emit(&mut self, event: &Event) -> std::io::Result<()> {
        let line = serde_json::to_string(event).map_err(std::io::Error::other)?;
        writeln!(self.out, "{line}")?;
        self.out.flush()
    }

    /// the output held so far, down
    fn flush(&mut self) -> std::io::Result<()> {
        let (id, bytes) = std::mem::take(&mut self.pending);
        if bytes.is_empty() {
            return Ok(());
        }
        self.emit(&Event::Output { id, data: base64(&bytes) })
    }

    /// bytes for `id` (empty: no command's), after those held
    fn push(&mut self, id: &str, bytes: &[u8]) -> std::io::Result<()> {
        if self.pending.0 != id {
            self.flush()?;
            self.pending.0 = id.into();
        }
        self.pending.1.extend_from_slice(bytes);
        Ok(())
    }

    /// whose the terminal's bytes are now
    fn owner(&self) -> String {
        self.running.as_ref().filter(|r| r.output && r.status.is_none()).map(|r| r.id.clone()).unwrap_or_default()
    }

    /// what the terminal wrote: down as `shell-output`, the marks acted on
    pub fn output(&mut self, data: &[u8]) -> std::io::Result<()> {
        let pieces = self.scanner.feed(&self.out_colour.strip(data));
        self.backlog.extend(pieces);
        self.process()
    }

    /// what the second terminal wrote: a command's stderr, down in its place
    pub fn output_err(&mut self, data_in: &[u8]) -> std::io::Result<()> {
        let mut data = std::mem::take(&mut self.err_tail);
        data.extend_from_slice(&self.err_colour.strip(data_in));
        let mut rest = &data[..];
        // the text before an end goes down first; what the end lets go comes before the text after it
        while let Some(at) = rest.windows(ERR_END.len()).position(|w| w == ERR_END) {
            self.err_text(&rest[..at])?;
            rest = &rest[at + ERR_END.len()..];
            self.err_seen += 1;
            if self.err_seen >= self.err_need {
                self.awaiting = false;
            }
            self.process()?;
        }
        // an end cut between two reads: its start waits for the rest
        let keep = (1..ERR_END.len()).rev().find(|n| rest.ends_with(&ERR_END[..*n])).unwrap_or(0);
        self.err_text(&rest[..rest.len() - keep])?;
        self.err_tail = rest[rest.len() - keep..].to_vec();
        self.process()
    }

    fn err_text(&mut self, text: &[u8]) -> std::io::Result<()> {
        if text.is_empty() {
            return Ok(());
        }
        // past an end whose mark the main terminal has not yet reached: the next command's, so it waits for that command to be shown
        if self.sync && (self.err_seen > self.err_need || !self.err_held.is_empty()) {
            let after = self.err_seen;
            match self.err_held.back_mut() {
                Some((ends, held)) if *ends == after => held.extend_from_slice(text),
                _ => self.err_held.push_back((after, text.to_vec())),
            }
            return Ok(());
        }
        self.err_now(text)
    }

    fn err_now(&mut self, text: &[u8]) -> std::io::Result<()> {
        let owner = self.running.as_ref().filter(|r| r.output).map(|r| r.id.clone()).unwrap_or_default();
        self.set_kind(&owner, Kind::Stderr)?;
        let text = self.judged(&owner, true, text.to_vec());
        self.push(&owner, &text)
    }

    /// a command's output bytes as they go down: a filtered command's lines that matched get the sent mark
    fn judged(&mut self, owner: &str, stderr: bool, bytes: Vec<u8>) -> Vec<u8> {
        match self.running.as_mut() {
            Some(Running { id, judge: Some(judge), .. }) if !owner.is_empty() && id == owner => judge.judge(stderr, &bytes),
            _ => bytes,
        }
    }

    fn process(&mut self) -> std::io::Result<()> {
        while !self.awaiting {
            let Some(piece) = self.backlog.pop_front() else { break };
            match piece {
                Piece::Bytes(bytes) => {
                    if self.drawing {
                        self.prompt.extend_from_slice(&bytes);
                    }
                    let owner = self.owner();
                    if self.kind == Some(Kind::Stderr) {
                        self.set_kind(&owner, Kind::Stdout)?;
                    }
                    let bytes = self.judged(&owner, false, bytes);
                    self.push(&owner, &bytes)?;
                }
                Piece::Mark(mark, bytes) => {
                    // a mark's own bytes are no command's; the next-command mark is ours alone
                    if mark != Mark::Next {
                        self.push("", &bytes)?;
                    }
                    self.mark(mark)?;
                }
                Piece::Show => {
                    self.show_next()?;
                    self.release_err()?;
                }
            }
        }
        self.release_err()?;
        self.flush()
    }

    fn release_err(&mut self) -> std::io::Result<()> {
        // a piece goes down once the first terminal has reached the command it belongs to
        while self.err_held.front().is_some_and(|(ends, _)| *ends <= self.err_need) {
            let (_, held) = self.err_held.pop_front().unwrap_or_default();
            self.err_now(&held)?;
        }
        Ok(())
    }

    fn mark(&mut self, mark: Mark) -> std::io::Result<()> {
        match mark {
            Mark::Cwd(path) => self.cwd = path,
            Mark::Output => {
                if let Some(running) = self.running.as_mut() {
                    running.output = true;
                    let id = running.id.clone();
                    // a head-capped run (no tail) is cut after its first lines: the hint goes first, marked sent,
                    // and spends one of them, so it is not cut off at the end
                    let first = match running.judge.as_mut() {
                        Some(judge) if running.hint && judge.head_only() => {
                            judge.spend();
                            running.hint = false;
                            true
                        }
                        _ => false,
                    };
                    self.term.set_echo(true);
                    self.set_kind(&id, Kind::Stdout)?;
                    if first {
                        let mut line = crate::session::DOLLAR_SLASH_HINT.as_bytes().to_vec();
                        line.extend_from_slice(b"\r");
                        line.extend_from_slice(SENT_MARK);
                        line.extend_from_slice(b"\n");
                        self.push(&id, &line)?;
                    }
                }
            }
            Mark::End(status) => {
                if let Some(running) = self.running.as_mut().filter(|r| r.status.is_none()) {
                    running.status = Some(status.unwrap_or(0));
                }
                // its stderr first: the rest of the terminal's output waits
                self.err_need += 1;
                self.awaiting = self.sync && self.err_seen < self.err_need;
                // the last command's own stderr, read ahead of this mark and held: down before its `Done`
                self.release_err()?;
            }
            Mark::Sleep(seconds) => {
                // only a command's own, between its start and its end
                if let Some(id) = self.running.as_ref().filter(|r| r.output && r.status.is_none()).map(|r| r.id.clone()) {
                    self.flush()?;
                    self.emit(&Event::Sleep { id, seconds })?;
                }
            }
            Mark::Wake => {
                if let Some(id) = self.running.as_ref().filter(|r| r.output && r.status.is_none()).map(|r| r.id.clone()) {
                    self.flush()?;
                    self.emit(&Event::Wake { id })?;
                }
            }
            Mark::Next => {
                // the line that slept is over: its sleep ends here (a stray wake is ignored above)
                if let Some(id) = self.running.as_ref().filter(|r| r.output && r.status.is_none()).map(|r| r.id.clone()) {
                    self.flush()?;
                    self.emit(&Event::Wake { id })?;
                }
                // the last command's stderr first, then the next one is shown
                self.err_need += 1;
                self.awaiting = self.sync && self.err_seen < self.err_need;
                self.backlog.push_front(Piece::Show);
            }
            Mark::Prompt => {
                self.flush()?;
                // a filtered command's last lines, with no newline, are judged as it ends
                if let Some((id, marks)) = self.running.as_mut().and_then(|r| Some((r.id.clone(), r.judge.as_mut()?.finish()))) {
                    self.push(&id, &marks)?;
                    self.flush()?;
                }
                (self.drawing, self.prompt) = (true, Vec::new());
                self.term.set_echo(false);
                if !self.ready {
                    self.ready = true;
                    let cwd = self.cwd.clone();
                    self.emit(&Event::Ready { cwd })?;
                } else if let Some(status) = self.running.as_ref().and_then(|r| r.status) {
                    self.escalated = 0;
                    // an agent's `$/` slip: the hint ends its output (a filtered run's, marked sent so the model gets it)
                    if let Some((id, filtered)) = self.running.as_ref().filter(|r| r.hint).map(|r| (r.id.clone(), r.judge.is_some())) {
                        let mut line = format!("\r\n{}", crate::session::DOLLAR_SLASH_HINT).into_bytes();
                        if filtered {
                            line.extend_from_slice(b"\r");
                            line.extend_from_slice(SENT_MARK);
                            line.extend_from_slice(b"\n");
                        } else {
                            line.extend_from_slice(b"\r\n");
                        }
                        self.push(&id, &line)?;
                        self.flush()?;
                    }
                    let id = self.running.take().map(|r| r.id).unwrap_or_default();
                    self.term.flush_input();
                    let cwd = self.cwd.clone();
                    self.emit(&Event::Done { id, status, cwd })?;
                }
                self.set_kind("", Kind::Prompt)?;
            }
            Mark::PromptEnd => {
                self.drawing = false;
                self.start()?;
            }
        }
        Ok(())
    }

    /// show the next top-level command of the run, as typed, and its output
    /// under it
    fn show_next(&mut self) -> std::io::Result<()> {
        let Some(running) = self.running.as_mut() else { return Ok(()) };
        let Some(text) = running.rest.pop_front() else { return Ok(()) };
        let (origin, id, filtered) = (running.origin, running.id.clone(), running.judge.is_some());
        let (open, close) = command_sgr(origin);
        let mut shown = command_mark_bytes(Some(origin), filtered);
        shown.extend_from_slice(format!("{open}{}{close}\r\n", text.replace('\n', "\r\n")).as_bytes());
        self.kind = Some(Kind::Command { origin: Some(origin) });
        self.push("", &shown)?;
        self.set_kind(&id, Kind::Stdout)
    }

    /// start the next command, if the shell is at a drawn prompt
    fn start(&mut self) -> std::io::Result<()> {
        if !self.ready || self.drawing || self.running.is_some() {
            return Ok(());
        }
        let Some(run) = self.queue.pop_front() else { return Ok(()) };
        self.flush()?;
        self.emit(&Event::Started { id: run.id.clone() })?;
        if run.command.contains('\0') || run.cwd.contains('\0') || run.env.iter().any(|(_, value)| value.contains('\0')) {
            let message = format!("{}: a command can't hold a NUL byte\r\n", tp::TOOLBOX_BIN);
            self.emit(&Event::Output { id: run.id.clone(), data: base64(message.as_bytes()) })?;
            let cwd = self.cwd.clone();
            self.emit(&Event::Done { id: run.id, status: 2, cwd })?;
            return self.start();
        }
        // shown as typed at the prompt; a `cd` first when the shell is elsewhere
        let limited = run.head.unwrap_or(0) > 0 || run.tail.unwrap_or(0) > 0;
        let judge = match (run.filter.is_some() || limited)
            .then(|| Judge::new(run.filter.as_deref(), run.head, run.tail))
            .transpose()
        {
            Ok(judge) => judge,
            Err(e) => {
                // refused, never run unfiltered
                let message = format!("{}: the filter is not a valid regex, so the command did not run: {e}\r\n", tp::TOOLBOX_BIN);
                self.emit(&Event::Output { id: run.id.clone(), data: base64(message.as_bytes()) })?;
                let cwd = self.cwd.clone();
                self.emit(&Event::Done { id: run.id, status: 2, cwd })?;
                return self.start();
            }
        };
        let command_mark = command_mark_bytes(Some(run.origin), judge.is_some());
        let (open, close) = command_sgr(run.origin);
        let mut commands = split_commands(&run.command);
        let first = commands.remove(0);
        let mut shown = command_mark.clone();
        let dir = match run.cwd.is_empty() || run.cwd == self.cwd {
            true => String::new(),
            false => {
                shown.extend_from_slice(format!("{open}cd {}{close}\r\n", crate::session::sh_quote(&run.cwd)).as_bytes());
                shown.extend_from_slice(&mark_bytes(Kind::Prompt));
                shown.extend_from_slice(&self.prompt);
                shown.extend_from_slice(&command_mark);
                run.cwd.clone()
            }
        };
        self.kind = Some(Kind::Command { origin: Some(run.origin) });
        shown.extend_from_slice(open.as_bytes());
        shown.extend_from_slice(first.replace('\n', "\r\n").as_bytes());
        shown.extend_from_slice(close.as_bytes());
        shown.extend_from_slice(b"\r\n");
        self.emit(&Event::Output { id: String::new(), data: base64(&shown) })?;
        let stdin = match run.stdin {
            Stdin::None => "none",
            Stdin::Terminal => "terminal",
        };
        let mut record = Vec::new();
        let more = commands.len().to_string();
        let env_count = run.env.len().to_string();
        // the fields: folder, stdin, the identity (a count, then name and value each), the first command, how many follow, those
        let identity = run.env.iter().flat_map(|(name, value)| [name.as_str(), value.as_str()]);
        let fields = [dir.as_str(), stdin, env_count.as_str()].into_iter().chain(identity)
            .chain([first.as_str(), more.as_str()]).chain(commands.iter().map(String::as_str));
        for field in fields {
            record.extend_from_slice(field.as_bytes());
            record.push(0);
        }
        (self.err_seen, self.err_need) = (0, 0);
        self.err_held.clear();
        self.term.flush_input();
        self.term.send(record);
        self.term.write(RUN_LINE);
        let hint = run.origin == Origin::Agent && crate::session::dollar_slash_slip(&run.command);
        self.running = Some(Running { id: run.id, output: false, status: None, origin: run.origin, rest: commands.into(), judge, hint });
        Ok(())
    }

    /// one frame from the harness; anything else is refused, on stderr
    pub fn input(&mut self, line: &str) -> std::io::Result<()> {
        match serde_json::from_str::<Input>(line) {
            Ok(Input::Run { id, command, origin, stdin, cwd, filter, head, tail, env }) => {
                // only the agent's identity is taken; any other name is ignored
                let env = env.into_iter().filter(|(name, _)| IDENTITY_VARS.contains(&name.as_str())).collect();
                self.queue.push_back(Run { id, command, origin, stdin, cwd, filter, head, tail, env });
                self.start()
            }
            Ok(Input::Interrupt {}) => {
                // ^C, as typed: the terminal sends SIGINT to its foreground group
                if self.running.is_some() {
                    self.interrupted = true;
                    self.term.write(b"\x03");
                }
                Ok(())
            }
            Ok(Input::Cancel { id }) => {
                // queued: dropped, never started, answered as an interrupted command
                if let Some(at) = self.queue.iter().position(|run| run.id == id) {
                    self.queue.remove(at);
                    self.flush()?;
                    let cwd = self.cwd.clone();
                    return self.emit(&Event::Done { id, status: 130, cwd });
                }
                // running: a ^C, as shell-interrupt; ended or unknown: nothing
                if self.running.as_ref().is_some_and(|r| r.id == id && r.status.is_none()) {
                    self.interrupted = true;
                    self.term.write(b"\x03");
                }
                Ok(())
            }
            Ok(Input::Input { data }) => {
                match unbase64(&data) {
                    Some(bytes) if self.running.is_some() => self.term.type_keys(&bytes),
                    Some(_) => {} // idle: dropped
                    None => tracing::warn!(target: "shell", "refused a shell-input that isn't base64"),
                }
                Ok(())
            }
            Ok(Input::Resize { rows, cols }) => {
                self.term.resize(rows, cols);
                Ok(())
            }
            Err(e) => {
                if !line.trim().is_empty() {
                    tracing::warn!(target: "shell", "refused a frame: {e}");
                }
                Ok(())
            }
        }
    }

    /// the shell ended: the rest of its output, then `shell-exited`
    pub fn exited(&mut self, status: i64) -> std::io::Result<()> {
        self.stop_waiting()?;
        self.flush()?;
        self.emit(&Event::Exited { status })
    }
}
