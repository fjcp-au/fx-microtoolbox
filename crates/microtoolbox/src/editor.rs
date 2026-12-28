//! The open-file-editor process: it holds the text of one file for a human's
//! editor (an editor session of fx-macroharness), from inside a sandbox:
//! applies the writer's edits, autosaves, and takes in or merges changes
//! made on disk (docs/editor-protocol.md in fx-microprotocol).
//!
//! ```text
//! fx-microtoolbox --open-file-editor <path relative to the microspace root> --microspace <absolute root>
//! ```
//!
//! With `--profile` it prints the seatbelt profile it would run under, and stops.
//!
//! Frames are JSON lines: down on stdout, up on stdin (editor/session.rs);
//! it ends when stdin closes, saving first what waits, or on SIGTERM.
//!
//! It runs in two steps:
//!
//! - **outside the sandbox, the supervisor:** it finds the microspace's rule
//!   chain (or `--rules`), works out what the editor may write --- the file,
//!   and the temporary file beside it, each only where the chain lets the
//!   microspace's AI write it --- compiles its profile, and starts
//!   `sandbox-exec -p <profile>` running this binary again as its child. It
//!   stays, relaying frames up to the child and down from it, line by line,
//!   and does nothing else with them but for `editor-retarget`
//! - **inside it** (`--sandboxed`), it reads, edits, saves and watches. The
//!   profile allows no network, and no write but those two paths
//!
//! **The file moved** (`editor-retarget`, the harness's own): a sandbox
//! can't be widened from inside, so the child hands its editor on --- its
//! text, revisions, selection and the rest, in one internal
//! `editor-handoff` line --- and stops without saving. The supervisor holds
//! back the frames arriving meanwhile, starts a child at the new path under
//! its own profile with `--resume`, gives it the handoff as its first line,
//! then the frames held back. The new child answers `editor-retargeted` and
//! saves what waits there (editor/session.rs). An `editor-handoff` never
//! passes the supervisor, either way.
//!
//! Every child's temporary file is named after the supervisor's pid
//! (`--temp-id`), so its profile and its process name the same file.
//! SIGTERM to the supervisor is passed on to the child, then ends it.
//!
//! A chain that can't be loaded doesn't stop it: it enters the sandbox with
//! no rules at all, and reports the state `error`.

mod session;
mod text;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, Sender};

use microprotocol as tp;
use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol_sandbox::policy::SandboxRule;

use crate::session::{checked_links, compile_sandbox_rules, links_of, toolbox_exe, Fence, SANDBOX_EXEC};
use crate::viewer::read_rules;

/// the profile template; {{RULES}} and {{WRITES}} are filled in by editor_profile
pub const EDITOR_PROFILE: &str = include_str!("../assets/editor.sb");

/// the command-line flag that starts it
pub const FLAG: &str = "--open-file-editor";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Args {
    path: String,
    microspace: String,
    rules: Option<String>,
    /// the declared links as JSON (`--links`): the path-only ones are fenced in the profile
    links: Option<String>,
    sandboxed: bool,
    load_error: Option<String>,
    /// print the profile and stop (diagnostic)
    profile: bool,
    /// the temporary file's id: the supervisor's pid (this process's own
    /// when not given)
    temp_id: Option<u32>,
    /// the first line up is a handoff (a child after a retarget)
    resume: bool,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let Some(path) = argv.first().filter(|p| !p.starts_with("--")) else {
        return Err(format!("{FLAG} needs the file's path, relative to the microspace root"));
    };
    args.path = path.clone();
    let mut rest = argv[1..].iter();
    while let Some(token) = rest.next() {
        let mut value = || rest.next().cloned().ok_or_else(|| format!("missing value for {token}"));
        match token.as_str() {
            "--microspace" => args.microspace = value()?,
            "--rules" => args.rules = Some(value()?),
            "--links" => args.links = Some(checked_links(value()?)?),
            "--load-error" => args.load_error = Some(value()?),
            "--sandboxed" => args.sandboxed = true,
            "--profile" => args.profile = true,
            "--resume" => args.resume = true,
            "--temp-id" => args.temp_id = Some(value()?.parse().map_err(|_| "--temp-id needs a number".to_string())?),
            _ => return Err(format!("unexpected open-file-editor parameter {}", tpu::pyfmt::repr_str(token))),
        }
    }
    if !args.microspace.starts_with('/') {
        return Err(format!("{FLAG} needs --microspace, the microspace root as an absolute path"));
    }
    Ok(args)
}

/// the links the profile fences: `--links`, and the ones loaded for the microspace
fn links_for_fence(args: &Args, root: &str) -> Result<Vec<tps::links::DeclaredLink>, String> {
    crate::session::fence_links(root, &links_of(&args.links))
}

/// the editor's profile: the chain's read rules, the standing denies of
/// writes and the network, and the writes it may make
pub fn editor_profile(rules: &[SandboxRule], writes: &[&Path], links: &[tps::links::DeclaredLink]) -> Result<String, String> {
    let exe = toolbox_exe()?;
    tps::policy::seatbelt_safe(&exe).map_err(|e| format!("error: the toolbox binary's path {e}"))?;
    let compiled = compile_sandbox_rules(&read_rules(rules), None).map_err(|e| format!("error: {e}"))?;
    let mut allowed = String::new();
    for path in writes {
        let path = path.to_string_lossy();
        tps::policy::seatbelt_safe(&path).map_err(|e| format!("error: the path {path} {e}"))?;
        allowed.push_str(&format!("(allow file-write* (literal \"{path}\"))\n"));
    }
    Ok(Fence::new(&[], links)?.apply(&EDITOR_PROFILE.replace("{{TOOLBOX_EXE}}", &exe).replace("{{RULES}}", &compiled).replace("{{WRITES}}", &allowed)))
}

/// the microspace's chain, as MICA freezes it for the AI's tools
fn load_rules(root: &str) -> Result<Vec<SandboxRule>, String> {
    tps::toolbox_config::load_toolbox_rules(root)
}

/// the chain to edit under, and the document it makes: `--rules` when given,
/// the config's otherwise; with the error to report when there is none
fn document(args: &Args, root: &str, temp_id: u32) -> session::Document {
    let loaded = match &args.rules {
        Some(json) => tps::policy::rules_from_json(json).map_err(|e| format!("error: --rules: {e}")),
        None => load_rules(root),
    };
    let loaded = loaded.and_then(|rules| links_for_fence(args, root).and_then(|links| editor_profile(&rules, &[], &links)).map(|_| rules));
    let (rules, error) = match loaded {
        Ok(rules) => (rules, args.load_error.clone()),
        Err(e) => (Vec::new(), Some(e)),
    };
    session::Document::with_temp_id(root, &args.path, rules, error, temp_id)
}

fn profile_of(document: &session::Document, args: &Args) -> Result<String, String> {
    links_for_fence(args, &args.microspace).and_then(|links| editor_profile(&document.rules, &document.access.writes(), &links))
}

/// the chain frozen: the rules (and any error loading them) the first child
/// was given, for every later one
fn frozen(args: &Args, root: &str, temp_id: u32) -> Args {
    let document = document(args, root, temp_id);
    let load_error = document.fixed.filter(|p| p.state == tp::editor::State::Error).map(|p| p.detail.message);
    Args { rules: Some(tps::policy::rules_to_json(&document.rules)), load_error, ..args.clone() }
}

/// the command a child is started with: `resume` after a retarget
fn sandboxed_argv(args: &Args, root: &str, temp_id: u32, resume: bool) -> Result<Vec<String>, String> {
    let document = document(args, root, temp_id);
    let mut argv = vec![SANDBOX_EXEC.to_string(), "-p".into(), profile_of(&document, args)?, toolbox_exe()?, FLAG.into(),
                        args.path.clone(), "--microspace".into(), root.to_string(), "--rules".into(),
                        tps::policy::rules_to_json(&document.rules), "--sandboxed".into(), "--temp-id".into(), temp_id.to_string()];
    if let Some(problem) = document.fixed.filter(|p| p.state == tp::editor::State::Error) {
        argv.extend(["--load-error".to_string(), problem.detail.message]);
    }
    if let Some(links) = &args.links {
        argv.extend(["--links".to_string(), links.clone()]);
    }
    if resume {
        argv.push("--resume".into());
    }
    Ok(argv)
}

/// what the supervisor hears: frames up from the harness, and down from
/// each child (numbered: one after a retarget is the next)
enum Relay {
    Up(String),
    UpEnded,
    Down(u64, String),
    DownEnded(u64),
}

/// the child running now, for SIGTERM to reach
static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on_sigterm(_: libc::c_int) {
    // only async-signal-safe calls: kill, signal, raise
    unsafe {
        let child = CHILD.load(Ordering::SeqCst);
        if child > 0 {
            libc::kill(child, libc::SIGTERM);
        }
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::raise(libc::SIGTERM);
    }
}

/// start a child, its lines down sent to `relay` as `number`'s
fn start(argv: &[String], number: u64, relay: Sender<Relay>) -> std::io::Result<(Child, ChildStdin)> {
    let mut child = Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(std::io::Error::other("no pipes to the child"));
    };
    CHILD.store(child.id() as i32, Ordering::SeqCst);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if relay.send(Relay::Down(number, line)).is_err() {
                return;
            }
        }
        let _ = relay.send(Relay::DownEnded(number));
    });
    Ok((child, stdin))
}

/// the exit code a child's end makes the supervisor's
fn code_of(child: &mut Child) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    match child.wait() {
        Ok(status) => status.code().or_else(|| status.signal().map(|s| 128 + s)).unwrap_or(1),
        Err(_) => 1,
    }
}

fn send_line(stdin: &mut Option<ChildStdin>, line: &str) {
    // a child gone is heard of from its stdout's end
    if let Some(pipe) = stdin.as_mut() {
        let _ = writeln!(pipe, "{line}").and_then(|_| pipe.flush());
    }
}

/// the supervisor: run the children, relay their frames, and move the
/// editor to a new child when the file moves; the last child's exit code
fn supervise(args: &Args, root: &str) -> Result<i32, String> {
    let temp_id = std::process::id();
    let mut args = frozen(args, root, temp_id);
    let (relay, heard) = mpsc::channel();
    let up = relay.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if up.send(Relay::Up(line)).is_err() {
                return;
            }
        }
        let _ = up.send(Relay::UpEnded);
    });
    let (mut child, stdin) = start(&sandboxed_argv(&args, root, temp_id, false)?, 0, relay.clone())
        .map_err(|e| format!("cannot start {SANDBOX_EXEC}: {e}"))?;
    let mut stdin = Some(stdin);
    unsafe { libc::signal(libc::SIGTERM, pass_on_sigterm as *const () as libc::sighandler_t) };
    let (mut number, mut up_ended) = (0u64, false);
    // the frames held back while the editor moves to the next child
    let mut moving: Option<Vec<String>> = None;
    let mut out = std::io::stdout().lock();
    for message in heard {
        match message {
            Relay::Up(line) => {
                if let Some(held) = moving.as_mut() {
                    held.push(line);
                } else if session::claims_handoff(&line) {
                    tracing::warn!(target: "editor", "refused {}: the editor's own", session::HANDOFF);
                } else {
                    if matches!(serde_json::from_str(&line), Ok(tp::editor::Input::Retarget { .. })) {
                        moving = Some(Vec::new());
                    }
                    send_line(&mut stdin, &line);
                }
            }
            Relay::UpEnded => {
                up_ended = true;
                if moving.is_none() {
                    // the child saves what waits, and ends
                    stdin = None;
                }
            }
            Relay::Down(from, line) if from == number => {
                let handoff = moving.as_ref().and_then(|_| session::handoff_of(&line));
                let Some(handoff) = handoff else {
                    let _ = writeln!(out, "{line}").and_then(|_| out.flush());
                    continue;
                };
                drop(stdin.take());
                code_of(&mut child);
                args.path = handoff.path;
                number += 1;
                let (next, mut pipe) = start(&sandboxed_argv(&args, root, temp_id, true)?, number, relay.clone())
                    .map_err(|e| format!("cannot start {SANDBOX_EXEC}: {e}"))?;
                child = next;
                let _ = writeln!(pipe, "{line}");
                for held in moving.take().unwrap_or_default() {
                    let _ = writeln!(pipe, "{held}");
                }
                let _ = pipe.flush();
                stdin = (!up_ended).then_some(pipe);
            }
            Relay::DownEnded(from) if from == number => {
                drop(stdin.take());
                return Ok(code_of(&mut child));
            }
            // an earlier child's, after it handed on
            Relay::Down(..) | Relay::DownEnded(_) => {}
        }
    }
    Ok(code_of(&mut child))
}

pub fn main(argv: &[String]) -> i32 {
    crate::logging::worker("editor", argv, || run_editor(argv))
}

fn run_editor(argv: &[String]) -> i32 {
    let fail = |message: String| -> i32 {
        microprotocol_log::critical!(target: "editor", "cannot start: {message}");
        2
    };
    let args = match parse_args(argv) {
        Ok(args) => args,
        Err(e) => return fail(e),
    };
    let root = tpu::freeze_microspace(Some(&args.microspace));
    if args.profile {
        return match profile_of(&document(&args, &root, args.temp_id.unwrap_or_else(std::process::id)), &args) {
            Ok(profile) => {
                print!("{profile}");
                0
            }
            Err(e) => fail(e),
        };
    }
    if !args.sandboxed {
        return supervise(&args, &root).unwrap_or_else(fail);
    }
    let document = document(&args, &root, args.temp_id.unwrap_or_else(std::process::id));
    let mut input = BufReader::new(std::io::stdin());
    let handoff = match args.resume {
        false => None,
        true => {
            let mut first = String::new();
            let _ = input.read_line(&mut first);
            match session::handoff_of(first.trim_end()) {
                Some(handoff) => Some(handoff),
                None => return fail("--resume needs the editor handed on, as the first line up".into()),
            }
        }
    };
    match session::run(document, handoff, input, std::io::stdout().lock()) {
        Ok(()) => 0,
        // the harness went away mid-frame
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests;
