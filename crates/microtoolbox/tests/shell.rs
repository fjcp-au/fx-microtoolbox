//! The shell process, end to end: `fx-microtoolbox --shell --microspace ROOT`
//! runs a real bash on a real pseudo-terminal, and the frames
//! (fx-microprotocol's `shell`, docs/shell-protocol.md there) tell its
//! commands apart: each one's output, status and working directory, one at a
//! time. The unsandboxed tests need only a pseudo-terminal; the sandboxed one
//! needs the kernel's `sandbox-exec`, so the whole binary runs outside the sandbox. macOS only.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use microprotocol::shell::Event;
use microprotocol_sandbox::policy::SandboxRule;
use serde_json::json;

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");
const PATIENCE: Duration = Duration::from_secs(20);

/// a microspace and a home in a temp dir (canonical: OSC 7 gives real paths);
/// the home's profile is the human's own, which the shell must still load
fn microspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let (root, home) = (base.join("space"), base.join("home"));
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join(".bash_profile"),
                   "export FX_PROFILE=loaded\nPS1='mine\\$ '\nPROMPT_COMMAND='FX_PROMPTS=$((FX_PROMPTS+1))'\n").unwrap();
    std::fs::write(home.join(".zshrc"),
                   "export FX_PROFILE=loaded\nPROMPT='mine$ '\nprecmd() { FX_PROMPTS=$((FX_PROMPTS+1)) }\n").unwrap();
    (dir, root, home)
}

fn unbase64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let digits: Vec<u8> = text.bytes().filter(|c| *c != b'=').map(value).collect();
    let mut bytes = Vec::new();
    for chunk in digits.chunks(4) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, d)| n | (*d as u32) << (18 - 6 * i));
        bytes.extend(&n.to_be_bytes()[1..chunk.len()]);
    }
    bytes
}

/// the text without its kind marks
fn without_marks(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("\x1b]7717;") {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        rest = tail.find('\x07').map(|end| &tail[end + 1..]).unwrap_or("");
    }
    out.push_str(rest);
    out
}

struct Shell {
    child: Child,
    stdin: Option<ChildStdin>,
    frames: Receiver<Event>,
    /// every command's output so far, by id
    output: std::collections::HashMap<String, String>,
    /// the same, marks and all
    raw: std::collections::HashMap<String, String>,
    /// everything, in the order it came
    all: String,
}

impl Shell {
    fn start(root: &Path, home: &Path, shell: &str, more: &[&str]) -> Shell {
        let root_text = root.to_string_lossy();
        let mut args = vec!["--shell", "--microspace", &root_text, "--rows", "30", "--cols", "100", "--bash", shell];
        args.extend(more);
        let mut child = Command::new(EXE).args(&args).env("HOME", home)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
            .spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, frames) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                let event: Event = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
                if sender.send(event).is_err() {
                    return;
                }
            }
        });
        let stdin = child.stdin.take().unwrap();
        Shell { child, stdin: Some(stdin), frames, output: Default::default(), raw: Default::default(), all: String::new() }
    }

    fn send(&mut self, frame: serde_json::Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{frame}").unwrap();
        stdin.flush().unwrap();
    }

    fn run(&mut self, id: &str, command: &str, stdin: &str, cwd: &Path) {
        self.send(json!({"type": "shell-run", "id": id, "command": command, "origin": "agent", "stdin": stdin,
                         "cwd": cwd.to_string_lossy()}));
    }

    /// a run carrying the agent's identity
    fn run_env(&mut self, id: &str, command: &str, cwd: &Path, env: serde_json::Value) {
        self.send(json!({"type": "shell-run", "id": id, "command": command, "origin": "agent", "stdin": "none",
                         "cwd": cwd.to_string_lossy(), "env": env}));
    }

    /// the frames up to the first `wanted` matches, output kept by id
    fn until(&mut self, wanted: impl Fn(&Event) -> bool) -> Vec<Event> {
        let deadline = Instant::now() + PATIENCE;
        let mut seen = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self.frames.recv_timeout(left).unwrap_or_else(|_| panic!("no such frame; saw {seen:?}\n{:?}", self.output));
            if let Event::Output { id, data } = &event {
                let text = String::from_utf8_lossy(&unbase64(data)).into_owned();
                self.all.push_str(&text);
                self.raw.entry(id.clone()).or_default().push_str(&text);
                self.output.entry(id.clone()).or_default().push_str(&without_marks(&text));
            }
            let found = wanted(&event);
            seen.push(event);
            if found {
                return seen;
            }
        }
    }

    fn done(&mut self, id: &str) -> (i64, String) {
        let seen = self.until(|e| matches!(e, Event::Done { id: done, .. } if done == id));
        match seen.last() {
            Some(Event::Done { status, cwd, .. }) => (*status, cwd.clone()),
            _ => unreachable!(),
        }
    }

    fn of(&self, id: &str) -> &str {
        self.output.get(id).map(String::as_str).unwrap_or("")
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        // the input ends and the shell goes in its own time (its coverage is written on the way out)
        drop(self.stdin.take());
        let by = Instant::now() + Duration::from_secs(5);
        while Instant::now() < by && matches!(self.child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn commands_run_one_at_a_time_with_their_output_status_and_folder(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    let seen = shell.until(|e| matches!(e, Event::Ready { .. }));
    assert_eq!(seen.last().unwrap(), &Event::Ready { cwd: root.to_string_lossy().into() });
    // queued all at once: they run in order, each told apart
    shell.run("h1", "echo $FX_PROFILE; echo out", "none", &root);
    shell.run("h2", "sh -c 'exit 3'", "none", &root);
    shell.run("h3", "cd docs", "terminal", &root);
    shell.run("h4", "echo $FX_PROMPTS", "none", &root.join("docs"));
    let seen = shell.until(|e| matches!(e, Event::Done { id, .. } if id == "h4"));
    let order: Vec<String> = seen.iter().filter_map(|e| match e {
        Event::Started { id } => Some(format!("started {id}")),
        Event::Done { id, status, cwd } => Some(format!("done {id} {status} {}", cwd.trim_start_matches(&*root.to_string_lossy()))),
        _ => None,
    }).collect();
    assert_eq!(order, ["started h1", "done h1 0 ", "started h2", "done h2 3 ", "started h3", "done h3 0 /docs", "started h4",
                       "done h4 0 /docs"]);
    // the human's profile loaded, and their prompt command still runs
    assert_eq!(shell.of("h1").replace("\r\n", "\n"), "loaded\nout\n");
    assert!(shell.of("h4").trim().parse::<u32>().unwrap() >= 4, "{:?}", shell.of("h4"));
    // the commands shown as typed, the prompts and they no command's own
    let theirs = shell.of("");
    assert!(theirs.contains("mine$ ") && theirs.contains("echo $FX_PROFILE; echo out"), "{theirs:?}");
    assert!(!theirs.contains("loaded"), "{theirs:?}");
    // none of the integration's own lines in the history
    shell.run("h5", "history", "none", &root.join("docs"));
    shell.done("h5");
    assert!(!shell.of("h5").contains("__fx"), "{:?}", shell.of("h5"));
    // a run elsewhere goes there first
    shell.run("h6", "pwd", "none", &root);
    assert_eq!(shell.done("h6"), (0, root.to_string_lossy().into()));
    assert_eq!(shell.of("h6").trim(), root.to_string_lossy());
    // the shell's own end
    shell.run("h7", "exit 4", "none", &root);
    let seen = shell.until(|e| matches!(e, Event::Exited { .. }));
    assert_eq!(seen.last().unwrap(), &Event::Exited { status: 4 });
}

fn a_runs_env_is_the_identity_for_that_command_and_the_next_run_without_it_finds_it_unset(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    // a value with quotes, spaces, a newline and things a shell would expand comes through whole
    let tmp = "/m/tmp/it's a \"path\"\n$(echo hacked) `echo hacked` $HOME \\ end  ";
    shell.run_env("h1", "printenv MICA_AGENT; printenv MICA_CONVERSATION; printenv MICA_AGENT_TMP; printenv MICA_CONVERSATION_TMP; printenv MICA_HOME", &root,
                  json!({"MICA_AGENT": "2026-11-07-212931+1100-engineer", "MICA_CONVERSATION": "2026-11-07-212931+1100-engineer",
                         "MICA_AGENT_TMP": tmp, "MICA_CONVERSATION_TMP": tmp, "MICA_HOME": "/m/tools/fx-x"}));
    assert_eq!(shell.done("h1").0, 0);
    let want = format!("2026-11-07-212931+1100-engineer\n2026-11-07-212931+1100-engineer\n{tmp}\n{tmp}\n/m/tools/fx-x\n");
    assert_eq!(shell.of("h1").replace("\r\n", "\n"), want);
    // the human sees the command as typed and nothing of the setup
    assert!(!shell.all.contains("export") && !shell.all.contains("__fx_env"), "{:?}", shell.all);
    // the next run, with none, finds them all unset (printenv says 1 for each)
    shell.run("h2", "printenv MICA_AGENT MICA_CONVERSATION MICA_AGENT_TMP MICA_CONVERSATION_TMP MICA_HOME; echo status $?", "none", &root);
    shell.done("h2");
    assert_eq!(shell.of("h2").trim(), "status 1");
    // another identity replaces the last; an empty map is none
    shell.run_env("h3", "printenv MICA_AGENT", &root, json!({"MICA_AGENT": "b"}));
    shell.done("h3");
    assert_eq!(shell.of("h3").trim(), "b");
    shell.run_env("h4", "printenv MICA_AGENT; echo status $?", &root, json!({}));
    shell.done("h4");
    assert_eq!(shell.of("h4").trim(), "status 1");
    // a multi-line run sees it in every command
    shell.run_env("h5", "printenv MICA_AGENT\nprintenv MICA_AGENT", &root, json!({"MICA_AGENT": "c"}));
    shell.done("h5");
    assert_eq!(shell.of("h5").replace("\r\n", "\n"), "c\nc\n");
}

fn an_interrupt_stops_the_running_command_and_the_next_runs(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "sleep 60", "terminal", &root);
    shell.run("h2", "echo next", "none", &root);
    shell.until(|e| matches!(e, Event::Started { id } if id == "h1"));
    std::thread::sleep(Duration::from_millis(300));
    let asked = Instant::now();
    shell.send(json!({"type": "shell-interrupt"}));
    assert_eq!(shell.done("h1").0, 130);
    assert!(asked.elapsed() < Duration::from_secs(10));
    assert_eq!(shell.done("h2").0, 0);
    assert_eq!(shell.of("h2").trim(), "next");
}

fn a_command_that_ignores_the_interrupt_is_ended_anyway(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "trap '' INT; sleep 60", "terminal", &root);
    shell.run("h2", "echo next", "none", &root);
    shell.until(|e| matches!(e, Event::Started { id } if id == "h1"));
    std::thread::sleep(Duration::from_millis(300));
    let asked = Instant::now();
    shell.send(json!({"type": "shell-interrupt"}));
    shell.done("h1");
    assert!(asked.elapsed() < Duration::from_secs(20));
    assert!(shell.of("h1").contains("sent SIGTERM"), "{}", shell.of("h1"));
    assert_eq!(shell.done("h2").0, 0);
    assert_eq!(shell.of("h2").trim(), "next");
}

fn nothing_pages_and_a_pager_that_got_the_keys_ends_on_q(shell: &str) {
    let (_dir, root, home) = microspace();
    std::fs::write(root.join("a"), "one\n").unwrap();
    std::fs::write(root.join("b"), "two\n").unwrap();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "echo \"$PAGER $GIT_PAGER $MANPAGER $GIT_TERMINAL_PROMPT\"; git diff --no-index a b", "terminal", &root);
    shell.done("h1");
    let seen = shell.of("h1");
    assert!(seen.contains("cat cat cat 0"), "{seen}");
    assert!(seen.contains("two"), "{seen}");
    shell.run("h2", "less a", "terminal", &root);
    shell.until(|e| matches!(e, Event::Started { id } if id == "h2"));
    std::thread::sleep(Duration::from_millis(500));
    shell.send(json!({"type": "shell-input", "data": "cQ=="}));
    assert_eq!(shell.done("h2").0, 0, "{}", shell.of("h2"));
}

fn a_cancel_drops_a_queued_command_and_stops_the_running_one(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "sleep 60", "none", &root);
    shell.run("h2", "touch dropped", "none", &root);
    shell.run("h3", "echo next", "none", &root);
    shell.until(|e| matches!(e, Event::Started { id } if id == "h1"));
    shell.send(json!({"type": "shell-cancel", "id": "h2"}));
    assert_eq!(shell.done("h2").0, 130);
    std::thread::sleep(Duration::from_millis(300));
    shell.send(json!({"type": "shell-cancel", "id": "h1"}));
    let seen = shell.until(|e| matches!(e, Event::Done { id, .. } if id == "h3"));
    assert!(seen.contains(&Event::Done { id: "h1".into(), status: 130, cwd: root.to_string_lossy().into() }), "{seen:?}");
    assert!(!seen.contains(&Event::Started { id: "h2".into() }), "{seen:?}");
    assert_eq!(shell.of("h3").trim(), "next");
    assert!(!root.join("dropped").exists());
}

fn a_terminal_command_reads_the_humans_keys_and_a_none_command_reads_nothing(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "read -r line; echo \"got $line\"", "terminal", &root);
    shell.until(|e| matches!(e, Event::Started { id } if id == "h1"));
    std::thread::sleep(Duration::from_millis(300));
    shell.send(json!({"type": "shell-input", "data": "aGVsbG8K"}));
    assert_eq!(shell.done("h1").0, 0);
    assert!(shell.of("h1").contains("got hello"), "{:?}", shell.of("h1"));
    shell.run("h2", "cat; echo \"ended $?\"", "none", &root);
    assert_eq!(shell.done("h2").0, 0);
    assert_eq!(shell.of("h2").trim(), "ended 0");
}

fn a_sandboxed_shell_writes_where_the_rules_allow_and_nowhere_else(shell: &str) {
    let (dir, root, home) = microspace();
    let outside = dir.path().canonicalize().unwrap().join("outside");
    let allow = |op: &str, path: &str| SandboxRule::new("allow", op).with_path(path).with_resolved(if path == "/" { "/" } else { path.trim_end_matches('/') });
    let rules = microprotocol_sandbox::policy::rules_to_json(&[
        allow("files-*", &format!("{}/", root.display())),
        allow("files-read", &format!("{}/", home.display())),
        allow("files-read", "/"),
    ]);
    let mut shell = Shell::start(&root, &home, shell, &["--rules", &rules]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "echo in > docs/x && cat docs/x", "none", &root);
    assert_eq!(shell.done("h1").0, 0);
    assert_eq!(shell.of("h1").trim(), "in");
    shell.run("h2", &format!("echo out > '{}'", outside.display()), "none", &root);
    assert_ne!(shell.done("h2").0, 0);
    assert!(!outside.exists());
    assert!(shell.of("h2").to_lowercase().contains("operation not permitted"), "{:?}", shell.of("h2"));
}

fn stderr_has_a_terminal_of_its_own_and_the_rows_carry_their_kind(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "echo out; sleep 0.3; echo err >&2; sleep 0.3; echo more", "none", &root);
    assert_eq!(shell.done("h1").0, 0);
    // the marks where the kind changes, stderr before the command is done; no marks in the model's text
    let marks = shell.raw.get("h1").unwrap().clone();
    let (stdout, stderr) = ("\x1b]7717;kind=stdout\x07", "\x1b]7717;kind=stderr\x07");
    assert!(marks.starts_with(&format!("{stdout}out\r\n{stderr}err\r\n{stdout}more\r\n")), "{marks:?}");
    assert_eq!(shell.of("h1"), "out\r\nerr\r\nmore\r\n");
    // the command shown with its origin, then the prompt mark before the next prompt
    let shown = shell.raw.get("").unwrap();
    assert!(shown.contains("\x1b]7717;kind=command;origin=agent\x07\x1b[1;97mecho out; sleep 0.3; echo err >&2; sleep 0.3; echo more\x1b[0m\r\n"), "{shown:?}");
    assert!(shown.contains("\x1b]7717;kind=prompt\x07"), "{shown:?}");
    // stderr is a terminal, the size of the first, through a resize
    shell.run("h2", "[ -t 2 ] && echo tty; stty size <&2 >&2", "none", &root);
    assert_eq!(shell.done("h2").0, 0);
    assert_eq!(shell.of("h2").replace("\r\n", "\n"), "tty\n30 100\n");
    shell.send(json!({"type": "shell-resize", "rows": 20, "cols": 70}));
    shell.run("h3", "stty size <&2 >&2", "none", &root);
    assert_eq!(shell.done("h3").0, 0);
    assert_eq!(shell.of("h3").trim(), "20 70");
    // an interrupted command still ends, its stderr in
    shell.run("h4", "echo before >&2; sleep 60", "none", &root);
    shell.until(|e| matches!(e, Event::Output { id, .. } if id == "h4"));
    std::thread::sleep(std::time::Duration::from_millis(400));
    shell.send(json!({"type": "shell-interrupt"}));
    assert_eq!(shell.done("h4").0, 130);
    assert!(shell.of("h4").contains("before"));
}

fn each_command_of_a_multi_line_run_shows_as_it_starts_with_its_own_output_under_it(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    let command = "echo one\nsleep 0.3\necho two >&2\nif true; then\n  echo three\nfi\nX=4\necho $X";
    shell.run("h1", command, "none", &root);
    assert_eq!(shell.done("h1"), (0, root.to_string_lossy().into()));
    // the model's text is only the output: no marks, no commands
    assert_eq!(shell.of("h1"), "one\r\ntwo\r\nthree\r\n4\r\n");
    // the pane's: each command, then its output, then the next command
    let all = without_stdout_marks(&shell.all);
    let shown = |text: &str| format!("\x1b]7717;kind=command;origin=agent\x07\x1b[1;97m{text}\x1b[0m\r\n");
    let expected = [shown("echo one"), "one\r\n".into(), shown("sleep 0.3"), shown("echo two >&2"), "two\r\n".into(),
                    shown("if true; then\r\n  echo three\r\nfi"), "three\r\n".into(), shown("X=4"), shown("echo $X"), "4\r\n".into()].concat();
    assert!(all.contains(&expected), "{all:?}");
    // a failing command stops the rest: no later command is shown, and its status is the run's
    shell.run("h2", "echo a\nsh -c 'exit 3'\necho never", "none", &root);
    assert_eq!(shell.done("h2").0, 3);
    assert_eq!(shell.of("h2"), "a\r\n");
    assert!(!shell.all.contains("never"), "{:?}", shell.all);
    // the commands after it still run, and the last one's status is the run's
    shell.run("h3", "false\ntrue", "none", &root);
    assert_eq!(shell.done("h3").0, 1);
    shell.run("h4", "true\nsh -c 'exit 5'", "none", &root);
    assert_eq!(shell.done("h4").0, 5);
    shell.run("h5", "echo ok", "none", &root);
    assert_eq!(shell.done("h5").0, 0);
    assert_eq!(shell.of("h5").trim(), "ok");
    // a heredoc and a continued line show whole; the state carries from one command to the next
    shell.run("h6", "cat <<EOF\nin the doc\nEOF\necho a \\\n  b\ncd docs\npwd", "none", &root);
    assert_eq!(shell.done("h6"), (0, root.join("docs").to_string_lossy().into()));
    assert!(shell.all.contains(&shown("cat <<EOF\r\nin the doc\r\nEOF")), "{:?}", shell.all);
    assert!(shell.all.contains(&shown("echo a \\\r\n  b")), "{:?}", shell.all);
    assert!(shell.of("h6").starts_with("in the doc\r\na b\r\n"), "{:?}", shell.of("h6"));
    // an interrupt in the middle ends the run, and the next run is clean
    shell.run("h7", "echo start\nsleep 60\necho never", "none", &root);
    shell.until(|e| matches!(e, Event::Output { id, .. } if id == "h7"));
    std::thread::sleep(Duration::from_millis(400));
    shell.send(json!({"type": "shell-interrupt"}));
    assert_eq!(shell.done("h7").0, 130);
    shell.run("h8", "echo after\necho more", "none", &root);
    assert_eq!(shell.done("h8").0, 0);
    assert_eq!(shell.of("h8"), "after\r\nmore\r\n");
}

fn the_colour_of_a_program_goes_but_the_agents_command_keeps_its_own(shell: &str) {
    let (_dir, root, home) = microspace();
    let mut shell = Shell::start(&root, &home, shell, &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("h1", "printf '\\033[1;31mred\\033[0m \\033[38;5;9mx\\033[0m\\n'\nsleep 0.3\nprintf '\\033[44mblue\\033[0m\\n' >&2", "none", &root);
    assert_eq!(shell.done("h1").0, 0);
    let text = shell.of("h1");
    assert_eq!(text, "\x1b[1mred\x1b[0m x\x1b[0m\r\nblue\x1b[0m\r\n");
    let raw = shell.raw.get("h1").cloned().unwrap_or_default();
    assert!(raw.contains("\x1b[1mred\x1b[0m x\x1b[0m"), "{raw:?}");
    assert!(!raw.contains("31m") && !raw.contains("38;5") && !raw.contains("44m"), "{raw:?}");
    // the agent's own command stays coloured
    assert!(shell.all.contains("\x1b[1;97mprintf"), "{:?}", shell.all);
}

/// the text with its stdout and stderr kind marks taken out (the command and prompt ones stay)
fn without_stdout_marks(text: &str) -> String {
    text.replace("\x1b]7717;kind=stdout\x07", "").replace("\x1b]7717;kind=stderr\x07", "").replace("\x1b]133;C\x07", "")
}

/// a `.zshenv` that moves ZDOTDIR sends the rest of zsh's startup files there
#[test]
fn zsh_follows_a_zdotdir_set_in_zshenv() {
    let (dir, root, home) = microspace();
    let moved = dir.path().canonicalize().unwrap().join("zdot");
    std::fs::create_dir_all(&moved).unwrap();
    std::fs::write(home.join(".zshenv"), format!("export ZDOTDIR={}\n", moved.display())).unwrap();
    std::fs::write(moved.join(".zshrc"), "export FX_MOVED=rc\nPROMPT='moved$ '\n").unwrap();
    std::fs::write(moved.join(".zlogin"), "export FX_LOGIN=login\n").unwrap();
    let mut shell = Shell::start(&root, &home, "/bin/zsh", &["--unsandboxed"]);
    shell.until(|e| matches!(e, Event::Ready { .. }));
    shell.run("z1", "echo $FX_MOVED $FX_LOGIN ${FX_PROFILE:-none}", "none", &root);
    shell.done("z1");
    assert_eq!(shell.of("z1").trim(), "rc login none");
}

/// every test, under each shell the toolbox drives
macro_rules! under_each_shell {
    ($($name:ident),*) => {
        mod bash { $( #[test] fn $name() { super::$name("/bin/bash") } )* }
        mod zsh { $( #[test] fn $name() { super::$name("/bin/zsh") } )* }
    };
}

under_each_shell!(commands_run_one_at_a_time_with_their_output_status_and_folder, a_runs_env_is_the_identity_for_that_command_and_the_next_run_without_it_finds_it_unset, a_command_that_ignores_the_interrupt_is_ended_anyway, nothing_pages_and_a_pager_that_got_the_keys_ends_on_q, an_interrupt_stops_the_running_command_and_the_next_runs, a_cancel_drops_a_queued_command_and_stops_the_running_one, a_terminal_command_reads_the_humans_keys_and_a_none_command_reads_nothing, a_sandboxed_shell_writes_where_the_rules_allow_and_nowhere_else, stderr_has_a_terminal_of_its_own_and_the_rows_carry_their_kind, each_command_of_a_multi_line_run_shows_as_it_starts_with_its_own_output_under_it, the_colour_of_a_program_goes_but_the_agents_command_keeps_its_own);
