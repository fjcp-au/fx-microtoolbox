//! The shell process in process: the marks found in the stream, the
//! frames, the queue, the interrupt, the input and the working directory,
//! over a fake terminal. A real bash on a real pseudo-terminal is in
//! tests/shell.rs.

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use microprotocol::shell::{mark_bytes, Event, Kind, Origin};
use serde_json::json;

use super::session::{self, Mark, Piece, Scanner, Terminal};
use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// frames written to a buffer the test can drain
#[derive(Clone, Default)]
struct Frames(Arc<Mutex<Vec<u8>>>);

impl Write for Frames {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Frames {
    fn take(&self) -> Vec<Event> {
        let bytes = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(bytes).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

/// what the session did to the terminal
#[derive(Debug, Clone, PartialEq, Eq)]
enum Did {
    Wrote(Vec<u8>),
    Sent(Vec<u8>),
    Echo(bool),
    Flushed,
    Resized(u16, u16),
    Signalled(i32),
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<Vec<Did>>>);

impl Fake {
    fn take(&self) -> Vec<Did> {
        std::mem::take(&mut *self.0.borrow_mut())
    }
}

impl Terminal for Fake {
    fn write(&mut self, bytes: &[u8]) {
        self.0.borrow_mut().push(Did::Wrote(bytes.to_vec()));
    }
    fn send(&mut self, record: Vec<u8>) {
        self.0.borrow_mut().push(Did::Sent(record));
    }
    fn set_echo(&mut self, on: bool) {
        self.0.borrow_mut().push(Did::Echo(on));
    }
    fn flush_input(&mut self) {
        self.0.borrow_mut().push(Did::Flushed);
    }
    fn resize(&mut self, rows: u16, cols: u16) {
        self.0.borrow_mut().push(Did::Resized(rows, cols));
    }
    fn signal_foreground(&mut self, signal: i32) -> bool {
        self.0.borrow_mut().push(Did::Signalled(signal));
        true
    }
}

/// what the integration prints at the end of a command: where, how, then the prompt
fn prompt(cwd: &str, status: i64) -> String {
    format!("\x1b]7;file://mac{cwd}\x07\x1b]133;D;{status}\x07\x1b]133;A\x07$ \x1b]133;B\x07")
}

const OUTPUT: &str = "\x1b]133;C\x07";

fn fresh() -> (Shell<Frames, Fake>, Frames, Fake) {
    let (frames, fake) = (Frames::default(), Fake::default());
    (Shell::new(frames.clone(), fake.clone(), "/m"), frames, fake)
}

fn run(shell: &mut Shell<Frames, Fake>, id: &str, command: &str, stdin: &str, cwd: &str) {
    shell.input(&json!({"type": "shell-run", "id": id, "command": command, "origin": "agent", "stdin": stdin, "cwd": cwd})
        .to_string()).unwrap();
}

/// the frames' output, as text with its id: (id, text)
fn outputs(events: &[Event]) -> Vec<(String, String)> {
    events.iter().filter_map(|e| match e {
        Event::Output { id, data } => Some((id.clone(), String::from_utf8(session::unbase64(data).unwrap()).unwrap())),
        _ => None,
    }).collect()
}

/// the frames that aren't output
fn others(events: &[Event]) -> Vec<Event> {
    events.iter().filter(|e| !matches!(e, Event::Output { .. })).cloned().collect()
}

// ---- the stream

#[test]
fn the_scanner_finds_the_marks_even_cut_between_reads() {
    let mut scanner = Scanner::default();
    let stream = format!("hello\x1b[32mgreen\x1b[0m{}{OUTPUT}out\x1b]0;title\x1b\\", prompt("/a%20b", 3));
    let mut pieces = Vec::new();
    // fed a byte at a time: every mark still whole
    for byte in stream.as_bytes() {
        pieces.extend(scanner.feed(&[*byte]));
    }
    let marks: Vec<Mark> = pieces.iter().filter_map(|p| match p {
        Piece::Mark(mark, _) => Some(mark.clone()),
        Piece::Bytes(_) | Piece::Show => None,
    }).collect();
    assert_eq!(marks, [Mark::Cwd("/a b".into()), Mark::End(Some(3)), Mark::Prompt, Mark::PromptEnd, Mark::Output]);
    // and every byte kept, in order
    let all: Vec<u8> = pieces.iter().flat_map(|p| match p {
        Piece::Bytes(bytes) | Piece::Mark(_, bytes) => bytes.clone(),
        Piece::Show => Vec::new(),
    }).collect();
    assert_eq!(all, stream.as_bytes());
    // ST ends one too, and an OSC never ended doesn't swallow the next
    let pieces = Scanner::default().feed(b"\x1b]133;A\x1b\\x\x1b]2;no end\x1b]133;D;0\x07");
    assert!(matches!(&pieces[0], Piece::Mark(Mark::Prompt, _)), "{pieces:?}");
    assert!(pieces.iter().any(|p| matches!(p, Piece::Mark(Mark::End(Some(0)), _))), "{pieces:?}");
}

#[test]
fn base64_comes_back() {
    for text in ["", "q", "ab", "abc", "\x03", "héllo, wörld"] {
        assert_eq!(session::unbase64(&crate::viewer::read::base64(text.as_bytes())).unwrap(), text.as_bytes(), "{text:?}");
    }
    assert_eq!(session::unbase64("cQ").unwrap(), b"q");
    assert!(session::unbase64("not base64!").is_none());
}

// ---- the frames

#[test]
fn a_commands_output_is_told_apart_from_the_prompt_and_its_echo() {
    let (mut shell, frames, fake) = fresh();
    // a command sent before the first prompt waits for it
    run(&mut shell, "h1", "echo hi", "none", "/m");
    assert!(frames.take().is_empty());
    assert!(!fake.take().iter().any(|d| matches!(d, Did::Wrote(_))));
    shell.output(b"profile says hello\r\n").unwrap();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    let events = frames.take();
    assert!(others(&events).starts_with(&[Event::Ready { cwd: "/m".into() }, Event::Started { id: "h1".into() }]), "{events:?}");
    // the command shown as typed, no command's; the run line written, its fields sent
    let shown = outputs(&events);
    assert_eq!(shown.last().unwrap(), &(String::new(), format!("{}\x1b[1;97mecho hi\x1b[0m\r\n", mark(Kind::Command { origin: Some(Origin::Agent) }))));
    let did = fake.take();
    assert!(did.contains(&Did::Sent(b"\0none\x000\0echo hi\x000\0".to_vec())), "{did:?}");
    assert!(did.contains(&Did::Wrote(session::RUN_LINE.to_vec())), "{did:?}");
    // its output is its own; the prompt after it is no one's
    shell.output(format!("{OUTPUT}hi\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
    let events = frames.take();
    let mine: String = outputs(&events).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert_eq!(mine, format!("{}hi\r\n", mark(Kind::Stdout)));
    let theirs: String = outputs(&events).iter().filter(|(id, _)| id.is_empty()).map(|(_, t)| t.clone()).collect();
    assert!(theirs.ends_with("$ \x1b]133;B\x07") && !theirs.contains("hi"), "{theirs:?}");
    assert_eq!(others(&events), [Event::Done { id: "h1".into(), status: 0, cwd: "/m".into() }]);
    // echo on while it ran, off at the prompt; what was typed and not read, dropped
    assert_eq!(fake.take(), [Did::Echo(true), Did::Echo(false), Did::Flushed]);
}

#[test]
fn commands_run_one_at_a_time_in_order() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "make", "none", "/m");
    run(&mut shell, "h2", "ls", "terminal", "/m");
    let events = frames.take();
    // the second waits: started is the first's alone
    assert_eq!(others(&events), [Event::Ready { cwd: "/m".into() }, Event::Started { id: "h1".into() }]);
    assert_eq!(fake.take().iter().filter(|d| matches!(d, Did::Sent(_))).count(), 1);
    shell.output(format!("{OUTPUT}built\r\n").as_bytes()).unwrap();
    assert!(others(&frames.take()).is_empty());
    // the first ends; the second starts once the prompt is drawn, the human's with the terminal
    shell.output(b"\x1b]7;file://mac/m\x07\x1b]133;D;2\x07\x1b]133;A\x07$ ").unwrap();
    assert_eq!(others(&frames.take()), [Event::Done { id: "h1".into(), status: 2, cwd: "/m".into() }]);
    shell.output(b"\x1b]133;B\x07").unwrap();
    assert_eq!(others(&frames.take()), [Event::Started { id: "h2".into() }]);
    assert!(fake.take().contains(&Did::Sent(b"\0terminal\x000\0ls\x000\0".to_vec())));
    shell.output(format!("{OUTPUT}a.md\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
    let events = frames.take();
    let mine: Vec<_> = outputs(&events).into_iter().filter(|(id, _)| id == "h2").collect();
    assert_eq!(mine, [("h2".to_string(), format!("{}a.md\r\n", mark(Kind::Stdout)))]);
    assert_eq!(others(&events), [Event::Done { id: "h2".into(), status: 0, cwd: "/m".into() }]);
}

#[test]
fn an_interrupt_is_a_typed_ctrl_c_while_a_command_runs_and_nothing_when_idle() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.input(r#"{"type":"shell-interrupt"}"#).unwrap();
    shell.input(r#"{"type":"shell-input","data":"cQ=="}"#).unwrap();
    // idle: nothing reaches the terminal
    assert!(!fake.take().iter().any(|d| matches!(d, Did::Wrote(_))));
    run(&mut shell, "h1", "sleep 30", "none", "/m");
    run(&mut shell, "h2", "true", "none", "/m");
    fake.take();
    shell.output(OUTPUT.as_bytes()).unwrap();
    shell.input(r#"{"type":"shell-input","data":"cQ=="}"#).unwrap();
    shell.input(r#"{"type":"shell-interrupt"}"#).unwrap();
    assert_eq!(fake.take(), [Did::Echo(true), Did::Wrote(b"q".to_vec()), Did::Wrote(b"\x03".to_vec())]);
    // the shell says 130; the queue stays, and the next runs
    shell.output(format!("^C\r\n{}", prompt("/m", 130)).as_bytes()).unwrap();
    let events = frames.take();
    assert!(others(&events).ends_with(&[Event::Done { id: "h1".into(), status: 130, cwd: "/m".into() }, Event::Started { id: "h2".into() }]),
            "{events:?}");
    shell.input(r#"{"type":"shell-resize","rows":40,"cols":120}"#).unwrap();
    assert!(fake.take().ends_with(&[Did::Resized(40, 120)]));
}

#[test]
fn a_cancel_drops_a_queued_command_and_interrupts_the_running_one() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "sleep 30", "none", "/m");
    run(&mut shell, "h2", "make", "none", "/m");
    run(&mut shell, "h3", "ls", "none", "/m");
    shell.output(OUTPUT.as_bytes()).unwrap();
    frames.take();
    fake.take();
    // the queued one: done at once, 130, never started, nothing sent
    shell.input(r#"{"type":"shell-cancel","id":"h2"}"#).unwrap();
    assert_eq!(others(&frames.take()), [Event::Done { id: "h2".into(), status: 130, cwd: "/m".into() }]);
    assert!(fake.take().is_empty());
    // an unknown one: nothing
    shell.input(r#"{"type":"shell-cancel","id":"h9"}"#).unwrap();
    assert!(frames.take().is_empty() && fake.take().is_empty());
    // the running one: a ^C; it ends 130, and the next still queued runs
    shell.input(r#"{"type":"shell-cancel","id":"h1"}"#).unwrap();
    assert_eq!(fake.take(), [Did::Wrote(b"\x03".to_vec())]);
    shell.output(format!("^C\r\n{}", prompt("/m", 130)).as_bytes()).unwrap();
    let events = others(&frames.take());
    assert_eq!(events, [Event::Done { id: "h1".into(), status: 130, cwd: "/m".into() }, Event::Started { id: "h3".into() }]);
    // the sent record is h3's: h2 never ran
    assert!(fake.take().contains(&Did::Sent(b"\0none\x000\0ls\x000\0".to_vec())));
    // an ended one: nothing
    shell.output(format!("{OUTPUT}{}", prompt("/m", 0)).as_bytes()).unwrap();
    frames.take();
    fake.take();
    shell.input(r#"{"type":"shell-cancel","id":"h3"}"#).unwrap();
    assert!(frames.take().is_empty() && fake.take().is_empty());
}

#[test]
fn a_cd_is_reported_and_a_run_elsewhere_cds_there_first() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "cd docs", "terminal", "/m");
    shell.output(format!("{OUTPUT}{}", prompt("/m/docs", 0)).as_bytes()).unwrap();
    let events = frames.take();
    assert!(others(&events).contains(&Event::Done { id: "h1".into(), status: 0, cwd: "/m/docs".into() }), "{events:?}");
    // another shell moved the conversation back to the root: this one goes there first, shown
    fake.take();
    run(&mut shell, "h2", "ls", "none", "/m");
    let events = frames.take();
    let (c, p) = (mark(Kind::Command { origin: Some(Origin::Agent) }), mark(Kind::Prompt));
    assert_eq!(outputs(&events).last().unwrap().1,
               format!("{c}\x1b[1;97mcd '/m'\x1b[0m\r\n{p}$ {c}\x1b[1;97mls\x1b[0m\r\n"));
    assert!(fake.take().contains(&Did::Sent(b"/m\0none\x000\0ls\x000\0".to_vec())));
    // a multi-line command shows its first command, the rest each as the shell starts it
    shell.output(format!("{OUTPUT}{}", prompt("/m", 0)).as_bytes()).unwrap();
    frames.take();
    fake.take();
    run(&mut shell, "h3", "cd docs\nls\nif a; then\n  b\nfi", "none", "/m");
    let c = mark(Kind::Command { origin: Some(Origin::Agent) });
    assert_eq!(outputs(&frames.take()).last().unwrap().1, format!("{c}\x1b[1;97mcd docs\x1b[0m\r\n"));
    assert!(fake.take().contains(&Did::Sent(b"\0none\x000\0cd docs\x002\0ls\0if a; then\n  b\nfi\0".to_vec())));
    shell.output(format!("{OUTPUT}\x1b]7718;next\x07out\r\n").as_bytes()).unwrap();
    let shown: Vec<String> = outputs(&frames.take()).into_iter().map(|(_, text)| text).collect();
    let out = mark(Kind::Stdout);
    assert!(shown.concat().ends_with(&format!("{c}\x1b[1;97mls\x1b[0m\r\n{out}out\r\n")), "{shown:?}");
    shell.output(b"\x1b]7718;next\x07").unwrap();
    let shown: Vec<String> = outputs(&frames.take()).into_iter().map(|(_, text)| text).collect();
    assert!(shown.concat().ends_with(&format!("{c}\x1b[1;97mif a; then\r\n  b\r\nfi\x1b[0m\r\n{out}")), "{shown:?}");
    // a Next with nothing left to show shows nothing
    shell.output(b"\x1b]7718;next\x07").unwrap();
    assert!(outputs(&frames.take()).is_empty());
}

/// a `shell-run` frame with the agent's `env`
fn run_with_env(shell: &mut Shell<Frames, Fake>, id: &str, command: &str, env: serde_json::Value) {
    shell.input(&json!({"type": "shell-run", "id": id, "command": command, "origin": "agent", "stdin": "none", "cwd": "", "env": env})
        .to_string()).unwrap();
}

#[test]
fn a_runs_env_goes_down_the_pipe_in_name_order_and_is_never_shown() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    frames.take();
    fake.take();
    let tmp = "/m/tmp/it's a \"path\"\n$(x) `y`";
    // a name that is not the agent's identity is ignored
    run_with_env(&mut shell, "h1", "ls", json!({"MICA_AGENT": "a-1", "MICA_AGENT_TMP": tmp, "MICA_MICROAGENT_CONFIG": "/p/a.agent", "PATH": "/evil"}));
    let events = frames.take();
    assert_eq!(fake.take().iter().find_map(|d| match d { Did::Sent(r) => Some(r.clone()), _ => None }).unwrap(),
               format!("\0none\x003\0MICA_AGENT\0a-1\0MICA_AGENT_TMP\0{tmp}\0MICA_MICROAGENT_CONFIG\0/p/a.agent\0ls\x000\0").into_bytes());
    // the human's terminal shows the command alone: no value, no setup
    let shown: String = outputs(&events).into_iter().map(|(_, text)| text).collect();
    assert!(!shown.contains("a-1") && !shown.contains("MICA_") && !shown.contains("export"), "{shown:?}");
    // an empty map is none: a count of nought
    shell.output(format!("{OUTPUT}{}", prompt("/m", 0)).as_bytes()).unwrap();
    fake.take();
    run_with_env(&mut shell, "h2", "ls", json!({}));
    assert!(fake.take().contains(&Did::Sent(b"\0none\x000\0ls\x000\0".to_vec())));
}

#[test]
fn a_nul_in_an_env_value_refuses_the_run() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    frames.take();
    fake.take();
    run_with_env(&mut shell, "h1", "ls", json!({"MICA_AGENT": "a\u{0}b"}));
    let events = frames.take();
    assert!(others(&events).contains(&Event::Done { id: "h1".into(), status: 2, cwd: "/m".into() }), "{events:?}");
    assert!(!fake.take().iter().any(|d| matches!(d, Did::Sent(_))));
}

#[test]
fn the_shell_ending_is_exited_and_a_bad_frame_changes_nothing() {
    let (mut shell, frames, _fake) = fresh();
    shell.input("{\"type\":\"shell-teleport\"}").unwrap();
    shell.input("not json").unwrap();
    shell.output(b"logout\r\n").unwrap();
    shell.exited(0).unwrap();
    let events = frames.take();
    assert_eq!(others(&events), [Event::Exited { status: 0 }]);
    // a command holding a NUL runs nothing
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "echo \u{0}", "none", "/m");
    let events = frames.take();
    assert!(others(&events).ends_with(&[Event::Started { id: "h1".into() }, Event::Done { id: "h1".into(), status: 2, cwd: "/m".into() }]));
    assert!(!fake.take().iter().any(|d| matches!(d, Did::Sent(_))));
}

// ---- the command line, the policy and the profile

#[test]
fn the_parameters_are_parsed_and_checked() {
    let args = parse_args(&strings(&["--shell", "--microspace", "/m", "--cwd", "/m/docs", "--rows", "30", "--cols", "100",
                                     "--unsandboxed", "--proxy-port", "8080", "--bash", "/bin/bash"])).unwrap();
    assert_eq!(args, Args { microspace: "/m".into(), cwd: "/m/docs".into(), rows: 30, cols: 100, unsandboxed: true,
                            proxy_port: Some(8080), bash: Some("/bin/bash".into()), ..Args::default() });
    // the cwd defaults to the root, the size to 24 by 80
    let args = parse_args(&strings(&["--shell", "--microspace", "/m"])).unwrap();
    assert_eq!((args.cwd.as_str(), args.rows, args.cols), ("/m", 24, 80));
    for (argv, expected) in [
        (strings(&["--shell"]), "needs --microspace"),
        (strings(&["--shell", "--microspace", "/m", "--cwd", "docs"]), "must be absolute"),
        (strings(&["--shell", "--microspace", "/m", "--rows", "lots"]), "--rows needs a number"),
        (strings(&["--shell", "--microspace", "/m", "--file", "x"]), "unexpected shell parameter '--file'"),
    ] {
        let e = parse_args(&argv).unwrap_err();
        assert!(e.contains(expected), "{argv:?}: {e}");
    }
    // the runner's own --shell takes a path: not this
    assert!(wanted(&strings(&["--shell", "--microspace", "/m"])) && wanted(&strings(&["--shell"])));
    assert!(!wanted(&strings(&["--shell", "/bin/bash", "--rules", "[]"])) && !wanted(&strings(&["--rules", "[]"])));
}

#[test]
fn the_users_bash_is_found_and_the_profile_adds_its_terminal() {
    assert_eq!(bash_path(Some("/x/bash"), Some("/bin/zsh")), "/x/bash");
    assert_eq!(bash_path(None, Some("/bin/bash")), "/bin/bash");
    assert_eq!(bash_path(None, Some("/bin/zsh")), "/bin/zsh");
    assert!(bash_path(None, Some("/bin/fish")).ends_with("/bash") && bash_path(None, None).ends_with("/bash"));
    let rules = tps::policy::rules_to_json(&[tps::policy::SandboxRule::new("allow", "files-*").with_path("/m/").with_resolved("/m")]);
    let args = parse_args(&strings(&["--shell", "--microspace", "/m", "--rules", &rules, "--proxy-port", "9"])).unwrap();
    let policy = policy(&args, "/m").unwrap();
    let profile = shell_profile(&policy, &["/dev/ttys042", "/dev/ttys043"]).unwrap();
    assert!(profile.contains("(allow file-read* file-write* file-ioctl (literal \"/dev/ttys042\") (literal \"/dev/ttys043\") (literal \"/dev/tty\"))"), "{profile}");
    assert!(profile.contains("(subpath \"/m/\")"), "{profile}");
    assert!(shell_profile(&policy, &["/dev/tty\"x"]).is_err());
    // its environment: a terminal's, the integration's start, and the proxy for a sandboxed shell
    // (a scratch folder the toolbox itself was given, under either name, is stripped)
    let _given = crate::builtins::test_env::set(&[("MICA_AGENT_TMP", Some("/m/tmp/a/")), ("MICA_CONVERSATION_TMP", Some("/m/tmp/a/")), ("MICA_HOME", Some("/m/x/")), ("MICA_MICROAGENT_CONFIG", Some("/p/x.agent"))]);
    let env: std::collections::BTreeMap<String, String> = shell_env(&policy, true).into_iter().collect();
    assert_eq!((env["TERM"].as_str(), env["PS1"].as_str(), env["HISTCONTROL"].as_str()), ("xterm-256color", "", "ignorespace"));
    assert_eq!(env["HTTPS_PROXY"], "http://127.0.0.1:9");
    // the microspace root, as run-shell has; no scratch folder variable anywhere: the process can't know its conversation's
    assert_eq!(env["MS"], "/m");
    assert!(!env.contains_key("MS_TMP") && !env.contains_key("MICA_CONVERSATION_TMP") && !env.contains_key("MICA_AGENT_TMP"), "{env:?}");
    // nor a home: it is the agent's, sent with each run
    assert!(!env.contains_key("MICA_HOME") && !env.contains_key("MICA_MICROAGENT_CONFIG"), "{env:?}");
}

#[test]
fn the_integration_keeps_the_path_the_shell_started_with_and_lets_the_users_profile_add_to_it() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".bash_profile"), "PATH=/added:$PATH\n").unwrap();
    // /etc/profile's path_helper would put the system folders first
    let start = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
    let out = std::process::Command::new("/bin/bash").args(["--noprofile", "--norc", "-c"])
        .arg(format!("{}\nprintf %s \"$PATH\"", session::INIT))
        .env_clear().env("PATH", start).env("HOME", home.path()).output().unwrap();
    let path = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(path, format!("/added:{start}"), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn zsh_is_told_by_its_name_and_gets_its_own_integration() {
    assert!(session::is_zsh("/bin/zsh") && session::is_zsh("/opt/homebrew/bin/zsh") && !session::is_zsh("/bin/bash"));
    let (init, flags) = session::integration_for("/bin/zsh");
    assert!(init.contains("precmd_functions") && flags.contains(&"--no-rcs") && flags.contains(&"no_zle"));
    let (init, flags) = session::integration_for("/bin/bash");
    assert!(init.contains("PROMPT_COMMAND") && flags.contains(&"--noprofile"));
}

#[test]
fn the_zsh_integration_keeps_the_path_the_shell_started_with_and_lets_the_users_zshrc_add_to_it() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join(".zshrc"), "PATH=/added:$PATH\n").unwrap();
    let start = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
    let out = std::process::Command::new("/bin/zsh").args(["--no-rcs", "-c"])
        .arg(format!("{}\nprint -rn -- $PATH", session::INIT_ZSH))
        .env_clear().env("PATH", start).env("HOME", home.path()).output().unwrap();
    let path = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(path, format!("/added:{start}"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// a kind mark, as text
fn mark(kind: Kind) -> String {
    String::from_utf8(mark_bytes(kind)).unwrap()
}

#[test]
fn stderr_comes_in_its_place_with_marks_and_a_human_command_has_no_sgr() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    shell.input(&json!({"type": "shell-run", "id": "h1", "command": "x", "origin": "human", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    let shown = outputs(&frames.take()).last().unwrap().1.clone();
    assert_eq!(shown, format!("{}x\r\n", mark(Kind::Command { origin: Some(Origin::Human) })));
    // stdout, stderr, stdout again; the end waits for the stderr's end
    shell.output(format!("{OUTPUT}out\r\n").as_bytes()).unwrap();
    shell.output_err(b"er").unwrap();
    shell.output_err(b"r\r\n").unwrap();
    shell.output(format!("more\r\n{}", prompt("/m", 1)).as_bytes()).unwrap();
    assert!(shell.waiting());
    let events = frames.take();
    assert!(!others(&events).iter().any(|e| matches!(e, Event::Done { .. })), "{events:?}");
    shell.output_err(session::ERR_END).unwrap();
    assert!(!shell.waiting());
    let mut events = events;
    events.extend(frames.take());
    let mine: String = outputs(&events).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert_eq!(mine, format!("{}out\r\n{}err\r\n{}more\r\n", mark(Kind::Stdout), mark(Kind::Stderr), mark(Kind::Stdout)));
    assert!(others(&events).contains(&Event::Done { id: "h1".into(), status: 1, cwd: "/m".into() }));
    // an end that never comes is gone without
    shell.input(&json!({"type": "shell-run", "id": "h2", "command": "y", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    shell.output(format!("{OUTPUT}{}", prompt("/m", 0)).as_bytes()).unwrap();
    assert!(shell.waiting());
    shell.stop_waiting().unwrap();
    assert!(others(&frames.take()).contains(&Event::Done { id: "h2".into(), status: 0, cwd: "/m".into() }));
}

#[test]
fn stderr_read_ahead_of_the_marks_is_down_before_the_done() {
    // the second terminal's reader can run ahead of the first's: the last command's stderr and both ends are in before the first mark
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    shell.input(&json!({"type": "shell-run", "id": "h1", "command": "a\nb", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    frames.take();
    let mut err = session::ERR_END.to_vec();
    err.extend_from_slice(b"late\r\n");
    err.extend_from_slice(session::ERR_END);
    shell.output_err(&err).unwrap();
    shell.output(format!("{OUTPUT}x\r\n\x1b]7718;next\x07y\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
    assert!(!shell.waiting());
    let events = frames.take();
    let done = events.iter().position(|e| matches!(e, Event::Done { .. })).expect("a Done");
    let late = events.iter().position(|e| matches!(e, Event::Output { id, data } if id == "h1" && session::unbase64(data).unwrap().windows(4).any(|w| w == b"late")));
    assert!(late.is_some_and(|at| at < done), "{events:?}");
}

#[test]
fn stderr_read_ahead_stays_with_its_own_command() {
    // all three ends are in before the first mark: `two` is the second command's, so it is down before the third is shown
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    shell.input(&json!({"type": "shell-run", "id": "h1", "command": "a\nb\nc", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    frames.take();
    let mut err = session::ERR_END.to_vec();
    err.extend_from_slice(b"two\r\n");
    err.extend_from_slice(session::ERR_END);
    err.extend_from_slice(session::ERR_END);
    shell.output_err(&err).unwrap();
    shell.output(format!("{OUTPUT}\x1b]7718;next\x07\x1b]7718;next\x07{}", prompt("/m", 0)).as_bytes()).unwrap();
    assert!(!shell.waiting());
    let text: Vec<String> = outputs(&frames.take()).into_iter().filter(|(id, _)| id == "h1").map(|(_, t)| t).collect();
    // (the third command's output starts after it: its stdout mark is the last piece)
    let at = text.iter().position(|t| t.contains("two"));
    assert!(at.is_some_and(|at| at + 1 < text.len()), "{text:?}");
}

#[test]
fn an_end_of_stderr_cut_at_any_byte_neither_leaks_nor_waits() {
    for cut in 1..session::ERR_END.len() {
        let (frames, fake) = (Frames::default(), Fake::default());
        let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
        shell.output(prompt("/m", 0).as_bytes()).unwrap();
        shell.output_err(session::ERR_END).unwrap();
        shell.input(&json!({"type": "shell-run", "id": "h1", "command": "x", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
        frames.take();
        shell.output(format!("{OUTPUT}out\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
        assert!(shell.waiting(), "cut {cut}");
        let mut err = b"bad\r\n".to_vec();
        err.extend_from_slice(session::ERR_END);
        let at = err.len() - session::ERR_END.len() + cut;
        shell.output_err(&err[..at]).unwrap();
        shell.output_err(&err[at..]).unwrap();
        assert!(!shell.waiting(), "cut {cut}");
        let events = frames.take();
        assert!(others(&events).contains(&Event::Done { id: "h1".into(), status: 0, cwd: "/m".into() }), "cut {cut}");
        let mine: String = outputs(&events).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
        assert!(mine.contains("bad\r\n"), "cut {cut}: {mine:?}");
        assert!(!mine.contains("7719") && !mine.contains(";end"), "cut {cut}: {mine:?}");
    }
    // a start that was not an end is let go with the next read, and at a stop
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output_err(b"a\x1b]77").unwrap();
    shell.output_err(b"xyz").unwrap();
    shell.output_err(b"b\x1b]7").unwrap();
    shell.stop_waiting().unwrap();
    let all: String = outputs(&frames.take()).iter().map(|(_, t)| t.clone()).collect();
    assert!(all.contains("a\x1b]77xyzb\x1b]7"), "{all:?}");
}

#[test]
fn the_colour_goes_from_both_terminals_but_the_agents_command_keeps_its_own() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    // a coloured prompt, with its sequence cut between two reads
    let coloured = prompt("/m", 0).replace("\x07$ ", "\x07\x1b[1;32mmine\x1b[0m$ ");
    let (first, second) = coloured.split_at(coloured.find("32m").unwrap());
    shell.output(first.as_bytes()).unwrap();
    shell.output(second.as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    let all: String = outputs(&frames.take()).iter().map(|(_, t)| t.clone()).collect();
    assert!(all.contains("\x1b[1mmine\x1b[0m$ "), "{all:?}");
    assert!(!all.contains("32m"), "{all:?}");
    shell.input(&json!({"type": "shell-run", "id": "h1", "command": "ls", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    let shown = outputs(&frames.take()).last().unwrap().1.clone();
    assert!(shown.contains(&format!("{}ls\x1b[0m", protocol_sgr())), "{shown:?}");
    shell.output(format!("{OUTPUT}\x1b[34mdir\x1b[0m\r\n").as_bytes()).unwrap();
    shell.output_err(b"\x1b[38;5;196mbad\x1b[0m\r\n").unwrap();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    let mine: String = outputs(&frames.take()).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert_eq!(mine, format!("{}dir\x1b[0m\r\n{}bad\x1b[0m\r\n", mark(Kind::Stdout), mark(Kind::Stderr)));
}

fn protocol_sgr() -> &'static str {
    microprotocol::shell::AGENT_COMMAND_SGR
}

#[test]
fn a_command_that_ignores_the_interrupt_gets_sigterm_then_sigkill_and_the_output_says_so() {
    let (mut shell, frames, fake) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    assert!(!shell.take_interrupted() && !shell.running());
    run(&mut shell, "h1", "trap '' INT; sleep 30", "none", "/m");
    shell.output(OUTPUT.as_bytes()).unwrap();
    assert!(shell.running());
    shell.input(r#"{"type":"shell-interrupt"}"#).unwrap();
    assert!(shell.take_interrupted() && !shell.take_interrupted());
    fake.take();
    assert!(shell.escalate().unwrap());
    assert!(!shell.escalate().unwrap());
    assert_eq!(fake.take(), [Did::Signalled(libc::SIGTERM), Did::Signalled(libc::SIGKILL)]);
    let text: String = outputs(&frames.take()).into_iter().map(|(_, text)| text).collect();
    assert!(text.contains("sent SIGTERM") && text.contains("sent SIGKILL"), "{text}");
}

fn filtered_run(shell: &mut Shell<Frames, Fake>, id: &str, filter: &str) {
    shell.input(&json!({"type": "shell-run", "id": id, "command": "x", "origin": "agent", "stdin": "none", "cwd": "/m", "filter": filter}).to_string())
        .unwrap();
}

#[test]
fn a_filtered_commands_matching_lines_get_the_sent_mark_before_their_newline_on_both_streams() {
    use microprotocol::shell::{command_mark_bytes, SENT_MARK};
    let sent = String::from_utf8(SENT_MARK.to_vec()).unwrap();
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    frames.take();
    filtered_run(&mut shell, "h1", "^ok|FAIL");
    let shown = outputs(&frames.take()).last().unwrap().1.clone();
    let marked = String::from_utf8(command_mark_bytes(Some(Origin::Agent), true)).unwrap();
    assert!(shown.starts_with(&marked), "{shown:?}");
    assert!(marked.ends_with(";filter=1\x07"), "{marked:?}");
    // a line cut between reads, a progress bar redrawn, a line judged by its last text, stderr, a last line with no newline
    shell.output(format!("{OUTPUT}ok on").as_bytes()).unwrap();
    shell.output(b"e\r\nnoise\r\nstep 1\rstep 2\rok done\r\nok then\rbored\r\n").unwrap();
    shell.output_err(b"FAIL here\r\nquiet\r\n").unwrap();
    shell.output(format!("ok no newline{}", prompt("/m", 1)).as_bytes()).unwrap();
    shell.output_err(b"tail FAIL").unwrap();
    shell.output_err(session::ERR_END).unwrap();
    let mine: String = outputs(&frames.take()).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    let expect = format!(
        "{so}ok one\r{sent}\nnoise\r\nstep 1\rstep 2\rok done\r{sent}\nok then\rbored\r\n{se}FAIL here\r{sent}\nquiet\r\n{so}ok no newline{se}tail FAIL{sent}{sent}",
        so = mark(Kind::Stdout), se = mark(Kind::Stderr));
    assert_eq!(mine, expect);
    // an unfiltered command carries no marks
    shell.input(&json!({"type": "shell-run", "id": "h2", "command": "y", "origin": "agent", "stdin": "none", "cwd": "/m"}).to_string()).unwrap();
    shell.output(format!("{OUTPUT}ok\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    let all: String = outputs(&frames.take()).iter().map(|(_, t)| t.clone()).collect();
    assert!(!all.contains(&sent) && !all.contains("filter=1"), "{all:?}");
}

/// text with its OSC marks (ESC ] ... BEL) taken out: what a view would show
fn without_marks(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for d in chars.by_ref() {
                if d == '\x07' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn a_filtered_run_that_flips_between_streams_never_sends_output_of_marks_alone() {
    // 042157: the shell's cog kicks on every output line, so a stream of mark-only lines would spin it with nothing shown
    // the judge holds nothing back (even with `tail`), so each shape below sends its text as it comes
    for extra in [json!({"filter": "^never$", "tail": 1}), json!({"filter": "^(out|err)"}), json!({"filter": "^never$"})] {
        let (frames, fake) = (Frames::default(), Fake::default());
        let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
        shell.output(prompt("/m", 0).as_bytes()).unwrap();
        shell.output_err(session::ERR_END).unwrap();
        frames.take();
        let mut run = json!({"type": "shell-run", "id": "h1", "command": "x", "origin": "agent", "stdin": "none", "cwd": "/m"});
        run.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        shell.input(&run.to_string()).unwrap();
        shell.output(OUTPUT.as_bytes()).unwrap();
        // the start burst (the command's marks) is one output, allowed to be marks alone: not counted
        frames.take();
        for n in 0..6 {
            shell.output(format!("out {n}\r\n").as_bytes()).unwrap();
            shell.output_err(format!("err {n}\r\n").as_bytes()).unwrap();
        }
        let mid: Vec<String> = outputs(&frames.take()).into_iter().map(|(_, t)| t).collect();
        assert!(!mid.is_empty(), "{extra}: nothing sent");
        for text in &mid {
            assert!(!without_marks(text).is_empty(), "{extra}: an output of marks alone: {text:?}");
        }
        assert!(mid.iter().any(|t| without_marks(t).contains("out 5")), "{extra}: {mid:?}");
        // the end of the run: its prompt's marks go down together, which is allowed; the run is done
        shell.output(prompt("/m", 0).as_bytes()).unwrap();
        shell.output_err(session::ERR_END).unwrap();
        let end = frames.take();
        assert!(others(&end).iter().any(|e| matches!(e, Event::Done { id, .. } if id == "h1")), "{extra}: {end:?}");
    }
}

#[test]
fn a_filter_that_is_not_a_regex_refuses_the_run() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m");
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    frames.take();
    filtered_run(&mut shell, "h1", "(unclosed");
    let events = frames.take();
    let text: String = outputs(&events).iter().map(|(_, t)| t.clone()).collect();
    assert!(text.contains("not a valid regex") && text.contains("did not run"), "{text:?}");
    assert!(others(&events).contains(&Event::Done { id: "h1".into(), status: 2, cwd: "/m".into() }), "{events:?}");
}

/// the h1 output of a run of `extra` fields (head, tail, filter) that prints `lines`
fn limited_output(extra: serde_json::Value, lines: &str) -> String {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m");
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    frames.take();
    let mut run = json!({"type": "shell-run", "id": "h1", "command": "x", "origin": "agent", "stdin": "none", "cwd": "/m"});
    run.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    shell.input(&run.to_string()).unwrap();
    shell.output(format!("{OUTPUT}{lines}{}", prompt("/m", 0)).as_bytes()).unwrap();
    outputs(&frames.take()).iter().map(|(_, t)| t.clone()).collect()
}

#[test]
fn head_and_tail_make_a_run_filtered_and_head_alone_marks_only_the_first_lines() {
    use microprotocol::shell::SENT_MARK;
    let sent = String::from_utf8(SENT_MARK.to_vec()).unwrap();
    let lines = "a1\r\nb\r\na2\r\na3\r\n";
    let count = |text: &str| text.matches(&sent).count();
    let shown = |text: &str| text.contains("filter=1");
    // head alone, no filter: every line matches, only the first two are marked
    let text = limited_output(json!({"head": 2}), lines);
    assert!(shown(&text) && count(&text) == 2 && text.contains(&format!("a1\r{sent}\nb\r{sent}\na2\r\n")), "{text:?}");
    // head with a filter: the first two matches
    let text = limited_output(json!({"head": 2, "filter": "^a"}), lines);
    assert!(count(&text) == 2 && text.contains(&format!("a2\r{sent}\na3\r\n")), "{text:?}");
    // tail alone, and with head: every match is marked
    let text = limited_output(json!({"tail": 2}), lines);
    assert!(shown(&text) && count(&text) == 4, "{text:?}");
    let text = limited_output(json!({"head": 1, "tail": 1, "filter": "^a"}), lines);
    assert!(count(&text) == 3, "{text:?}");
    // 0 is no limit, and not filtered
    let text = limited_output(json!({"head": 0, "tail": 0}), lines);
    assert!(!shown(&text) && count(&text) == 0, "{text:?}");
    let text = limited_output(json!({"head": 0, "filter": "^a"}), lines);
    assert!(shown(&text) && count(&text) == 3, "{text:?}");
}

/// every event of one run of `command` from `origin` (plus `extra` fields) that prints `ok`
fn run_events(command: &str, origin: &str, extra: serde_json::Value) -> Vec<Event> {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m");
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    frames.take();
    let mut run = json!({"type": "shell-run", "id": "h1", "command": command, "origin": origin, "stdin": "none", "cwd": "/m"});
    run.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    shell.input(&run.to_string()).unwrap();
    shell.output(format!("{OUTPUT}ok\r\n{}", prompt("/m", 0)).as_bytes()).unwrap();
    frames.take()
}

#[test]
fn an_agents_command_with_a_dollar_slash_at_the_start_of_a_word_ends_its_output_with_one_hint_line() {
    let hint = crate::session::DOLLAR_SLASH_HINT;
    let events = run_events("ls $/src", "agent", json!({}));
    let mine: String = outputs(&events).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert!(mine.ends_with(&format!("ok\r\n\r\n{hint}\r\n")), "{mine:?}");
    assert_eq!(mine.matches(hint).count(), 1);
    // before the done
    let done = events.iter().position(|e| matches!(e, Event::Done { id, status: 0, .. } if id == "h1")).expect("done");
    let hinted = events.iter().position(|e| matches!(e, Event::Output { id, data } if id == "h1" && session::unbase64(data).is_some_and(|b| String::from_utf8_lossy(&b).contains(hint)))).expect("hint");
    assert!(hinted < done, "{events:?}");
}

#[test]
fn a_filtered_runs_hint_line_is_marked_sent_and_no_other_run_gets_one() {
    use microprotocol::shell::SENT_MARK;
    let (hint, sent) = (crate::session::DOLLAR_SLASH_HINT, String::from_utf8(SENT_MARK.to_vec()).unwrap());
    let filtered = run_events("ls $/src", "agent", json!({"filter": "^nothing"}));
    let mine: String = outputs(&filtered).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert!(mine.ends_with(&format!("{hint}\r{sent}\n")), "{mine:?}");
    // no slip, or the human's own: none
    for (command, origin) in [("ls src", "agent"), ("sed 's/a$/b/' f", "agent"), ("ls $/src", "human"), ("ls $/src", "human-shared")] {
        let all: String = outputs(&run_events(command, origin, json!({}))).iter().map(|(_, t)| t.clone()).collect();
        assert!(!all.contains("hint:"), "{command} from {origin}: {all:?}");
    }
}

#[test]
fn a_head_capped_runs_hint_comes_first_and_uses_one_of_its_lines_and_with_a_tail_it_stays_last() {
    use microprotocol::shell::SENT_MARK;
    let (hint, sent) = (crate::session::DOLLAR_SLASH_HINT, String::from_utf8(SENT_MARK.to_vec()).unwrap());
    let text = |events: &[Event]| -> String { outputs(events).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect() };
    // head alone: the hint is the first marked line, so the first `head` marked lines hold it; not again at the end
    let mine = text(&run_events("ls $/src", "agent", json!({"head": 2})));
    assert!(mine.contains(&format!("{hint}\r{sent}\nok\r{sent}\n")), "{mine:?}");
    assert_eq!(mine.matches(hint).count(), 1, "{mine:?}");
    assert_eq!(mine.matches(&sent).count(), 2, "{mine:?}");
    // head 1: the hint takes the one line, the output is not marked
    let mine = text(&run_events("ls $/src", "agent", json!({"head": 1, "filter": "ok"})));
    assert!(mine.contains(&format!("{hint}\r{sent}\nok\r\n")), "{mine:?}");
    // with a tail the end is kept: the hint stays last
    let mine = text(&run_events("ls $/src", "agent", json!({"head": 1, "tail": 1})));
    assert!(mine.ends_with(&format!("{hint}\r{sent}\n")), "{mine:?}");
    assert_eq!(mine.matches(hint).count(), 1, "{mine:?}");
    let mine = text(&run_events("ls $/src", "agent", json!({"tail": 1})));
    assert!(mine.ends_with(&format!("{hint}\r{sent}\n")), "{mine:?}");
}

/// a repo's `[toolbox.env]` row that quotes a secret-shaped variable must not put its value in a folder shell:
/// a repo row expands from the filtered environment, not the whole one (design, step 4). Waits for mitp's
/// `load_toolbox_session`, which `policy` uses
#[test]
fn a_repo_row_quoting_a_secret_is_not_expanded_for_the_shell() {
    let _env = crate::builtins::test_env::set(&[("FX_TEST_TOKEN", Some("sentinel-secret")), ("XDG_CONFIG_HOME", Some("/nonexistent"))]);
    let dir = tempfile::tempdir().unwrap();
    // an empty macrospace above the microspace, so a temp folder under a real macrospace (an agent's) finds
    // none of that one's `.macrospace/microspace.toml`
    std::fs::create_dir(dir.path().join(".macrospace")).unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap().join("ms");
    std::fs::create_dir_all(root.join(".microspace")).unwrap();
    std::fs::write(root.join(".microspace/config.toml"),
                   "format  = \"fx-microspace-config\"\nversion = 2\n\n[toolbox.env]\nLEAK = \"${FX_TEST_TOKEN}\"\n").unwrap();
    let root = root.to_string_lossy().into_owned();
    let args = Args { microspace: root.clone(), ..Args::default() };
    let policy = policy(&args, &root).unwrap();
    assert!(!policy.env.values().any(|v| v.contains("sentinel-secret")), "{:?}", policy.env);
}

/// a link declared by its path alone is fenced in the shell's profile
#[test]
fn the_shell_profile_fences_a_path_only_link() {
    let json = r#"[{"path":"/zz/links/rules/"},{"path":"/zz/links/AGENTS.md","target":"/x/AGENTS.md"}]"#;
    let rules = tps::policy::rules_to_json(&[tps::policy::SandboxRule::new("allow", "files-*").with_path("/zz/").with_resolved("/zz")]);
    let args = parse_args(&strings(&["--shell", "--microspace", "/m", "--rules", &rules, "--links", json])).unwrap();
    let profile = shell_profile(&policy(&args, "/m").unwrap(), &["/dev/ttys042"]).unwrap();
    assert!(profile.contains("(deny file-write* (literal \"/zz/links/rules\"))"), "{profile}");
    assert!(profile.find("(subpath \"/zz/\")").unwrap() < profile.find("(deny file-write* (literal \"/zz/links/rules\"))").unwrap(), "{profile}");
    assert!(parse_args(&strings(&["--shell", "--microspace", "/m", "--links", "nope"])).is_err());
}

// ---- sleep marks

fn sleeping_frames(events: &[Event]) -> Vec<Event> {
    events.iter().filter(|e| matches!(e, Event::Sleep { .. } | Event::Wake { .. })).cloned().collect()
}

#[test]
fn the_scanner_finds_sleep_and_wake_marks_even_cut_between_reads() {
    let stream = "\x1b]7717;sleep=1.5\x07\x1b]7717;sleep\x07\x1b]7717;sleep=0\x07\x1b]7717;wake\x07\x1b]7717;nonsense\x07";
    let mut scanner = Scanner::default();
    let mut pieces = Vec::new();
    for byte in stream.as_bytes() {
        pieces.extend(scanner.feed(&[*byte]));
    }
    let marks: Vec<Mark> = pieces.iter().filter_map(|p| match p {
        Piece::Mark(mark, _) => Some(mark.clone()),
        _ => None,
    }).collect();
    assert_eq!(marks, [Mark::Sleep(Some(2)), Mark::Sleep(None), Mark::Sleep(None), Mark::Wake]);
}

#[test]
fn a_running_commands_sleep_and_wake_marks_go_up_as_frames_and_down_as_output_under_no_id() {
    let (mut shell, frames, _) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "fx-sleep 300", "none", "/m");
    frames.take();
    shell.output(format!("{OUTPUT}\x1b]7717;sleep=300\x07").as_bytes()).unwrap();
    shell.output(b"\x1b]7717;wake\x07").unwrap();
    let events = frames.take();
    assert_eq!(
        sleeping_frames(&events),
        [Event::Sleep { id: "h1".into(), seconds: Some(300) }, Event::Wake { id: "h1".into() }]
    );
    let bytes: String = outputs(&events).iter().filter(|(id, _)| id.is_empty()).map(|(_, t)| t.clone()).collect();
    assert!(bytes.contains("\x1b]7717;sleep=300\x07") && bytes.contains("\x1b]7717;wake\x07"), "{bytes:?}");
    assert!(!outputs(&events).iter().any(|(id, t)| id == "h1" && (t.contains("7717;sleep") || t.contains("7717;wake"))), "{events:?}");
}

#[test]
fn the_next_line_of_a_run_wakes_the_line_that_slept() {
    let (mut shell, frames, _) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    run(&mut shell, "h1", "fx-sleep 5\nx", "none", "/m");
    frames.take();
    shell.output(format!("{OUTPUT}\x1b]7717;sleep=5\x07\x1b]7718;next\x07").as_bytes()).unwrap();
    assert_eq!(
        sleeping_frames(&frames.take()),
        [Event::Sleep { id: "h1".into(), seconds: Some(5) }, Event::Wake { id: "h1".into() }]
    );
}

#[test]
fn a_sleep_mark_at_the_prompt_or_after_the_end_is_dropped() {
    let (mut shell, frames, _) = fresh();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output(b"\x1b]7717;sleep=5\x07").unwrap();
    run(&mut shell, "h1", "x", "none", "/m");
    // before the command's output starts, and after its end
    shell.output(b"\x1b]7717;sleep=5\x07").unwrap();
    shell.output(format!("{OUTPUT}{}\x1b]7717;sleep=5\x07", prompt("/m", 0)).as_bytes()).unwrap();
    assert_eq!(sleeping_frames(&frames.take()), []);
}

#[test]
fn a_stderr_end_that_comes_late_is_still_waited_for_so_done_never_beats_its_text() {
    // the second terminal's end arrives well after the old half-second grace (a loaded machine): the
    // command's stderr must still go down before its Done
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    run(&mut shell, "h1", "x", "none", "/m");
    frames.take();
    let (tell, hearing) = std::sync::mpsc::channel();
    let feeder = std::thread::spawn(move || {
        tell.send(Heard::Output(format!("{OUTPUT}out\r\n{}", prompt("/m", 0)).into_bytes())).unwrap();
        std::thread::sleep(Duration::from_millis(800));
        let mut err = b"bad\r\n".to_vec();
        err.extend_from_slice(session::ERR_END);
        tell.send(Heard::ErrOutput(err)).unwrap();
        // the sender drops: the loop ends (the pid is never signalled on this path)
    });
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 1);
    feeder.join().unwrap();
    let events = frames.take();
    let at_done = events.iter().position(|e| matches!(e, Event::Done { id, .. } if id == "h1")).expect("h1 is done");
    let text_before: String = outputs(&events[..at_done]).iter().filter(|(id, _)| id == "h1").map(|(_, t)| t.clone()).collect();
    assert!(text_before.contains("bad\r\n"), "stderr came after Done: {text_before:?}");
}

#[test]
fn a_closed_stderr_terminal_ends_the_wait_at_once() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake.clone(), "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    run(&mut shell, "h1", "x", "none", "/m");
    frames.take();
    let (tell, hearing) = std::sync::mpsc::channel();
    tell.send(Heard::Output(format!("{OUTPUT}out\r\n{}", prompt("/m", 0)).into_bytes())).unwrap();
    tell.send(Heard::ErrEnded).unwrap();
    drop(tell);
    let began = Instant::now();
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 1);
    assert!(began.elapsed() < Duration::from_secs(5), "waited for the grace");
    let done = frames.take().iter().any(|e| matches!(e, Event::Done { id, .. } if id == "h1"));
    assert!(done, "h1 never finished");
}

// ---- the loop's ends

/// a pipe to a harness that has gone away
struct Broken;

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_shell_that_exits_has_its_last_output_drained_before_its_end() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake, "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    let (tell, hearing) = std::sync::mpsc::channel();
    tell.send(Heard::Exited(0)).unwrap();
    tell.send(Heard::Output(b"bye\r\n".to_vec())).unwrap();
    tell.send(Heard::ErrOutput(b"err\r\n".to_vec())).unwrap();
    tell.send(Heard::ErrEnded).unwrap();
    tell.send(Heard::OutputEnded).unwrap();
    // the pid is never a process: its hang-up signals nothing
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 0);
    assert_eq!(others(&frames.take()).last(), Some(&Event::Exited { status: 0 }));
}

#[test]
fn a_harness_that_went_away_ends_the_loop_with_1() {
    // mid-frame: the shell is hung up, and its hang-up ends at once with nothing left to hear
    let mut shell = Shell::new(Broken, Fake::default(), "/m");
    let (tell, hearing) = std::sync::mpsc::channel();
    tell.send(Heard::Output(prompt("/m", 0).into_bytes())).unwrap();
    drop(tell);
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 1);
    // at the shell's end: its exit can't be told
    let mut shell = Shell::new(Broken, Fake::default(), "/m");
    let (tell, hearing) = std::sync::mpsc::channel();
    tell.send(Heard::Exited(3)).unwrap();
    drop(tell);
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 1);
}

#[test]
fn a_lost_channel_while_stderr_is_awaited_ends_the_loop_with_1() {
    let (frames, fake) = (Frames::default(), Fake::default());
    let mut shell = Shell::new(frames.clone(), fake, "/m").with_stderr();
    shell.output(prompt("/m", 0).as_bytes()).unwrap();
    shell.output_err(session::ERR_END).unwrap();
    run(&mut shell, "h1", "x", "none", "/m");
    let (tell, hearing) = std::sync::mpsc::channel();
    tell.send(Heard::Output(format!("{OUTPUT}out\r\n{}", prompt("/m", 0)).into_bytes())).unwrap();
    drop(tell);
    let began = Instant::now();
    assert_eq!(super::run(&mut shell, &hearing, i32::MAX), 1);
    assert!(began.elapsed() < ERR_GRACE, "waited out the grace");
}

#[test]
fn a_shell_process_with_bad_parameters_or_rules_never_starts() {
    assert_eq!(run_shell(&strings(&[FLAG, "--rows", "lots"])), 2);
    let root = tempfile::tempdir().unwrap();
    let microspace = root.path().canonicalize().unwrap().to_string_lossy().into_owned();
    assert_eq!(run_shell(&strings(&[FLAG, "--microspace", &microspace, "--rules", "{not json"])), 2);
}
