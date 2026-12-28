//! The open-file-viewer process, end to end and under the kernel's sandbox:
//! `fx-microtoolbox --open-file-viewer PATH --microspace ROOT` reads one file for a
//! viewer, inside a seatbelt profile compiled from the read side of a rule
//! chain, with no write and no network whatever the chain says. The frames
//! are fx-microprotocol's `viewer` (docs/viewer-protocol.md there).
//! macOS only: the kernel's `sandbox-exec` judges every access.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use microprotocol::viewer::{Detail, Event, State};
use microprotocol_sandbox::policy::SandboxRule;
use serde_json::json;

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// a microspace root in a temp dir (canonical: the kernel judges real paths)
fn microspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(root.join("docs/images")).unwrap();
    std::fs::create_dir_all(root.join("secret")).unwrap();
    (dir, root)
}

fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path.trim_end_matches('/'))
}

/// a microspace's usual shape: a deny inside it, ahead of the allow for the
/// rest of it, with writes and the network allowed as an AI's tools have them
fn chain(root: &Path) -> Vec<SandboxRule> {
    let mut deny = rule("deny", "files-*", &format!("{}/secret/", root.display()));
    deny.source = "microspace".into();
    vec![
        deny,
        rule("allow", "files-*", &format!("{}/", root.display())),
        SandboxRule::new("allow", "network").with_host("*", None),
    ]
}

struct Viewer {
    child: Child,
    stdin: Option<ChildStdin>,
    frames: Receiver<Event>,
}

impl Viewer {
    fn start(root: &Path, path: &str, rules: &[SandboxRule]) -> Viewer {
        let mut command = Command::new(EXE);
        command.args(["--open-file-viewer", path, "--microspace", &root.to_string_lossy(), "--rules", &microprotocol_sandbox::policy::rules_to_json(rules)]);
        Viewer::spawn(command)
    }

    /// as fx-macroharness starts it: the rules come from the config files
    fn from_config(root: &Path, path: &str, config_home: &Path) -> Viewer {
        let mut command = Command::new(EXE);
        command.args(["--open-file-viewer", path, "--microspace", &root.to_string_lossy()]).env("XDG_CONFIG_HOME", config_home);
        Viewer::spawn(command)
    }

    fn spawn(mut command: Command) -> Viewer {
        let mut child = command
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
            .spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, frames) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = sender.send(serde_json::from_str::<Event>(&line).unwrap_or_else(|e| panic!("{e}: {line}")));
            }
        });
        Viewer { stdin: child.stdin.take(), child, frames }
    }

    fn next(&self) -> Event {
        self.frames.recv_timeout(Duration::from_secs(10)).expect("a frame within 10 s")
    }

    /// nothing more arrives for a while
    fn quiet(&self) {
        if let Ok(frame) = self.frames.recv_timeout(Duration::from_millis(600)) {
            panic!("an unexpected frame: {frame:?}");
        }
    }

    fn send(&mut self, frame: serde_json::Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{frame}").unwrap();
    }

    /// the next frame as a whole one-chunk content: (seq, text, tag)
    fn content(&self) -> (u64, String, String) {
        match self.next() {
            Event::Content { seq, data, chunk: 0, chunks: 1, tag, .. } => (seq, unbase64(&data), tag),
            other => panic!("expected a one-chunk content, got {other:?}"),
        }
    }

    fn state(&self) -> (State, Detail, String) {
        match self.next() {
            Event::State { state, detail, tag } => (state, detail, tag),
            other => panic!("expected a state, got {other:?}"),
        }
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        // the input ends and it goes in its own time (its coverage is written on the way out)
        self.stdin.take();
        let by = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < by && matches!(self.child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn unbase64(data: &str) -> String {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in data.bytes().filter(|c| *c != b'=') {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|a| *a == c).unwrap();
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    String::from_utf8(out).unwrap()
}

fn message(text: &str) -> Detail {
    Detail { message: text.into(), ..Detail::default() }
}

#[test]
fn outside_a_file_is_shown_and_shown_again_as_it_changes() {
    let (_dir, root) = microspace();
    let file = root.join("docs/design.md");
    std::fs::write(&file, "# Design\n").unwrap();
    let mut viewer = Viewer::start(&root, "docs/design.md", &chain(&root));
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), String::new()));
    match viewer.next() {
        Event::Content { seq, path, media_type, size, sha256, modified, chunk, chunks, data, tag } => {
            assert_eq!((seq, path.as_str(), media_type.as_str(), size, chunk, chunks), (1, "docs/design.md", "text/markdown", 9, 0, 1));
            assert_eq!(sha256, "2c1f01e37a150fd02e10dd63ce8a268c168a68813b40f16f18c3430319073ce6");
            assert_eq!((data.as_str(), tag.as_str()), ("IyBEZXNpZ24K", ""));
            // RFC 3339 with its offset: 2026-11-10T21:15:40+11:00
            assert!(modified.len() == 25 && modified.as_bytes()[10] == b'T' && "+-".contains(&modified[19..20]), "{modified}");
        }
        other => panic!("{other:?}"),
    }
    // written in place
    std::fs::write(&file, "# Design 2\n").unwrap();
    assert_eq!(viewer.content(), (2, "# Design 2\n".into(), String::new()));
    // swapped in, as an editor and write-file save
    let staged = root.join("docs/.design.md.tmp");
    std::fs::write(&staged, "# Design 3\n").unwrap();
    std::fs::rename(&staged, &file).unwrap();
    assert_eq!(viewer.content(), (3, "# Design 3\n".into(), String::new()));
    // deleted, and back
    std::fs::remove_file(&file).unwrap();
    assert_eq!(viewer.state(), (State::Missing, message("File removed"), String::new()));
    viewer.send(json!({"type": "viewer-refresh", "tag": "c1"}));
    assert_eq!(viewer.state(), (State::Missing, message("File removed"), "c1".into()));
    std::fs::write(&file, "# Design 4\n").unwrap();
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), String::new()));
    assert_eq!(viewer.content(), (4, "# Design 4\n".into(), String::new()));
    // a refresh: the state, then the same reading under the same seq, tagged
    viewer.send(json!({"type": "viewer-refresh", "tag": "c2"}));
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), "c2".into()));
    assert_eq!(viewer.content(), (4, "# Design 4\n".into(), "c2".into()));
    // a rename isn't followed
    std::fs::rename(&file, root.join("docs/renamed.md")).unwrap();
    assert_eq!(viewer.state(), (State::Missing, message("File removed"), String::new()));
    // it ends when its input does
    drop(viewer.stdin.take());
    assert!(viewer.child.wait().unwrap().success());
}

#[test]
fn outside_a_file_the_rules_deny_is_refused_naming_the_rule() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("secret/key.txt"), "hunter2\n").unwrap();
    let viewer = Viewer::start(&root, "secret/key.txt", &chain(&root));
    let (state, detail, _) = viewer.state();
    assert_eq!(state, State::Refused);
    assert_eq!(detail.message, "the sandbox rules refuse this file");
    assert_eq!(detail.rule, format!("deny files-* {}/secret/, in the microspace's .microspace/config.toml", root.display()));
    viewer.quiet();
}

#[test]
fn outside_a_file_no_rule_allows_is_refused_and_one_outside_the_microspace_is_never_opened() {
    let (dir, root) = microspace();
    let beside = dir.path().canonicalize().unwrap().join("beside.txt");
    std::fs::write(&beside, "beside\n").unwrap();
    // a link inside the microspace to a file outside it: the kernel judges where it leads
    std::os::unix::fs::symlink(&beside, root.join("docs/link.txt")).unwrap();
    let viewer = Viewer::start(&root, "docs/link.txt", &chain(&root));
    assert_eq!(viewer.state(), (State::Refused, message("no sandbox rule allows reading this file"), String::new()));
    // a path that climbs out is refused before any open, even where the rules would allow the read
    let mut open = chain(&root);
    open.push(SandboxRule::new("allow", "files-read").with_path("*"));
    let viewer = Viewer::start(&root, "../beside.txt", &open);
    assert_eq!(viewer.state(), (State::Refused, message("outside the microspace"), String::new()));
    viewer.quiet();
}

#[test]
fn outside_a_file_over_the_cap_is_not_sent() {
    let (_dir, root) = microspace();
    let file = root.join("docs/big.pdf");
    std::fs::File::create(&file).unwrap().set_len(microprotocol::viewer::SIZE_CAP_BYTES + 1).unwrap();
    let viewer = Viewer::start(&root, "docs/big.pdf", &chain(&root));
    let detail = Detail { message: "52.4 MB is over the 50 MiB cap".into(), size: Some(52_428_801), cap: Some(52_428_800), ..Detail::default() };
    assert_eq!(viewer.state(), (State::TooLarge, detail, String::new()));
    // a folder is an error, not a file
    let viewer = Viewer::start(&root, "docs", &chain(&root));
    assert_eq!(viewer.state(), (State::Error, message("Is a directory"), String::new()));
}

#[test]
fn outside_linked_files_are_served_under_the_same_rules_and_watched() {
    let (dir, root) = microspace();
    std::fs::write(root.join("docs/design.md"), "![c](images/c.svg)\n").unwrap();
    std::fs::write(root.join("docs/images/c.svg"), "<svg/>\n").unwrap();
    std::fs::write(root.join("secret/s.png"), "x").unwrap();
    std::fs::write(dir.path().join("beside.png"), "x").unwrap();
    let mut viewer = Viewer::start(&root, "docs/design.md", &chain(&root));
    viewer.state();
    assert_eq!(viewer.content().0, 1);
    let ask = |viewer: &mut Viewer, id: &str, path: &str| {
        viewer.send(json!({"type": "viewer-resource-request", "id": id, "path": path, "tag": "c7"}));
        viewer.next()
    };
    assert_eq!(ask(&mut viewer, "r1", "images/c.svg"), Event::Resource {
        id: "r1".into(), path: "images/c.svg".into(), media_type: "image/svg+xml".into(), chunk: 0, chunks: 1,
        data: "PHN2Zy8+Cg==".into(), tag: "c7".into(),
    });
    let failed = |id: &str, reason: State, detail: Detail| Event::ResourceFailed { id: id.into(), reason, detail, tag: "c7".into() };
    assert_eq!(ask(&mut viewer, "r2", "../../beside.png"), failed("r2", State::Refused, message("outside the microspace")));
    assert_eq!(ask(&mut viewer, "r3", "/etc/hosts"), failed("r3", State::Refused, message("outside the microspace")));
    assert_eq!(ask(&mut viewer, "r4", "images/gone.png"), failed("r4", State::Missing, Detail::default()));
    match ask(&mut viewer, "r5", "../secret/s.png") {
        Event::ResourceFailed { reason: State::Refused, detail, .. } => assert!(detail.rule.starts_with("deny files-* "), "{detail:?}"),
        other => panic!("{other:?}"),
    }
    // a served file changes: the document again, under a new seq
    std::fs::write(root.join("docs/images/c.svg"), "<svg></svg>\n").unwrap();
    assert_eq!(viewer.content(), (2, "![c](images/c.svg)\n".into(), String::new()));
    // it is watched only once asked for again
    std::fs::write(root.join("docs/images/c.svg"), "<svg> </svg>\n").unwrap();
    viewer.quiet();
}

/// the profile a viewer runs under, for a chain that allows everything
fn open_profile(root: &Path) -> String {
    let out = Command::new(EXE)
        .args(["--open-file-viewer", "x", "--microspace", &root.to_string_lossy(), "--rules",
               &microprotocol_sandbox::policy::rules_to_json(&[SandboxRule::new("allow", "*")]), "--profile"])
        .output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// one of the toolbox's own tools, run inside `profile`: its reply
fn builtin_under(profile: &str, root: &Path, tool: &str, args: serde_json::Value) -> String {
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", profile, EXE, "--builtin", tool, "--json"])
        .env("TMPDIR", root).env_remove("HTTP_PROXY").env_remove("http_proxy")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    child.stdin.take().unwrap().write_all(json!({"protocol": 1, "tool": tool, "args": args}).to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn outside_the_profile_allows_no_write_and_no_network_whatever_the_rules_say() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/readable.txt"), "readable\n").unwrap();
    let profile = open_profile(&root);
    // the chain allows every operation, and reading works ...
    let read = builtin_under(&profile, &root, "read-file", json!({"path": root.join("docs/readable.txt")}));
    assert!(read.contains("readable"), "{read}");
    // ... but nothing can be written ...
    let target = root.join("docs/written.txt");
    let wrote = builtin_under(&profile, &root, "write-file", json!({"path": target, "content": "x"}));
    assert!(wrote.contains("denied by the sandbox"), "{wrote}");
    assert!(!target.exists());
    // ... and nothing connects, even to this machine
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
    let fetched = builtin_under(&profile, &root, "fetch-url", json!({"url": url}));
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock), "{fetched}");
    // and nothing but the toolbox itself can be started
    let out = Command::new("/usr/bin/sandbox-exec").args(["-p", &profile, "/bin/echo", "hello"]).output().unwrap();
    assert!(!out.status.success());
}

/// the audit log is as readable under the viewer's profile as the chain makes it (here it allows everything),
/// and no more writable than anything else: the state folder is a temp one, with a made-up log line in it
#[test]
fn outside_the_audit_log_reads_under_the_viewers_profile_and_is_never_written() {
    let (dir, root) = microspace();
    let state = dir.path().canonicalize().unwrap().join("state");
    let audit = state.join("fx-agents/audit");
    std::fs::create_dir_all(&audit).unwrap();
    let segment = audit.join("2026-11-22.jsonl");
    std::fs::write(&segment, "FAKE-AUDIT-LINE\n").unwrap();
    let out = Command::new(EXE)
        .args(["--open-file-viewer", "x", "--microspace", &root.to_string_lossy(), "--rules",
               &microprotocol_sandbox::policy::rules_to_json(&[SandboxRule::new("allow", "*")]), "--profile"])
        .env("XDG_STATE_HOME", &state).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let profile = String::from_utf8(out.stdout).unwrap();
    assert!(profile.contains(&format!("(deny file-write* (subpath \"{}\"))", audit.display())), "{profile}");
    let read = builtin_under(&profile, &root, "read-file", json!({"path": segment}));
    assert!(read.contains("FAKE-AUDIT-LINE"), "{read}");
    let planted = audit.join("planted.jsonl");
    let wrote = builtin_under(&profile, &root, "write-file", json!({"path": planted, "content": "x"}));
    assert!(wrote.contains("denied by the sandbox"), "{wrote}");
    assert!(!planted.exists());
    assert_eq!(std::fs::read_to_string(&segment).unwrap(), "FAKE-AUDIT-LINE\n");
}

#[test]
fn outside_a_chain_that_cannot_be_used_is_the_state_error_and_sigterm_ends_it() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/design.md"), "# Design\n").unwrap();
    // a path rule without its resolved path: the profile can't be compiled
    let broken = vec![SandboxRule::new("allow", "files-read").with_path(&format!("{}/", root.display()))];
    let mut viewer = Viewer::start(&root, "docs/design.md", &broken);
    let (state, detail, _) = viewer.state();
    assert_eq!(state, State::Error);
    assert!(detail.message.contains("has no resolved path"), "{detail:?}");
    // SAFETY: a signal to our own child
    unsafe { libc::kill(viewer.child.id() as libc::pid_t, libc::SIGTERM) };
    let status = viewer.child.wait().unwrap();
    assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(libc::SIGTERM));
    let mut rest = String::new();
    let _ = viewer.child.stdout.take().map(|mut s| s.read_to_string(&mut rest));
}

#[test]
fn the_command_line_is_checked() {
    for (args, expected) in [
        (vec!["--open-file-viewer"], "needs the file's path"),
        (vec!["--open-file-viewer", "a.md"], "needs --microspace"),
        (vec!["--open-file-viewer", "a.md", "--microspace", "relative"], "needs --microspace"),
        (vec!["--open-file-viewer", "a.md", "--microspace", "/tmp", "--bogus"], "unexpected open-file-viewer parameter '--bogus'"),
        (vec!["--open-file-viewer", "a.md", "--microspace"], "missing value for --microspace"),
    ] {
        let out = Command::new(EXE).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains(expected), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn outside_without_rules_given_the_chain_is_the_config_files() {
    let (dir, root) = microspace();
    let config_home = dir.path().canonicalize().unwrap().join("xdg");
    let global = config_home.join("fx-agents/microspace.toml");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    std::fs::create_dir_all(root.join(".microspace")).unwrap();
    std::fs::write(root.join("docs/design.md"), "# Design\n").unwrap();
    std::fs::write(root.join("secret/key.txt"), "hunter2\n").unwrap();
    let allow_all = format!("{HEADER}[toolbox]\nrules = [{{ action = \"allow\", op = \"files-*\", path = \"$/\" }}, {{ action = \"allow\", op = \"network\", host = \"*\", port = \"*\" }}]\n");
    let deny_secret = format!("{HEADER}[toolbox]\nrules = [{{ action = \"deny\", op = \"files-*\", path = \"$/secret/\" }}]\n");
    std::fs::write(&global, &allow_all).unwrap();
    std::fs::write(root.join(".microspace/config.toml"), deny_secret).unwrap();

    // the microspace's rules stand ahead of the global ones
    let viewer = Viewer::from_config(&root, "docs/design.md", &config_home);
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), String::new()));
    assert_eq!(viewer.content(), (1, "# Design\n".into(), String::new()));
    let viewer = Viewer::from_config(&root, "secret/key.txt", &config_home);
    let detail = Detail { message: "the sandbox rules refuse this file".into(),
                          rule: format!("deny files-* {}/secret/, in the microspace's .microspace/config.toml", root.display()), ..Detail::default() };
    assert_eq!(viewer.state(), (State::Refused, detail, String::new()));
    viewer.quiet();

    // a global file that says nothing of the toolbox (a mistyped table, or no file): nothing can be read
    for text in [Some(format!("{HEADER}[toolbocks]\nrules = [{{ action = \"allow\", op = \"files-*\", path = \"$/\" }}]\n")), None] {
        match text {
            Some(text) => std::fs::write(&global, text).unwrap(),
            None => std::fs::remove_file(&global).unwrap(),
        }
        let viewer = Viewer::from_config(&root, "docs/design.md", &config_home);
        assert_eq!(viewer.state(), (State::Refused, message("no sandbox rule allows reading this file"), String::new()));
        viewer.quiet();
    }

    // a config that can't be read as one: the state error, with the loader's words, and nothing read
    std::fs::write(&global, &allow_all).unwrap();
    std::fs::write(root.join(".microspace/config.toml"), format!("{HEADER}[toolbox]\nrules = oops\n")).unwrap();
    let viewer = Viewer::from_config(&root, "docs/design.md", &config_home);
    let (state, detail, _) = viewer.state();
    assert_eq!(state, State::Error);
    assert!(detail.message.contains("config.toml"), "{detail:?}");
    viewer.quiet();

    // a file in the old format, with no header: refused the same way, and the loader says why
    std::fs::write(root.join(".microspace/config.toml"), "[toolbox]\nrules = []\n").unwrap();
    let viewer = Viewer::from_config(&root, "docs/design.md", &config_home);
    let (state, detail, _) = viewer.state();
    assert_eq!(state, State::Error);
    assert!(detail.message.contains("config.toml") && detail.message.contains("version"), "{detail:?}");
    viewer.quiet();
}

/// the two lines every config file begins with since config version 2
const HEADER: &str = "format  = \"fx-microspace-config\"\nversion = 2\n";

#[test]
fn outside_the_chain_is_the_four_tiers() {
    let (dir, root) = microspace();
    let config_home = dir.path().canonicalize().unwrap().join("xdg");
    let global = config_home.join("fx-agents/microspace.toml");
    std::fs::create_dir_all(global.parent().unwrap()).unwrap();
    std::fs::create_dir_all(root.join(".microspace")).unwrap();
    std::fs::write(root.join("docs/design.md"), "# Design\n").unwrap();
    std::fs::write(root.join("secret/key.txt"), "hunter2\n").unwrap();
    std::fs::write(&global, format!("{HEADER}[toolbox]\nrules = [{{ action = \"allow\", op = \"files-*\", path = \"$/\" }}]\n")).unwrap();
    // tier 2, the laptop's own: its deny stands ahead of tier 1's allow, and is named by its file
    let global_local = config_home.join("fx-agents/microspace.local.toml");
    std::fs::write(&global_local, format!("{HEADER}[toolbox]\nrules = [{{ action = \"deny\", op = \"files-*\", path = \"$/secret/\" }}]\n")).unwrap();
    // tier 3 may hold any table now, and any [toolbox] key: none of it stops the chain loading
    std::fs::write(root.join(".microspace/config.toml"),
                   format!("{HEADER}[ui]\ntheme = \"dark\"\n\n[toolbox]\npython-path = \"/usr/bin/python3\"\nrules = []\n")).unwrap();
    let viewer = Viewer::from_config(&root, "docs/design.md", &config_home);
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), String::new()));
    assert_eq!(viewer.content(), (1, "# Design\n".into(), String::new()));
    let viewer = Viewer::from_config(&root, "secret/key.txt", &config_home);
    let detail = Detail { message: "the sandbox rules refuse this file".into(),
                          rule: format!("deny files-* {}/secret/, in {}", root.display(), global_local.display()), ..Detail::default() };
    assert_eq!(viewer.state(), (State::Refused, detail, String::new()));
    viewer.quiet();
    // tier 4, the microspace's local file, stands ahead of them all
    std::fs::write(root.join(".microspace/config.local.toml"),
                   format!("{HEADER}[toolbox]\nrules = [{{ action = \"allow\", op = \"files-read\", path = \"$/secret/key.txt\" }}]\n")).unwrap();
    let viewer = Viewer::from_config(&root, "secret/key.txt", &config_home);
    assert_eq!(viewer.state(), (State::Ok, Detail::default(), String::new()));
    assert_eq!(viewer.content(), (1, "hunter2\n".into(), String::new()));
}
