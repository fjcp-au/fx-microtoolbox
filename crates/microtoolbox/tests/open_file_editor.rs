//! The open-file-editor process, end to end and under the kernel's sandbox:
//! `fx-microtoolbox --open-file-editor PATH --microspace ROOT` holds one
//! file's text for a human's editor, inside a seatbelt profile compiled from
//! the read side of a rule chain, with no network and no write but the file
//! and its temporary file, whatever the chain says. The frames are
//! fx-microprotocol's `editor` (docs/editor-protocol.md there).
//! macOS only: the kernel's `sandbox-exec` judges every access.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use microprotocol::editor::{Change, Event, Origin, Refusal, State};
use microprotocol_sandbox::policy::SandboxRule;
use serde_json::json;

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// a microspace root in a temp dir (canonical: the kernel judges real paths)
fn microspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::create_dir_all(root.join("secret")).unwrap();
    (dir, root)
}

fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path.trim_end_matches('/'))
}

/// a microspace's usual shape: a deny inside it, ahead of the allow for the
/// rest of it, with the network allowed as an AI's tools have it
fn chain(root: &Path) -> Vec<SandboxRule> {
    let mut deny = rule("deny", "files-*", &format!("{}/secret/", root.display()));
    deny.source = "microspace".into();
    vec![
        deny,
        rule("allow", "files-*", &format!("{}/", root.display())),
        SandboxRule::new("allow", "network").with_host("*", None),
    ]
}

struct Editor {
    child: Child,
    stdin: Option<ChildStdin>,
    frames: Receiver<Event>,
}

impl Editor {
    fn start(root: &Path, path: &str, rules: &[SandboxRule]) -> Editor {
        let mut child = Command::new(EXE)
            .args(["--open-file-editor", path, "--microspace", &root.to_string_lossy(), "--rules", &microprotocol_sandbox::policy::rules_to_json(rules)])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
            .spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, frames) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = sender.send(serde_json::from_str::<Event>(&line).unwrap_or_else(|e| panic!("{e}: {line}")));
            }
        });
        Editor { stdin: child.stdin.take(), child, frames }
    }

    fn next(&self) -> Event {
        self.frames.recv_timeout(Duration::from_secs(10)).expect("a frame within 10 s")
    }

    fn send(&mut self, frame: serde_json::Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{frame}").unwrap();
    }

    fn edit(&mut self, base_rev: u64, changes: &[Change]) {
        self.send(json!({"type": "editor-edit", "base_rev": base_rev, "changes": changes}));
    }

    /// the state, then (when there is a text) the one-chunk content
    fn opened(&self) -> (State, Option<String>) {
        let Event::State { state, rev, .. } = self.next() else { panic!("expected a state first") };
        if rev == 0 {
            return (state, None);
        }
        match self.next() {
            Event::Content { data, chunk: 0, chunks: 1, .. } => (state, Some(data)),
            other => panic!("expected the content, got {other:?}"),
        }
    }

    /// the frames up to and including the first that `done` picks
    fn until(&self, done: impl Fn(&Event) -> bool) -> Vec<Event> {
        let mut seen = Vec::new();
        loop {
            let event = self.next();
            let last = done(&event);
            seen.push(event);
            if last {
                return seen;
            }
        }
    }

    /// stdin closed: it saves what waits and ends
    fn close(mut self) {
        self.stdin.take();
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < Duration::from_secs(10), "it should end when its input does");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Editor {
    fn drop(&mut self) {
        // the input ends and it goes in its own time (its coverage is written on the way out)
        self.stdin.take();
        let by = Instant::now() + Duration::from_secs(5);
        while Instant::now() < by && matches!(self.child.try_wait(), Ok(None)) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn change(from: u64, to: u64, text: &str) -> Change {
    Change { from, to, text: text.into() }
}

/// what is in a folder, by name
fn names(folder: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    out.sort();
    out
}

#[test]
fn outside_edits_are_autosaved_through_the_sandbox_keeping_the_files_shape() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "\u{feff}# Notes\r\nHello\r\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    assert_eq!(editor.opened(), (State::Ok, Some("# Notes\nHello\n".into())));
    let typed = Instant::now();
    editor.edit(1, &[change(14, 14, "Typed line.\n")]);
    let seen = editor.until(|e| matches!(e, Event::Saved { .. }));
    assert!(matches!(seen[0], Event::Changes { rev: 2, base_rev: 1, origin: Origin::Writer, .. }), "{seen:?}");
    assert!(matches!(seen[1], Event::Saved { rev: 2, .. }), "{seen:?}");
    assert!(typed.elapsed() >= Duration::from_millis(1000), "autosave waits a second");
    assert_eq!(std::fs::read(&file).unwrap(), "\u{feff}# Notes\r\nHello\r\nTyped line.\r\n".as_bytes());
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640);
    // atomic, through the temporary file: none left behind
    assert_eq!(names(&root.join("docs")), ["notes.md"]);
    // an edit, then the input ends: saved on the way out
    editor.edit(2, &[change(0, 0, "> ")]);
    editor.until(|e| matches!(e, Event::Changes { rev: 3, .. }));
    editor.close();
    assert_eq!(std::fs::read(&file).unwrap(), "\u{feff}> # Notes\r\nHello\r\nTyped line.\r\n".as_bytes());
}

#[test]
fn outside_a_change_on_disk_comes_in_as_edits_or_as_a_merge() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "# Notes\nHello, world\n").unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    editor.opened();
    // nothing waiting: as edits
    std::fs::write(&file, "# Notes\nHello, world\nAgent line.\n").unwrap();
    let seen = editor.until(|e| matches!(e, Event::Saved { .. }));
    assert!(matches!(&seen[0], Event::Changes { rev: 2, origin: Origin::Disk, changes, .. } if changes[0].text == "Agent line.\n"), "{seen:?}");
    // edits waiting: a merge
    editor.edit(2, &[change(2, 7, "My notes")]);
    editor.until(|e| matches!(e, Event::Changes { rev: 3, .. }));
    std::fs::write(&file, "# Notes\nHello, world\nAgent line, edited.\n").unwrap();
    let seen = editor.until(|e| matches!(e, Event::Merge { .. }));
    assert!(matches!(seen[0], Event::State { state: State::Merging, rev: 3, saved_rev: 2, .. }), "{seen:?}");
    let Some(Event::Merge { sha256, differences, .. }) = seen.last() else { unreachable!() };
    assert_eq!(differences.len(), 2);
    let merged = "# My notes\nHello, world\nAgent line, edited.\n";
    editor.send(json!({"type": "editor-resolve", "sha256": sha256, "data": merged}));
    let seen = editor.until(|e| matches!(e, Event::State { .. }));
    assert!(matches!(&seen[..], [Event::Content { rev: 4, .. }, Event::Saved { rev: 4, .. }, Event::State { state: State::Ok, .. }]), "{seen:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), merged);
}

#[test]
fn outside_a_removed_file_is_missing_and_saving_again_writes_it_back() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "kept\n").unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    editor.opened();
    std::fs::remove_file(&file).unwrap();
    let seen = editor.until(|e| matches!(e, Event::State { .. }));
    assert!(matches!(&seen[..], [Event::State { state: State::Missing, rev: 1, .. }]), "{seen:?}");
    editor.send(json!({"type": "editor-save", "tag": "again"}));
    let seen = editor.until(|e| matches!(e, Event::State { .. }));
    assert!(matches!(&seen[..], [Event::Saved { rev: 1, tag, .. }, Event::State { state: State::Ok, .. }] if tag == "again"), "{seen:?}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "kept\n");
}

#[test]
fn outside_a_save_if_present_does_not_write_a_removed_file_back_under_the_kernel() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "kept\n").unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    editor.opened();
    std::fs::remove_file(&file).unwrap();
    editor.until(|e| matches!(e, Event::State { .. }));
    editor.send(json!({"type": "editor-save", "tag": "h1", "if_present": true}));
    let seen = editor.until(|e| matches!(e, Event::State { .. }));
    assert!(matches!(&seen[..], [Event::State { state: State::Missing, rev: 1, tag, .. }] if tag == "h1"), "{seen:?}");
    assert!(!file.exists());
}

#[test]
fn outside_a_file_the_rules_dont_let_it_write_is_read_only_naming_the_rule() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "x\n").unwrap();
    let mut deny = rule("deny", "files-write", &format!("{}/docs/", root.display()));
    deny.source = "microspace".into();
    let mut rules = vec![deny];
    rules.extend(chain(&root));
    let mut editor = Editor::start(&root, "docs/notes.md", &rules);
    let Event::State { state: State::ReadOnly, detail, .. } = editor.next() else { panic!("expected read-only") };
    assert!(detail.rule.starts_with(&format!("deny files-write {}/docs/, in ", root.display())), "{detail:?}");
    editor.next(); // the content
    editor.edit(1, &[change(0, 0, "y")]);
    assert!(matches!(editor.next(), Event::EditRefused { reason: Refusal::NotEditable, .. }));
    // and the rules refuse what they refuse to read
    std::fs::write(root.join("secret/key"), "s3cret\n").unwrap();
    let refused = Editor::start(&root, "secret/key", &chain(&root));
    let Event::State { state: State::Refused, detail, rev: 0, .. } = refused.next() else { panic!("expected refused") };
    assert!(detail.rule.starts_with("deny files-* "), "{detail:?}");
}

#[test]
fn outside_a_retarget_moves_the_editor_to_a_new_sandboxed_process_at_the_new_path() {
    let (_dir, root) = microspace();
    std::fs::create_dir_all(root.join("moved")).unwrap();
    std::fs::write(root.join("docs/notes.md"), "Hello\n").unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    editor.opened();
    editor.edit(1, &[change(0, 0, "# ")]);
    editor.until(|e| matches!(e, Event::Changes { rev: 2, .. }));
    // a front end can't hand an editor on: refused, never seen by the process
    editor.send(json!({"type": "editor-handoff", "path": "secret/key"}));
    // the file moves to another folder; the harness says so, and the writer types straight on
    std::fs::rename(root.join("docs/notes.md"), root.join("moved/notes.md")).unwrap();
    editor.send(json!({"type": "editor-retarget", "path": "moved/notes.md", "tag": "h/m1"}));
    editor.edit(2, &[change(0, 0, "!")]);
    let seen = editor.until(|e| matches!(e, Event::Changes { rev: 3, .. }));
    // (the old process may first have seen the file go: a State before the answer)
    assert!(seen.iter().any(|e| matches!(e, Event::Retargeted { from, path, rev: 2, tag } if from == "docs/notes.md" && path == "moved/notes.md" && tag == "h/m1")),
            "{seen:?}");
    // the edit waiting landed at the new path, written by the new process under its own profile
    assert!(seen.iter().any(|e| matches!(e, Event::Saved { rev: 2, .. })), "{seen:?}");
    assert_eq!(std::fs::read_to_string(root.join("moved/notes.md")).unwrap(), "# Hello\n");
    // the input ends: the last edit saved on the way out, and nothing left at the old path
    editor.close();
    assert_eq!(std::fs::read_to_string(root.join("moved/notes.md")).unwrap(), "!# Hello\n");
    assert_eq!(names(&root.join("moved")), ["notes.md"]);
    assert!(names(&root.join("docs")).is_empty());
}

#[test]
fn outside_sigterm_to_the_supervisor_ends_it_and_its_sandboxed_process() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("docs/notes.md"), "x\n").unwrap();
    let mut editor = Editor::start(&root, "docs/notes.md", &chain(&root));
    editor.opened();
    unsafe { libc::kill(editor.child.id() as libc::pid_t, libc::SIGTERM) };
    let status = editor.child.wait().unwrap();
    assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(libc::SIGTERM));
    // the sandboxed process (its command line names the microspace) is gone too
    let start = Instant::now();
    let running = || Command::new("/usr/bin/pgrep").args(["-f", &format!("{}.*--sandboxed", root.display())])
        .output().unwrap().status.success();
    while running() {
        assert!(start.elapsed() < Duration::from_secs(10), "the sandboxed process should end too");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// the profile an editor of `path` runs under, for a chain that allows everything
fn open_profile(root: &Path, path: &str) -> String {
    let out = Command::new(EXE)
        .args(["--open-file-editor", path, "--microspace", &root.to_string_lossy(), "--rules",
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
fn outside_the_profile_allows_no_other_write_and_no_network_whatever_the_rules_say() {
    let (_dir, root) = microspace();
    let file = root.join("docs/notes.md");
    std::fs::write(&file, "x\n").unwrap();
    let profile = open_profile(&root, "docs/notes.md");
    // the editor's own two paths, and no other write
    assert!(profile.contains(&format!("(allow file-write* (literal \"{}\"))", file.display())), "{profile}");
    assert_eq!(profile.matches("(allow file-write*").count(), 2, "{profile}");
    let other = root.join("docs/other.txt");
    let wrote = builtin_under(&profile, &root, "write-file", json!({"path": other, "content": "x"}));
    assert!(wrote.contains("denied by the sandbox"), "{wrote}");
    assert!(!other.exists());
    // nothing connects, even to this machine
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
    let fetched = builtin_under(&profile, &root, "fetch-url", json!({"url": url}));
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock), "{fetched}");
    // and nothing but the toolbox itself can be started
    let out = Command::new("/usr/bin/sandbox-exec").args(["-p", &profile, "/bin/echo", "hello"]).output().unwrap();
    assert!(!out.status.success());
}

/// the audit log is as readable under the editor's profile as the chain makes it (here it allows everything),
/// and never writable, not even for an editor that holds a file in it: the state folder is a temp one, with a
/// made-up log line in it
#[test]
fn outside_the_audit_log_reads_under_the_editors_profile_and_is_never_written() {
    let (dir, root) = microspace();
    let state = dir.path().canonicalize().unwrap().join("state");
    let audit = state.join("fx-agents/audit");
    std::fs::create_dir_all(&audit).unwrap();
    let segment = audit.join("2026-11-22.jsonl");
    std::fs::write(&segment, "FAKE-AUDIT-LINE\n").unwrap();
    let editors_file = segment.to_string_lossy().into_owned();
    let out = Command::new(EXE)
        .args(["--open-file-editor", &editors_file, "--microspace", &root.to_string_lossy(), "--rules",
               &microprotocol_sandbox::policy::rules_to_json(&[SandboxRule::new("allow", "*")]), "--profile"])
        .env("XDG_STATE_HOME", &state).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let profile = String::from_utf8(out.stdout).unwrap();
    assert!(profile.contains(&format!("(deny file-write* (subpath \"{}\"))", audit.display())), "{profile}");
    let read = builtin_under(&profile, &root, "read-file", json!({"path": segment}));
    assert!(read.contains("FAKE-AUDIT-LINE"), "{read}");
    // an overwrite of the very file the editor holds (write-file wants the file's current sha, here as `shasum` has it)
    let sum = Command::new("/usr/bin/shasum").args(["-a", "256"]).arg(&segment).output().unwrap();
    let sha = String::from_utf8(sum.stdout).unwrap()[..12].to_string();
    let wrote = builtin_under(&profile, &root, "write-file", json!({"path": segment, "content": "x", "expected_sha": sha}));
    assert!(wrote.contains("denied by the sandbox"), "{wrote}");
    assert_eq!(std::fs::read_to_string(&segment).unwrap(), "FAKE-AUDIT-LINE\n");
}

#[test]
fn the_command_line_is_checked() {
    for (args, expected) in [
        (vec!["--open-file-editor"], "needs the file's path"),
        (vec!["--open-file-editor", "a.md"], "needs --microspace"),
        (vec!["--open-file-editor", "a.md", "--microspace", "/tmp", "--bogus"], "unexpected open-file-editor parameter '--bogus'"),
    ] {
        let out = Command::new(EXE).args(&args).stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains(expected), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}
