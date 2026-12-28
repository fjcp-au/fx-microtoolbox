//! A file session's toolbox (`--file`), and the file primitives, as the
//! harness meets them: the one-shot runner and `--serve`, the built-ins in
//! their sandbox. The kernel's part (the rules) needs
//! sandbox-exec, so these run outside the sandbox (the release gate), as the other
//! kernel tests do. The checks with no kernel in them are unit tests in
//! src/file_mode/tests.rs and src/builtins/file_ops.rs.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use microprotocol_sandbox::policy::SandboxRule;
use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// a microspace: docs/notes.md (the session's file), docs/other.md, tmp/ for
/// TMPDIR, locked/, which the rules don't let it write, and secret/, which
/// they don't let it read
fn microspace() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    for folder in ["docs", "tmp", "locked", "secret"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    std::fs::write(root.join("docs/notes.md"), "notes\n").unwrap();
    std::fs::write(root.join("docs/other.md"), "other\n").unwrap();
    (dir, root)
}

/// the chain: secret/ not readable, locked/ not writable, the microspace
/// writable, everything else readable
fn rules(root: &Path) -> String {
    let ms = root.display().to_string();
    microprotocol_sandbox::policy::rules_to_json(&[
        SandboxRule::new("deny", "files-*").with_path(&format!("{ms}/secret/")).with_resolved(&format!("{ms}/secret")),
        SandboxRule::new("deny", "files-write").with_path(&format!("{ms}/locked/")).with_resolved(&format!("{ms}/locked")),
        SandboxRule::new("allow", "files-*").with_path(&format!("{ms}/")).with_resolved(&ms),
        SandboxRule::new("allow", "files-read"),
    ])
}

fn policy(root: &Path, file_mode: &[&str]) -> Vec<String> {
    let env = json!({"TMPDIR": root.join("tmp")}).to_string();
    let mut argv: Vec<String> = ["--rules", &rules(root), "--env", &env, "--shell", "/bin/sh", "--microspace", &root.to_string_lossy()]
        .iter().map(|s| s.to_string()).collect();
    argv.extend(file_mode.iter().map(|s| s.to_string()));
    argv
}

fn clean(command: &mut Command) -> &mut Command {
    for (k, _) in std::env::vars() {
        if k.to_lowercase().ends_with("_proxy") || k.starts_with("MICA_") {
            command.env_remove(k);
        }
    }
    // the toolbox's own log files go under a temp folder, never the real state folder
    command.env("XDG_STATE_HOME", std::env::temp_dir().join("fx-microtoolbox-test-state"));
    command
}

/// one call through the one-shot runner, sandboxed: its reply
fn call(root: &Path, file_mode: &[&str], tool: &str, args: Value) -> Value {
    call_as(root, file_mode, tool, args, true)
}

fn call_as(root: &Path, file_mode: &[&str], tool: &str, args: Value, sandboxed: bool) -> Value {
    let mut child = clean(Command::new(EXE).args(policy(root, file_mode))).current_dir(root)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let request = json!({"protocol": 1, "tool": tool, "args": args, "sandboxed": sandboxed});
    child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{} {}", String::from_utf8_lossy(&out.stdout),
                                                                    String::from_utf8_lossy(&out.stderr)))
}

fn result(reply: &Value) -> &str {
    reply["result"].as_str().unwrap_or_else(|| panic!("no result: {reply}"))
}

const SESSION: [&str; 2] = ["--file", "docs/notes.md"];

#[test]
fn the_primitives_work_in_a_file_session_within_the_rules_and_are_no_tools_outside_one() {
    let (_dir, root) = microspace();
    let created = call(&root, &SESSION, "file-create", json!({"path": "docs/new.md", "content": "new\n"}));
    assert!(result(&created).starts_with("created "), "{created}");
    let duplicated = call(&root, &[SESSION[0], SESSION[1], "--file-made", "docs/new.md"], "file-duplicate",
                          json!({"path": "docs/new.md", "to": "docs/new-copy.md"}));
    assert!(result(&duplicated).starts_with("duplicated "), "{duplicated}");
    let renamed = call(&root, &[SESSION[0], SESSION[1], "--file-made", "docs/new-copy.md"], "file-rename",
                       json!({"path": "docs/new-copy.md", "to": "docs/moved.md"}));
    assert!(result(&renamed).starts_with("renamed "), "{renamed}");
    assert_eq!(std::fs::read_to_string(root.join("docs/moved.md")).unwrap(), "new\n");
    // where the rules don't let it write, each is refused
    for (tool, args) in [("file-create", json!({"path": "locked/x.md", "content": "x"})),
                         ("file-duplicate", json!({"path": "docs/new.md", "to": "locked/x.md"}))] {
        let refused = call(&root, &SESSION, tool, args);
        assert!(result(&refused).starts_with("error: "), "{tool}: {refused}");
    }
    assert!(!root.join("locked/x.md").exists());
    // a path given with a root
    let rooted = call(&root, &SESSION, "file-create", json!({"path": "$/docs/rooted.md", "content": ""}));
    assert!(result(&rooted).starts_with(&format!("created {}/docs/rooted.md", root.display())), "{rooted}");
    // outside a file session they are no tools at all (the harness offers them only there)
    for tool in ["file-create", "file-duplicate", "file-rename"] {
        let unknown = call(&root, &[], tool, json!({"path": "docs/x.md", "to": "docs/y.md", "content": ""}));
        assert_eq!(unknown["error"], format!("runner: unknown tool '{tool}'"), "{unknown}");
    }
    assert!(!root.join("docs/x.md").exists() && !root.join("docs/y.md").exists());
}

#[test]
fn the_reading_primitives_list_and_search_in_a_file_session_naming_what_the_rules_deny() {
    let (_dir, root) = microspace();
    std::fs::write(root.join("secret/key.md"), "notes in a secret\n").unwrap();
    let listed = call(&root, &SESSION, "file-list", json!({"depth": 2}));
    let listed = result(&listed);
    assert!(listed.contains("\ndocs/notes.md\n") && listed.contains("\nsecret/\n"), "{listed}");
    assert!(!listed.contains("key.md") && listed.contains("(not read: the sandbox rules deny $/secret/)"), "{listed}");
    let found = call(&root, &SESSION, "file-search", json!({"pattern": "notes"}));
    let found = result(&found);
    assert!(found.contains("$/docs/notes.md:1: notes"), "{found}");
    assert!(!found.contains("in a secret") && found.contains("(not read: the sandbox rules deny $/secret/)"), "{found}");
    // one file the rules deny, asked for by name
    let denied = call(&root, &SESSION, "file-search", json!({"pattern": "notes", "path": "secret/key.md"}));
    assert!(result(&denied).contains("(not read: the sandbox rules deny $/secret/key.md)"), "{denied}");
    // outside the microspace: refused
    let outside = call(&root, &SESSION, "file-list", json!({"path": "/"}));
    assert!(result(&outside).contains("is outside the microspace"), "{outside}");
    // outside a file session: no tools
    for tool in ["file-list", "file-search"] {
        let unknown = call(&root, &[], tool, json!({"pattern": "x"}));
        assert_eq!(unknown["error"], format!("runner: unknown tool '{tool}'"), "{unknown}");
    }
}

#[test]
fn a_file_session_is_judged_by_the_rules_alone_like_a_folder_session() {
    let (_dir, root) = microspace();
    let own = call(&root, &SESSION, "write-file", json!({"path": "docs/notes.md", "content": "edited\n", "expected_sha": sha12(b"notes\n")}));
    assert!(result(&own).starts_with("wrote "), "{own}");
    assert_eq!(std::fs::read_to_string(root.join("docs/notes.md")).unwrap(), "edited\n");
    let other = call(&root, &SESSION, "write-file", json!({"path": "docs/other.md", "content": "x", "expected_sha": sha12(b"other\n")}));
    // another file the rules allow: written, no narrowing
    assert!(result(&other).starts_with("wrote "), "{other}");
    assert_eq!(std::fs::read_to_string(root.join("docs/other.md")).unwrap(), "x");
    // where the rules don't allow it, refused by them
    let locked = call(&root, &SESSION, "write-file", json!({"path": "locked/x.md", "content": "x"}));
    assert!(result(&locked).starts_with("error: "), "{locked}");
    assert!(!root.join("locked/x.md").exists());
    // run-shell, sandboxed or its unsandboxed twin, and the reading tools unsandboxed, are as in a folder session
    let shell = call(&root, &SESSION, "run-shell", json!({"command": "echo more >> docs/third.md"}));
    assert!(!result(&shell).contains("error"), "{shell}");
    assert_eq!(std::fs::read_to_string(root.join("docs/third.md")).unwrap(), "more\n");
    let shell = call(&root, &SESSION, "run-shell", json!({"command": "echo no > locked/y.md"}));
    assert!(!root.join("locked/y.md").exists(), "{shell}");
    let twin = call_as(&root, &SESSION, "run-shell", json!({"command": "echo twin > locked/y.md"}), false);
    assert!(!result(&twin).contains("error"), "{twin}");
    assert_eq!(std::fs::read_to_string(root.join("locked/y.md")).unwrap(), "twin\n");
    let unsandboxed = call_as(&root, &SESSION, "read-file", json!({"path": "docs/other.md"}), false);
    assert!(result(&unsandboxed).contains("x"), "{unsandboxed}");
    // reading is for reference: any file the rules let it read
    assert!(result(&call(&root, &SESSION, "read-file", json!({"path": "docs/notes.md"}))).contains("edited"));
}

#[test]
fn the_profile_of_a_file_session_is_a_folder_sessions_and_the_kernel_lets_the_rules_decide() {
    let (_dir, root) = microspace();
    let profile_of = |extra: &[&str]| {
        let mut argv = vec!["--profile".to_string()];
        argv.extend(policy(&root, extra));
        let out = clean(&mut Command::new(EXE)).args(&argv).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let profile = profile_of(&SESSION);
    // no overlay: the very profile a folder session gets
    assert_eq!(profile, profile_of(&[]));
    let shell = |script: &str| clean(&mut Command::new("/usr/bin/sandbox-exec")).args(["-p", &profile, "/bin/sh", "-c", script])
        .current_dir(&root).output().unwrap().status.success();
    // any file the rules allow, its own or not, new or not; refused only where they say so
    assert!(shell("echo own >> docs/notes.md"));
    assert!(shell("echo other >> docs/other.md"));
    assert!(shell("echo new > docs/new.md"));
    assert!(shell("mv docs/other.md docs/gone.md"));
    assert!(shell("echo tmp > tmp/scratch"));
    assert!(!shell("echo no > locked/x.md"));
    assert!(root.join("docs/new.md").exists() && root.join("docs/gone.md").exists() && !root.join("locked/x.md").exists());
}

#[test]
fn a_file_session_keeps_what_its_primitives_make_and_follows_its_own_rename() {
    let (_dir, root) = microspace();
    // the one-shot runner says what changed; the next call is told
    let created = call(&root, &SESSION, "file-create", json!({"path": "docs/new.md", "content": "new\n"}));
    assert_eq!(created["file_mode"], json!({"file": "docs/notes.md", "made": ["docs/new.md"]}), "{created}");
    // a refused one changes nothing
    let refused = call(&root, &SESSION, "file-create", json!({"path": "locked/x.md", "content": ""}));
    assert!(refused.get("file_mode").is_none(), "{refused}");
    let renamed = call(&root, &SESSION, "file-rename", json!({"path": "docs/notes.md", "to": "docs/meeting-notes.md"}));
    assert_eq!(renamed["file_moved"], json!({"from": "docs/notes.md", "to": "docs/meeting-notes.md"}), "{renamed}");
    assert_eq!(renamed["file_mode"]["file"], "docs/meeting-notes.md");
    // a file not its own isn't its to rename
    let theirs = call(&root, &SESSION, "file-rename", json!({"path": "docs/other.md", "to": "docs/mine.md"}));
    assert!(result(&theirs).starts_with("renamed "), "{theirs}");
    assert!(theirs.get("file_moved").is_none() && theirs["file_mode"]["file"] == "docs/notes.md", "{theirs}");
    // a duplicate is new: the session may write it
    let copied = call(&root, &["--file", "docs/meeting-notes.md"], "file-duplicate", json!({"path": "docs/mine.md", "to": "docs/copy.md"}));
    assert_eq!(copied["file_mode"]["made"], json!(["docs/copy.md"]), "{copied}");
}

/// `--serve`: the files kept between execs, from the runners' replies and
/// the harness's `file_moved`
#[test]
fn serve_keeps_a_file_sessions_files_between_execs() {
    let (_dir, root) = microspace();
    let socket = root.join("t.sock");
    let mut argv = vec!["--serve".to_string(), "--socket".to_string(), socket.to_string_lossy().into_owned()];
    argv.extend(policy(&root, &SESSION));
    let mut child = clean(&mut Command::new(EXE)).args(&argv).env("MICA_TOOLBOX_TOKEN", "t").current_dir(&root)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut control = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(serde_json::from_str::<Value>(&lines.next().unwrap().unwrap()).unwrap()["protocol"], 12);
    let mut exec = |control: &mut std::process::ChildStdin, id: u64, tool: &str, args: Value| -> Value {
        let request = json!({"protocol": 1, "tool": tool, "args": args, "sandboxed": true});
        writeln!(control, "{}", json!({"type": "exec", "id": id, "request": request})).unwrap();
        loop {
            let line: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
            if line["type"] == "exec_result" && line["id"] == id {
                return line["response"].clone();
            }
        }
    };
    let renamed = exec(&mut control, 1, "file-rename", json!({"path": "docs/notes.md", "to": "docs/renamed.md"}));
    assert_eq!(renamed["file_moved"]["to"], "docs/renamed.md", "{renamed}");
    // the next exec writes the file where it is now, and not where it was
    let new_place = exec(&mut control, 2, "write-file", json!({"path": "docs/renamed.md", "content": "x\n", "expected_sha": sha12(b"notes\n")}));
    assert!(result(&new_place).starts_with("wrote "), "{new_place}");
    let old_place = exec(&mut control, 3, "write-file", json!({"path": "docs/notes.md", "content": "x\n"}));
    assert!(result(&old_place).starts_with("wrote "), "{old_place}");
    // the harness followed it elsewhere: the toolbox follows too
    std::fs::rename(root.join("docs/renamed.md"), root.join("docs/elsewhere.md")).unwrap();
    writeln!(control, "{}", json!({"type": "file_moved", "from": "docs/renamed.md", "to": "docs/elsewhere.md"})).unwrap();
    let followed = exec(&mut control, 4, "write-file", json!({"path": "docs/elsewhere.md", "content": "y\n", "expected_sha": sha12(b"x\n")}));
    assert!(result(&followed).starts_with("wrote "), "{followed}");
    drop(control);
    let _ = child.wait();
}

fn sha12(raw: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(raw).iter().map(|b| format!("{b:02x}")).collect::<String>()[..12].to_string()
}
