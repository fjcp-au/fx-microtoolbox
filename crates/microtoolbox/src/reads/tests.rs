use serde_json::json;

use super::*;

fn policy() -> SessionPolicy {
    let argv: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w", "--python", "/usr/bin/python3"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    SessionPolicy::from_argv(&argv).unwrap()
}

fn call(reads: &Reads, tool: &str, args: Value, cwd: &str, result: &str) -> String {
    // a cwd is relative to the microspace root: "/w" is the root itself
    let cwd = cwd.strip_prefix("/w/").unwrap_or(if cwd == "/w" { "." } else { cwd });
    let request = json!({"tool": tool, "args": args, "cwd": cwd});
    let mut reply = json!({"ok": true, "result": result});
    reads.observe(&policy(), &request, &mut reply);
    reply["result"].as_str().unwrap().to_string()
}

const MISMATCH: &str = "error: sha mismatch on 'x.md': file is currently sha=aaaaaaaaaaaa, you passed sha=bbbbbbbbbbbb --- re-read";
const REQUIRED: &str = "error: editing 'x.md' requires expected_sha (file is currently sha=aaaaaaaaaaaa) --- read-file shows it";

#[test]
fn a_sha_error_on_an_unread_file_gets_the_note_and_a_missing_sha_too() {
    let reads = Reads::default();
    for error in [MISMATCH, REQUIRED] {
        assert_eq!(call(&reads, "edit-file", json!({"path": "x.md"}), "/w", error), format!("{error}{NOT_READ}"));
    }
    assert_eq!(call(&reads, "write-file", json!({"path": "x.md"}), "/w", MISMATCH), format!("{MISMATCH}{NOT_READ}"));
}

#[test]
fn a_read_a_write_or_an_edit_makes_the_file_known_by_any_spelling_of_its_path() {
    for tool in ["read-file", "write-file", "edit-file"] {
        let reads = Reads::default();
        assert_eq!(call(&reads, tool, json!({"path": "/w/docs/x.md"}), "/w", "ok"), "ok");
        assert_eq!(call(&reads, "edit-file", json!({"path": "x.md"}), "/w/docs", MISMATCH), MISMATCH);
        assert_eq!(call(&reads, "edit-file", json!({"path": "$/docs/x.md"}), "/w", MISMATCH), MISMATCH);
        assert!(call(&reads, "edit-file", json!({"path": "/w/docs/y.md"}), "/w", MISMATCH).ends_with(NOT_READ));
    }
}

#[test]
fn a_failed_read_or_a_read_of_another_revision_is_no_read() {
    let reads = Reads::default();
    call(&reads, "read-file", json!({"path": "x.md"}), "/w", "error: file not found 'x.md'");
    call(&reads, "read-file", json!({"path": "x.md", "rev": "main"}), "/w", "x.md@main --- 1 lines, sha=cccccccccccc");
    // a null rev is no rev: that read counts
    let nulled = Reads::default();
    call(&nulled, "read-file", json!({"path": "x.md", "rev": null}), "/w", "x.md --- 1 lines, sha=cccccccccccc");
    assert_eq!(call(&nulled, "edit-file", json!({"path": "x.md"}), "/w", MISMATCH), MISMATCH);
    assert!(call(&reads, "edit-file", json!({"path": "x.md"}), "/w", MISMATCH).ends_with(NOT_READ));
    call(&reads, "read-file", json!({"path": "x.md", "rev": ""}), "/w", "x.md --- 1 lines, sha=cccccccccccc");
    assert_eq!(call(&reads, "edit-file", json!({"path": "x.md"}), "/w", MISMATCH), MISMATCH);
}

#[test]
fn other_errors_and_other_tools_are_left_alone() {
    let reads = Reads::default();
    let other = "error: old_string not found in 'x.md'";
    assert_eq!(call(&reads, "edit-file", json!({"path": "x.md"}), "/w", other), other);
    assert_eq!(call(&reads, "run-shell", json!({"command": "ls"}), "/w", MISMATCH), MISMATCH);
    let mut reply = json!({"ok": false, "error": "runner: x"});
    reads.observe(&policy(), &json!({"tool": "edit-file", "args": {"path": "x.md"}}), &mut reply);
    assert_eq!(reply, json!({"ok": false, "error": "runner: x"}));
}

#[test]
fn a_dotdot_path_and_a_symlink_name_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(root.join("ms")).unwrap();
    std::fs::create_dir_all(root.join("other")).unwrap();
    std::fs::write(root.join("other/x.md"), "x").unwrap();
    std::os::unix::fs::symlink(root.join("other"), root.join("ms/link")).unwrap();
    let argv: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", root.join("ms").to_str().unwrap(), "--python", "/usr/bin/python3"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let policy = SessionPolicy::from_argv(&argv).unwrap();
    let go = |reads: &Reads, tool: &str, path: &str, result: &str| {
        let mut reply = json!({"ok": true, "result": result});
        reads.observe(&policy, &json!({"tool": tool, "args": {"path": path}, "cwd": "."}), &mut reply);
        reply["result"].as_str().unwrap().to_string()
    };
    let reads = Reads::default();
    go(&reads, "read-file", "../other/x.md", "ok");
    let absolute = root.join("other/x.md");
    assert_eq!(go(&reads, "edit-file", absolute.to_str().unwrap(), MISMATCH), MISMATCH);
    assert_eq!(go(&reads, "edit-file", "link/x.md", MISMATCH), MISMATCH);
    let other = Reads::default();
    go(&other, "read-file", "link/x.md", "ok");
    assert_eq!(go(&other, "edit-file", "../other/x.md", MISMATCH), MISMATCH);
}
