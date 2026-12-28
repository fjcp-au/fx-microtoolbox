//! A file session's files, and what its calls make, in process.
//! The kernel's part is tests/file_mode.rs.

use std::path::PathBuf;

use microprotocol_sandbox::policy::SandboxRule;
use serde_json::{json, Map, Value};

use super::*;
use crate::session::SessionPolicy;

fn mode() -> FileMode {
    FileMode { file: "docs/notes.md".into(), made: vec![] }
}

fn space() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    (dir, root)
}

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path.trim_end_matches('/'))
}

#[test]
fn its_files_travel_as_spawn_parameters_and_in_a_reply() {
    let mut mode = mode();
    assert_eq!(mode.take(&Making::New("docs/new.md".into())), None);
    // made twice is kept once
    mode.take(&Making::New("docs/new.md".into()));
    assert_eq!(mode.argv(), ["--file", "docs/notes.md", "--file-made", "docs/new.md"]);
    assert_eq!(FileMode::from_json(&mode.to_json()), Some(mode.clone()));
    assert_eq!(FileMode::from_json(&json!({"file": "x"})), None);
    let parsed = SessionPolicy::from_argv(&["--rules", "[]", "--env", "{}", "--shell", "/bin/sh", "--microspace", "/m",
                                            "--file", "docs/notes.md", "--file-made", "docs/new.md"]
                                              .map(String::from)).unwrap();
    assert_eq!(parsed.file_mode, Some(mode));
    let base = ["--rules", "[]", "--env", "{}", "--shell", "/bin/sh", "--microspace", "/m"];
    let without = SessionPolicy::from_argv(&base.map(String::from)).unwrap();
    assert_eq!(without.file_mode, None);
    for (extra, error) in [(&["--file-made", "x"][..], "--file-made needs --file"), (&["--file", ""], "--file must name the session's file"),
                           (&["--file"], "missing value for --file")] {
        let argv: Vec<String> = base.iter().chain(extra).map(|s| s.to_string()).collect();
        assert_eq!(SessionPolicy::from_argv(&argv).unwrap_err(), error);
    }
}

#[test]
fn a_rename_of_its_own_file_or_one_it_made_follows_it() {
    let mut mode = FileMode { file: "docs/notes.md".into(), made: vec!["docs/new.md".into()] };
    assert_eq!(mode.take(&Making::Moved { from: "docs/new.md".into(), to: "docs/newer.md".into() }), None);
    assert_eq!(mode.made, ["docs/newer.md"]);
    assert_eq!(mode.take(&Making::Moved { from: "docs/notes.md".into(), to: "archive/notes.md".into() }),
               Some(("docs/notes.md".into(), "archive/notes.md".into())));
    assert_eq!(mode.file, "archive/notes.md");
    // the harness's move of a file it doesn't know changes nothing
    assert!(!mode.moved("docs/other.md", "docs/x.md"));
    assert_eq!(mode.writable().collect::<Vec<_>>(), ["archive/notes.md", "docs/newer.md"]);
}

#[test]
fn a_path_is_compared_as_where_it_leads_inside_the_microspace() {
    let (_dir, root) = space();
    assert_eq!(relative(&root, "docs/notes.md").as_deref(), Some("docs/notes.md"));
    assert_eq!(relative(&root, &format!("{}/docs/../docs/notes.md", root.display())).as_deref(), Some("docs/notes.md"));
    assert_eq!(relative(&root, "../outside.md"), None);
    assert_eq!(relative(&root, "/etc/hosts"), None);
    assert_eq!(relative(&root, "."), None);
    // a folder link leads where it goes; the file's own name is kept
    std::os::unix::fs::symlink(root.join("docs"), root.join("d")).unwrap();
    assert_eq!(relative(&root, "d/notes.md").as_deref(), Some("docs/notes.md"));
}

#[test]
fn a_call_makes_or_moves_a_file_and_nothing_is_refused_here() {
    let (_dir, root) = space();
    let making = |tool: &str, a: Value| making(&root, tool, &args(a));
    assert_eq!(making("file-create", json!({"path": "docs/new.md"})), Some(Making::New("docs/new.md".into())));
    assert_eq!(making("file-duplicate", json!({"path": "docs/other.md", "to": "docs/copy.md"})), Some(Making::New("docs/copy.md".into())));
    assert_eq!(making("file-rename", json!({"path": format!("{}/docs/notes.md", root.display()), "to": "docs/n.md"})),
               Some(Making::Moved { from: "docs/notes.md".into(), to: "docs/n.md".into() }));
    // any file, its own or not: the rules judge the call, not this
    assert_eq!(making("file-rename", json!({"path": "docs/other.md", "to": "docs/n.md"})),
               Some(Making::Moved { from: "docs/other.md".into(), to: "docs/n.md".into() }));
    // outside the microspace, or no file made: nothing to track
    assert_eq!(making("file-create", json!({"path": "/tmp/x"})), None);
    assert_eq!(making("file-rename", json!({"path": "docs/a.md", "to": "../x.md"})), None);
    for tool in ["write-file", "edit-file", "read-file", "run-shell"] {
        assert_eq!(making(tool, json!({"path": "docs/notes.md"})), None);
    }
    // only a primitive's own words of success count
    assert!(succeeded("file-create", "created /m/docs/new.md: 1 lines"));
    assert!(!succeeded("file-create", "error: /m/docs/new.md exists already"));
    assert!(succeeded("file-rename", "renamed a to b") && succeeded("file-duplicate", "duplicated a to b"));
    assert!(!succeeded("write-file", "wrote x"));
}

#[test]
fn the_profile_of_a_file_session_has_no_overlay() {
    let (_dir, root) = space();
    let ms = root.display().to_string();
    let policy = SessionPolicy::from_argv(&["--rules", &microprotocol_sandbox::policy::rules_to_json(&[rule("allow", "files-*", &format!("{ms}/"))]),
                                            "--env", &json!({"TMPDIR": format!("{ms}/tmp")}).to_string(), "--shell", "/bin/sh",
                                            "--microspace", &ms].map(String::from)).unwrap();
    let plain = crate::session::seatbelt_profile(&policy).unwrap();
    let session = SessionPolicy { file_mode: Some(mode()), ..policy };
    assert_eq!(crate::session::seatbelt_profile(&session).unwrap(), plain);
    assert!(!plain.contains("file mode"));
}
