//! the two files over a fake package in a temporary folder

use super::*;
use serde_json::json;

fn package() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("engineer-agent");
    fs::create_dir(&package).unwrap();
    fs::write(package.join("agent.json"), r#"{"format":"fx-agent","version":1,"stamp":"2026-12-03-225134+0800","name":"engineer"}"#).unwrap();
    (dir, package)
}

fn shell(label: &str, command: &str) -> ResumeShell {
    ResumeShell { label: label.into(), cwd: "/tmp".into(), command: command.into() }
}

fn kept(package: &Path) -> Vec<ResumeShell> {
    Store::open(package).unwrap().resume_shells().unwrap().0
}

#[test]
fn a_kept_shell_is_read_back() {
    let (_dir, package) = package();
    Store::open(&package).unwrap().keep(shell("dev", "npm run dev")).unwrap();
    assert_eq!(kept(&package), vec![shell("dev", "npm run dev")]);
    let text = fs::read_to_string(package.join(SHELLS)).unwrap();
    assert!(text.contains(r#""version": 1"#), "{text}");
}

#[test]
fn keeping_a_label_again_replaces_it() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    store.keep(shell("dev", "one")).unwrap();
    store.keep(shell("dev", "two")).unwrap();
    assert_eq!(store.resume_shells().unwrap().0, vec![shell("dev", "two")]);
}

#[test]
fn keeping_past_the_limit_is_refused() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    for i in 0..MAX_RESUME {
        store.keep(shell(&format!("s{i}"), "sleep 1")).unwrap();
    }
    assert!(store.keep(shell("one-more", "sleep 1")).is_err());
    store.keep(shell("s0", "sleep 2")).unwrap();
}

#[test]
fn forgetting_the_last_removes_the_file() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    store.keep(shell("dev", "x")).unwrap();
    assert!(!store.forget("nope").unwrap());
    assert!(store.forget("dev").unwrap());
    assert!(!package.join(SHELLS).exists());
}

#[test]
fn stopped_is_replaced_whole_and_empty_removes_it() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    let stopped = |l: &str, c: &str| StoppedShell { label: l.into(), command: c.into() };
    store.set_stopped(&[stopped("1", "make test")]).unwrap();
    store.set_stopped(&[stopped("2", "sleep 9")]).unwrap();
    assert_eq!(store.stopped_shells().unwrap().0, vec![stopped("2", "sleep 9")]);
    store.set_stopped(&[]).unwrap();
    assert!(!package.join(STOPPED).exists());
}

#[test]
fn an_unreadable_file_is_moved_aside() {
    let (_dir, package) = package();
    fs::write(package.join(SHELLS), "not json").unwrap();
    let (shells, note) = Store::open(&package).unwrap().resume_shells().unwrap();
    assert!(shells.is_empty());
    assert!(note.unwrap().contains("shells.json.bad"));
    assert!(package.join("shells.json.bad").exists());
    assert!(!package.join(SHELLS).exists());
}

#[test]
fn a_file_of_another_version_is_left_alone() {
    let (_dir, package) = package();
    fs::write(package.join(SHELLS), r#"{"version": 2, "shells": []}"#).unwrap();
    assert!(Store::open(&package).unwrap().resume_shells().is_err());
    assert!(package.join(SHELLS).exists());
}

#[test]
fn a_folder_that_is_not_a_package_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Store::open(dir.path()).is_err());
}

#[test]
fn import_adds_valid_entries_and_skips_the_rest() {
    let (dir, package) = package();
    Store::open(&package).unwrap().keep(shell("dev", "old")).unwrap();
    let file = dir.path().join("in.json");
    let list = json!({"shells": [
        {"label": "dev", "cwd": "/a", "command": "dup"},
        {"label": "web", "cwd": "/b", "command": "serve"},
        {"label": "", "command": "no label"},
        {"label": "empty", "command": "  "},
        {"cwd": "/c"},
    ]});
    fs::write(&file, list.to_string()).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 1 shells, skipped 4");
    let web = ResumeShell { label: "web".into(), cwd: "/b".into(), command: "serve".into() };
    assert_eq!(kept(&package), vec![shell("dev", "old"), web]);
}

#[test]
fn import_takes_a_bare_list_and_an_empty_cwd() {
    let (dir, package) = package();
    let file = dir.path().join("in.json");
    fs::write(&file, r#"[{"label": "a", "command": "ls"}]"#).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 1 shells, skipped 0");
    assert_eq!(kept(&package)[0].cwd, "");
}

#[test]
fn import_of_a_missing_or_bad_file_is_an_error() {
    let (dir, package) = package();
    assert!(import(&package, &dir.path().join("nope.json")).is_err());
    let file = dir.path().join("bad.json");
    fs::write(&file, r#"{"other": 1}"#).unwrap();
    assert!(import(&package, &file).is_err());
}

#[test]
fn the_command_checks_its_arguments() {
    let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(main(&args(&[])), 2);
    assert_eq!(main(&args(&["import", "--package", "p"])), 2);
    assert_eq!(main(&args(&["other", "--package", "p", "--file", "f"])), 2);
    assert_eq!(main(&args(&["import", "--package", "/no/such.agent", "--file", "/no/such.json"])), 1);
}

#[test]
fn a_resume_run_that_ended_inside_its_call_is_not_kept() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    store.keep(shell("watch", "uv run x")).unwrap();
    store.keep(shell("other", "sleep 9")).unwrap();
    let ended = json!({"type": "shell-result", "label": "watch", "state": "done", "status": 2});
    assert!(store.forget_ended(&ended).unwrap());
    assert_eq!(store.resume_shells().unwrap().0, vec![shell("other", "sleep 9")]);
}

#[test]
fn a_resume_run_that_runs_on_stays_kept_and_so_does_one_without_a_label() {
    let (_dir, package) = package();
    let store = Store::open(&package).unwrap();
    store.keep(shell("watch", "uv run x")).unwrap();
    let running = json!({"type": "shell-result", "label": "watch", "state": "running"});
    assert!(!store.forget_ended(&running).unwrap());
    let unnamed = json!({"type": "shell-result", "state": "done", "status": 0});
    assert!(!store.forget_ended(&unnamed).unwrap());
    assert_eq!(store.resume_shells().unwrap().0, vec![shell("watch", "uv run x")]);
}
