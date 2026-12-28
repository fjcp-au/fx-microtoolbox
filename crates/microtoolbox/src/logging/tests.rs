use std::os::unix::fs::PermissionsExt;

use serde_json::json;

use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn the_logging_flags_are_taken_from_any_place_in_the_argv() {
    let (rest, level, agent) =
        take_flags(&args(&["--log-level", "debug", "--serve", "--socket", "s", "--log-agent", "mito/engineer", "--rules", "[]"])).unwrap();
    assert_eq!(rest, args(&["--serve", "--socket", "s", "--rules", "[]"]));
    assert_eq!((level.as_deref(), agent.as_deref()), (Some("debug"), Some("mito/engineer")));
    let (rest, level, agent) = take_flags(&args(&["--version"])).unwrap();
    assert_eq!((rest, level, agent), (args(&["--version"]), None, None));
}

#[test]
fn a_logging_flag_with_no_value_is_refused() {
    assert!(take_flags(&args(&["--serve", "--log-level"])).unwrap_err().contains("--log-level"));
    assert!(take_flags(&args(&["--log-agent"])).unwrap_err().contains("--log-agent"));
}

#[test]
fn the_flag_beats_the_row_beats_info() {
    let s = resolve(Some("debug"), Some("a/b"), Some("error"), Some("c/d")).unwrap();
    assert_eq!((s.level, s.agent.as_deref()), (Level::Debug, Some("a/b")));
    let s = resolve(None, None, Some("error"), Some("c/d")).unwrap();
    assert_eq!((s.level, s.agent.as_deref()), (Level::Error, Some("c/d")));
    let s = resolve(None, None, None, None).unwrap();
    assert_eq!((s.level, s.agent), (Level::Info, None));
    // an empty row is no row
    assert_eq!(resolve(None, None, Some(""), Some("")).unwrap(), Settings { level: Level::Info, agent: None });
}

#[test]
fn an_unknown_level_is_refused_naming_it() {
    assert!(resolve(Some("loud"), None, None, None).unwrap_err().contains("`loud`"));
    assert!(resolve(None, None, Some("verbose"), None).unwrap_err().contains("`verbose`"));
}

#[test]
fn a_process_started_with_no_settings_gives_its_children_none() {
    assert!(child_flags().is_empty());
    assert!(child_rows().is_empty());
}

#[test]
fn a_replys_denials_become_warning_lines_of_target_sandbox() {
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), Options::new(Level::Info).agent("mito/engineer"));
    tracing::subscriber::with_default(subscriber, || {
        log_denials("run-shell", &json!({"ok": true, "result": "x"}));
        log_denials("run-shell", &json!({"ok": true, "sandbox_denials": ["ls: /etc/x: Operation not permitted", "cat: y: Operation not permitted"]}));
    });
    let text = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(" warning pid ") && lines[0].contains(" agent mito/engineer sandbox: run-shell: ls: /etc/x: Operation not permitted"), "{text}");
    assert!(lines[1].ends_with(" sandbox: run-shell: cat: y: Operation not permitted"), "{text}");
}

#[test]
fn the_old_failures_log_moves_in_once_named_for_its_first_line() {
    let old_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let dir = new_dir.path().join("logs").join("fx-microtoolbox");
    let old = old_dir.path().join("sandbox-failures.log");
    std::fs::write(&old, "2026-12-04 10:15:30 :: ls x | denied\n2026-12-04 10:16:00 :: ls y | denied\n").unwrap();
    let name = move_in_old_failures(&old, &dir).expect("moved");
    assert!(name.starts_with("2026-12-04-101530") && name.ends_with(".log"), "{name}");
    assert!(microprotocol_log::parse_file_name(&name).is_some(), "{name}");
    assert!(!old.exists());
    let moved = dir.join(&name);
    assert!(std::fs::read_to_string(&moved).unwrap().contains("ls y | denied"));
    assert_eq!(std::fs::metadata(&moved).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    // once: there is nothing to move the next time
    assert_eq!(move_in_old_failures(&old, &dir), None);
}

#[test]
fn a_file_of_that_name_already_there_leaves_the_old_one_alone() {
    let old_dir = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let old = old_dir.path().join("sandbox-failures.log");
    std::fs::write(&old, "2026-12-04 10:15:30 :: a | denied\n").unwrap();
    let name = move_in_old_failures(&old, dir.path()).unwrap();
    std::fs::write(&old, "2026-12-04 10:15:30 :: b | denied\n").unwrap();
    assert_eq!(move_in_old_failures(&old, dir.path()), None);
    assert!(old.exists());
    assert!(std::fs::read_to_string(dir.path().join(name)).unwrap().contains(":: a |"));
}

#[test]
fn a_file_with_no_readable_first_line_is_named_for_its_modification_time() {
    let old_dir = tempfile::tempdir().unwrap();
    for (i, first) in ["", "not a time at all\n", "2026-13-45 99:99:99 :: bad\n"].into_iter().enumerate() {
        // a folder each: the three would be named for the same second
        let dir = tempfile::tempdir().unwrap();
        let old = old_dir.path().join(format!("old-{i}.log"));
        std::fs::write(&old, first).unwrap();
        let name = move_in_old_failures(&old, dir.path()).unwrap_or_else(|| panic!("case {i} did not move"));
        let stamp = microprotocol_log::parse_file_name(&name).unwrap_or_else(|| panic!("{name}"));
        let now = LocalTime::now().epoch;
        assert!((now - stamp.start).abs() < 120, "{name} is not about now");
    }
}

const LOG_LINE: &str = "2026-12-05T00:50:01.123+08:00";

#[test]
fn a_failed_workers_reason_is_its_last_line_that_is_not_a_log_line_below_warning() {
    let debug = format!("{LOG_LINE} debug pid 42 agent a/b builtin: read the config");
    let warning = format!("{LOG_LINE} warning pid 42 builtin: the folder is no folder");
    // its own plain message, then debug lines after it
    assert_eq!(error_tail(&format!("{debug}\nerror: no such file\n{debug}\n{debug}\n")).as_deref(), Some("error: no such file"));
    // a log line at warning or above gives its text alone, with the prefix stripped
    assert_eq!(error_tail(&format!("{debug}\n{warning}\n{debug}\n")).as_deref(), Some("the folder is no folder"));
    let critical = format!("{LOG_LINE} critical pid 42 agent a/b broker: cannot start: no socket");
    assert_eq!(error_tail(&format!("{critical}\n{debug}")).as_deref(), Some("cannot start: no socket"));
    // only debug and info lines, or nothing at all: no reason
    assert_eq!(error_tail(&format!("{debug}\n")), None);
    assert_eq!(error_tail(""), None);
    // text that only looks like a log line is a plain line
    assert_eq!(error_tail("2026 debug pid x y: z").as_deref(), Some("2026 debug pid x y: z"));
}

#[test]
fn each_mode_gets_its_sink() {
    let sink = |words: &[&str]| sink_for(&args(words));
    assert_eq!(sink(&["--serve", "--socket", "s"]), Some(Sink::File));
    assert_eq!(sink(&["--chrome-broker"]), Some(Sink::File));
    for worker in [&["--builtin", "read-file"][..], &["--open-file-viewer"], &["--open-file-editor"], &["--shell"], &["reminders"], &["shells"], &["--rules", "[]"], &[]] {
        assert_eq!(sink(worker), Some(Sink::Stderr), "{worker:?}");
    }
    for diagnostic in ["--version", "--check-data", "--features", "--profile"] {
        assert_eq!(sink(&[diagnostic]), None, "{diagnostic}");
    }
}

#[test]
fn a_built_in_is_given_the_level_and_the_agent_as_rows() {
    let with = Settings { level: Level::Debug, agent: Some("a/b".into()) };
    assert_eq!(child_rows_of(&with), vec![("FX_LOG_LEVEL", "debug".to_string()), ("FX_LOG_AGENT", "a/b".to_string())]);
    let bare = Settings { level: Level::Info, agent: None };
    assert_eq!(child_rows_of(&bare), vec![("FX_LOG_LEVEL", "info".to_string())]);
}

#[test]
fn a_call_is_a_debug_line_and_its_denials_are_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), Options::new(Level::Debug).agent("a/b"));
    tracing::subscriber::with_default(subscriber, || {
        crate::serve::log_call(1, "run-shell", &Some(json!({"ok": true, "result": "secret contents", "sandbox_denials": ["ls: x: Operation not permitted"]})));
        crate::serve::log_call(2, "read-file", &Some(json!({"ok": false, "error": "no such file"})));
        crate::serve::log_call(3, "run-shell", &None);
    });
    let text = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[0].contains(" debug pid ") && lines[0].ends_with("serve: exec 1: run-shell: done"), "{text}");
    assert!(lines[1].contains(" warning pid ") && lines[1].ends_with("sandbox: run-shell: ls: x: Operation not permitted"), "{text}");
    assert!(lines[2].ends_with("exec 2: read-file: failed: no such file"), "{text}");
    assert!(lines[3].ends_with("exec 3: run-shell: the runner gave no reply"), "{text}");
    assert!(!text.contains("secret contents"), "a call's contents stay out of the log");
}

#[test]
fn a_long_lived_worker_logs_its_start_and_end_at_info_but_a_profile_says_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), Options::new(Level::Info));
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(worker("viewer", &args(&["--path", "/secret"]), || 3), 3);
        assert_eq!(worker("shell", &args(&["--profile"]), || 0), 0);
    });
    let text = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(" info pid ") && lines[0].ends_with("worker: viewer started"), "{text}");
    assert!(lines[1].ends_with("worker: viewer ended with exit code 3"), "{text}");
    assert!(!text.contains("secret"));
}
