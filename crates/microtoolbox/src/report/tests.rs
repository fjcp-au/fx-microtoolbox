//! The `script-run` audit entries of reported scripts, with a per-thread audit folder standing in
//! for `$(user-state)/audit` (parallel tests never share a log).

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::*;

thread_local! {
    /// the audit log's folder; none (the default) writes no audit entry at all
    pub static AUDIT: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

/// points the audit log at a folder until dropped
pub struct AuditAt;

/// the audit entries go to the folder `path` on this thread
pub fn audit_at(path: &Path) -> AuditAt {
    AUDIT.with(|a| *a.borrow_mut() = Some(path.to_path_buf()));
    AuditAt
}

impl Drop for AuditAt {
    fn drop(&mut self) {
        AUDIT.with(|a| *a.borrow_mut() = None);
    }
}

/// the entries of an audit folder, oldest first (none when it does not exist)
pub fn audit_entries_in(dir: &Path) -> Vec<Value> {
    let mut out = Vec::new();
    for file in audit::segments(dir).unwrap_or_default() {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        out.extend(text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()));
    }
    out
}

fn script() -> TrustedScript {
    TrustedScript {
        name: "publish-release".into(),
        description: "d".into(),
        path: PathBuf::from("/s/publish-release.py"),
        source: "global".into(),
        timeout: 60,
        arguments: vec![],
        stdin: String::new(),
        stdout: String::new(),
        injected: vec![],
        builtin: false,
        report: false,
        report_key: false,
        always: false,
        when: String::new(),
        notify: false,
        approve: false,
    }
}

fn policy() -> SessionPolicy {
    let argv: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    SessionPolicy::from_argv(&argv).unwrap()
}

fn arguments() -> Map<String, Value> {
    match json!({"version": "1.2.3"}) {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

fn run<'a>(script: &'a TrustedScript, tool: &'a str, args: &'a Map<String, Value>, outcome: &'a RunOutcome) -> Run<'a> {
    Run { script, tool, arguments: args, outcome, duration: Duration::from_millis(1500), call_id: None, sha: None, helpers_sha: None }
}

/// the entry's `sha` is the sha256 of the script file as it is (read before the run), and absent when the file cannot be read
#[test]
fn a_record_carries_the_sha_of_the_script_file() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("publish-release.py");
    std::fs::write(&file, "#!/usr/bin/env python3\nprint('hi')\n").unwrap();
    let want: String = Sha256::digest(std::fs::read(&file).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha_of_file(&file).as_deref(), Some(want.as_str()));
    assert_eq!(sha_of_file(&dir.path().join("gone.py")), None);
    let (script, args) = (script(), arguments());
    let outcome = RunOutcome { exit_code: Some(0), error: None };
    let mut run = run(&script, REPORTED, &args, &outcome);
    run.sha = sha_of_file(&file);
    let record = record_of(&run, &policy(), None, &LocalTime::now());
    assert_eq!(record.sha.as_deref(), Some(want.as_str()));
    let fields = audit_fields(&record, Some("c1"));
    assert_eq!(fields["sha"], json!(want));
    // a file that could not be read leaves the field out
    run.sha = None;
    let fields = audit_fields(&record_of(&run, &policy(), None, &LocalTime::now()), None);
    assert!(!fields.contains_key("sha"), "{fields:?}");
}

const REPORTED: &str = "run-reported-script";

#[test]
fn a_record_has_the_fields_of_the_run() {
    let (script, args) = (script(), arguments());
    let outcome = RunOutcome { exit_code: Some(3), error: None };
    let now = LocalTime::now();
    let record = record_of(&run(&script, REPORTED, &args, &outcome), &policy(), Some("c1".into()), &now);
    assert_eq!(record.script, "publish-release");
    assert_eq!(record.tier, Tier::Reported);
    assert!(!record.sandboxed, "a reported script runs on the host");
    assert_eq!(record.arguments.get("version").map(String::as_str), Some("1.2.3"));
    assert_eq!(record.microspace, "/w");
    assert_eq!(record.conversation.as_deref(), Some("c1"));
    assert_eq!(record.exit_code, Some(3));
    assert_eq!(record.error, None);
    assert_eq!(record.duration_ms, 1500);
    assert_eq!(record.clock, "wall");
    assert_eq!(record.at, now.ymd_hms_offset());
}

#[test]
fn a_run_that_never_exited_has_no_code_and_says_why() {
    let (script, args) = (script(), arguments());
    let outcome = RunOutcome { exit_code: None, error: Some("error: script timed out after 60s".into()) };
    let record = record_of(&run(&script, REPORTED, &args, &outcome), &policy(), None, &LocalTime::now());
    assert_eq!(record.exit_code, None);
    assert_eq!(record.error.as_deref(), Some("error: script timed out after 60s"));
    assert_eq!(record.conversation, None);
}

#[test]
fn after_run_writes_an_entry_only_for_a_reported_run() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = audit_at(&audit_dir);
    let (args, outcome) = (arguments(), RunOutcome { exit_code: Some(0), error: None });
    // the safe and unsafe tiers are never logged, whatever the script's front matter says
    let mut keyed = script();
    keyed.report = true;
    keyed.report_key = true;
    for tool in ["run-safe-script", "run-unsafe-script"] {
        after_run(&run(&keyed, tool, &args, &outcome), &policy());
    }
    assert!(audit_entries_in(&audit_dir).is_empty());
    after_run(&run(&script(), REPORTED, &args, &outcome), &policy());
    assert_eq!(audit_entries_in(&audit_dir).len(), 1);
}

/// the agent an entry names comes from `MICA_AGENT`, else `MICA_CONVERSATION` (agents rename, step 2)
#[test]
fn an_entry_names_the_agent_by_either_environment_name() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = audit_at(&audit_dir);
    let (args, outcome) = (arguments(), RunOutcome { exit_code: Some(0), error: None });
    let cases = [
        (Some("new"), Some("old"), Some("new")),
        (Some("new"), None, Some("new")),
        (None, Some("old"), Some("old")),
        (Some(""), Some("old"), Some("old")),
        (None, None, None),
    ];
    for (agent, conversation, expected) in cases {
        let _env = crate::builtins::test_env::set(&[("MICA_AGENT", agent), ("MICA_CONVERSATION", conversation)]);
        let before = audit_entries_in(&audit_dir).len();
        after_run(&run(&script(), REPORTED, &args, &outcome), &policy());
        let entries = audit_entries_in(&audit_dir);
        assert_eq!(entries.len(), before + 1);
        let got = entries.last().unwrap().get("conversation").and_then(Value::as_str);
        assert_eq!(got, expected, "{agent:?} {conversation:?}");
    }
}

/// a reported run is an audit entry: the run's fields and the call's id (no `run_id`: there is no run log);
/// the time, the microspace and the conversation are the entry's own; and no `runs.jsonl` is written
#[test]
fn a_reported_run_writes_a_script_run_audit_entry_with_the_call_id_and_no_run_log() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let state = dir.path().join("state");
    let _audit = audit_at(&audit_dir);
    let state_str = state.to_string_lossy().into_owned();
    // one guard for all three: the env lock is not re-entrant
    let _env = crate::builtins::test_env::set(&[
        ("XDG_STATE_HOME", Some(state_str.as_str())),
        ("MICA_AGENT", Some("2026-11-22-125428+0800")),
        ("MICA_CONVERSATION", None),
    ]);
    let (args, outcome) = (arguments(), RunOutcome { exit_code: Some(3), error: None });
    let script = script();
    let mut ran = run(&script, REPORTED, &args, &outcome);
    ran.call_id = Some("toolu_01b");
    after_run(&ran, &policy());

    let entries = audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["kind"], "script-run");
    assert!(entry.get("run_id").is_none(), "no run log, so no run id: {entry}");
    assert!(!state.exists(), "no run log, and no reports folder, is written under the state folder");
    assert_eq!(entry["call_id"], "toolu_01b");
    assert_eq!(entry["script"], "publish-release");
    assert_eq!(entry["tier"], "reported");
    assert_eq!(entry["sandboxed"], false);
    assert_eq!(entry["arguments"], json!({"version": "1.2.3"}));
    assert_eq!(entry["exit_code"], 3);
    assert_eq!(entry["duration_ms"], 1500);
    assert_eq!(entry["clock"], "wall");
    // the entry's own: the run's time, microspace and conversation; no agent address is known here
    assert!(entry["at"].as_str().is_some_and(|at| !at.is_empty()));
    assert_eq!(entry["microspace"], "/w");
    assert_eq!(entry["conversation"], "2026-11-22-125428+0800");
    assert!(entry.get("agent").is_none() && entry.get("id").is_none());
    assert!(audit::verify_dir(&audit_dir).unwrap().ok, "the chain holds");
}

#[test]
fn an_audit_entry_has_no_call_id_when_no_call_is_known_and_no_exit_code_when_none_came() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = audit_at(&audit_dir);
    let (args, outcome) = (arguments(), RunOutcome { exit_code: None, error: Some("error: script timed out after 60s".into()) });
    after_run(&run(&script(), REPORTED, &args, &outcome), &policy());
    let entry = audit_entries_in(&audit_dir).pop().unwrap();
    assert!(entry.get("call_id").is_none());
    assert_eq!(entry["exit_code"], Value::Null);
    assert_eq!(entry["error"], "error: script timed out after 60s");
}

#[test]
fn only_a_reported_run_is_audited_and_with_no_audit_folder_set_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let (args, outcome) = (arguments(), RunOutcome { exit_code: Some(0), error: None });
    {
        let _audit = audit_at(&audit_dir);
        for tool in ["run-safe-script", "run-unsafe-script"] {
            after_run(&run(&script(), tool, &args, &outcome), &policy());
        }
        assert!(audit_entries_in(&audit_dir).is_empty());
    }
    // a test that sets no folder never reaches the real log
    after_run(&run(&script(), REPORTED, &args, &outcome), &policy());
    assert!(audit_entries_in(&audit_dir).is_empty());
}

#[test]
fn a_failed_audit_append_is_only_logged() {
    let dir = tempfile::tempdir().unwrap();
    // the audit folder's parent is a file: the append cannot create it
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let _audit = audit_at(&blocker.join("audit"));
    let (args, outcome) = (arguments(), RunOutcome { exit_code: Some(0), error: None });
    after_run(&run(&script(), REPORTED, &args, &outcome), &policy());
    assert!(!blocker.join("audit").exists());
}

#[test]
fn the_audit_fields_leave_out_what_the_entry_owns() {
    let (script, args) = (script(), arguments());
    let outcome = RunOutcome { exit_code: Some(0), error: None };
    let record = record_of(&run(&script, REPORTED, &args, &outcome), &policy(), Some("c1".into()), &LocalTime::now());
    let fields = audit_fields(&record, Some("toolu_9"));
    let mut keys: Vec<_> = fields.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["arguments", "call_id", "clock", "duration_ms", "exit_code", "sandboxed", "script", "tier"]);
    // an empty id is no id
    assert!(!audit_fields(&record, Some("")).contains_key("call_id"));
    // none of these is one of the entry's reserved keys, so `append` takes them
    assert!(fields.keys().all(|k| !audit::RESERVED.contains(&k.as_str())));
}

/// `helpers_sha` and `notify` (fx-microprotocol 6.14.0): each is in the entry only when there is something to say
#[test]
fn a_record_carries_the_helpers_sha_and_notify_only_when_they_are_set() {
    let (mut script, args) = (script(), arguments());
    let outcome = RunOutcome { exit_code: Some(0), error: None };
    let fields = audit_fields(&record_of(&run(&script, REPORTED, &args, &outcome), &policy(), None, &LocalTime::now()), None);
    assert!(!fields.contains_key("helpers_sha") && !fields.contains_key("notify"), "{fields:?}");
    script.notify = true;
    let mut with = run(&script, REPORTED, &args, &outcome);
    with.helpers_sha = Some("ab".repeat(32));
    let fields = audit_fields(&record_of(&with, &policy(), None, &LocalTime::now()), None);
    assert_eq!(fields["helpers_sha"], json!("ab".repeat(32)));
    assert_eq!(fields["notify"], json!(true));
}

/// the helpers' hash is microprotocol's, over the `_` files beside the script file; none when there are none
#[test]
fn the_helpers_sha_is_that_of_the_underscore_files_beside_the_script() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("p.py");
    std::fs::write(&file, "print('hi')\n").unwrap();
    assert_eq!(helpers_sha_of(&file), None);
    std::fs::write(dir.path().join("_h.py"), "X = 1\n").unwrap();
    let first = helpers_sha_of(&file).expect("a helper");
    assert_eq!(Some(first.clone()), audit::helpers_sha(dir.path()));
    // the script's own change is not a helper's, and a helper's change is
    std::fs::write(&file, "print('changed')\n").unwrap();
    assert_eq!(helpers_sha_of(&file).as_deref(), Some(first.as_str()));
    std::fs::write(dir.path().join("_h.py"), "X = 2\n").unwrap();
    assert_ne!(helpers_sha_of(&file).as_deref(), Some(first.as_str()));
}

#[test]
fn a_symlinked_script_file_has_the_helpers_beside_the_file_it_points_to() {
    let dir = tempfile::tempdir().unwrap();
    let (real, linked) = (dir.path().join("real"), dir.path().join("linked"));
    std::fs::create_dir(&real).unwrap();
    std::fs::create_dir(&linked).unwrap();
    std::fs::write(real.join("p.py"), "print('hi')\n").unwrap();
    std::fs::write(real.join("_h.py"), "X = 1\n").unwrap();
    std::os::unix::fs::symlink(real.join("p.py"), linked.join("p.py")).unwrap();
    // the folder the link is in has no helper; the file it points to has one
    assert_eq!(audit::helpers_sha(&linked), None);
    assert_eq!(helpers_sha_of(&linked.join("p.py")), audit::helpers_sha(&real));
    assert!(helpers_sha_of(&linked.join("p.py")).is_some());
    // a path that does not resolve falls back to the folder it is named in
    std::fs::write(linked.join("_g.py"), "Y = 1\n").unwrap();
    assert_eq!(helpers_sha_of(&linked.join("gone.py")), audit::helpers_sha(&linked));
}

#[test]
fn the_entrys_bytes_are_those_the_run_log_record_gave() {
    // the fields, in order, exactly as they were written when `RunRecord` made them (v5.19.0), plus `clock` after `duration_ms` (191031)
    let (script, args) = (script(), arguments());
    let ok = RunOutcome { exit_code: Some(3), error: None };
    let record = record_of(&run(&script, REPORTED, &args, &ok), &policy(), Some("c1".into()), &LocalTime::now());
    assert_eq!(
        serde_json::to_string(&audit_fields(&record, Some("toolu_9"))).unwrap(),
        r#"{"script":"publish-release","tier":"reported","sandboxed":false,"arguments":{"version":"1.2.3"},"exit_code":3,"duration_ms":1500,"clock":"wall","call_id":"toolu_9"}"#
    );
    let failed = RunOutcome { exit_code: None, error: Some("error: x".into()) };
    let record = record_of(&run(&script, REPORTED, &args, &failed), &policy(), None, &LocalTime::now());
    assert_eq!(
        serde_json::to_string(&audit_fields(&record, None)).unwrap(),
        r#"{"script":"publish-release","tier":"reported","sandboxed":false,"arguments":{"version":"1.2.3"},"exit_code":null,"error":"error: x","duration_ms":1500,"clock":"wall"}"#
    );
}

#[test]
fn the_runner_flags_are_taken_out_of_the_argv() {
    let argv: Vec<String> = ["--rules", "[]", "--owner-pid", "42", "--call-id", "toolu_7", "--env", "{}"].iter().map(|s| s.to_string()).collect();
    let (rest, flags) = crate::runner::take_runner_flags(&argv);
    assert_eq!(rest, ["--rules", "[]", "--env", "{}"]);
    assert_eq!((flags.owner_pid.as_deref(), flags.call_id.as_deref()), (Some("42"), Some("toolu_7")));
    let (rest, flags) = crate::runner::take_runner_flags(&rest);
    assert_eq!((rest.len(), flags), (4, crate::runner::RunnerFlags::default()));
    // outside a runner there is no call id, and an empty one is none
    assert_eq!(call_id(), None);
}
