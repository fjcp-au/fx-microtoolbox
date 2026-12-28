//! The runner in-process: request parsing and dispatch, with this module's and
//! session's per-thread test seams standing in for the curated scripts and
//! the spawn; the wire tests drive the real binary
//! (crates/microtoolbox/tests/toolbox_protocol.rs).

use std::path::PathBuf;

use serde_json::json;


use super::test_seam as scripts_seam;
use super::*;
use crate::report::tests as report_seam;
use crate::session::test_seam::{self as spawn_seam, SpawnCall};

const PYTHON: &str = "/usr/bin/python3";

/// runner.SessionPolicy.from_argv(POLICY_ARGV), plus the Rust-only interpreter
fn policy() -> SessionPolicy {
    let argv: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w", "--python", PYTHON]
        .iter()
        .map(|s| s.to_string())
        .collect();
    SessionPolicy::from_argv(&argv).unwrap()
}

/// a stand-in TrustedScript: only the fields the runner reads
fn script(name: &str, path: &str, timeout: u64, source: &str) -> TrustedScript {
    TrustedScript {
        name: name.into(),
        description: "d".into(),
        path: PathBuf::from(path),
        source: source.into(),
        timeout,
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

/// the script with these published arguments, and a declared stdin when `stdin`
fn publishing(mut script: TrustedScript, names: &[&str], stdin: bool) -> TrustedScript {
    script.arguments = names.iter().map(|n| tps::scripts::ScriptArgument {
        name: n.to_string(), description: "d".into(), arg_type: "string".into(), required: false, items: Value::Null,
    }).collect();
    script.stdin = if stdin { "text".into() } else { String::new() };
    script
}

fn scripts(list: Vec<TrustedScript>, warnings: &[&str]) -> scripts_seam::Installed {
    let warnings: Vec<String> = warnings.iter().map(|w| w.to_string()).collect();
    scripts_seam::install(move |_| Ok((list.clone(), warnings.clone())))
}

/// spawn_child's CompletedProcess shape
fn done(stdout: &str, code: i32, stderr: &str) -> spawn_seam::Installed {
    let (stdout, stderr) = (stdout.to_string(), stderr.to_string());
    spawn_seam::install(move |c: &SpawnCall| Ok(Completed { argv: c.argv.clone(), code, stdout: stdout.clone(), stderr: stderr.clone() }))
}

fn tool_request(tool: &str, args: Value, sandboxed: Option<bool>) -> Value {
    let mut request = json!({"protocol": 1, "tool": tool, "args": args});
    if let Some(s) = sandboxed {
        request["sandboxed"] = json!(s);
    }
    request
}

fn parsed(tool: &str, args: Value, sandboxed: Option<bool>) -> ToolRequest {
    parse_request(&tool_request(tool, args, sandboxed)).ok().unwrap()
}

/// dispatch, flattened: (result, attachments) or a runner-level error string
fn go(request: &ToolRequest) -> Result<(String, Vec<String>), String> {
    match dispatch(&policy(), request, None) {
        Ok(Dispatched::Result(r)) => Ok((r, vec![])),
        Ok(Dispatched::WithAttachments(r, names)) => Ok((r, names)),
        Ok(Dispatched::Shell(r, _)) => Ok((r, vec![])),
        Ok(Dispatched::FileMode(r, _, _)) => Ok((r, vec![])),
        Ok(Dispatched::Saved(r, _, _)) => Ok((r, vec![])),
        Ok(Dispatched::Shown(r, names, _)) => Ok((r, names)),
        Err(DispatchError::UnknownTool(n)) => Err(format!("unknown tool {n}")),
        Err(DispatchError::Runner(m)) => Err(format!("runner {m}")),
        Err(DispatchError::Aborted) => Err("aborted".into()),
    }
}

fn result(request: &ToolRequest) -> String {
    go(request).unwrap().0
}

fn calls() -> Vec<SpawnCall> {
    spawn_seam::calls()
}

// request parsing ---------------------------------------------------------------------

#[test]
fn test_parse_request_happy() {
    let p = parsed("read-file", json!({"path": "x"}), None);
    assert_eq!(p.tool, "read-file");
    assert_eq!(Value::Object(p.args), json!({"path": "x"}));
    assert_eq!(p.cwd, ".");
}

#[test]
fn parse_request_reads_the_working_directory_strictly() {
    let with = |cwd: Value| {
        let mut request = tool_request("run-shell", json!({}), None);
        request["cwd"] = cwd;
        parse_request(&request)
    };
    assert_eq!(with(json!("docs/")).ok().unwrap().cwd, "docs");
    assert_eq!(with(json!(".")).ok().unwrap().cwd, ".");
    assert_eq!(with(Value::Null).ok().unwrap().cwd, ".");
    assert_eq!(with(json!("../up")).err().unwrap(),
               "ValueError: cwd must be a path relative to the microspace root, inside it: '../up'");
    assert!(with(json!("/abs")).err().unwrap().contains("inside it: '/abs'"));
    assert_eq!(with(json!(3)).err().unwrap(), "ValueError: cwd must be a string");
}

#[test]
fn responses_carry_the_final_directory_for_run_shell_only() {
    assert_eq!(Dispatched::Result("r".into()).into_response(), json!({"ok": true, "result": "r"}));
    assert_eq!(Dispatched::WithAttachments("r".into(), vec!["a.png".into()]).into_response(),
               json!({"ok": true, "result": "r", "attachments": ["a.png"]}));
    assert_eq!(Dispatched::Shell("r".into(), FinalDir::Inside("docs".into())).into_response(),
               json!({"ok": true, "result": "r", "cwd": "docs"}));
    assert_eq!(Dispatched::Shell("r".into(), FinalDir::Outside("/tmp".into())).into_response(),
               json!({"ok": true, "result": "r", "cwd_outside": "/tmp"}));
    assert_eq!(Dispatched::Shell("r".into(), FinalDir::Unknown).into_response(), json!({"ok": true, "result": "r"}));
}

#[test]
fn test_parse_request_sandboxed_defaults_true() {
    assert!(parsed("read-file", json!({}), None).sandboxed);
    assert!(!parsed("read-file", json!({}), Some(false)).sandboxed);
}

#[test]
fn test_parse_request_sandboxed_must_be_boolean() {
    let e = parse_request(&json!({"protocol": 1, "tool": "read-file", "args": {}, "sandboxed": "no"})).err().unwrap();
    assert!(e.contains("sandboxed must be a boolean"), "{e}");
}

#[test]
fn test_parse_request_rejects_non_object() {
    assert!(parse_request(&json!([1, 2])).err().unwrap().contains("JSON object"));
}

#[test]
fn test_parse_request_rejects_wrong_protocol() {
    let e = parse_request(&json!({"protocol": 99, "tool": "read-file", "args": {}})).err().unwrap();
    assert_eq!(e, "ValueError: unsupported protocol 99 --- expected 1 or 2");
}

#[test]
fn protocol_2_may_ask_for_the_output_as_it_arrives() {
    let parse = |request: Value| parse_request(&request);
    assert!(!parse(json!({"protocol": 2, "tool": "x"})).ok().unwrap().stream);
    assert!(parse(json!({"protocol": 2, "tool": "x", "stream": true})).ok().unwrap().stream);
    assert!(parse(json!({"protocol": 2.0, "tool": "x", "stream": true})).ok().unwrap().stream);
    assert!(!parse(json!({"protocol": 2, "tool": "x", "stream": false})).ok().unwrap().stream);
    assert!(!parse(json!({"protocol": 1, "tool": "x"})).ok().unwrap().stream);
    assert_eq!(parse(json!({"protocol": 1, "tool": "x", "stream": true})).err().unwrap(),
               "ValueError: stream needs protocol 2");
    assert_eq!(parse(json!({"protocol": 1, "tool": "x", "stream": false})).err().unwrap(),
               "ValueError: stream needs protocol 2");
    assert_eq!(parse(json!({"protocol": 2, "tool": "x", "stream": "yes"})).err().unwrap(),
               "ValueError: stream must be a boolean");
    assert_eq!(parse(json!({"protocol": 2.5, "tool": "x"})).err().unwrap(),
               "ValueError: unsupported protocol 2.5 --- expected 1 or 2");
}

#[test]
fn only_commands_and_curated_scripts_stream() {
    let mut builtin = script("read-file", "/x/read-file", 7, "builtin");
    builtin.builtin = true;
    let _scripts = scripts(vec![script("s", "/x/s.py", 7, "global"), builtin], &[]);
    let _spawn = done(r#"{"ok": true, "result": "r"}"#, 0, "");
    let (sink, _chunks) = std::sync::mpsc::channel();
    let with_sink = |tool: &str, args: Value| {
        let _ = dispatch(&policy(), &parsed(tool, args, Some(false)), Some(sink.clone()));
    };
    with_sink("run-shell", json!({"command": "ls"}));
    with_sink("run-unsafe-script", json!({"name": "s"}));
    with_sink("read-file", json!({"path": "x"}));
    let _ = dispatch(&policy(), &parsed("run-shell", json!({"command": "ls"}), Some(false)), None);
    assert_eq!(calls().iter().map(|c| c.streamed).collect::<Vec<_>>(), vec![true, true, false, false]);
}

#[test]
fn test_parse_request_rejects_missing_protocol() {
    let e = parse_request(&json!({"tool": "read-file", "args": {}})).err().unwrap();
    assert_eq!(e, "ValueError: unsupported protocol None --- expected 1 or 2");
    assert!(parse_request(&json!({"protocol": "1", "tool": "x"})).err().unwrap().contains("unsupported protocol '1'"));
}

#[test]
fn test_parse_request_rejects_non_object_args() {
    let e = parse_request(&json!({"protocol": 1, "tool": "read-file", "args": "x"})).err().unwrap();
    assert!(e.contains("args must be an object"), "{e}");
}

#[test]
fn parse_request_lenient_equalities() {
    // the protocol may be `true` or `1.0` as well as 1; any falsy args are no args
    assert!(parse_request(&json!({"protocol": true, "tool": "x"})).is_ok());
    assert!(parse_request(&json!({"protocol": 1.0, "tool": "x"})).is_ok());
    assert!(parse_request(&json!({"protocol": false, "tool": "x"})).is_err());
    for args in [json!(null), json!([]), json!(""), json!(0), json!(false)] {
        assert!(parse_request(&json!({"protocol": 1, "tool": "x", "args": args})).ok().unwrap().args.is_empty());
    }
    assert!(parse_request(&json!({"protocol": 1, "tool": "x", "args": [1]})).is_err());
    assert!(parse_request(&json!({"protocol": 1, "tool": 5})).err().unwrap().contains("tool must be a non-empty string"));
}

// run-shell and curated scripts --------------------------------------------------------

#[test]
fn test_dispatch_run_shell() {
    let _spawn = done("ran", 0, "");
    let out = result(&parsed("run-shell", json!({"command": "ls", "timeout": 5}), None));
    assert!(out.contains("ran"));
    let c = &calls()[0];
    assert!(c.argv.last().unwrap().starts_with("cd -- ") && c.argv.last().unwrap().ends_with("EXIT\nls"));
    assert_eq!(c.timeout, Duration::from_secs(5));
    assert_eq!(c.argv[0], session::SANDBOX_EXEC); // sandboxed: true
    result(&parsed("run-shell", json!({"command": "ls", "timeout": 1_000_000_000}), None));
    assert_eq!(calls()[1].timeout, Duration::from_secs(tpu::MAX_SHELL_TIMEOUT)); // the model's number is clamped
    result(&parsed("run-shell", json!({"command": "ls"}), Some(false)));
    assert_eq!(calls()[2].timeout, Duration::from_secs(60));
    assert_eq!(calls()[2].argv[0], "/bin/bash");
    // junk timeout: a runner-level ValueError
    assert_eq!(go(&parsed("run-shell", json!({"command": "ls", "timeout": "soon"}), None)).unwrap_err(),
               "runner ValueError: invalid literal for int() with base 10: 'soon'");
}

#[test]
fn test_main_mid_session_collision_is_the_calls_error() {
    let _scripts = scripts_seam::install(|_| {
        Err(tps::scripts::ScriptCollisionError("error: script name collision across tiers: 'x'".into()))
    });
    let out = result(&parsed("run-unsafe-script", json!({"name": "x"}), None));
    assert!(out.contains("collision"), "{out}");
    // a script tool's lookup collision is relayed raw, too
    let (out, names) = go(&parsed("read-file", json!({"path": "x"}), None)).unwrap();
    assert_eq!(out, "error: script name collision across tiers: 'x'");
    assert!(names.is_empty());
}

#[test]
fn test_dispatch_named_script_resolves_and_runs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("deploy.sh");
    std::fs::write(&path, "#!/bin/sh\n").unwrap();
    let _scripts = scripts(vec![publishing(script("deploy", &path.to_string_lossy(), 600, "microspace"), &["env"], false)], &[]);
    let _spawn = done("scripted", 0, "");
    let out = result(&parsed("run-unsafe-script", json!({"name": "deploy", "arguments": {"env": "prod"}}), None));
    assert!(out.contains("scripted"));
    let argv = &calls()[0].argv;
    assert_eq!(argv[0], session::SANDBOX_EXEC); // sandboxed: true
    assert_eq!(argv[argv.len() - 3..], [path.to_string_lossy().into_owned(), "--env".into(), "prod".into()]);
}

// reported scripts ------------------------------------------------------------------

/// a script at `path`, publishing `version`; the tool it is called through says whether it is reported
fn reported(path: &std::path::Path) -> TrustedScript {
    publishing(script("publish-release", &path.to_string_lossy(), 600, "global"), &["version"], false)
}

const REPORTED: &str = "run-reported-script";

#[test]
fn a_reported_script_writes_one_audit_entry_with_the_fields_of_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = done("released", 3, "");
    let out = result(&parsed(REPORTED, json!({"name": "publish-release", "arguments": {"version": "1.2.3"}}), Some(false)));
    assert!(out.contains("released"));
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["kind"], "script-run");
    assert_eq!(e["script"], "publish-release");
    assert_eq!(e["tier"], "reported");
    assert_eq!(e["sandboxed"], false);
    assert_eq!(e["arguments"]["version"], "1.2.3");
    assert_eq!(e["microspace"], "/w");
    assert_eq!(e["exit_code"], 3);
    assert!(e.get("error").is_none_or(|v| v.is_null()));
    assert!(e.get("run_id").is_none(), "no run log, no run id");
}

/// the entry's `sha` is the sha256 of the script file that ran, as it was when it ran
#[test]
fn a_reported_scripts_entry_carries_the_sha_of_its_file() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let file = dir.path().join("p.py");
    std::fs::write(&file, "print('released')\n").unwrap();
    let want: String = Sha256::digest(std::fs::read(&file).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    let _scripts = scripts(vec![reported(&file)], &[]);
    let _spawn = done("released", 0, "");
    result(&parsed(REPORTED, json!({"name": "publish-release", "arguments": {"version": "1.2.3"}}), Some(false)));
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["sha"], json!(want));
}

/// the entry's `helpers_sha` is the hash of the `_` files beside the script, taken before the run; `notify` is in it only
/// for a script whose front matter asks
#[test]
fn a_reported_scripts_entry_carries_its_helpers_sha_and_notify() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let file = dir.path().join("p.py");
    std::fs::write(&file, "print('released')\n").unwrap();
    let _scripts = scripts(vec![reported(&file)], &[]);
    let _spawn = done("released", 0, "");
    // no helper beside it: neither field
    result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    std::fs::write(dir.path().join("_h.py"), "X = 1\n").unwrap();
    result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    drop(_scripts);
    let mut notifying = reported(&file);
    notifying.notify = true;
    let _scripts = scripts(vec![notifying], &[]);
    result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    let want = microprotocol_util::audit::helpers_sha(dir.path()).expect("a helper");
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 3);
    assert!(entries[0].get("helpers_sha").is_none() && entries[0].get("notify").is_none(), "{}", entries[0]);
    assert_eq!(entries[1]["helpers_sha"], json!(want));
    assert!(entries[1].get("notify").is_none(), "{}", entries[1]);
    assert_eq!(entries[2]["helpers_sha"], json!(want));
    assert_eq!(entries[2]["notify"], json!(true));
}

/// `notify: true` in a reported script's front matter: its result says the human is told of each run; one without it, nothing
#[test]
fn a_reported_script_that_notifies_says_so_in_its_result() {
    let dir = tempfile::tempdir().unwrap();
    let _audit = report_seam::audit_at(&dir.path().join("audit"));
    let mut notifying = reported(&dir.path().join("p.py"));
    notifying.notify = true;
    let _scripts = scripts(vec![notifying], &[]);
    let _spawn = done("released", 0, "");
    let out = result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    assert!(out.ends_with("\n(The human is notified of each run of this script.)"), "{out}");
    drop(_scripts);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let out = result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    assert!(!out.contains("notified"), "{out}");
}

#[test]
fn a_reported_script_runs_on_the_host_whatever_the_request_says() {
    // no prompt and no twin: a sandboxed flag on the call (the harness sends none) changes nothing
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = done("", 0, "");
    for sandboxed in [Some(true), Some(false), None] {
        result(&parsed(REPORTED, json!({"name": "publish-release"}), sandboxed));
    }
    for call in calls() {
        assert_ne!(call.argv[0], "/usr/bin/sandbox-exec", "{:?}", call.argv);
    }
    let seen: Vec<_> = report_seam::audit_entries_in(&audit_dir).iter().map(|e| (e["tier"].clone(), e["sandboxed"].clone())).collect();
    assert_eq!(seen, vec![(json!("reported"), json!(false)); 3]);
}

#[test]
fn only_a_reported_run_is_audited_whatever_the_front_matter_says() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let mut keyed = reported(&dir.path().join("p.py"));
    keyed.report = true;
    keyed.report_key = true;
    let _scripts = scripts(vec![keyed], &[]);
    let _spawn = done("ok", 0, "");
    for tool in ["run-safe-script", "run-unsafe-script"] {
        assert!(result(&parsed(tool, json!({"name": "publish-release"}), Some(false))).contains("ok"));
    }
    assert!(report_seam::audit_entries_in(&audit_dir).is_empty());
}

#[test]
fn the_retired_report_key_warns_once_for_each_script_and_is_otherwise_ignored() {
    let mut keyed = script("keyed", "/scripts/keyed-once.py", 600, "global");
    assert_eq!(report_key_warning(&keyed), None, "no key, no warning");
    keyed.report_key = true;
    let warning = report_key_warning(&keyed).expect("the first sight of the script warns");
    assert!(warning.contains("/scripts/keyed-once.py") && warning.contains("reported-scripts/") && warning.contains("retired"), "{warning}");
    assert_eq!(report_key_warning(&keyed), None, "the second sight is quiet");
    let mut other = keyed.clone();
    other.path = PathBuf::from("/scripts/other-once.py");
    assert!(report_key_warning(&other).is_some(), "another script warns on its own");
    // the run is as ever: the key neither blocks it nor changes its result
    let _scripts = scripts(vec![keyed], &[]);
    let _spawn = done("ran", 0, "");
    assert!(result(&parsed("run-safe-script", json!({"name": "keyed"}), Some(false))).contains("ran"));
}

#[test]
fn a_failed_audit_write_leaves_the_result_intact() {
    let dir = tempfile::tempdir().unwrap();
    // the audit folder's parent is a file, so its directory cannot be created
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let _audit = report_seam::audit_at(&blocker.join("audit"));
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = done("released", 0, "");
    let out = result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    assert!(out.contains("released"), "{out}");
    assert!(!blocker.join("audit").exists());
}

#[test]
fn a_run_that_timed_out_is_audited_without_an_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = spawn_seam::install(|_: &SpawnCall| Err(SpawnError::Timeout { stdout: String::new(), stderr: String::new() }));
    let out = result(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    assert!(out.contains("timed out"), "{out}");
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1);
    assert!(entries[0]["exit_code"].is_null());
    assert!(entries[0]["error"].as_str().unwrap_or("").contains("timed out"));
}

#[test]
fn a_reported_script_that_fails_audits_its_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = done("", 7, "boom");
    let out = result(&parsed(REPORTED, json!({"name": "publish-release", "arguments": {"version": "9"}}), Some(false)));
    assert!(out.contains("boom"), "{out}");
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1);
    assert_eq!((entries[0]["tier"].clone(), entries[0]["exit_code"].clone()), (json!("reported"), json!(7)));
}

#[test]
fn a_reported_script_that_cannot_start_is_audited_too() {
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    let _audit = report_seam::audit_at(&audit_dir);
    let _scripts = scripts(vec![reported(&dir.path().join("p.py"))], &[]);
    let _spawn = spawn_seam::install(|_: &SpawnCall| Err(SpawnError::Io(std::io::Error::other("no such interpreter"))));
    let _ = go(&parsed(REPORTED, json!({"name": "publish-release"}), Some(false)));
    let entries = report_seam::audit_entries_in(&audit_dir);
    assert_eq!(entries.len(), 1, "a failure to start is a run too");
    assert_eq!((entries[0]["tier"].clone(), entries[0]["exit_code"].is_null()), (json!("reported"), true));
    assert!(entries[0]["error"].is_string());
}

#[test]
fn run_reported_script_names_a_reported_script_and_lists_the_others_when_it_is_absent() {
    let _scripts = scripts(vec![script("present", "/scripts/x.py", 600, "microspace")], &[]);
    let out = result(&parsed(REPORTED, json!({"name": "absent"}), Some(false)));
    assert_eq!(out, "error: no utility script named 'absent' --- available: present");
}

#[test]
fn test_every_tier_runs_under_the_runner_python() {
    let dir = tempfile::tempdir().unwrap();
    let shipped = script("tool", &dir.path().join("tool.py").to_string_lossy(), 600, "shipped");
    let user = script("user", &dir.path().join("user.py").to_string_lossy(), 600, "microspace");
    let _scripts = scripts(vec![shipped.clone(), user.clone()], &[]);
    let _spawn = done("", 0, "");
    for name in ["tool", "user"] {
        result(&parsed("run-unsafe-script", json!({"name": name}), Some(false)));
    }
    let heads: Vec<Vec<String>> = calls().iter().map(|c| c.argv[..5].to_vec()).collect();
    let want = |s: &TrustedScript| vec![PYTHON.to_string(), "-I".into(), "-c".into(), session::SCRIPT_RUNNER.into(),
                                        s.path.to_string_lossy().into_owned()];
    assert_eq!(heads, vec![want(&shipped), want(&user)]);
}

#[test]
fn test_named_script_unknown_name_lists_available() {
    let _scripts = scripts(vec![script("present", "/scripts/x.py", 600, "microspace")], &["broken.py (microspace): no front matter"]);
    let out = result(&parsed("run-unsafe-script", json!({"name": "absent"}), None));
    assert!(out.starts_with("error: no utility script named 'absent'"), "{out}");
    assert!(out.contains("available: present") && out.contains("no front matter"));
    let _none = scripts(vec![], &[]);
    assert_eq!(result(&parsed("run-safe-script", json!({"name": "absent"}), None)),
               "error: no utility script named 'absent' --- available: (none found)");
}

#[test]
fn test_named_script_rejects_non_object_arguments() {
    let _scripts = scripts(vec![script("present", "/scripts/x.py", 600, "microspace")], &[]);
    let out = result(&parsed("run-unsafe-script", json!({"name": "present", "arguments": "x"}), None));
    assert!(out.starts_with("error: `arguments'"), "{out}");
    assert_eq!(out, "error: `arguments' Expecting value: line 1 column 1 (char 0)");
    let out = result(&parsed("run-unsafe-script", json!({"name": "present", "arguments": [1]}), None));
    assert_eq!(out, "error: `arguments' `arguments` must be an object (a JSON object, not a string of prose)");
}

#[test]
fn test_named_script_accepts_json_encoded_object_arguments() {
    let _scripts = scripts(vec![publishing(script("present", "/scripts/x.py", 600, "microspace"), &["target"], false)], &[]);
    let _spawn = done("ok", 0, "");
    let out = result(&parsed("run-unsafe-script", json!({"name": "present", "arguments": "{\"target\": \"x\"}"}), None));
    assert!(!out.contains("error"), "{out}");
    assert_eq!(calls()[0].argv[calls()[0].argv.len() - 2..], ["--target".to_string(), "x".to_string()]);
}

#[test]
fn a_named_script_call_its_front_matter_refuses_spawns_nothing() {
    let _scripts = scripts(vec![publishing(script("deploy", "/scripts/deploy.py", 600, "safe"), &["env"], false)], &[]);
    let _spawn = done("ran", 0, "");
    let out = result(&parsed("run-safe-script", json!({"name": "deploy", "arguments": {"env": "prod", "force": "1"}}), Some(false)));
    assert_eq!(out, "error: 'deploy' has no argument 'force' --- published arguments: `env`");
    let out = result(&parsed("run-safe-script", json!({"name": "deploy", "stdin": "rm -rf"}), Some(false)));
    assert!(out.starts_with("error: 'deploy' does not read standard input"), "{out}");
    assert!(calls().is_empty(), "a refused call must spawn nothing");
    // a JSON null stdin is no stdin
    assert!(result(&parsed("run-safe-script", json!({"name": "deploy", "stdin": null}), Some(false))).contains("ran"));
}

#[test]
fn a_named_scripts_credentials_come_in_their_own_field_and_reach_only_its_stdin() {
    let mut s = script("deploy", "/scripts/deploy.py", 600, "safe");
    s.injected = vec![tps::scripts::InjectedArgument { name: "api_key".into(), source: "credentials/deploy".into() }];
    let _scripts = scripts(vec![publishing(s, &["env"], false)], &[]);
    let _spawn = done("ran", 0, "");
    let secret = "s3cret-SENTINEL"; // gitleaks:allow
    let out = result(&parsed("run-safe-script", json!({"name": "deploy", "arguments": {"env": "prod"}, "injected": {"api_key": secret}}),
                             Some(false)));
    let c = &calls()[0];
    assert_eq!(c.stdin.as_deref(), Some(format!("{{\"api_key\":\"{secret}\"}}\n").as_str()));
    assert!(!c.argv.join(" ").contains(secret) && !format!("{:?}", c.env).contains(secret) && !out.contains(secret), "{out}");
    // the field must be an object
    let out = result(&parsed("run-safe-script", json!({"name": "deploy", "injected": "s3cret"}), Some(false)));
    assert_eq!(out, "error: `injected` must be an object of strings");
    assert_eq!(calls().len(), 1, "a refused call must spawn nothing");
}

#[test]
fn a_script_that_declares_no_credentials_refuses_an_injected_field() {
    let _scripts = scripts(vec![script("present", "/scripts/x.py", 600, "microspace")], &[]);
    let _spawn = done("ran", 0, "");
    for injected in [json!({}), json!({"api_key": "s3cret"})] {
        let out = result(&parsed("run-unsafe-script", json!({"name": "present", "injected": injected}), Some(false)));
        assert_eq!(out, "error: 'present' declares no injected arguments, but the request carries `injected`");
    }
    // null is no field
    assert!(result(&parsed("run-unsafe-script", json!({"name": "present", "injected": null}), Some(false))).contains("ran"));
    assert_eq!(calls().len(), 1);
}

#[test]
fn named_script_stdin_is_text() {
    // stdin reaches the child as the string (the text form of anything else)
    let _scripts = scripts(vec![publishing(script("present", "/scripts/x.py", 600, "microspace"), &[], true)], &[]);
    let _spawn = done("ok", 0, "");
    result(&parsed("run-unsafe-script", json!({"name": "present", "stdin": "abc"}), None));
    result(&parsed("run-unsafe-script", json!({"name": "present", "stdin": 5}), None));
    result(&parsed("run-unsafe-script", json!({"name": "present"}), None));
    let stdins: Vec<Option<String>> = calls().into_iter().map(|c| c.stdin).collect();
    assert_eq!(stdins, [Some("abc".to_string()), Some("5".to_string()), None]);
}

#[test]
fn test_named_script_resolves_against_its_own_tool_dirs() {
    for tool in ["run-safe-script", "run-unsafe-script", REPORTED] {
        let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let seen = asked.clone();
        let _scripts = scripts_seam::install(move |t| {
            seen.borrow_mut().push(t.to_string());
            Ok((vec![], vec![]))
        });
        result(&parsed(tool, json!({"name": "x"}), None));
        assert_eq!(*asked.borrow(), [tool.to_string()]);
    }
}

#[test]
fn test_curated_scripts_maps_tool_to_subdir() {
    // the real lookup, against a real microspace
    let env = microprotocol_testkit::Env::new();
    let _g = env.enter();
    let saved: Vec<(&str, Option<String>)> =
        [tpu::MICROSPACE_ENV_VAR, tpu::MICROSPACE_DOTDIR_ENV_VAR].iter().map(|k| (*k, std::env::var(k).ok())).collect();
    tpu::freeze_microspace(Some(&env.ms().to_string_lossy()));
    env.write("ms/.microspace/unsafe-scripts/only-unsafe.py", "# ---\n# description: d\n# args: []\n# ---\n");
    let safe: Vec<String> = curated_scripts("run-safe-script").unwrap().0.into_iter().map(|s| s.name).collect();
    let unsafe_: Vec<String> = curated_scripts("run-unsafe-script").unwrap().0.into_iter().map(|s| s.name).collect();
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    assert_eq!(safe, ["greet"]); // the testkit's safe-scripts/greet.py
    assert!(unsafe_.contains(&"only-unsafe".to_string()) && !unsafe_.contains(&"greet".to_string()));
    assert!(unsafe_.contains(&"read-file".to_string())); // the shipped tier rides with unsafe-scripts only
    assert_eq!(tps::scripts::subdir_for("run-safe-script"), "safe-scripts");
    assert_eq!(tps::scripts::subdir_for("run-unsafe-script"), "unsafe-scripts");
}

/// the real lookup against a microspace whose `config.toml` sets `[level] packages`, and, when given, a macrospace
/// (the env's own folder, pinned so the search never finds a real one above the temp folder) whose `config.toml`
/// does; the frozen microspace is restored afterwards. Files are written only through `env.write`
fn with_packages_config<T>(env: &microprotocol_testkit::Env, config: &str, macro_config: Option<&str>, run: impl FnOnce() -> T) -> T {
    let saved: Vec<(&str, Option<String>)> =
        [tpu::MICROSPACE_ENV_VAR, tpu::MICROSPACE_DOTDIR_ENV_VAR].iter().map(|k| (*k, std::env::var(k).ok())).collect();
    tpu::freeze_microspace(Some(&env.ms().to_string_lossy()));
    env.write("ms/.microspace/config.toml", config);
    let root = env.ms().parent().unwrap().to_path_buf();
    tpu::locations::pin_macrospace(&tpu::locations::microspace_root(), Some(root));
    if let Some(text) = macro_config {
        env.write(".macrospace/config.toml", text);
    }
    let out = run();
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    out
}

#[test]
fn a_script_in_an_installed_package_folder_is_a_tool() {
    let env = microprotocol_testkit::Env::new();
    let _g = env.enter();
    env.write("pkg/safe-scripts/from-package.py", "# ---\n# description: d\n# args: []\n# ---\n");
    let config = format!("[level]\npackages = [\"{}\"]\n", env.ms().parent().unwrap().join("pkg").display());
    let names: Vec<String> = with_packages_config(&env, &config, None, || {
        curated_scripts("run-safe-script").unwrap().0.into_iter().map(|s| s.name).collect()
    });
    assert!(names.contains(&"from-package".to_string()), "{names:?}");
    assert!(names.contains(&"greet".to_string()), "the level's own scripts still load: {names:?}");
}

#[test]
fn a_package_folder_that_is_missing_refuses_naming_the_key_and_the_file() {
    let env = microprotocol_testkit::Env::new();
    let _g = env.enter();
    let result = with_packages_config(&env, "[level]\npackages = [\"/no/such/package\"]\n", None, || curated_scripts("run-safe-script"));
    let err = result.unwrap_err().0;
    assert!(err.contains("packages") && err.contains("config.toml") && err.contains("/no/such/package"), "{err}");
}

#[test]
fn a_script_in_a_macrospace_level_package_folder_is_a_tool() {
    // the key at the macrospace's own `config.toml` (not the microspace's), as the design sets it
    let env = microprotocol_testkit::Env::new();
    let _g = env.enter();
    let pkg = env.ms().parent().unwrap().join("macro-pkg");
    env.write("macro-pkg/safe-scripts/from-macro-package.py", "# ---\n# description: d\n# args: []\n# ---\n");
    let macro_config = format!("[level]\npackages = [\"{}\"]\n", pkg.display());
    let names: Vec<String> = with_packages_config(&env, "", Some(&macro_config), || {
        curated_scripts("run-safe-script").unwrap().0.into_iter().map(|s| s.name).collect()
    });
    assert!(names.contains(&"from-macro-package".to_string()), "{names:?}");
}

#[test]
fn reported_scripts_are_found_in_their_own_directories_at_both_levels_and_in_their_local_siblings() {
    // the real lookup, against a real microspace and a real user config directory
    let env = microprotocol_testkit::Env::new();
    let _g = env.enter();
    let saved: Vec<(&str, Option<String>)> =
        [tpu::MICROSPACE_ENV_VAR, tpu::MICROSPACE_DOTDIR_ENV_VAR].iter().map(|k| (*k, std::env::var(k).ok())).collect();
    tpu::freeze_microspace(Some(&env.ms().to_string_lossy()));
    let front = "# ---\n# description: d\n# args: []\n# ---\n";
    let app = microprotocol_util::APP_DIR;
    env.write(&format!("xdg/{app}/reported-scripts/global-one.py"), front);
    env.write(&format!("xdg/{app}/reported-scripts.local/global-two.py"), front);
    env.write("ms/.microspace/reported-scripts/ms-one.py", front);
    env.write("ms/.microspace/reported-scripts.local/ms-two.py", front);
    env.write("ms/.microspace/safe-scripts/not-reported.py", front);
    env.write("ms/.microspace/unsafe-scripts/not-reported-either.py", front);
    let found = curated_scripts(REPORTED);
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    let mut names: Vec<String> = found.unwrap().0.into_iter().map(|s| s.name).collect();
    names.sort();
    assert_eq!(names, ["global-one", "global-two", "ms-one", "ms-two"], "no shipped tier, and no other tier's scripts");
    assert_eq!(tps::scripts::subdir_for(REPORTED), "reported-scripts");
}

// script tools: the tool IS a script ---------------------------------------------------

#[test]
fn test_script_tool_spawns_script_with_request_on_stdin() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    assert_eq!(go(&parsed("read-file", json!({"path": "x"}), None)).unwrap(), ("page".to_string(), vec![]));
    let c = &calls()[0];
    assert_eq!(c.argv[c.argv.len() - 2..], ["/scripts/read-file.py".to_string(), "--json".to_string()]);
    assert_eq!(c.stdin.as_deref(), Some(dumps(&tool_request("read-file", json!({"path": "x"}), None)).as_str()));
    assert_eq!(c.timeout, Duration::from_secs(120));
}

#[test]
fn a_script_tools_relative_path_reaches_the_child_anchored_at_the_working_directory() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    let mut request = tool_request("read-file", json!({"path": "x.md", "offset": 3}), None);
    request["cwd"] = json!("docs");
    go(&parse_request(&request).ok().unwrap()).unwrap();
    // the policy's root is /w (absent, so taken as given)
    let sent: Value = serde_json::from_str(calls()[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["args"], json!({"path": "/w/docs/x.md", "offset": 3}));
    assert_eq!(sent.get("cwd"), None); // the child gets the path, not the working directory
}

#[test]
fn a_script_tools_path_expands_its_root_against_the_policys_microspace() {
    let _env = crate::builtins::test_env::set(&[("MICA_CONVERSATION_TMP", None), ("MICA_AGENT_TMP", None)]); // a session's own value must not leak in
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    go(&parsed("read-file", json!({"path": "$(tmp)/x.md"}), None)).unwrap();
    // the policy's root is /w (absent, so taken as given)
    let sent: Value = serde_json::from_str(calls()[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["args"], json!({"path": "/w/tmp/x.md"}));
}

#[test]
fn a_direct_read_file_sends_direct_to_the_child_and_returns_its_card() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "1\ta", "show": {"format": "text", "text": "a"}}"#, 0, "");
    let mut request = tool_request("read-file", json!({"path": "/w/x.txt"}), None);
    request["direct"] = json!(true);
    let parsed = parse_request(&request).ok().unwrap();
    assert!(parsed.direct);
    let reply = match dispatch(&policy(), &parsed, None) {
        Ok(d) => d.into_response(),
        Err(_) => panic!("dispatch failed"),
    };
    assert_eq!(reply["show"], json!({"format": "text", "text": "a"}));
    let sent: Value = serde_json::from_str(calls()[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["direct"], json!(true));
}

#[test]
fn a_direct_that_is_not_a_boolean_is_refused() {
    let mut request = tool_request("read-file", json!({"path": "x"}), None);
    request["direct"] = json!("yes");
    assert!(parse_request(&request).is_err());
}

#[test]
fn a_script_tools_path_naming_no_root_is_the_calls_result_and_runs_nothing() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    let (text, names) = go(&parsed("read-file", json!({"path": "$(nobody)/x.md"}), None)).unwrap();
    assert!(text.starts_with("error: the path '$(nobody)/x.md' names no folder here: unknown root $(nobody)"), "{text}");
    assert!(names.is_empty());
    assert!(calls().is_empty());
}

#[test]
fn place_path_anchors_only_a_built_in_tools_relative_path() {
    let roots = test_roots(None);
    let dir = std::path::Path::new("/ms/docs");
    let anchored = |tool: &str, args: Value| Value::Object(place_path(args.as_object().unwrap(), tool, Some(dir), &roots).unwrap());
    for tool in ["read-file", "write-file", "edit-file", "read-binary"] {
        assert_eq!(anchored(tool, json!({"path": "a/b.md"})), json!({"path": "/ms/docs/a/b.md"}), "{tool}");
    }
    // climbing is not refused: the sandbox rules judge the path it names
    assert_eq!(anchored("read-file", json!({"path": "../../up"})), json!({"path": "/ms/docs/../../up"}));
    assert_eq!(anchored("read-file", json!({"path": "~notme/x"})), json!({"path": "/ms/docs/~notme/x"}));
    // a $ that starts no root is part of a name
    assert_eq!(anchored("read-file", json!({"path": "costs-$5.txt"})), json!({"path": "/ms/docs/costs-$5.txt"}));
    for unchanged in [json!({"path": "/abs/x"}), json!({"path": ""}), json!({"path": 5}), json!({})] {
        assert_eq!(anchored("read-file", unchanged.clone()), unchanged);
    }
    // at the microspace root, a relative path is left for the child, which starts there
    let at_root = place_path(json!({"path": "a/b.md"}).as_object().unwrap(), "read-file", None, &roots).unwrap();
    assert_eq!(Value::Object(at_root), json!({"path": "a/b.md"}));
    // tools without a path argument keep theirs, roots and all
    assert_eq!(anchored("fetch-url", json!({"url": "x/y"})), json!({"url": "x/y"}));
    assert_eq!(anchored("web-search", json!({"query": "q", "path": "$(tmp)/p"})), json!({"query": "q", "path": "$(tmp)/p"}));
}

/// roots with a home of /h and the microspace /nowhere/ms, inside a macrospace when one is given
fn test_roots(macrospace: Option<&str>) -> microprotocol_util::roots::Roots {
    let env: BTreeMap<String, String> =
        [("HOME", "/h"), (microprotocol_util::MICROSPACE_ENV_VAR, "/nowhere/ms")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    microprotocol_util::roots::Roots { macrospace: macrospace.map(str::to_string), ..microprotocol_util::roots::Roots::from_env(&env) }
}

/// the harness sets MICA_CONVERSATION_TMP in the toolbox's environment: a tool's `$(tmp)` is then the conversation's folder
#[test]
fn a_tool_path_tmp_is_the_conversations_folder_when_the_harness_names_one() {
    let placed = |path: &str| {
        let roots = call_roots(&policy());
        place_path(json!({"path": path}).as_object().unwrap(), "read-file", None, &roots)
            .map(|args| args["path"].as_str().unwrap().to_string())
            .unwrap()
    };
    {
        let _env = crate::builtins::test_env::set(&[("MICA_CONVERSATION_TMP", Some("/w/tmp/20261116-abc/")), ("MICA_AGENT_TMP", None), ("MICA_MICROSPACE_TMP", None)]);
        assert_eq!(placed("$(tmp)/a.txt"), "/w/tmp/20261116-abc/a.txt");
        // `$(microspace-tmp)/` is the microspace's own tmp/ always (mitp 7.0.0), whatever the agent's folder is
        assert_eq!(placed("$(microspace-tmp)/a.txt"), "/w/tmp/a.txt");
    }
    // and MICA_MICROSPACE_TMP, when the harness sets it, names it
    {
        let _env = crate::builtins::test_env::set(&[("MICA_AGENT_TMP", Some("/w/tmp/20261116-abc/")), ("MICA_CONVERSATION_TMP", None),
                                                    ("MICA_MICROSPACE_TMP", Some("/w/tmp/"))]);
        assert_eq!(placed("$(microspace-tmp)/a.txt"), "/w/tmp/a.txt");
        assert_eq!(placed("$(tmp)/a.txt"), "/w/tmp/20261116-abc/a.txt");
    }
    // `$(microagent-config)/` is the agent's own package, from MICA_MICROAGENT_CONFIG
    {
        let _env = crate::builtins::test_env::set(&[("MICA_MICROAGENT_CONFIG", Some("/w/p.agent/"))]);
        assert_eq!(placed("$(microagent-config)/agent.json"), "/w/p.agent/agent.json");
    }
    // unset or empty: the microspace's own tmp/
    for value in [None, Some("")] {
        let _env = crate::builtins::test_env::set(&[("MICA_CONVERSATION_TMP", value), ("MICA_AGENT_TMP", value)]);
        assert_eq!(placed("$(tmp)/a.txt"), "/w/tmp/a.txt");
    }
}

/// the new name (agents rename, step 2) is read first, and alone it is enough
#[test]
fn a_tool_path_tmp_reads_the_agents_name_first_and_the_old_name_second() {
    let placed = || {
        let roots = call_roots(&policy());
        place_path(json!({"path": "$(tmp)/a.txt"}).as_object().unwrap(), "read-file", None, &roots)
            .map(|args| args["path"].as_str().unwrap().to_string())
            .unwrap()
    };
    let cases = [
        (Some("/w/tmp/new/"), Some("/w/tmp/old/"), "/w/tmp/new/a.txt"),
        (Some("/w/tmp/new/"), None, "/w/tmp/new/a.txt"),
        (None, Some("/w/tmp/old/"), "/w/tmp/old/a.txt"),
        (Some(""), Some("/w/tmp/old/"), "/w/tmp/old/a.txt"),
    ];
    for (agent, conversation, expected) in cases {
        let _env = crate::builtins::test_env::set(&[("MICA_AGENT_TMP", agent), ("MICA_CONVERSATION_TMP", conversation)]);
        assert_eq!(placed(), expected, "{agent:?} {conversation:?}");
    }
}

#[test]
fn place_path_expands_a_leading_root_wherever_the_call_starts() {
    let roots = test_roots(Some("/mac"));
    let placed = |path: &str, dir: Option<&str>| {
        place_path(json!({"path": path}).as_object().unwrap(), "read-file", dir.map(std::path::Path::new), &roots)
            .map(|args| args["path"].as_str().unwrap().to_string())
    };
    for dir in [None, Some("/nowhere/ms/docs")] {
        assert_eq!(placed("$(macrospace)/docs/x.md", dir).unwrap(), "/mac/docs/x.md");
        assert_eq!(placed("$(macrospace-config)/config.toml", dir).unwrap(), "/mac/.macrospace/config.toml");
        assert_eq!(placed("$(user-config)/microspace.toml", dir).unwrap(), "/h/.config/fx-agents/microspace.toml");
        assert_eq!(placed("$(tmp)/a", dir).unwrap(), "/nowhere/ms/tmp/a");
        assert_eq!(placed("$(microspace)/README.md", dir).unwrap(), "/nowhere/ms/README.md");
        assert_eq!(placed("$/README.md", dir).unwrap(), "/nowhere/ms/README.md");
        assert_eq!(placed("~/x", dir).unwrap(), "/h/x");
        assert_eq!(placed("~", dir).unwrap(), "/h");
    }
    // a name that is no root, or one with no value here: the call's error, naming the path
    let unknown = placed("$(nobody)/x", None).unwrap_err();
    assert!(unknown.starts_with("error: the path '$(nobody)/x' names no folder here: unknown root $(nobody)"), "{unknown}");
    let outside = test_roots(None);
    let e = place_path(json!({"path": "$(macrospace)/docs/x.md"}).as_object().unwrap(), "write-file", None, &outside).unwrap_err();
    assert!(e.contains("$(macrospace) has no value here: the microspace is in no macrospace"), "{e}");
}

#[test]
fn test_script_tool_runs_sandboxed_under_the_seatbelt() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 600, "shipped")], &[]);
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    go(&parsed("read-file", json!({"path": "x"}), None)).unwrap();
    let argv = calls()[0].argv.clone();
    assert_eq!(argv[0], "/usr/bin/sandbox-exec");
    assert_eq!(argv[argv.len() - 2..], ["/scripts/read-file.py".to_string(), "--json".to_string()]);
    assert_eq!(argv[3], PYTHON); // [sandbox-exec, -p, PROFILE, python, -I, -c, RUNNER, script, --json]
    go(&parsed("read-file", json!({"path": "x"}), Some(false))).unwrap();
    assert_eq!(calls()[1].argv, [PYTHON, "-I", "-c", session::SCRIPT_RUNNER, "/scripts/read-file.py", "--json"]);
    // the Rust shipped tier: this binary's --builtin mode, inside the same wrap
    let mut builtin = script("read-file", "<built into fx-microtoolbox>/read-file", 600, "shipped");
    builtin.builtin = true;
    let _builtin = scripts(vec![builtin], &[]);
    go(&parsed("read-file", json!({"path": "x"}), Some(false))).unwrap();
    assert_eq!(calls()[2].argv, [session::toolbox_exe().unwrap().as_str(), "--builtin", "read-file", "--json"]);
}

#[test]
fn test_script_tool_missing_script_is_an_error_with_warnings() {
    let _scripts = scripts(vec![], &["broken.py (microspace): no front matter"]);
    let (out, _) = go(&parsed("read-file", json!({"path": "x"}), None)).unwrap();
    assert!(out.starts_with("error: no utility script named 'read-file'"), "{out}");
    // the shipped tool is a built-in, not a read-file script
    assert!(out.contains("no front matter") && out.contains("expected read-file in the unsafe-scripts directories"), "{out}");
}

#[test]
fn test_script_tool_timeout_and_failed_script() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 120, "microspace")], &[]);
    let _timeout = spawn_seam::install(|_: &SpawnCall| Err(SpawnError::Timeout { stdout: String::new(), stderr: String::new() }));
    assert!(go(&parsed("read-file", json!({"path": "x"}), None)).unwrap().0.contains("timed out after 120s"));
    let _failed = done("", 2, "uv: no such script");
    let out = go(&parsed("read-file", json!({"path": "x"}), None)).unwrap().0;
    assert!(out.starts_with("error: read-file script failed (exit 2)") && out.contains("uv"), "{out}");
}

#[test]
fn test_script_tool_script_error_shape_is_relayed() {
    let _scripts = scripts(vec![script("read-file", "/scripts/read-file.py", 600, "microspace")], &[]);
    let _err = done(r#"{"ok": false, "error": "error: no path given"}"#, 0, "");
    assert_eq!(go(&parsed("read-file", json!({}), None)).unwrap(), ("error: no path given".to_string(), vec![]));
    let _garbage = done("garbage", 0, "");
    assert!(go(&parsed("read-file", json!({}), None)).unwrap().0.contains("unparseable"));
}

#[test]
fn script_tool_other_outcomes() {
    // Rust-only coverage: attachments, a missing interpreter, spawn failures, an unknown tool
    let _scripts = scripts(vec![script("read-binary", "/scripts/read-binary.py", 600, "microspace")], &[]);
    let _att = done(r#"{"ok": true, "result": "img", "attachments": ["a1.png"]}"#, 0, "");
    assert_eq!(go(&parsed("read-binary", json!({"path": "p"}), None)).unwrap(), ("img".to_string(), vec!["a1.png".to_string()]));
    let _abort = spawn_seam::install(|_: &SpawnCall| Err(SpawnError::Aborted));
    assert_eq!(go(&parsed("read-binary", json!({}), None)).unwrap_err(), "aborted");
    let _io = spawn_seam::install(|_: &SpawnCall| Err(SpawnError::Io(std::io::Error::from_raw_os_error(libc::ENOENT))));
    assert_eq!(go(&parsed("read-binary", json!({}), Some(false))).unwrap_err(),
               format!("runner FileNotFoundError: [Errno 2] No such file or directory: '{PYTHON}'"));
    let mut no_python = policy();
    no_python.python = None;
    match dispatch(&no_python, &parsed("read-binary", json!({}), None), None) {
        Ok(Dispatched::Result(r)) => assert!(r.starts_with("error: no python interpreter for /scripts/read-binary.py"), "{r}"),
        _ => panic!("expected the call's error"),
    }
    assert_eq!(go(&parsed("no-such-tool", json!({}), None)).unwrap_err(), "unknown tool 'no-such-tool'");
}

#[test]
fn a_tool_that_asks_the_harness_has_no_deadline_and_is_unknown_in_a_file_session() {
    let _spawn = done(r#"{"ok": true, "result": "yes"}"#, 0, "");
    assert_eq!(go(&parsed("ask-human", json!({"request": "ready?"}), Some(false))).unwrap().0, "yes");
    let last = calls().pop().unwrap();
    assert_eq!(last.timeout, Duration::MAX, "an ask waits for the harness, with no deadline of its own");
    assert!(matches!(dispatch(&file_session(), &parsed("ask-human", json!({"request": "ready?"}), Some(false)), None),
                     Err(DispatchError::UnknownTool(_))), "a file session has no harness tools");
}

#[test]
fn script_responses_odd_shapes() {
    let c = |code: i32, stdout: &str, stderr: &str| Completed { argv: vec![], code, stdout: stdout.into(), stderr: stderr.into() };
    assert_eq!(script_response(&c(0, "  \n", ""), "t").0, "error: t script failed (exit 0): (no stderr)");
    assert_eq!(script_response(&c(0, r#"{"ok": false}"#, ""), "t").0, "error: the t script returned no error message");
    assert_eq!(script_response(&c(0, r#"{"ok": false, "error": 5}"#, ""), "t").0, "5");
    assert_eq!(script_response(&c(0, r#"{"ok": true, "attachments": "a.png"}"#, ""), "t").0,
               "error: the t script sent an invalid attachment name");
    assert_eq!(script_response(&c(0, r#"{"ok": true, "attachments": [5]}"#, ""), "t").0,
               "error: the t script sent an invalid attachment name");
    assert_eq!(script_response(&c(0, r#"{"ok": true}"#, ""), "t"), (String::new(), vec![]));
    assert_eq!(script_response(&c(0, r#"{"ok": true, "result": null}"#, ""), "t").0, "None");
    assert_eq!(script_response(&c(0, "[1]", ""), "t").0, "error: unparseable t script output: '[1]'");
    for good in ["a1.png", "x-y_z.PDF", ".hidden", "a..b"] {
        assert!(valid_attachment_name(good), "{good}");
    }
    for bad in ["", ".", "..", "a/b", "a b", "é.png"] {
        assert!(!valid_attachment_name(bad), "{bad}");
    }
}

#[test]
fn script_death_with_eperm_is_a_debug_line_and_writes_no_old_file() {
    let _lock = microprotocol_testkit::serial();
    let dir = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let logs = tempfile::tempdir().unwrap();
    let saved: Vec<(&str, Option<String>)> =
        [tpu::MICROSPACE_ENV_VAR, tpu::MICROSPACE_DOTDIR_ENV_VAR, "XDG_STATE_HOME"].iter().map(|k| (*k, std::env::var(k).ok())).collect();
    std::env::set_var("XDG_STATE_HOME", state.path());
    tpu::freeze_microspace(Some(&dir.path().to_string_lossy()));
    let proc = Completed { argv: vec![], code: 1, stdout: String::new(), stderr: "x\nOperation not permitted".into() };
    let subscriber = microprotocol_log::subscriber(logs.path(), microprotocol_log::Options::new(microprotocol_log::Level::Debug));
    let out = tracing::subscriber::with_default(subscriber, || script_response(&proc, "read-file"));
    let old_file = state.path().join(tpu::APP_DIR).join("sandbox-failures.log").exists();
    for (k, v) in saved {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
    let log = std::fs::read_to_string(logs.path().join("current.log")).unwrap_or_default();
    assert_eq!(out.0, "error: read-file script failed (exit 1): Operation not permitted");
    assert!(log.contains(" debug pid ") && log.contains(" sandbox: read-file (script) | Operation not permitted"), "{log}");
    assert!(!old_file, "nothing writes the old file now");
    assert_eq!(session::take_denials(), ["Operation not permitted"]);
}

/// a script's kernel denial is noted for the reply: `sandbox_denials` lists the line, and a reply with none has no key
#[test]
fn a_script_death_with_eperm_is_in_the_replys_sandbox_denials() {
    let proc = Completed { argv: vec![], code: 1, stdout: String::new(), stderr: "x\nls: y: Operation not permitted".into() };
    script_response(&proc, "read-file");
    let denials = session::take_denials();
    assert_eq!(denials, ["ls: y: Operation not permitted"]);
    assert!(session::take_denials().is_empty(), "taken once");
    let reply = with_denials(json!({"ok": true, "result": "r"}), denials);
    assert_eq!(reply, json!({"ok": true, "result": "r", "sandbox_denials": ["ls: y: Operation not permitted"]}));
    assert_eq!(with_denials(json!({"ok": true, "result": "r"}), vec![]), json!({"ok": true, "result": "r"}));
    // a run that failed with no denial, or ended well, notes none
    script_response(&Completed { argv: vec![], code: 1, stdout: String::new(), stderr: "boom".into() }, "read-file");
    assert!(session::take_denials().is_empty());
}

// --- unit cases ------------------------------------------------------------

fn completed(code: i32, stdout: &str, stderr: &str) -> Completed {
    Completed { argv: vec![], code, stdout: stdout.into(), stderr: stderr.into() }
}

#[test]
fn requests() {
    assert!(parse_request(&json!({"protocol": 3, "tool": "x"})).err().unwrap().contains("unsupported protocol 3"));
    let r = parse_request(&json!({"protocol": 1, "tool": "read-file", "args": {"path": "x"}})).ok().unwrap();
    assert!(r.sandboxed);
    assert!(parse_request(&json!({"protocol": 1, "tool": "", "args": {}})).is_err());
    assert!(parse_request(&json!({"protocol": 1, "tool": "x", "sandboxed": "no"})).is_err());
}

#[test]
fn responses() {
    assert_eq!(script_response(&completed(0, r#"{"ok": true, "result": "r", "attachments": ["a1.png"]}"#, ""), "t"),
               ("r".to_string(), vec!["a1.png".to_string()]));
    assert_eq!(script_response(&completed(0, r#"{"ok": true, "result": "r", "attachments": ["../x"]}"#, ""), "t").0,
               "error: the t script sent an invalid attachment name");
    assert_eq!(script_response(&completed(0, r#"{"ok": true, "result": "r", "attachments": [".."]}"#, ""), "t").0,
               "error: the t script sent an invalid attachment name");
    assert_eq!(script_response(&completed(1, "", "boom\nlast"), "t").0, "error: t script failed (exit 1): last");
    assert_eq!(script_response(&completed(0, r#"{"ok": false, "error": "E"}"#, ""), "t").0, "E");
    assert_eq!(script_response(&completed(0, "junk", ""), "t").0, "error: unparseable t script output: 'junk'");
}

// ---- a file session (file_mode.rs): the runner's part, the spawn faked

/// a file session on docs/notes.md, in a microspace /w its rules let it write
fn file_session() -> SessionPolicy {
    let rules = tps::policy::rules_to_json(&[tps::policy::SandboxRule::new("allow", "files-*").with_path("/w/").with_resolved("/w")]);
    let argv: Vec<String> = ["--rules", &rules, "--env", r#"{"TMPDIR": "/w/tmp"}"#, "--shell", "/bin/bash", "--microspace", "/w",
                             "--file", "docs/notes.md"].iter().map(|s| s.to_string()).collect();
    SessionPolicy::from_argv(&argv).unwrap()
}

/// the shipped tier as it is, the file primitives in it (no microspace to
/// find the other tiers in)
fn shipped() -> scripts_seam::Installed {
    let (list, _) = tps::scripts::load_scripts(&[(tps::scripts::ScriptTier::Shipped, "shipped".into())]).unwrap();
    scripts(list, &[])
}

fn in_session(tool: &str, args: Value, sandboxed: bool) -> Value {
    match dispatch(&file_session(), &parsed(tool, args, Some(sandboxed)), None) {
        Ok(dispatched) => dispatched.into_response(),
        Err(_) => panic!("a runner error"),
    }
}

#[test]
fn a_file_session_runs_any_tool_on_any_file_as_a_folder_session_does_and_the_rules_alone_refuse() {
    let _spawn = done(r#"{"ok": true, "result": "ran"}"#, 0, "");
    let _lock = microprotocol_testkit::serial();
    let dir = tempfile::tempdir().unwrap();
    tpu::freeze_microspace(Some(&dir.path().to_string_lossy()));
    for (tool, args, sandboxed) in [("run-shell", json!({"command": "true"}), true),
                                    ("run-shell", json!({"command": "true"}), false),
                                    ("write-file", json!({"path": "docs/other.md", "content": ""}), true),
                                    ("edit-file", json!({"path": "docs/other.md", "old_string": "a", "new_string": "b"}), false),
                                    ("read-file", json!({"path": "docs/notes.md"}), false)] {
        let reply = in_session(tool, args, sandboxed);
        let text = reply["result"].as_str().unwrap_or("");
        assert!(!text.contains("file session"), "{tool}: {reply}");
    }
    let calls = calls();
    assert_eq!(calls.len(), 5);
    // sandboxed or not as asked, and the profile is the plain one, no overlay
    for (call, sandboxed) in calls.iter().zip([true, false, true, false, false]) {
        assert_eq!(call.argv[0] == session::SANDBOX_EXEC, sandboxed, "{:?}", call.argv);
        assert!(!call.argv.iter().any(|a| a.contains("file mode")), "{:?}", call.argv);
    }
}

#[test]
fn a_file_sessions_primitive_runs_under_the_rules_and_its_success_is_kept() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "created /w/docs/new.md: 1 lines, 4 bytes, sha=x"}"#, 0, "");
    let reply = in_session("file-create", json!({"path": "docs/new.md", "content": "new\n"}), true);
    assert_eq!(reply["file_mode"], json!({"file": "docs/notes.md", "made": ["docs/new.md"]}), "{reply}");
    assert!(reply.get("file_moved").is_none());
    // the built-in ran in the sandbox, its profile the rules' alone
    let call = &calls()[0];
    assert_eq!(call.argv[0], session::SANDBOX_EXEC);
    assert!(!call.argv[2].contains("(deny file-write* (subpath \"/\"))"), "{}", call.argv[2]);
    assert!(call.argv.ends_with(&["--builtin".to_string(), "file-create".to_string(), "--json".to_string()]), "{:?}", call.argv);
}

#[test]
fn a_file_sessions_rename_of_its_own_file_is_reported_and_a_failure_keeps_nothing() {
    let _scripts = shipped();
    {
        let _spawn = done(r#"{"ok": true, "result": "renamed /w/docs/notes.md to /w/docs/n.md"}"#, 0, "");
        let reply = in_session("file-rename", json!({"path": "docs/notes.md", "to": "docs/n.md"}), true);
        assert_eq!(reply["file_moved"], json!({"from": "docs/notes.md", "to": "docs/n.md"}), "{reply}");
        assert_eq!(reply["file_mode"], json!({"file": "docs/n.md", "made": []}));
    }
    let _spawn = done(r#"{"ok": true, "result": "error: /w/docs/n.md exists already --- the file tools never overwrite"}"#, 0, "");
    let reply = in_session("file-rename", json!({"path": "docs/notes.md", "to": "docs/n.md"}), true);
    assert!(reply.get("file_mode").is_none() && reply.get("file_moved").is_none(), "{reply}");
}

#[test]
fn a_primitive_places_both_its_paths() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "duplicated a to b"}"#, 0, "");
    let reply = in_session("file-duplicate", json!({"path": "$/docs/notes.md", "to": "docs/copy.md"}), true);
    assert_eq!(reply["result"], "duplicated a to b", "{reply}");
    let sent: Value = serde_json::from_str(calls()[0].stdin.as_deref().unwrap()).unwrap();
    // both paths placed: the root expanded; a relative one left for the child, which starts at the root
    assert_eq!(sent["args"], json!({"path": "/w/docs/notes.md", "to": "docs/copy.md"}));
}

#[test]
fn in_a_file_session_the_primitives_are_no_tools_by_any_name() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "ran"}"#, 0, "");
    for name in ["file-create", "file-duplicate", "file-rename"] {
        let e = go(&parsed(name, json!({"path": "a.md", "to": "b.md"}), None)).unwrap_err();
        assert_eq!(e, format!("unknown tool '{name}'"));
        // nor a script by name, and not among those listed
        let (text, _) = go(&parsed("run-unsafe-script", json!({"name": name}), None)).unwrap();
        assert!(text.starts_with(&format!("error: no utility script named '{name}'")), "{text}");
        assert!(text.ends_with("available: edit-file, fetch-url, read-binary, read-file, web-search, write-file"), "{text}");
    }
    assert!(calls().is_empty());
}

// ---- render-web-page: a tool with no sandboxed form

/// a sandboxed call is refused, naming the unsandboxed tool, before any script is looked for or
/// anything is spawned
#[test]
fn render_web_page_is_refused_when_sandboxed_and_nothing_starts() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "page"}"#, 0, "");
    // by the current name and by the old one, `browse-website`, kept for one release
    for name in ["render-web-page", "browse-website"] {
        for sandboxed in [None, Some(true)] {
            let (text, _) = go(&parsed(name, json!({"url": "https://example.com/"}), sandboxed)).unwrap();
            assert!(text.starts_with("error: render-web-page starts Chrome") && text.contains("unsandboxed: true")
                    && text.ends_with("Chrome was not started"), "{name}: {text}");
        }
    }
    assert!(calls().is_empty());
}

/// run unsandboxed (the human approved), it is this binary's --builtin mode, outside any wrap,
/// with the request on stdin
#[test]
fn render_web_page_runs_unsandboxed_as_a_builtin() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "the page"}"#, 0, "");
    let (text, _) = go(&parsed("render-web-page", json!({"url": "https://example.com/", "offset": 2}), Some(false))).unwrap();
    assert_eq!(text, "the page");
    let calls = calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].argv, [session::toolbox_exe().unwrap().as_str(), "--builtin", "render-web-page", "--json"]);
    let sent: Value = serde_json::from_str(calls[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["tool"], "render-web-page");
    assert_eq!(sent["args"], json!({"url": "https://example.com/", "offset": 2}));
}

/// the old name, `browse-website` (kept for one release), runs the same builtin under the current name
#[test]
fn the_old_name_browse_website_runs_as_render_web_page() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "the page"}"#, 0, "");
    let (text, _) = go(&parsed("browse-website", json!({"url": "https://example.com/", "offset": 2}), Some(false))).unwrap();
    assert_eq!(text, "the page");
    let calls = calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].argv, [session::toolbox_exe().unwrap().as_str(), "--builtin", "render-web-page", "--json"]);
    let sent: Value = serde_json::from_str(calls[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["tool"], "render-web-page");
}

/// the chrome tools have no sandboxed form either: refused before anything is spawned, naming the
/// unsandboxed tool; unsandboxed they are this binary's --builtin mode; by no script name
#[test]
fn the_chrome_tools_are_refused_when_sandboxed_and_run_unsandboxed_as_builtins() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "chrome says"}"#, 0, "");
    for name in ["chrome-open", "chrome-read", "chrome-screenshot", "chrome-act", "chrome-tabs", "chrome-close"] {
        for sandboxed in [None, Some(true)] {
            let (text, _) = go(&parsed(name, json!({"url": "https://example.com/", "action": "click", "host": "example.com"}), sandboxed)).unwrap();
            assert_eq!(text, crate::chrome::REFUSED, "{name}");
        }
    }
    assert!(calls().is_empty());
    let (text, _) = go(&parsed("chrome-open", json!({"url": "https://example.com/"}), Some(false))).unwrap();
    assert_eq!(text, "chrome says");
    let calls = calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].argv, [session::toolbox_exe().unwrap().as_str(), "--builtin", "chrome-open", "--json"]);
    let (text, _) = go(&parsed("run-unsafe-script", json!({"name": "chrome-open"}), Some(false))).unwrap();
    assert!(text.starts_with("error: no utility script named 'chrome-open'"), "{text}");
}

/// no name runs it through the script tools, and it is not listed among their scripts
#[test]
fn render_web_page_is_no_script_by_any_name() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "ran"}"#, 0, "");
    for name in ["render-web-page", "browse-website"] {
        for tool in ["run-unsafe-script", "run-safe-script"] {
            for sandboxed in [Some(true), Some(false)] {
                let (text, _) = go(&parsed(tool, json!({"name": name, "arguments": {"url": "https://example.com/"}}), sandboxed)).unwrap();
                assert!(text.starts_with(&format!("error: no utility script named '{name}'")), "{text}");
                assert!(!text.contains("available: ") || !text.split("available: ").nth(1).unwrap().contains("render-web-page"), "{text}");
            }
        }
    }
    assert!(calls().is_empty());
}

/// not for a file session: there it is an unknown tool, whatever the flag
#[test]
fn render_web_page_is_unknown_in_a_file_session() {
    let _scripts = shipped();
    let _spawn = done(r#"{"ok": true, "result": "ran"}"#, 0, "");
    for sandboxed in [true, false] {
        let e = dispatch(&file_session(), &parsed("render-web-page", json!({"url": "https://example.com/"}), Some(sandboxed)), None).err().unwrap();
        assert!(matches!(e, DispatchError::UnknownTool(name) if name == "'render-web-page'"));
    }
    assert!(calls().is_empty());
}


/// the built-in child answers `page`; the writer child answers `writer`; every spawn is recorded
fn saving(page: &'static str, writer: &'static str) -> spawn_seam::Installed {
    spawn_seam::install(move |c: &SpawnCall| {
        let stdout = if c.argv.iter().any(|a| a == "save-file") { writer } else { page };
        Ok(Completed { argv: c.argv.clone(), code: 0, stdout: stdout.into(), stderr: String::new() })
    })
}

fn fetch_script() -> TrustedScript {
    script("fetch-url", "/scripts/fetch-url.py", 120, "microspace")
}

#[test]
fn a_built_in_with_save_to_has_its_page_written_by_the_sandboxed_writer_and_answers_the_note() {
    let _scripts = scripts(vec![fetch_script()], &[]);
    let _spawn = saving(r#"{"ok": true, "result": "\u0001line one\nline two\n"}"#, r#"{"ok": true, "result": "saved /w/out.txt"}"#);
    let note = result(&parsed("fetch-url", json!({"url": "https://x/", "save_to": "out.txt"}), Some(false)));
    assert!(note.starts_with("saved to /w/out.txt: 18 bytes, 2 lines"), "{note}");
    assert!(!note.contains('\u{1}'), "the mark is not shown");
    let spawned = calls();
    assert_eq!(spawned.len(), 2, "the page, then the writer");
    // the writer ran under the sandbox whatever the tool's own mode, and was sent the whole page
    let writer = &spawned[1];
    assert_eq!(writer.argv[0], "/usr/bin/sandbox-exec", "{:?}", writer.argv);
    let sent: Value = serde_json::from_str(writer.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["args"]["path"], json!("/w/out.txt"));
    let data = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sent["args"]["data"].as_str().unwrap()).unwrap();
    assert_eq!(data, b"line one\nline two\n");
}

#[test]
fn a_saved_result_carries_the_path_and_bytes_for_the_audit() {
    let _scripts = scripts(vec![fetch_script()], &[]);
    let _spawn = saving(r#"{"ok": true, "result": "\u0001line one\nline two\n"}"#, r#"{"ok": true, "result": "saved /w/out.txt"}"#);
    let reply = dispatch(&policy(), &parsed("fetch-url", json!({"url": "https://x/", "save_to": "out.txt"}), Some(false)), None)
        .ok().unwrap().into_response();
    assert_eq!(reply["saved"], json!({"path": "/w/out.txt", "bytes": 18}));
    // a refused save has none
    let _spawn = saving(r#"{"ok": true, "result": "\u0001the page"}"#, r#"{"ok": true, "result": "error: no"}"#);
    let reply = dispatch(&policy(), &parsed("fetch-url", json!({"url": "https://x/", "save_to": "out.txt"}), Some(false)), None)
        .ok().unwrap().into_response();
    assert!(reply.get("saved").is_none(), "{reply}");
}

#[test]
fn a_built_in_reply_without_the_mark_is_an_error_or_notice_and_nothing_is_written() {
    let _scripts = scripts(vec![fetch_script()], &[]);
    let _spawn = saving(r#"{"ok": true, "result": "error: HTTP 404"}"#, r#"{"ok": true, "result": "saved /w/out.txt"}"#);
    assert_eq!(result(&parsed("fetch-url", json!({"url": "https://x/", "save_to": "out.txt"}), Some(false))), "error: HTTP 404");
    assert_eq!(calls().len(), 1, "no writer ran");
}

#[test]
fn a_refused_save_gives_the_reason_then_todays_page() {
    let _scripts = scripts(vec![fetch_script()], &[]);
    let _spawn = saving(r#"{"ok": true, "result": "\u0001the page"}"#, r#"{"ok": true, "result": "error: Operation not permitted"}"#);
    let text = result(&parsed("fetch-url", json!({"url": "https://x/", "save_to": "out.txt"}), Some(false)));
    assert_eq!(text, "not saved: Operation not permitted\nthe page");
}

/// a failing built-in's stderr holds its log lines too, at debug: the error the model gets is still the built-in's own
#[test]
fn a_failed_builtins_error_is_its_own_message_not_a_log_line() {
    let c = |stderr: &str| Completed { argv: vec![], code: 1, stdout: String::new(), stderr: stderr.into() };
    let debug = "2026-12-05T00:50:01.123+08:00 debug pid 7 agent a/b builtin: opened the file";
    let stderr = format!("{debug}\nread-file: no such file: /x\n{debug}\n{debug}\n");
    assert_eq!(script_response(&c(&stderr), "read-file").0, "error: read-file script failed (exit 1): read-file: no such file: /x");
    let warning = "2026-12-05T00:50:01.123+08:00 warning pid 7 builtin: could not read /x";
    assert_eq!(script_response(&c(&format!("{warning}\n{debug}\n")), "read-file").0,
               "error: read-file script failed (exit 1): could not read /x");
    assert_eq!(script_response(&c(&format!("{debug}\n")), "read-file").0, "error: read-file script failed (exit 1): (no stderr)");
}
