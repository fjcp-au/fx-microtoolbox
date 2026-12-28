use super::*;

fn request(args: Value) -> Value {
    json!({"tool": "run-shell", "args": args, "cwd": "sub"})
}

#[test]
fn a_job_takes_its_arguments_and_defaults() {
    let job = job(&request(json!({"command": "ls"})), "exec-1").unwrap();
    assert_eq!((job.call.as_str(), job.command.as_str(), job.cwd.as_str()), ("exec-1", "ls", "sub"));
    assert_eq!(job.timeout, Duration::from_secs(60));
    assert!(job.sandboxed && !job.resume && job.name.is_none() && job.filter.is_none());
}

#[test]
fn a_job_reads_every_option() {
    let mut req = request(json!({"command": "ls", "timeout": 5, "filter": "x", "head": 2, "tail": 3, "name": "build", "resume": true}));
    req["sandboxed"] = json!(false);
    let job = job(&req, "exec-2").unwrap();
    assert_eq!(job.timeout, Duration::from_secs(5));
    assert_eq!((job.filter.as_deref(), job.head, job.tail, job.name.as_deref()), (Some("x"), Some(2), Some(3), Some("build")));
    assert!(job.resume && !job.sandboxed);
}

#[test]
fn a_job_with_a_bad_argument_is_an_error() {
    assert!(job(&request(json!({})), "c").is_err());
    assert!(job(&request(json!({"command": "  "})), "c").is_err());
    assert!(job(&request(json!({"command": "ls", "head": 0})), "c").is_err());
    assert!(job(&request(json!({"command": "ls", "tail": -1})), "c").is_err());
    assert!(job(&request(json!({"command": "ls", "timeout": -1})), "c").is_err());
}

#[test]
fn a_timeout_is_clamped() {
    let job = job(&request(json!({"command": "ls", "timeout": 999_999_999})), "c").unwrap();
    assert_eq!(job.timeout, Duration::from_secs(TIMEOUT_MAX as u64));
}

#[test]
fn a_done_result_gives_its_output_and_directory() {
    let line = json!({"state": "done", "shell": "1", "output": "hi\n", "status": 0, "cwd": "sub"});
    assert_eq!(reply(&line, None), json!({"ok": true, "result": "hi\n", "cwd": "sub"}));
}

#[test]
fn a_failed_result_gives_its_status_and_a_dropped_count() {
    let line = json!({"state": "done", "shell": "1", "output": "oops", "status": 2, "dropped": 7, "cwd_outside": "/tmp"});
    let got = reply(&line, Some("a note"));
    assert_eq!(got["result"], "[7 bytes dropped before this output]\noops\nexit status 2\na note");
    assert_eq!(got["cwd_outside"], "/tmp");
}

#[test]
fn a_command_that_runs_on_says_where_and_how_to_collect_it() {
    let line = json!({"state": "running", "shell": "2", "label": "build", "output": "x"});
    let got = reply(&line, None);
    assert_eq!(got["ok"], true);
    let text = got["result"].as_str().unwrap();
    assert!(text.starts_with("x\nstill running in shell build (2)"), "{text}");
    assert!(text.contains("shell-wait") && text.contains("shell-interrupt"));
    let queued = reply(&json!({"state": "queued", "shell": "1", "output": ""}), None);
    assert!(queued["result"].as_str().unwrap().starts_with("still queued"));
}

#[test]
fn a_refusal_is_an_error_reply() {
    assert_eq!(refusal(&json!({"reason": "busy", "detail": "all open"})), json!({"ok": false, "error": "run-shell: all open"}));
    assert_eq!(refusal(&json!({"reason": "failed"}))["error"], "run-shell: failed");
}

#[test]
fn a_cwd_outside_the_microspace_or_not_a_string_is_an_error() {
    for cwd in [json!("../up"), json!("/abs"), json!(3)] {
        let mut req = request(json!({"command": "ls"}));
        req["cwd"] = cwd;
        assert!(job(&req, "c").unwrap_err().starts_with("ValueError: cwd"));
    }
}

#[test]
fn a_sandboxed_flag_that_is_not_a_boolean_is_an_error() {
    let mut req = request(json!({"command": "ls"}));
    req["sandboxed"] = json!("no");
    assert!(job(&req, "c").unwrap_err().starts_with("ValueError: sandboxed"));
}

#[test]
fn a_sink_line_answers_the_exec_its_call_names() {
    let done = json!({"type": "shell-result", "call": "exec-12", "state": "done", "shell": "1", "output": "x", "status": 0});
    let (id, got) = answer(&done, Some("n")).unwrap();
    assert_eq!((id, got["result"].as_str()), (12, Some("x\nn")));
    let refused = json!({"type": "shell-refused", "call": "exec-7", "reason": "busy", "detail": "full"});
    assert_eq!(answer(&refused, Some("n")), Some((7, json!({"ok": false, "error": "run-shell: full"}))));
}

#[test]
fn a_sink_line_of_another_call_or_shape_answers_nothing() {
    assert_eq!(answer(&json!({"type": "shell-result", "call": "other-1"}), None), None);
    assert_eq!(answer(&json!({"type": "shell-result", "call": "exec-x"}), None), None);
    assert_eq!(answer(&json!({"type": "note", "call": "exec-1"}), None), None);
    assert_eq!(answer(&json!({"type": "shell-result"}), None), None);
}

#[test]
fn shell_names_the_shell_and_wins_over_name() {
    let job = job(&request(json!({"command": "ls", "name": "old", "shell": "build"})), "exec-1").unwrap();
    assert_eq!(job.name.as_deref(), Some("build"));
    let job = job_of_name();
    assert_eq!(job.name.as_deref(), Some("old"));
}

fn job_of_name() -> Job {
    job(&request(json!({"command": "ls", "name": "old"})), "exec-1").unwrap()
}

#[test]
fn whole_is_a_boolean_or_an_error() {
    assert!(job(&request(json!({"command": "ls", "whole": true})), "exec-1").is_ok());
    assert!(job(&request(json!({"command": "ls", "whole": "yes"})), "exec-1").is_err());
}

#[test]
fn a_wait_takes_a_shell_and_a_timeout() {
    let ask = |args: Value| wait_args(&request(args), "shell-wait", 30);
    assert_eq!(ask(json!({"shell": "build"})), Ok(("build".into(), Duration::from_secs(30))));
    assert_eq!(ask(json!({"shell": "1", "timeout": 5})), Ok(("1".into(), Duration::from_secs(5))));
    assert!(ask(json!({})).unwrap_err().starts_with("shell-wait needs a shell"));
    assert!(ask(json!({"shell": ""})).is_err());
    assert!(ask(json!({"shell": "1", "timeout": -1})).is_err());
}

#[test]
fn a_refusal_names_the_tool_that_was_called() {
    let line = json!({"type": "shell-refused", "call": "exec-3", "reason": "idle", "detail": "nothing here"});
    assert_eq!(answer_of(&line, None, "shell-wait"), Some((3, json!({"ok": false, "error": "shell-wait: nothing here"}))));
    assert_eq!(answer(&line, None), Some((3, json!({"ok": false, "error": "run-shell: nothing here"}))));
}
