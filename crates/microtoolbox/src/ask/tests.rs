use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::channel;
use std::time::Duration;

use super::*;

fn command(name: &str) -> CommandEntry {
    serde_json::from_value(json!({"name": name, "description": "d", "schema": {"type": "object"}, "gate": "none"})).unwrap()
}

#[test]
fn a_command_tools_call_runs_the_harness_command_builtin() {
    let request = json!({"tool": "agent-rename", "args": {"name": "x"}, "sandboxed": true, "cwd": "$/"});
    let rewritten = command_request(&request, &[command("agent-rename")]).unwrap().unwrap();
    assert_eq!(rewritten["tool"], "harness-command");
    assert_eq!(rewritten["args"], json!({"command": "agent-rename", "arguments": {"name": "x"}}));
    // the rest of the request is as it was
    assert_eq!((&rewritten["sandboxed"], &rewritten["cwd"]), (&json!(true), &json!("$/")));
}

#[test]
fn a_call_with_no_args_has_empty_arguments_and_other_tools_are_left_alone() {
    let rewritten = command_request(&json!({"tool": "model"}), &[command("model")]).unwrap().unwrap();
    assert_eq!(rewritten["args"], json!({"command": "model", "arguments": {}}));
    assert!(command_request(&json!({"tool": "read-file", "args": {}}), &[command("model")]).is_none());
    assert!(command_request(&json!({"tool": "model", "args": {}}), &[]).is_none());
}

fn strict(name: &str) -> CommandEntry {
    let schema = json!({"type": "object", "properties": {"name": {"type": "string"}, "n": {"type": "integer"}, "mode": {"enum": ["a", "b"]}},
                        "required": ["name"], "additionalProperties": false});
    serde_json::from_value(json!({"name": name, "description": "d", "schema": schema, "gate": "none"})).unwrap()
}

fn refused(args: Value) -> String {
    command_request(&json!({"tool": "agent-rename", "args": args}), &[strict("agent-rename")]).unwrap().unwrap_err()
}

#[test]
fn a_call_that_breaks_the_commands_schema_is_the_calls_error() {
    assert_eq!(refused(json!({})), "/agent-rename: missing required argument `name`");
    assert_eq!(refused(json!({"name": 3})), "/agent-rename: argument `name` must be of type string");
    assert_eq!(refused(json!({"name": "x", "n": "1"})), "/agent-rename: argument `n` must be of type integer");
    assert_eq!(refused(json!({"name": "x", "extra": 1})), "/agent-rename: unknown argument `extra`");
    assert_eq!(refused(json!({"name": "x", "mode": "c"})), "/agent-rename: argument `mode` is not one of the allowed values");
    assert_eq!(refused(json!([1])), "/agent-rename: the arguments must be an object");
    let fine = command_request(&json!({"tool": "agent-rename", "args": {"name": "x", "n": 2, "mode": "a"}}), &[strict("agent-rename")]);
    assert!(fine.unwrap().is_ok());
}

#[test]
fn only_the_tools_that_ask_get_the_channel() {
    assert!(may_ask("ask-human", &[]));
    assert!(may_ask("end-agent", &[]));
    assert!(may_ask("agent-sleep", &[]));
    assert!(may_ask("harness-command", &[]));
    assert!(!may_ask("read-file", &[]));
    assert!(!may_ask("agent-rename", &[]));
    assert!(may_ask("agent-rename", &[command("agent-rename")]));
}

#[test]
fn an_ask_goes_up_with_the_calls_id_and_the_answer_comes_back_down() {
    let asks = Asks::default();
    let (tx, rx) = channel();
    let fd = asks.open(7, move |frame| tx.send(frame).unwrap()).unwrap();
    let mut builtin = UnixStream::from(fd);
    writeln!(builtin, "{}", json!({"kind": "human", "body": {"request": "ok?"}})).unwrap();
    let frame = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(frame, json!({"type": "ask", "call_id": 7, "kind": "human", "body": {"request": "ok?"}}));

    asks.answer(7, true, &json!("yes"));
    let mut line = String::new();
    BufReader::new(&builtin).read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), json!({"ok": true, "body": "yes"}));
}

#[test]
fn fd_3_is_held_after_the_reserve_and_a_second_call_changes_nothing() {
    let open = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0;
    // SAFETY (the whole test): plain fd calls; each test runs in its own process under nextest
    // start from a free fd 3: a held one is moved aside and put back at the end
    let aside = if open(ASK_FD) { unsafe { libc::fcntl(ASK_FD, libc::F_DUPFD_CLOEXEC, 10) } } else { -1 };
    unsafe { libc::close(ASK_FD) };
    let four_before = open(4);
    assert!(reserve_ask_fd());
    assert!(open(ASK_FD));
    assert!(unsafe { libc::fcntl(ASK_FD, libc::F_GETFD) } & libc::FD_CLOEXEC != 0);
    assert_eq!(open(4), four_before, "no stray descriptor is left");
    assert!(reserve_ask_fd());
    assert_eq!(open(4), four_before);
    if aside >= 0 {
        unsafe {
            libc::dup2(aside, ASK_FD);
            libc::close(aside);
        }
    }
}

#[test]
fn an_unknown_kind_still_goes_up_as_unknown_for_the_harness_to_refuse() {
    let frame = ask_frame(1, r#"{"kind": "nonsense", "body": {}}"#).unwrap();
    assert_eq!(frame["kind"], "unknown");
    // a line that is no JSON object goes up as unknown too, so the built-in gets an answer, not silence
    for line in ["not json", "[1]"] {
        let frame = ask_frame(1, line).unwrap();
        assert_eq!(frame["kind"], "unknown");
        assert_eq!(frame["call_id"], 1);
        assert!(frame["body"].is_null());
    }
}

#[test]
fn closing_the_call_ends_the_built_ins_read_and_a_late_answer_goes_nowhere() {
    let asks = Asks::default();
    let fd = asks.open(3, |_| {}).unwrap();
    let builtin = UnixStream::from(fd);
    asks.close(3);
    let mut line = String::new();
    assert_eq!(BufReader::new(&builtin).read_line(&mut line).unwrap(), 0);
    asks.answer(3, true, &json!(null));
}

#[test]
fn a_fd_that_is_not_a_socket_or_not_open_is_no_channel() {
    use std::os::fd::AsRawFd;
    let none = "no channel to the harness (this tool runs only under one)";
    // a pipe: open, but not a socket
    let mut fds = [0i32; 2];
    // SAFETY: pipe fills the two numbers
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    assert_eq!(ask_up_on(fds[1], "line", json!({})).unwrap_err(), none);
    // SAFETY: closing the two ends this test opened
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    // not open: -1 never names an fd, and a closed number could be reopened by a test in another thread
    assert_eq!(ask_up_on(-1, "line", json!({})).unwrap_err(), none);
    // a socket works, and is marked close-on-exec
    let (mine, theirs) = UnixStream::pair().unwrap();
    let harness = std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(&theirs).read_line(&mut line).unwrap();
        (&theirs).write_all(b"{\"ok\":true,\"body\":\"yes\"}\n").unwrap();
        line
    });
    let answer = ask_up_on(mine.as_raw_fd(), "line", json!({"type": "list-agents"})).unwrap();
    assert_eq!(answer, (true, json!("yes")));
    // SAFETY: F_GETFD only reads the flags of an fd this test holds
    assert_ne!(unsafe { libc::fcntl(mine.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
    let sent: Value = serde_json::from_str(harness.join().unwrap().trim()).unwrap();
    assert_eq!(sent, json!({"kind": "line", "body": {"type": "list-agents"}}));
}
