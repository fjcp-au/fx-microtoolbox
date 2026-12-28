use std::cell::RefCell;

use super::*;

fn args(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

/// a stand-in channel: the (kind, body) pairs that went up, and the one answer it gives
struct Channel {
    sent: RefCell<Vec<(String, Value)>>,
    answer: Result<(bool, Value), String>,
}

impl Channel {
    fn new(answer: Result<(bool, Value), String>) -> Self {
        Channel { sent: RefCell::new(vec![]), answer }
    }

    fn up(&self, kind: &str, body: Value) -> Result<(bool, Value), String> {
        self.sent.borrow_mut().push((kind.to_string(), body));
        self.answer.clone()
    }

    fn sent(&self) -> Vec<(String, Value)> {
        self.sent.borrow().clone()
    }
}

fn said(outcome: Result<Outcome, String>) -> String {
    outcome.unwrap().result
}

#[test]
fn a_command_goes_up_with_its_arguments_and_the_text_comes_back() {
    let up = Channel::new(Ok((true, json!("renamed to reviewer"))));
    let given = args(json!({"command": "agent-rename", "arguments": {"name": "reviewer"}}));
    assert_eq!(said(call(&given, &|k, b| up.up(k, b))), "renamed to reviewer");
    assert_eq!(up.sent(), vec![("command".to_string(), json!({"command": "agent-rename", "arguments": {"name": "reviewer"}}))]);
}

#[test]
fn no_arguments_go_up_as_an_empty_object() {
    let up = Channel::new(Ok((true, json!("ok"))));
    said(call(&args(json!({"command": "version"})), &|k, b| up.up(k, b)));
    said(call(&args(json!({"command": "version", "arguments": null})), &|k, b| up.up(k, b)));
    let bare = ("command".to_string(), json!({"command": "version", "arguments": {}}));
    assert_eq!(up.sent(), vec![bare.clone(), bare]);
}

#[test]
fn a_missing_command_or_bad_arguments_ask_nothing() {
    let up = Channel::new(Ok((true, json!("ok"))));
    assert!(said(call(&args(json!({})), &|k, b| up.up(k, b))).starts_with("error: harness-command needs"));
    assert!(said(call(&args(json!({"command": "model", "arguments": 3})), &|k, b| up.up(k, b))).contains("must be an object"));
    assert!(said(call(&args(json!({"command": "model", "arguments": "x"})), &|k, b| up.up(k, b))).contains("not valid JSON"));
    assert!(said(call(&args(json!({"command": "model", "arguments": "[1]"})), &|k, b| up.up(k, b))).contains("must be a JSON object"));
    assert!(up.sent().is_empty());
}

#[test]
fn arguments_as_json_text_go_up_as_an_object() {
    let up = Channel::new(Ok((true, json!("ok"))));
    said(call(&args(json!({"command": "agent-rename", "arguments": "{\"name\": \"reviewer\"}"})), &|k, b| up.up(k, b)));
    assert_eq!(up.sent(), vec![("command".to_string(), json!({"command": "agent-rename", "arguments": {"name": "reviewer"}}))]);
}

#[test]
fn harness_command_is_found_by_name_and_never_offered() {
    assert!(crate::builtins::find(TOOL).is_some());
    let offered: Vec<&str> = crate::builtins::tools().into_iter().chain(crate::builtins::asking()).map(|t| t.name).collect();
    assert!(!offered.contains(&TOOL), "{offered:?}");
}

#[test]
fn a_refusal_is_the_harness_text_as_an_error() {
    let up = Channel::new(Ok((false, json!("the human declined it"))));
    assert_eq!(said(call(&args(json!({"command": "model"})), &|k, b| up.up(k, b))), "error: the human declined it");
}

#[test]
fn a_lost_channel_says_the_command_may_have_run() {
    let up = Channel::new(Err("closed".into()));
    let text = said(call(&args(json!({"command": "model"})), &|k, b| up.up(k, b)));
    assert!(text.starts_with("error: closed") && text.contains("/model may still be done"), "{text}");
}

#[test]
fn the_tool_needs_a_command_and_takes_arguments() {
    let names = tool().params.iter().map(|p| (p.name, p.default.is_some())).collect::<Vec<_>>();
    assert_eq!(names, vec![("command", false), ("arguments", true)]);
    assert_eq!(tool().name, microprotocol::tool_ask::HARNESS_COMMAND_TOOL);
}
