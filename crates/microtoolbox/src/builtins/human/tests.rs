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
    fn answering(ok: bool, body: Value) -> Self {
        Channel { sent: RefCell::new(vec![]), answer: Ok((ok, body)) }
    }

    fn lost(why: &str) -> Self {
        Channel { sent: RefCell::new(vec![]), answer: Err(why.into()) }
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
fn a_question_goes_up_and_the_reply_comes_back_as_it_is() {
    let up = Channel::answering(true, json!("yes, go on"));
    assert_eq!(said(ask_human(&args(json!({"request": "ok to go?"})), &|k, b| up.up(k, b))), "yes, go on");
    assert_eq!(up.sent(), vec![("human".to_string(), json!({"request": "ok to go?"}))]);
}

#[test]
fn a_question_with_no_request_says_so() {
    let up = Channel::answering(true, json!("hm"));
    said(ask_human(&args(json!({})), &|k, b| up.up(k, b)));
    assert_eq!(up.sent(), vec![("human".to_string(), json!({"request": "(no request given)"}))]);
}

#[test]
fn no_answer_from_the_human_is_the_harness_text_as_an_error() {
    let up = Channel::answering(false, json!("interrupted: the human gave no answer"));
    assert_eq!(said(ask_human(&args(json!({"request": "x"})), &|k, b| up.up(k, b))), "error: interrupted: the human gave no answer");
}

#[test]
fn a_lost_channel_on_a_question_is_an_error_with_a_hint() {
    let up = Channel::lost("the harness went away");
    let text = said(ask_human(&args(json!({"request": "x"})), &|k, b| up.up(k, b)));
    assert!(text.starts_with("error: the harness went away"), "{text}");
    assert!(text.contains("may have been shown"), "{text}");
}

#[test]
fn a_yes_no_question_goes_up_as_its_own_kind_and_the_answer_comes_back_as_it_is() {
    let up = Channel::answering(true, json!("yes: go on"));
    assert_eq!(said(ask_yes_no(&args(json!({"question": "ship it?"})), &|k, b| up.up(k, b))), "yes: go on");
    assert_eq!(up.sent(), vec![("yes-no".to_string(), json!({"question": "ship it?"}))]);
}

#[test]
fn a_yes_no_question_with_no_text_says_so() {
    let up = Channel::answering(true, json!("cancel"));
    said(ask_yes_no(&args(json!({})), &|k, b| up.up(k, b)));
    assert_eq!(up.sent(), vec![("yes-no".to_string(), json!({"question": "(no question given)"}))]);
}

#[test]
fn an_interrupted_yes_no_question_is_the_harness_text_as_an_error() {
    let up = Channel::answering(false, json!("interrupted: the human gave no answer"));
    assert_eq!(said(ask_yes_no(&args(json!({"question": "x"})), &|k, b| up.up(k, b))), "error: interrupted: the human gave no answer");
}

#[test]
fn a_lost_channel_on_a_yes_no_question_is_an_error_with_a_hint() {
    let up = Channel::lost("the harness went away");
    let text = said(ask_yes_no(&args(json!({"question": "x"})), &|k, b| up.up(k, b)));
    assert!(text.starts_with("error: the harness went away"), "{text}");
    assert!(text.contains("may have been shown"), "{text}");
}

/// the kind each human tool sends is the one mitp's `TOOL_ASKS` lists for it (a drifted name is `Unknown` to the harness)
#[test]
fn the_kinds_the_human_tools_send_are_the_kinds_mitp_lists() {
    use microprotocol::tool_ask::TOOL_ASKS;
    let cases: [(&str, fn(&Map<String, Value>, UpKind) -> Result<Outcome, String>); 4] =
        [("ask-human", ask_human), ("ask-yes-no", ask_yes_no), ("set-progress", progress), ("end-agent", end)];
    for (tool, run) in cases {
        let up = Channel::answering(true, json!("ok"));
        said(run(&args(json!({})), &|k, b| up.up(k, b)));
        let sent = up.sent();
        let wire = serde_json::to_value(TOOL_ASKS.iter().find(|(t, _, _)| *t == tool).unwrap().1).unwrap();
        assert_eq!(json!(sent[0].0), wire, "{tool}");
    }
}

#[test]
fn progress_goes_up_with_the_fields_given() {
    let up = Channel::answering(true, json!("progress: 2 of 5 (files)"));
    let given = json!({"done": 2, "total": 5, "label": " files "});
    assert_eq!(said(progress(&args(given), &|k, b| up.up(k, b))), "progress: 2 of 5 (files)");
    assert_eq!(up.sent(), vec![("progress".to_string(), json!({"done": 2, "total": 5, "label": "files"}))]);
}

#[test]
fn progress_leaves_out_what_is_not_given_and_miha_judges_it() {
    let up = Channel::answering(false, json!("the harness says no"));
    assert_eq!(said(progress(&args(json!({"done": 1, "total": null})), &|k, b| up.up(k, b))), "error: the harness says no");
    assert_eq!(up.sent(), vec![("progress".to_string(), json!({"done": 1}))]);
}

#[test]
fn clear_sends_only_the_clear() {
    let up = Channel::answering(true, json!("progress cleared"));
    said(progress(&args(json!({"clear": true, "done": 3, "total": 4})), &|k, b| up.up(k, b)));
    assert_eq!(up.sent(), vec![("progress".to_string(), json!({"clear": true}))]);
}

#[test]
fn end_goes_up_with_its_reason_and_keep() {
    let up = Channel::answering(true, json!("ending after this turn"));
    assert_eq!(said(end(&args(json!({})), &|k, b| up.up(k, b))), "ending after this turn");
    said(end(&args(json!({"reason": "  done  ", "keep": true})), &|k, b| up.up(k, b)));
    said(end(&args(json!({"reason": null, "keep": false})), &|k, b| up.up(k, b)));
    said(end(&args(json!({"reason": "   "})), &|k, b| up.up(k, b)));
    assert_eq!(
        up.sent(),
        vec![
            ("end".to_string(), json!({})),
            ("end".to_string(), json!({"reason": "done", "keep": true})),
            ("end".to_string(), json!({})),
            ("end".to_string(), json!({}))
        ]
    );
}

#[test]
fn end_binds_reason_and_keep_and_refuses_a_stray_key() {
    use crate::builtins::bind;
    assert!(bind(&end_tool(), &args(json!({"reason": "x", "keep": true}))).is_ok());
    assert_eq!(bind(&end_tool(), &args(json!({"bogus": 1}))).err().unwrap(), "TypeError: end_agent() got an unexpected keyword argument 'bogus'");
}

#[test]
fn a_refused_end_is_an_error_without_a_double_prefix() {
    let up = Channel::answering(false, json!("error: unread mail waits"));
    assert_eq!(said(end(&args(json!({})), &|k, b| up.up(k, b))), "error: unread mail waits");
    let up = Channel::answering(false, json!(""));
    assert_eq!(said(end(&args(json!({})), &|k, b| up.up(k, b))), "error: the harness refused it");
}

#[test]
fn a_lost_channel_on_an_end_warns_it_may_have_happened() {
    let up = Channel::lost("closed");
    let text = said(end(&args(json!({})), &|k, b| up.up(k, b)));
    assert!(text.starts_with("error: closed") && text.contains("may be ending"), "{text}");
}

#[test]
fn the_tools_have_their_params() {
    let names = |t: Tool| t.params.iter().map(|p| (p.name, p.default.is_some())).collect::<Vec<_>>();
    assert_eq!(names(ask_human_tool()), vec![("request", true)]);
    assert_eq!(names(progress_tool()), vec![("done", true), ("total", true), ("label", true), ("clear", true)]);
    assert_eq!(names(end_tool()), vec![("reason", true), ("keep", true)]);
}
