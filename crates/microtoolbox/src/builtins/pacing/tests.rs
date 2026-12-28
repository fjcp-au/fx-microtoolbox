use std::cell::RefCell;

use super::*;

fn args(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

/// a stand-in channel: the lines that went up, and the one answer it gives
struct Channel {
    sent: RefCell<Vec<Value>>,
    answer: Result<(bool, Value), String>,
}

impl Channel {
    fn answering(ok: bool, body: Value) -> Self {
        Channel { sent: RefCell::new(vec![]), answer: Ok((ok, body)) }
    }

    fn lost(why: &str) -> Self {
        Channel { sent: RefCell::new(vec![]), answer: Err(why.into()) }
    }

    fn up(&self, line: Value) -> Result<(bool, Value), String> {
        self.sent.borrow_mut().push(line);
        self.answer.clone()
    }

    fn sent(&self) -> Vec<Value> {
        self.sent.borrow().clone()
    }
}

fn said(outcome: Result<Outcome, String>) -> String {
    outcome.unwrap().result
}

fn answer(ok: bool, detail: &str) -> Value {
    if detail.is_empty() {
        json!({"type": "pacing-answer", "req": "c1", "ok": ok})
    } else {
        json!({"type": "pacing-answer", "req": "c1", "ok": ok, "detail": detail})
    }
}

#[test]
fn each_form_goes_up_as_its_line_and_a_yes_is_worded() {
    let cases = [
        (json!({"policy": "economy"}), json!({"type": "pacing-set", "policy": "economy"}), "policy economy"),
        (json!({"override": "maximum", "for": "1h"}), json!({"type": "pacing-set", "override": "maximum", "for": "1h"}), "override maximum for 1h"),
        (json!({"override": "off"}), json!({"type": "pacing-set", "override": "off", "for": "reset"}), "override off for reset"),
        (json!({"back": true}), json!({"type": "pacing-set", "back": true}), "back to the policy"),
    ];
    for (given, line, said_of) in cases {
        let up = Channel::answering(true, answer(true, ""));
        assert_eq!(said(call(&args(given), &|l| up.up(l))), format!("pacing set: {said_of} --- the new speed follows in FXMacroscope"));
        assert_eq!(up.sent(), vec![line]);
    }
}

#[test]
fn a_yes_with_a_detail_says_it() {
    let up = Channel::answering(true, answer(true, "until 18:20+11:00"));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))), "pacing set: policy finish --- until 18:20+11:00");
}

#[test]
fn a_no_from_the_pacer_says_nothing_changed() {
    let up = Channel::answering(true, answer(false, "no pacer"));
    assert_eq!(said(call(&args(json!({"back": true})), &|l| up.up(l))), "error: the pacing was not changed: no pacer");
    let up = Channel::answering(true, answer(false, ""));
    assert_eq!(said(call(&args(json!({"back": true})), &|l| up.up(l))), "error: the pacing was not changed");
}

#[test]
fn a_call_that_is_not_exactly_one_form_asks_nothing() {
    let up = Channel::lost("never used");
    let wrong = "error: set-pacing takes exactly one of `policy`, `override` (with `for`) or `back` --- nothing changed";
    for given in [json!({}), json!({"policy": "finish", "back": true}), json!({"policy": "finish", "override": "off"}),
                  json!({"policy": "finish", "for": "1h"}), json!({"back": true, "for": "1h"}), json!({"for": "1h"}),
                  json!({"policy": " ", "back": false})] {
        assert_eq!(said(call(&args(given), &|l| up.up(l))), wrong);
    }
    assert!(up.sent().is_empty());
}

#[test]
fn an_unknown_policy_or_length_asks_nothing() {
    let up = Channel::lost("never used");
    assert_eq!(said(call(&args(json!({"policy": "turbo"})), &|l| up.up(l))),
               "error: pacing-set names a policy this build doesn't know --- nothing changed");
    assert_eq!(said(call(&args(json!({"override": "off", "for": "2h"})), &|l| up.up(l))),
               "error: pacing-set names a length this build doesn't know (30m, 1h or reset) --- nothing changed");
    assert!(up.sent().is_empty());
}

#[test]
fn the_harness_refusal_is_its_own_words_without_a_double_prefix() {
    let up = Channel::answering(false, json!("error: set-pacing is refused while the human is away from this agent --- nothing changed"));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))),
               "error: set-pacing is refused while the human is away from this agent --- nothing changed");
    let up = Channel::answering(false, json!("declined by the human --- nothing changed"));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))), "error: declined by the human --- nothing changed");
}

#[test]
fn a_lost_channel_says_to_take_the_pacing_as_unchanged() {
    let up = Channel::lost("the harness closed the ask channel");
    let text = said(call(&args(json!({"policy": "finish"})), &|l| up.up(l)));
    assert!(text.starts_with("error: the harness closed the ask channel --- take the pacing as unchanged"), "{text}");
    assert!(text.contains("check FXMacroscope"), "{text}");
}

#[test]
fn another_answer_is_named_not_a_panic() {
    let up = Channel::answering(true, json!({"type": "stop-answer", "req": "c1", "ok": true}));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))),
               "error: unexpected answer: stop-answer --- check the pacing in FXMacroscope");
    let up = Channel::answering(true, json!({"type": "from-the-future"}));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))), "error: unexpected answer: from-the-future");
}

#[test]
fn a_text_answer_is_shown_as_it_is() {
    let up = Channel::answering(true, json!("pacing set elsewhere"));
    assert_eq!(said(call(&args(json!({"policy": "finish"})), &|l| up.up(l))), "pacing set elsewhere");
}

#[test]
fn the_tool_has_the_four_optional_arguments() {
    let t = tool();
    assert_eq!((t.name, t.function), ("set-pacing", "set_pacing"));
    assert_eq!(t.params.iter().map(|p| p.name).collect::<Vec<_>>(), ["policy", "override", "for", "back"]);
}
