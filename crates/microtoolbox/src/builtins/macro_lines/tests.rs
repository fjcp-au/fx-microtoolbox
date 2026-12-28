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

fn said_by(name: &str, given: Value, up: &Channel) -> String {
    command(name, &args(given), &|l| up.up(l)).unwrap().result
}

fn done(detail: &str) -> Value {
    json!({"type": "tool-answer", "req": "c1", "line": "x", "ok": true, "detail": detail})
}

#[test]
fn each_command_goes_up_as_its_line() {
    let cases = [
        ("microspace-list", json!({}), json!({"type": "microspaces"})),
        ("microspace-new", json!({"folder": " tools/x ", "mail": "xx"}), json!({"type": "make-microspace", "location": "tools/x", "address": "xx"})),
        ("microspace-new", json!({"folder": "tools/x"}), json!({"type": "make-microspace", "location": "tools/x"})),
        ("agent-sleep", json!({}), json!({"type": "pause"})),
        ("agent-sleep", json!({"agent": "mitp/helper"}), json!({"type": "pause", "agent": "mitp/helper"})),
        ("agent-sleep-idle", json!({}), json!({"type": "pause", "idle": true})),
        ("agent-sleep-idle", json!({"microspace": "mitp"}), json!({"type": "pause", "idle": true, "microspace": "mitp"})),
        ("agent-wake", json!({"agent": "helper"}), json!({"type": "unpause", "agent": "helper"})),
        ("agent-archive", json!({"agent": " arch/whipcracker "}), json!({"type": "archive-conversation", "agent": "arch/whipcracker"})),
        ("mail-recipient", json!({}), json!({"type": "nominate"})),
        ("mail-recipient", json!({"agent": "helper"}), json!({"type": "nominate", "agent": "helper"})),
        ("agent-relink", json!({"agent": "helper", "file": "a/b.md"}), json!({"type": "relink", "agent": "helper", "path": "a/b.md"})),
        ("agent-relink", json!({"agent": "helper"}), json!({"type": "repair", "agent": "helper"})),
        ("mail-deliver", json!({}), json!({"type": "mover-deliver"})),
        ("mail-mover-restart", json!({}), json!({"type": "mover-restart"})),
        ("resume-start", json!({}), json!({"type": "resume-go", "all": true})),
        ("resume-start", json!({"agent": " mitp/helper "}), json!({"type": "resume-go", "agent": "mitp/helper"})),
    ];
    for (name, given, line) in cases {
        let up = Channel::answering(true, done(""));
        assert_eq!(said_by(name, given, &up), format!("[/{name}: done]"));
        assert_eq!(up.sent(), vec![line], "{name}");
    }
}

#[test]
fn a_missing_required_argument_asks_nothing() {
    let up = Channel::lost("never used");
    assert_eq!(said_by("microspace-new", json!({"mail": "xx"}), &up), "error: microspace-new needs `folder` --- nothing asked");
    assert_eq!(said_by("agent-wake", json!({"agent": "  "}), &up), "error: agent-wake needs `agent` --- nothing asked");
    assert_eq!(said_by("agent-relink", json!({"file": "a"}), &up), "error: agent-relink needs `agent` --- nothing asked");
    assert_eq!(said_by("agent-archive", json!({}), &up), "error: agent-archive needs `agent` --- nothing asked");
    assert!(up.sent().is_empty());
}

#[test]
fn a_detail_and_a_result_are_worded() {
    let up = Channel::answering(true, json!({"type": "tool-answer", "ok": true, "detail": "2 microspaces", "result": {"codes": ["a", "b"]}}));
    let text = said_by("microspace-list", json!({}), &up);
    assert!(text.starts_with("[/microspace-list: 2 microspaces\n{"), "{text}");
    assert!(text.contains("\"codes\"") && text.ends_with("}]"), "{text}");
}

#[test]
fn a_sleep_idle_result_lists_who_slept_and_who_stayed_awake() {
    let up = Channel::answering(true, json!({"type": "tool-answer", "ok": true, "detail": "1 asleep",
        "result": {"paused": ["a/x", "a/y"], "awake": [{"agent": "a/z", "why": "has a turn"}, {"agent": "a/w", "why": ""}]}}));
    assert_eq!(said_by("agent-sleep-idle", json!({}), &up),
               "[/agent-sleep-idle: 1 asleep\n  going to sleep: a/x, a/y\n  left awake: a/z: has a turn\n  left awake: a/w: no reason given]");
}

#[test]
fn a_no_from_the_harness_in_its_answer_is_worded_as_a_refusal() {
    let up = Channel::answering(true, json!({"type": "tool-answer", "ok": false, "detail": "no such agent"}));
    assert_eq!(said_by("agent-wake", json!({"agent": "x"}), &up), "[ERROR: /agent-wake refused: no such agent]");
    let up = Channel::answering(true, json!({"type": "tool-answer", "ok": false}));
    assert_eq!(said_by("agent-wake", json!({"agent": "x"}), &up), "[ERROR: /agent-wake refused: no reason given]");
    let why = "x is running: stop it first with stop-agent-after-turn";
    let up = Channel::answering(true, json!({"type": "tool-answer", "ok": false, "detail": why}));
    assert_eq!(said_by("agent-archive", json!({"agent": "x"}), &up), format!("[ERROR: /agent-archive refused: {why}]"));
}

#[test]
fn the_harness_refusal_keeps_its_own_words_without_a_double_prefix() {
    let up = Channel::answering(false, json!("error: not offered"));
    assert_eq!(said_by("mail-deliver", json!({}), &up), "error: not offered");
    let up = Channel::answering(false, json!("declined by the human"));
    assert_eq!(said_by("mail-mover-restart", json!({}), &up), "error: declined by the human");
    let up = Channel::answering(false, json!(null));
    assert_eq!(said_by("mail-mover-restart", json!({}), &up), "error: the harness refused it");
}

#[test]
fn a_lost_channel_says_the_command_may_still_be_done() {
    let up = Channel::lost("the harness closed the ask channel");
    assert_eq!(said_by("agent-relink", json!({"agent": "h"}), &up),
               "error: the harness closed the ask channel --- /agent-relink may still be done: check before asking again");
}

#[test]
fn a_text_answer_is_shown_as_it_is() {
    let up = Channel::answering(true, json!("sent"));
    assert_eq!(said_by("mail-deliver", json!({}), &up), "sent");
}

#[test]
fn the_tools_are_named_and_given_their_arguments() {
    let tools = tools();
    let shape: Vec<(&str, &str, Vec<&str>)> = tools.iter().map(|t| (t.name, t.function, t.params.iter().map(|p| p.name).collect())).collect();
    assert_eq!(shape, vec![
        ("microspace-list", "microspace_list", vec![]),
        ("microspace-new", "microspace_new", vec!["mail", "folder"]),
        ("agent-sleep", "agent_sleep", vec!["agent"]),
        ("agent-sleep-idle", "agent_sleep_idle", vec!["microspace"]),
        ("agent-wake", "agent_wake", vec!["agent"]),
        ("mail-recipient", "mail_recipient", vec!["agent"]),
        ("agent-relink", "agent_relink", vec!["agent", "file"]),
        ("mail-deliver", "mail_deliver", vec![]),
        ("mail-mover-restart", "mail_mover_restart", vec![]),
        ("resume-start", "resume_start", vec!["agent"]),
        ("agent-archive", "agent_archive", vec!["agent"]),
    ]);
}

#[test]
fn every_runner_sends_the_line_of_its_own_command() {
    // the runners are one macro's work: each must name its own command, in the order of the table
    for ((name, _, kind, _), tool) in COMMANDS.iter().zip(tools()) {
        assert_eq!(tool.name, *name);
        let given = args(json!({"agent": "a", "folder": "f", "file": "f.md"}));
        let line = line_of(name, &given).unwrap();
        assert_eq!(line["type"], *kind, "{name}");
        // the tool's own runner, with no channel: its error names the command it is for, so a swapped runner shows
        let said = (tool.run)(&given).unwrap().result;
        assert!(said.contains(&format!("/{name}")), "{name}: {said}");
    }
}
