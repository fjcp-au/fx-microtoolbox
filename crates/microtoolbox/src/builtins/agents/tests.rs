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

fn entry(name: &str, address: &str) -> Value {
    json!({"name": name, "address": address, "starter": "felix", "role": "coding", "state": "paused", "provider": "claude-code/opus",
           "tier": "large", "started": "2026-12-03 09:00:00+11:00"})
}

#[test]
fn a_start_goes_up_as_the_line_and_the_started_answer_is_worded() {
    let up = Channel::answering(true, json!({"type": "agent-started", "req": "c1", "address": "mitp/helper", "session": "s9"}));
    let given = args(json!({"microspace": "mitp", "name": "helper", "provider": "claude-code", "model": "opus", "role": "review",
                            "task": " look ", "home": "tools/x/"}));
    assert_eq!(said(start(&given, &|l| up.up(l))),
               "started mitp/helper (session s9) --- it has your task as its first message; reach it by macromail at mitp/helper");
    assert_eq!(up.sent(), vec![json!({"type": "start-agent", "name": "helper", "provider": "claude-code", "model": "opus", "role": "review",
                                      "task": "look", "microspace": "mitp", "home": "tools/x/"})]);
}

#[test]
fn a_tier_goes_up_with_the_provider_and_model_empty() {
    let up = Channel::answering(true, json!({"type": "agent-started", "req": "c1", "address": "mitp/helper"}));
    let given = args(json!({"name": "helper", "tier": "large", "provider": "ignored", "model": "ignored", "role": "other", "task": "t"}));
    assert_eq!(said(start(&given, &|l| up.up(l))),
               "started mitp/helper --- it has your task as its first message; reach it by macromail at mitp/helper");
    assert_eq!(up.sent(), vec![json!({"type": "start-agent", "name": "helper", "provider": "", "model": "", "tier": "large", "role": "other",
                                      "task": "t"})]);
}

#[test]
fn a_start_with_a_missing_argument_asks_nothing() {
    let up = Channel::lost("never used");
    assert_eq!(said(start(&args(json!({"name": "h", "role": "coding"})), &|l| up.up(l))),
               "error: start-agent needs `provider`, `model`, `task` (or a `tier` instead of the two) --- nothing started");
    assert_eq!(said(start(&args(json!({"name": "h", "tier": "small", "role": "coding", "task": ""})), &|l| up.up(l))),
               "error: start-agent needs `task` --- nothing started");
    assert_eq!(said(start(&args(json!({"name": "h", "tier": "small", "task": "t"})), &|l| up.up(l))),
               "error: start-agent needs `role` --- nothing started");
    assert!(up.sent().is_empty());
}

#[test]
fn a_malformed_role_name_is_refused_and_nothing_is_sent() {
    let up = Channel::lost("never used");
    for bad in ["test er", "../x", "a/b", "-x", ""] {
        let out = said(start(&args(json!({"name": "h", "tier": "small", "role": bad, "task": "t"})), &|l| up.up(l)));
        assert!(out.starts_with("error: ") && out.ends_with("nothing started"), "{bad:?}: {out}");
    }
    assert!(up.sent().is_empty());
}

#[test]
fn a_start_takes_any_role_name() {
    let up = Channel::lost("no answer");
    let _ = start(&args(json!({"name": "h", "tier": "small", "role": "tester", "task": "t"})), &|l| up.up(l));
    assert_eq!(up.sent()[0]["role"], "tester");
}

#[test]
fn a_refused_start_gives_the_reason_the_detail_and_the_active_agents() {
    let up = Channel::answering(true, json!({"type": "start-refused", "req": "c1", "reason": "microspace-full", "detail": "cap 4",
                                             "active": [entry("a", "mitp/a")]}));
    let given = args(json!({"name": "h", "tier": "small", "role": "coding", "task": "t"}));
    let text = said(start(&given, &|l| up.up(l)));
    assert!(text.starts_with("error: nothing started --- microspace-full: the microspace has its cap of active agents already"), "{text}");
    assert!(text.contains(": cap 4\nthe active agents:\n- a (mitp/a): role coding, "), "{text}");
}

#[test]
fn a_refused_ask_is_an_error_text_and_a_lost_channel_says_the_start_may_have_happened() {
    let given = args(json!({"name": "h", "tier": "small", "role": "coding", "task": "t"}));
    let refused = Channel::answering(false, json!("this tool may not make that ask"));
    assert_eq!(said(start(&given, &|l| refused.up(l))), "error: this tool may not make that ask");
    let blank = Channel::answering(false, Value::Null);
    assert_eq!(said(start(&given, &|l| blank.up(l))), "error: the harness refused it");
    let lost = Channel::lost("the harness dropped the channel before it answered");
    assert_eq!(said(start(&given, &|l| lost.up(l))),
               "error: the harness dropped the channel before it answered --- the agent may still have started: check list-agents, and do \
                not start it again");
}

#[test]
fn a_text_answer_is_shown_as_it_is_and_another_event_is_flagged() {
    let given = args(json!({"agent": "mitp/x"}));
    let text = Channel::answering(true, json!("mitp/x stops"));
    assert_eq!(said(stop("stop-agent-after-turn", &given, &|l| text.up(l))), "mitp/x stops");
    let odd = Channel::answering(true, json!({"type": "nonsense"}));
    assert_eq!(said(stop("stop-agent-after-turn", &given, &|l| odd.up(l))), "error: unexpected answer: nonsense");
    let other = Channel::answering(true, json!({"type": "agents", "req": "c1", "agents": []}));
    assert_eq!(said(stop("stop-agent-after-turn", &given, &|l| other.up(l))),
               "error: unexpected answer: agents --- check list-agents");
}

#[test]
fn a_list_of_one_microspace_and_of_all_of_them() {
    let two = json!({"type": "agents", "req": "c1", "agents": [entry("a", "mitp/a"), entry("b", "miha/b"), entry("c", "mitp/c")]});
    let up = Channel::answering(true, two.clone());
    let text = said(list(&args(json!({})), &|l| up.up(l)));
    assert!(text.starts_with("the active agents of this microspace:\n- a (mitp/a): role coding, "), "{text}");
    assert_eq!(up.sent(), vec![json!({"type": "list-agents"})]);
    let up = Channel::answering(true, two);
    let text = said(list(&args(json!({"microspace": "all"})), &|l| up.up(l)));
    assert!(text.starts_with("the active agents of the macrospace:\nmicrospace mitp:\n- a (mitp/a)"), "{text}");
    assert!(text.contains("\nmicrospace miha:\n- b (miha/b)"), "{text}");
    assert_eq!(up.sent(), vec![json!({"type": "list-agents", "microspace": "all"})]);
    let empty = Channel::answering(true, json!({"type": "agents", "req": "c1", "agents": []}));
    assert_eq!(said(list(&args(json!({"microspace": "mitp"})), &|l| empty.up(l))), "no active agents in microspace mitp");
    assert_eq!(empty.sent(), vec![json!({"type": "list-agents", "microspace": "mitp"})]);
}

#[test]
fn a_refused_list_names_the_microspace() {
    let up = Channel::answering(true, json!({"type": "start-refused", "req": "c1", "reason": "unknown-microspace", "detail": "try arch"}));
    assert_eq!(said(list(&args(json!({"microspace": "zzz"})), &|l| up.up(l))), "error: no microspace zzz in this macrospace: try arch");
}

#[test]
fn a_stop_and_a_carry_on_go_up_as_their_lines_and_their_answers_are_worded() {
    let yes = Channel::answering(true, json!({"type": "stop-answer", "req": "c1", "ok": true}));
    assert_eq!(said(stop("stop-agent-after-turn", &args(json!({"agent": "mitp/x"})), &|l| yes.up(l))),
               "mitp/x stops when its current tool call ends (at once, if it is idle); carry-on-agent lets it go on");
    assert_eq!(said(stop("carry-on-agent", &args(json!({"agent": "mitp/x"})), &|l| yes.up(l))),
               "mitp/x carries on: it takes its waiting mail and messages again");
    assert_eq!(yes.sent(), vec![json!({"type": "stop-after-turn", "agent": "mitp/x"}), json!({"type": "carry-on", "agent": "mitp/x"})]);
    let no = Channel::answering(true, json!({"type": "stop-answer", "req": "c1", "ok": false, "detail": "not yours"}));
    assert_eq!(said(stop("carry-on-agent", &args(json!({"agent": "mitp/x"})), &|l| no.up(l))),
               "error: the harness refused it --- nothing changed: not yours");
    let bare = Channel::answering(true, json!({"type": "stop-answer", "req": "c1", "ok": false}));
    assert_eq!(said(stop("carry-on-agent", &args(json!({"agent": "mitp/x"})), &|l| bare.up(l))),
               "error: the harness refused it --- nothing changed");
}

#[test]
fn a_stop_without_an_agent_asks_nothing() {
    let up = Channel::lost("never used");
    assert_eq!(said(stop("carry-on-agent", &args(json!({"agent": "  "})), &|l| up.up(l))),
               "error: carry-on-agent needs `agent`, an address CODE/NAME --- nothing asked");
    assert!(up.sent().is_empty());
}

#[test]
fn who_stopped_an_agent_is_worded() {
    assert_eq!(stopper("felix"), "the human");
    assert_eq!(stopper(""), "someone");
    assert_eq!(stopper("mitp/engineer/20261203"), "mitp/engineer");
    assert_eq!(stopper("mitp/engineer"), "mitp/engineer");
}

#[test]
fn a_start_shows_a_text_answer_and_flags_another_event() {
    let given = args(json!({"name": "h", "tier": "small", "role": "coding", "task": "t"}));
    let text = Channel::answering(true, json!("started, in a way"));
    assert_eq!(said(start(&given, &|l| text.up(l))), "started, in a way");
    let other = Channel::answering(true, json!({"type": "agents", "req": "c1", "agents": []}));
    assert_eq!(said(start(&given, &|l| other.up(l))), "error: unexpected answer: agents --- check list-agents before starting again");
}

#[test]
fn a_list_shows_a_text_answer_flags_another_event_and_says_a_lost_channel() {
    let text = Channel::answering(true, json!("no list today"));
    assert_eq!(said(list(&args(json!({})), &|l| text.up(l))), "no list today");
    let other = Channel::answering(true, json!({"type": "stop-answer", "req": "c1", "ok": true}));
    assert_eq!(said(list(&args(json!({})), &|l| other.up(l))), "error: unexpected answer: stop-answer");
    let lost = Channel::lost("the channel closed");
    assert_eq!(said(list(&args(json!({})), &|l| lost.up(l))), "error: the channel closed");
}

#[test]
fn a_refused_list_says_why_for_each_reason() {
    let refused = |reason: &str, detail: &str| {
        let up = Channel::answering(true, json!({"type": "start-refused", "req": "c1", "reason": reason, "detail": detail}));
        said(list(&args(json!({})), &|l| up.up(l)))
    };
    assert_eq!(refused("not-offered", ""), "error: this harness doesn't offer listing agents to this session");
    assert_eq!(refused("name-taken", "odd"), "error: the harness refused the listing: odd");
}

#[test]
fn a_refused_start_names_each_reason() {
    for (reason, why) in [("name-taken", "an agent in that microspace has that name"), ("bad-provider", "the provider didn't resolve"),
                          ("bad-model", "the model didn't resolve"), ("unknown-microspace", "the microspace isn't in this macrospace"),
                          ("not-offered", "this harness doesn't offer starting agents"), ("other", "the harness refused it")] {
        let text = refused(serde_json::from_value(json!(reason)).unwrap(), "", &[]);
        assert!(text.starts_with(&format!("error: nothing started --- {reason}: {why}")), "{text}");
        assert!(!text.contains("active agents"), "{text}");
    }
}

#[test]
fn an_entry_shows_its_file_its_limit_and_its_status_with_who_stopped_it() {
    let mut a = entry("a", "mitp/a");
    a["file"] = json!("docs/x.md");
    a["limit"] = json!({"kind": "window", "resets_at": 1_000_000_000, "account": "work"});
    a["status"] = json!("stopped");
    a["stop"] = json!({"state": "stopped", "by": "felix"});
    let a: AgentEntry = serde_json::from_value(a).unwrap();
    let line = entries(std::slice::from_ref(&a));
    assert!(line.starts_with("- a (mitp/a): role coding, Stopped (by the human), file docs/x.md (window limit, account "), "{line}");
    assert!(line.contains(", until 2001-09-"), "another day's date is shown: {line}");
    let stopped_by = |status: &str, stop: Value| {
        let mut b = entry("b", "mitp/b");
        b["status"] = json!(status);
        b["stop"] = stop;
        entries(&[serde_json::from_value(b).unwrap()])
    };
    assert!(stopped_by("idle", json!({"state": "stopped", "by": "mitp/x/1"})).contains("(stopped by mitp/x)"));
    assert!(stopped_by("idle", json!({"state": "pending"})).contains("(stops after this turn)"));
    let after = stopped_by("stops-after-turn", json!({"state": "pending"}));
    assert!(!after.contains("(stops after this turn)"), "the status says it already: {after}");
}

#[test]
fn a_limit_that_lifts_today_shows_only_the_time() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut a = entry("a", "mitp/a");
    a["limit"] = json!({"kind": "window", "resets_at": now});
    let line = entries(&[serde_json::from_value(a).unwrap()]);
    let until = line.split_once(", until ").and_then(|(_, t)| t.split_once(')')).map(|(t, _)| t.to_string()).unwrap_or_default();
    assert_eq!(until.len(), "18:20+08:00".len(), "{line}");
}

#[test]
fn an_entry_with_no_status_says_its_state_and_its_stop() {
    let with_stop = |stop: Value| {
        let mut a = entry("a", "mitp/a");
        a["stop"] = stop;
        entries(&[serde_json::from_value(a).unwrap()])
    };
    assert!(with_stop(json!({"state": "stopped", "by": ""})).contains("role coding, stopped (by someone)"));
    assert!(with_stop(json!({"state": "pending"})).contains("role coding, asleep (stops after this turn)"));
}

#[test]
fn the_tools_without_their_arguments_answer_before_any_ask() {
    let none = Map::new();
    assert!(said(run_start(&none)).starts_with("error: start-agent needs `name`"));
    assert_eq!(said(run_stop(&none)), "error: stop-agent-after-turn needs `agent`, an address CODE/NAME --- nothing asked");
    assert_eq!(said(run_carry_on(&none)), "error: carry-on-agent needs `agent`, an address CODE/NAME --- nothing asked");
}

#[test]
fn the_moved_tools_are_run_by_name_and_not_yet_in_the_shipped_tier() {
    for name in ["start-agent", "list-agents", "stop-agent-after-turn", "carry-on-agent"] {
        assert!(super::super::find(name).is_some(), "{name}");
        assert!(super::super::tools().iter().all(|t| t.name != name), "{name}");
    }
}

#[test]
fn a_start_refused_for_a_red_alert_says_so() {
    let said = refused(StartRefusal::RedAlert, "", &[]);
    assert!(said.contains("red-alert: a Red Alert is on"), "{said}");
}
