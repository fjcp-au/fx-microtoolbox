//! The agent tools --- `start-agent`, `list-agents`, `stop-agent-after-turn`, `carry-on-agent` --- as built-ins
//! (the design: fx-agents-arch's `docs/2026-12-03-tools-in-the-toolbox-design.md`; the wire: fx-microprotocol's
//! `docs/tools-in-toolbox.md`). They moved here from the harness's `tools/agents.rs`, with their argument checks
//! and result texts unchanged.
//!
//! - **The line:** each sends one `line` ask on the ask channel, the event as MICA writes it (no `req`: the harness
//!   sets it), and reads the harness's answer: maha's answer event as MICA reads it (`agent-started`,
//!   `start-refused`, `agents` or `stop-answer`), or, with `ok` false, a text saying why it was refused
//! - **What stays in the harness:** the banners, the approval and caps, who may stop whom, and a tier's provider and
//!   model (the toolbox has no config, so a tier goes up with `provider` and `model` empty)
//! - **No timeout, no interrupt text:** only the answer ends the wait, and the call's cancel stops this process

use microprotocol::agents::{AgentEntry, AgentStatus, StartRefusal, Stop, StopState};
use microprotocol::ui_events::Request;
use microprotocol_util::pyfmt::{py_str, truthy};
use serde_json::{json, Map, Value};

use super::{Outcome, Param, Tool};

/// the `microspace` that lists every microspace of the macrospace
const ALL: &str = "all";

pub(super) fn optional(name: &'static str) -> Param {
    Param { name, default: Some(Value::Null) }
}

pub fn start_tool() -> Tool {
    Tool {
        name: "start-agent",
        function: "start_agent",
        params: ["microspace", "name", "provider", "model", "tier", "home", "role", "task"].into_iter().map(optional).collect(),
        run: run_start,
    }
}

pub fn list_tool() -> Tool {
    Tool { name: "list-agents", function: "list_agents", params: vec![optional("microspace")], run: run_list }
}

pub fn stop_tool() -> Tool {
    Tool { name: "stop-agent-after-turn", function: "stop_agent_after_turn", params: vec![optional("agent")], run: run_stop }
}

pub fn carry_on_tool() -> Tool {
    Tool { name: "carry-on-agent", function: "carry_on_agent", params: vec![optional("agent")], run: run_carry_on }
}

/// an argument as text: given, not empty and not blank, trimmed
pub(super) fn text(args: &Map<String, Value>, key: &str) -> Option<String> {
    args.get(key).filter(|v| truthy(v)).map(py_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// what the harness answered
pub(super) enum Answer {
    /// maha's answer event
    Event(Box<Request>),
    /// a text, shown as it is
    Text(String),
}

/// why a call has no answer to show
pub(super) struct Failed {
    pub(super) text: String,
    /// the channel was lost, so the harness may have done it anyway
    pub(super) lost: bool,
}

impl Failed {
    /// the text, with `hint` after it when the channel was lost
    pub(super) fn says(self, hint: &str) -> String {
        if self.lost { format!("{}{hint}", self.text) } else { self.text }
    }
}

/// the line to the harness, and its answer: a refusal or a lost channel comes back as the error text
pub(super) fn ask(line: Value, up: Up) -> Result<Answer, Failed> {
    let (ok, body) = up(line).map_err(|why| Failed { text: format!("error: {why}"), lost: true })?;
    answer_of(ok, body)
}

/// how a line goes up and its answer comes back (`ok`, `body`): the ask channel, or a stand-in in a test
pub(super) type Up<'a> = &'a dyn Fn(Value) -> Result<(bool, Value), String>;

/// a line on the ask channel
pub(super) fn up_line(line: Value) -> Result<(bool, Value), String> {
    crate::ask::ask_up("line", line)
}

/// the harness's answer as a result: `ok` false is an error text, a body that is no answer event a text
fn answer_of(ok: bool, body: Value) -> Result<Answer, Failed> {
    if !ok {
        return Err(Failed { text: refusal_text(&body), lost: false });
    }
    if let Value::String(shown) = body {
        return Ok(Answer::Text(shown));
    }
    let kind = kind_of(&body);
    Ok(serde_json::from_value::<Request>(body).map_or_else(|_| Answer::Text(format!("error: unexpected answer: {kind}")),
                                                         |event| Answer::Event(Box::new(event))))
}

/// the harness's own refusal as an error text: its words, with `error: ` before them unless they already begin so
pub(super) fn refusal_text(body: &Value) -> String {
    match body.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        Some(why) if why.starts_with("error") => why.to_string(),
        Some(why) => format!("error: {why}"),
        None => "error: the harness refused it".to_string(),
    }
}

/// the `type` of an answer body, for the error text on one this build does not know
fn kind_of(body: &Value) -> String {
    body.get("type").and_then(Value::as_str).unwrap_or("none").to_string()
}

/// the `type` of an answer event that is not the one the tool waits for
pub(super) fn kind_of_event(event: &Request) -> String {
    kind_of(&serde_json::to_value(event).unwrap_or_default())
}

fn run_start(args: &Map<String, Value>) -> Result<Outcome, String> {
    start(args, &up_line)
}

fn start(args: &Map<String, Value>, up: Up) -> Result<Outcome, String> {
    let tier = text(args, "tier");
    // a tier stands for the pair: with one, `provider` and `model` may be left out, and any given are ignored
    let pair = |key: &'static str| if tier.is_some() { (key, Some(String::new())) } else { (key, text(args, key)) };
    let missing: Vec<&str> = [("name", text(args, "name")), pair("provider"), pair("model"), ("role", text(args, "role")), ("task", text(args, "task"))]
        .into_iter().filter(|(_, v)| v.is_none()).map(|(k, _)| k).collect();
    if !missing.is_empty() {
        let hint = if missing.contains(&"provider") && missing.contains(&"model") { " (or a `tier` instead of the two)" } else { "" };
        return Ok(format!("error: start-agent needs {}{hint} --- nothing started",
                          missing.iter().map(|k| format!("`{k}`")).collect::<Vec<_>>().join(", ")).into());
    }
    let role = text(args, "role").unwrap_or_default();
    if !microprotocol_util::roots::is_role_name(&role) {
        return Ok(format!("error: bad role {role:?} --- a role is a folder name under `roles/`: letters, digits, `-` and `_`, at most 64; nothing started").into());
    }
    let (provider, model) = if tier.is_some() { (String::new(), String::new()) } else {
        (text(args, "provider").unwrap_or_default(), text(args, "model").unwrap_or_default())
    };
    let mut line = json!({"type": "start-agent", "name": text(args, "name").unwrap_or_default(), "provider": provider, "model": model,
                          "role": role, "task": text(args, "task").unwrap_or_default()});
    for key in ["microspace", "tier", "home"] {
        if let Some(value) = text(args, key) {
            line[key] = json!(value);
        }
    }
    Ok(match ask(line, up) {
        Ok(Answer::Event(event)) => match *event {
            Request::AgentStarted { address, session, .. } => {
                let session = if session.is_empty() { String::new() } else { format!(" (session {session})") };
                format!("started {address}{session} --- it has your task as its first message; reach it by macromail at {address}")
            }
            Request::StartRefused { reason, detail, active, .. } => refused(reason, &detail, &active),
            other => format!("error: unexpected answer: {} --- check list-agents before starting again", kind_of_event(&other)),
        },
        Ok(Answer::Text(shown)) => shown,
        Err(failed) => failed.says(" --- the agent may still have started: check list-agents, and do not start it again"),
    }
    .into())
}

fn run_list(args: &Map<String, Value>) -> Result<Outcome, String> {
    list(args, &up_line)
}

fn list(args: &Map<String, Value>, up: Up) -> Result<Outcome, String> {
    let microspace = text(args, "microspace");
    let all = microspace.as_deref() == Some(ALL);
    let place = match microspace.as_deref() {
        None => "this microspace".to_string(),
        Some(ALL) => "the macrospace".to_string(),
        Some(m) => format!("microspace {m}"),
    };
    let named = microspace.clone().unwrap_or_default();
    let mut line = json!({"type": "list-agents"});
    if let Some(microspace) = microspace {
        line["microspace"] = json!(microspace);
    }
    Ok(match ask(line, up) {
        Ok(Answer::Event(event)) => match *event {
            Request::Agents { agents, .. } if agents.is_empty() => format!("no active agents in {place}"),
            Request::Agents { agents, .. } if all => format!("the active agents of {place}:\n{}", grouped(&agents)),
            Request::Agents { agents, .. } => format!("the active agents of {place}:\n{}", entries(&agents)),
            Request::StartRefused { reason, detail, .. } => list_refused(reason, &named, &detail),
            other => format!("error: unexpected answer: {}", kind_of_event(&other)),
        },
        Ok(Answer::Text(shown)) => shown,
        Err(failed) => failed.says(""),
    }
    .into())
}

fn run_stop(args: &Map<String, Value>) -> Result<Outcome, String> {
    stop("stop-agent-after-turn", args, &up_line)
}

fn run_carry_on(args: &Map<String, Value>) -> Result<Outcome, String> {
    stop("carry-on-agent", args, &up_line)
}

/// a stop after the turn, or a carry-on: the line, and the answer
fn stop(name: &str, args: &Map<String, Value>, up: Up) -> Result<Outcome, String> {
    let Some(agent) = text(args, "agent") else { return Ok(format!("error: {name} needs `agent`, an address CODE/NAME --- nothing asked").into()) };
    let carry_on = name == "carry-on-agent";
    let done = if carry_on {
        format!("{agent} carries on: it takes its waiting mail and messages again")
    } else {
        format!("{agent} stops when its current tool call ends (at once, if it is idle); carry-on-agent lets it go on")
    };
    let line = json!({"type": if carry_on { "carry-on" } else { "stop-after-turn" }, "agent": agent});
    Ok(match ask(line, up) {
        Ok(Answer::Event(event)) => match *event {
            Request::StopAnswer { ok: true, .. } => done,
            Request::StopAnswer { detail, .. } if detail.is_empty() => "error: the harness refused it --- nothing changed".into(),
            Request::StopAnswer { detail, .. } => format!("error: the harness refused it --- nothing changed: {detail}"),
            other => format!("error: unexpected answer: {} --- check list-agents", kind_of_event(&other)),
        },
        Ok(Answer::Text(shown)) => shown,
        Err(failed) => failed.says(" --- check list-agents to see whether it was done"),
    }
    .into())
}

/// every microspace's agents, under a line naming it (the CODE of their addresses), the microspaces in the order
/// the harness gave them; an agent whose address has no CODE (no `/`, or nothing before it) goes under
/// "(no address):"
fn grouped(agents: &[AgentEntry]) -> String {
    let code = |a: &AgentEntry| a.address.split_once('/').map(|(c, _)| c.to_string()).filter(|c| !c.is_empty());
    let mut codes: Vec<Option<String>> = Vec::new();
    for a in agents {
        if !codes.contains(&code(a)) {
            codes.push(code(a));
        }
    }
    codes.iter().map(|c| {
        let theirs: Vec<AgentEntry> = agents.iter().filter(|a| &code(a) == c).cloned().collect();
        let head = c.as_ref().map_or_else(|| "(no address):".to_string(), |c| format!("microspace {c}:"));
        format!("{head}\n{}", entries(&theirs))
    }).collect::<Vec<_>>().join("\n")
}

/// a refused listing, as the model reads it
fn list_refused(reason: StartRefusal, microspace: &str, detail: &str) -> String {
    let detail = if detail.is_empty() { String::new() } else { format!(": {detail}") };
    match reason {
        StartRefusal::UnknownMicrospace => format!("error: no microspace {microspace} in this macrospace{detail}"),
        StartRefusal::NotOffered => format!("error: this harness doesn't offer listing agents to this session{detail}"),
        _ => format!("error: the harness refused the listing{detail}"),
    }
}

/// a wire token (`kebab-case` enum value) as its text
fn token<T: serde::Serialize>(value: T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
}

/// when a limit lifts, as a time of day with its offset (`18:20+08:00`), the date first when it is not today
fn clock_text(at: &microprotocol_util::clock::LocalTime, now: &microprotocol_util::clock::LocalTime) -> String {
    let stamp = at.ymd_hms_offset(); // 2026-11-26 18:20:07+08:00
    let time = format!("{}{}", &stamp[11..16], &stamp[19..]);
    if (at.year, at.month, at.day) == (now.year, now.month, now.day) { time } else { format!("{} {time}", &stamp[..10]) }
}

/// the agents, a line each
fn entries(agents: &[AgentEntry]) -> String {
    use std::time::{Duration, UNIX_EPOCH};
    agents.iter().map(|a| {
        let state = match a.status {
            Some(status) if status != AgentStatus::Unknown => status_words(status, a.stop.as_ref()),
            _ => state_words(a),
        };
        let mut line = format!("- {} ({}): role {}, {state}", a.name, a.address, token(&a.role));
        if let Some(file) = &a.file {
            line.push_str(&format!(", file {file}"));
        }
        if let Some(limit) = &a.limit {
            let account = limit.account.as_ref().map(|a| format!(", account {}", microprotocol_util::claude_accounts::shown(a))).unwrap_or_default();
            let until = limit.resets_at.map(|at| {
                use microprotocol_util::clock::LocalTime;
                let at = LocalTime::at(UNIX_EPOCH + Duration::from_secs(at.max(0) as u64));
                format!(", until {}", clock_text(&at, &LocalTime::now()))
            }).unwrap_or_default();
            line.push_str(&format!(" ({} limit{account}{until})", token(limit.kind)));
        }
        if !a.provider.is_empty() {
            line.push_str(&format!(", on {}", a.provider));
            if let Some(tier) = &a.tier {
                line.push_str(&format!(" ({tier})"));
            }
        }
        if !a.starter.is_empty() {
            line.push_str(&format!(", started by {}", a.starter));
        }
        if let Some(started) = &a.started {
            line.push_str(&format!(" at {started}"));
        }
        line
    }).collect::<Vec<_>>().join("\n")
}

/// the harness's Level 3 state, by its name, with who stopped it: a stop mark the name doesn't already say is added
fn status_words(status: AgentStatus, stop: Option<&Stop>) -> String {
    let name = status.name().to_string();
    match stop {
        Some(stop) if stop.state == StopState::Stopped => match status {
            AgentStatus::Stopped | AgentStatus::StoppedHasMail => format!("{name} (by {})", stopper(&stop.by)),
            _ => format!("{name} (stopped by {})", stopper(&stop.by)),
        },
        Some(stop) if stop.state == StopState::Pending && status != AgentStatus::StopsAfterTurn => format!("{name} (stops after this turn)"),
        _ => name,
    }
}

/// the state in today's words, from the wire's `state` and the stop mark: for a harness that sends no `status`, or one
/// this build doesn't know
fn state_words(a: &AgentEntry) -> String {
    // the wire's `paused` is shown as `asleep` (only the word: the wire tokens stay)
    let state = token(a.state);
    let state = if state == "paused" { "asleep".to_string() } else { state };
    match &a.stop {
        Some(stop) if stop.state == StopState::Stopped => format!("stopped (by {})", stopper(&stop.by)),
        Some(stop) if stop.state == StopState::Pending => format!("{state} (stops after this turn)"),
        _ => state,
    }
}

/// who stopped an agent, as the list shows it: `felix` is the human, and a session's `<address>/<stamp>` its address
fn stopper(by: &str) -> String {
    match by {
        "felix" => "the human".into(),
        "" => "someone".into(),
        _ => match by.rsplit_once('/') {
            Some((address, _)) if address.contains('/') => address.into(),
            _ => by.into(),
        },
    }
}

/// a refused start, as the model reads it
fn refused(reason: StartRefusal, detail: &str, active: &[AgentEntry]) -> String {
    let why = match reason {
        StartRefusal::MicrospaceFull => "the microspace has its cap of active agents already: send the work to one of them by macromail \
                                         instead",
        StartRefusal::NameTaken => "an agent in that microspace has that name, or one that slugs the same: mail the agent that has it, or \
                                    start the free name the detail offers",
        StartRefusal::BadProvider => "the provider didn't resolve",
        StartRefusal::BadModel => "the model didn't resolve",
        StartRefusal::UnknownMicrospace => "the microspace isn't in this macrospace window, or the code names none",
        StartRefusal::NotOffered => "this harness doesn't offer starting agents to this session",
        StartRefusal::BadConfig => "the harness's config didn't load (a clash or a bad file)",
        StartRefusal::RedAlert => "a Red Alert is on: no agent starts until the human lets it go",
        StartRefusal::Other => "the harness refused it",
    };
    let code = token(reason);
    let detail = if detail.is_empty() { String::new() } else { format!(": {detail}") };
    let active = if active.is_empty() { String::new() } else { format!("\nthe active agents:\n{}", entries(active)) };
    format!("error: nothing started --- {code}: {why}{detail}{active}")
}

#[cfg(test)]
mod tests;
