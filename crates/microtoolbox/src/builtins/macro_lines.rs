//! The macro harness's agent lines as built-ins (the design: fx-agents-arch's
//! `docs/2026-12-03-tools-in-the-toolbox-design.md`; the lines: fx-microprotocol's `docs/tool-surface.md`, "The agent
//! lines"): `microspace-list`, `microspace-new`, `agent-sleep`, `agent-sleep-idle`, `agent-wake`, `mail-recipient`,
//! `agent-relink`, `mail-deliver`, `mail-mover-restart`, `resume-start` and `agent-archive`. They moved here from the harness's `tools/macro_lines.rs`,
//! with their result texts unchanged.
//!
//! - **The line:** one `line` ask, the request as the harness reads it (`pause`, `relink`, ...; no `req`: the harness
//!   sets it); the harness answers with its `tool-answer` JSON (`ok`, `detail`, and `result` when it says more), or,
//!   with `ok` false, a text saying why it was refused
//! - **What stays in the harness:** which lines the harness offers, the y/N of the gated ones (`microspace-new`,
//!   `mail-recipient`, `agent-relink`, `mail-mover-restart`, `resume-start`), who may pause, nominate or relink whom, and every
//!   path; the toolbox never approves
//! - **No timeout, no interrupt text:** only the answer ends the wait, and the call's cancel stops this process

use microprotocol_util::truncate_result;
use serde_json::{json, Map, Value};

use super::agents::{optional, refusal_text, text, up_line, Up};
use super::{Outcome, Tool};

/// each command: its tool name, the line it sends, and its arguments
const COMMANDS: &[(&str, &str, &str, &[&str])] = &[
    ("microspace-list", "microspace_list", "microspaces", &[]),
    ("microspace-new", "microspace_new", "make-microspace", &["mail", "folder"]),
    ("agent-sleep", "agent_sleep", "pause", &["agent"]),
    ("agent-sleep-idle", "agent_sleep_idle", "pause", &["microspace"]),
    ("agent-wake", "agent_wake", "unpause", &["agent"]),
    ("mail-recipient", "mail_recipient", "nominate", &["agent"]),
    ("agent-relink", "agent_relink", "relink", &["agent", "file"]),
    ("mail-deliver", "mail_deliver", "mover-deliver", &[]),
    ("mail-mover-restart", "mail_mover_restart", "mover-restart", &[]),
    ("resume-start", "resume_start", "resume-go", &["agent"]),
    ("agent-archive", "agent_archive", "archive-conversation", &["agent"]),
];

type Run = fn(&Map<String, Value>) -> Result<Outcome, String>;

/// the tools, in the order of the table
pub fn tools() -> Vec<Tool> {
    let runs: [Run; 11] =
        [run_microspace_list, run_microspace_new, run_agent_sleep, run_agent_sleep_idle, run_agent_wake, run_mail_recipient,
         run_agent_relink, run_mail_deliver, run_mail_mover_restart, run_resume_start, run_agent_archive];
    COMMANDS.iter().zip(runs).map(|((name, function, _, params), run)| {
        Tool { name, function, params: params.iter().map(|p| optional(p)).collect(), run }
    }).collect()
}

macro_rules! runner {
    ($($run:ident => $name:literal),* $(,)?) => {
        $(fn $run(args: &Map<String, Value>) -> Result<Outcome, String> {
            command($name, args, &up_line)
        })*
    };
}

runner! {
    run_microspace_list => "microspace-list",
    run_microspace_new => "microspace-new",
    run_agent_sleep => "agent-sleep",
    run_agent_sleep_idle => "agent-sleep-idle",
    run_agent_wake => "agent-wake",
    run_mail_recipient => "mail-recipient",
    run_agent_relink => "agent-relink",
    run_mail_deliver => "mail-deliver",
    run_mail_mover_restart => "mail-mover-restart",
    run_resume_start => "resume-start",
    run_agent_archive => "agent-archive",
}

/// the line for a call's arguments, or what is missing
fn line_of(name: &str, args: &Map<String, Value>) -> Result<Value, String> {
    let need = |key: &str| text(args, key).ok_or_else(|| format!("error: {name} needs `{key}` --- nothing asked"));
    let mut line = Map::new();
    let kind = match name {
        "microspace-list" => "microspaces",
        "microspace-new" => {
            line.insert("location".into(), json!(need("folder")?));
            if let Some(mail) = text(args, "mail") {
                line.insert("address".into(), json!(mail));
            }
            "make-microspace"
        }
        "agent-sleep" | "mail-recipient" => {
            if let Some(agent) = text(args, "agent") {
                line.insert("agent".into(), json!(agent));
            }
            if name == "agent-sleep" { "pause" } else { "nominate" }
        }
        "agent-sleep-idle" => {
            line.insert("idle".into(), json!(true));
            if let Some(microspace) = text(args, "microspace") {
                line.insert("microspace".into(), json!(microspace));
            }
            "pause"
        }
        "agent-wake" => {
            line.insert("agent".into(), json!(need("agent")?));
            "unpause"
        }
        "agent-archive" => {
            line.insert("agent".into(), json!(need("agent")?));
            "archive-conversation"
        }
        "agent-relink" => {
            line.insert("agent".into(), json!(need("agent")?));
            match text(args, "file") {
                Some(file) => {
                    line.insert("path".into(), json!(file));
                    "relink"
                }
                None => "repair",
            }
        }
        "mail-deliver" => "mover-deliver",
        "mail-mover-restart" => "mover-restart",
        // one agent by name, or every held one (`all`, which the harness allows only with its `resume-go-all` feature)
        "resume-start" => {
            match text(args, "agent") {
                Some(agent) => line.insert("agent".into(), json!(agent)),
                None => line.insert("all".into(), json!(true)),
            };
            "resume-go"
        }
        _ => return Err(format!("error: {name} is not a macro-harness command")),
    };
    let mut out = Map::new();
    out.insert("type".into(), json!(kind));
    out.extend(line);
    Ok(Value::Object(out))
}

fn command(name: &str, args: &Map<String, Value>, up: Up) -> Result<Outcome, String> {
    let line = match line_of(name, args) {
        Ok(line) => line,
        Err(why) => return Ok(why.into()),
    };
    Ok(match up(line) {
        Err(why) => format!("error: {why} --- /{name} may still be done: check before asking again"),
        Ok((false, body)) => refusal_text(&body),
        Ok((true, Value::String(shown))) => shown,
        Ok((true, body)) => said(name, &body),
    }
    .into())
}

/// the answer in words: the detail, and the result when it says more
fn said(command: &str, answer: &Value) -> String {
    let detail = answer["detail"].as_str().unwrap_or_default();
    if answer["ok"] != json!(true) {
        let why = if detail.is_empty() { "no reason given" } else { detail };
        return format!("[ERROR: /{command} refused: {why}]");
    }
    let result = &answer["result"];
    let mut text = format!("[/{command}: {}", if detail.is_empty() { "done" } else { detail });
    if command == "agent-sleep-idle" && result.is_object() {
        let paused: Vec<&str> = result["paused"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !paused.is_empty() {
            text.push_str(&format!("\n  going to sleep: {}", paused.join(", ")));
        }
        for awake in result["awake"].as_array().into_iter().flatten() {
            let why = awake["why"].as_str().filter(|w| !w.is_empty()).unwrap_or("no reason given");
            text.push_str(&format!("\n  left awake: {}: {why}", awake["agent"].as_str().unwrap_or("?")));
        }
    } else if !result.is_null() {
        let pretty = serde_json::to_string_pretty(result).unwrap_or_default();
        text.push_str(&format!("\n{pretty}"));
    }
    text.push(']');
    truncate_result(&text)
}

#[cfg(test)]
mod tests;
