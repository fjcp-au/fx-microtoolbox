//! `harness-command`, the built-in every slash-command tool runs (the design: fx-agents-arch's
//! `docs/2026-12-03-tools-in-the-toolbox-design.md`; the table: fx-microprotocol's `docs/tools-in-toolbox.md`).
//!
//! - **The tools:** one per entry of the harness's `commands` table, under the command's own name; the serve loop
//!   hands a call of one to this built-in as `{command, arguments}` (`ask::command_request`)
//! - **The ask:** kind `command`, body `{"command": name, "arguments": {...}}`
//! - **What stays in the harness:** running the command as the agent's typed line, through its own gate; the
//!   toolbox never approves, and a declined gate comes back as a refusal text
//! - **The answer:** a text, shown as it is; `ok` false is the harness's refusal, shown through `refusal_text`

use serde_json::{json, Map, Value};

use super::agents::{optional, refusal_text, text};
use super::{Outcome, Param, Tool};

/// the tool's name
pub const TOOL: &str = microprotocol::tool_ask::HARNESS_COMMAND_TOOL;

type UpKind<'a> = &'a dyn Fn(&str, Value) -> Result<(bool, Value), String>;

pub fn tool() -> Tool {
    Tool { name: TOOL, function: "harness_command", params: vec![Param { name: "command", default: None }, optional("arguments")], run }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    call(args, &|kind, body| crate::ask::ask_up(kind, body))
}

fn call(args: &Map<String, Value>, up: UpKind) -> Result<Outcome, String> {
    let Some(name) = text(args, "command") else {
        return Ok("error: harness-command needs the `command` to run".to_string().into());
    };
    let arguments = match args.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(given @ Value::Object(_)) => given.clone(),
        // the manifest declares `arguments` as text: a JSON object
        Some(Value::String(given)) => match serde_json::from_str::<Value>(given) {
            Ok(parsed @ Value::Object(_)) => parsed,
            Ok(_) => return Ok(format!("error: the arguments of /{name} must be a JSON object").into()),
            Err(why) => return Ok(format!("error: the arguments of /{name} are not valid JSON: {why}").into()),
        },
        Some(_) => return Ok(format!("error: the arguments of /{name} must be an object").into()),
    };
    Ok(match up("command", json!({"command": name, "arguments": arguments})) {
        Ok((true, Value::String(shown))) => shown,
        Ok((true, other)) => other.to_string(),
        Ok((false, body)) => refusal_text(&body),
        Err(why) => format!("error: {why} --- /{name} may still be done: check before asking again"),
    }
    .into())
}

#[cfg(test)]
mod tests;
