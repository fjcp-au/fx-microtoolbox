//! `ask-human`, `ask-yes-no`, `set-progress` and `end-agent` as built-ins (the design: fx-agents-arch's
//! `docs/2026-12-03-tools-in-the-toolbox-design.md`; the ask kinds: fx-microprotocol's `tool_ask`). They moved here
//! from the harness's `tools/dispatch.rs`, `progress.rs` and `end_agent.rs`; `ask-yes-no` is new.
//!
//! - **The call:** one ask of its own kind (`human`, `yes-no`, `progress` or `end`), with the arguments as the body
//! - **What stays in the harness:** showing the question and waiting for the human, validating the progress, and
//!   checking unread mail, running shells and a pending restart before an end; the toolbox never decides these
//! - **The answer:** a text, shown as it is; `ok` false is the harness's refusal (or "interrupted: the human gave
//!   no answer" for a question), shown through `refusal_text`
//! - **`output-show`** does not move: direct output (backlog item 084235) retires it

use serde_json::{json, Map, Value};

use super::agents::{optional, refusal_text, text};
use super::{Outcome, Param, Tool};

/// how a body goes up under its kind and its answer comes back (`ok`, `body`): the ask channel, or a stand-in in a test
type UpKind<'a> = &'a dyn Fn(&str, Value) -> Result<(bool, Value), String>;

fn up(kind: &str, body: Value) -> Result<(bool, Value), String> {
    crate::ask::ask_up(kind, body)
}

pub fn ask_human_tool() -> Tool {
    Tool { name: "ask-human", function: "ask_human", params: vec![Param { name: "request", default: Some(json!("(no request given)")) }], run: run_ask_human }
}

pub fn ask_yes_no_tool() -> Tool {
    Tool { name: "ask-yes-no", function: "ask_yes_no", params: vec![Param { name: "question", default: Some(json!("(no question given)")) }], run: run_ask_yes_no }
}

pub fn progress_tool() -> Tool {
    Tool { name: "set-progress", function: "set_progress", params: ["done", "total", "label", "clear"].into_iter().map(optional).collect(), run: run_progress }
}

pub fn end_tool() -> Tool {
    Tool { name: "end-agent", function: "end_agent", params: ["reason", "keep"].into_iter().map(optional).collect(), run: run_end }
}

fn run_ask_human(args: &Map<String, Value>) -> Result<Outcome, String> {
    ask_human(args, &up)
}

fn run_ask_yes_no(args: &Map<String, Value>) -> Result<Outcome, String> {
    ask_yes_no(args, &up)
}

fn run_progress(args: &Map<String, Value>) -> Result<Outcome, String> {
    progress(args, &up)
}

fn run_end(args: &Map<String, Value>) -> Result<Outcome, String> {
    end(args, &up)
}

/// the answer as a result: a text is shown as it is, a refusal as an error text; a lost channel says `lost`
fn shown(answer: Result<(bool, Value), String>, lost: &str) -> Outcome {
    match answer {
        Ok((true, Value::String(reply))) => reply,
        Ok((true, other)) => other.to_string(),
        Ok((false, body)) => refusal_text(&body),
        Err(why) => format!("error: {why}{lost}"),
    }
    .into()
}

fn ask_human(args: &Map<String, Value>, up: UpKind) -> Result<Outcome, String> {
    let request = args.get("request").and_then(|v| v.as_str()).map_or("(no request given)".to_string(), str::to_string);
    Ok(shown(up("human", json!({"request": request})), " --- the question may have been shown: check before asking again"))
}

/// a yes/no/cancel question: one ask of kind `yes-no`; the answer (`yes`, `no`, `cancel`, or `yes: TEXT`) is shown as it is
fn ask_yes_no(args: &Map<String, Value>, up: UpKind) -> Result<Outcome, String> {
    let question = args.get("question").and_then(|v| v.as_str()).map_or("(no question given)".to_string(), str::to_string);
    Ok(shown(up("yes-no", json!({"question": question})), " --- the question may have been shown: check before asking again"))
}

fn progress(args: &Map<String, Value>, up: UpKind) -> Result<Outcome, String> {
    let clear = args.get("clear").is_some_and(microprotocol_util::pyfmt::truthy);
    let body = if clear {
        json!({"clear": true})
    } else {
        let mut body = Map::new();
        for key in ["done", "total"] {
            if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
                body.insert(key.into(), v.clone());
            }
        }
        if let Some(label) = text(args, "label") {
            body.insert("label".into(), json!(label));
        }
        Value::Object(body)
    };
    Ok(shown(up("progress", body), " --- the bar may not have changed"))
}

fn end(args: &Map<String, Value>, up: UpKind) -> Result<Outcome, String> {
    let mut body = Map::new();
    if let Some(reason) = text(args, "reason") {
        body.insert("reason".into(), json!(reason));
    }
    if args.get("keep").is_some_and(microprotocol_util::pyfmt::truthy) {
        body.insert("keep".into(), json!(true));
    }
    Ok(shown(up("end", Value::Object(body)), " --- the agent may be ending: check before asking again"))
}

#[cfg(test)]
mod tests;
