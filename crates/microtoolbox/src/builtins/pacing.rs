//! `set-pacing` as a built-in (the design: fx-agents-arch's `docs/2026-12-03-tools-in-the-toolbox-design.md`; the
//! pacing wire: fx-microprotocol's `docs/pacing.md`). It moved here from the harness's `tools/pacing.rs`, with its
//! argument checks and result texts unchanged.
//!
//! - **The call** takes exactly one of `policy`, `override` (with `for`) or `back`; anything else is refused here,
//!   and nothing is sent
//! - **The line:** one `line` ask, `{"type": "pacing-set", ...}` as MICA writes it (no `req`: the harness sets it)
//! - **What stays in the harness:** the y/N for every call, the refusal while the human is away, and whether a pacer
//!   exists; the toolbox never approves, and a declined or ended gate comes back as a refusal text
//! - **The answer:** maha's `pacing-answer`, or, with `ok` false, the harness's text

use microprotocol::pacing::Change;
use microprotocol::ui_events::Request;
use microprotocol_util::pyfmt::truthy;
use serde_json::{json, Map, Value};

use super::agents::{ask, kind_of_event, optional, text, up_line, Answer, Up};
use super::{Outcome, Tool};

/// the tool's name
pub const TOOL: &str = "set-pacing";

pub fn tool() -> Tool {
    Tool { name: TOOL, function: "set_pacing", params: ["policy", "override", "for", "back"].into_iter().map(optional).collect(), run }
}

/// the change the arguments ask for, and what it says to the human; a call that is not exactly one form is an error
fn change_of(args: &Map<String, Value>) -> Result<(Change, String), String> {
    let (policy, over, length) = (text(args, "policy"), text(args, "override"), text(args, "for"));
    let back = args.get("back").is_some_and(truthy);
    let mut wire = Map::new();
    let said = match (policy, over, back) {
        (Some(policy), None, false) if length.is_none() => {
            wire.insert("policy".into(), json!(policy));
            format!("policy {policy}")
        }
        (None, Some(over), false) => {
            wire.insert("override".into(), json!(over));
            let length = length.unwrap_or_else(|| "reset".to_string());
            wire.insert("for".into(), json!(length));
            format!("override {over} for {length}")
        }
        (None, None, true) if length.is_none() => {
            wire.insert("back".into(), json!(true));
            "back to the policy".to_string()
        }
        _ => return Err("set-pacing takes exactly one of `policy`, `override` (with `for`) or `back`".into()),
    };
    let change: Change = serde_json::from_value(Value::Object(wire)).map_err(|e| e.to_string())?;
    change.check().map_err(|why| why.to_string())?;
    Ok((change, said))
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    call(args, &up_line)
}

fn call(args: &Map<String, Value>, up: Up) -> Result<Outcome, String> {
    let (change, said) = match change_of(args) {
        Ok(found) => found,
        Err(why) => return Ok(format!("error: {why} --- nothing changed").into()),
    };
    let mut line = serde_json::to_value(change).map_err(|e| e.to_string())?;
    line["type"] = json!("pacing-set");
    Ok(match ask(line, up) {
        Ok(Answer::Event(event)) => match *event {
            Request::PacingAnswer { ok: true, detail, .. } if !detail.is_empty() => format!("pacing set: {said} --- {detail}"),
            Request::PacingAnswer { ok: true, .. } => format!("pacing set: {said} --- the new speed follows in FXMacroscope"),
            Request::PacingAnswer { detail, .. } if !detail.is_empty() => format!("error: the pacing was not changed: {detail}"),
            Request::PacingAnswer { .. } => "error: the pacing was not changed".into(),
            other => format!("error: unexpected answer: {} --- check the pacing in FXMacroscope", kind_of_event(&other)),
        },
        Ok(Answer::Text(shown)) => shown,
        // the harness's refusal says nothing changed; a lost channel may have left it changed
        Err(failed) => failed.says(" --- take the pacing as unchanged (a change needs the human's yes, and only the answer says it was made): \
                                    check FXMacroscope before asking again"),
    }
    .into())
}

#[cfg(test)]
mod tests;
