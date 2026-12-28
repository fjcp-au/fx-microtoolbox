//! `run-shell`, `shell-wait` and `shell-interrupt` on the agent's own shells: the tool's request in, the exec reply out.
//!
//! - **In:** the `request` of an `exec` (`tool` `run-shell`, `args`, `sandboxed`, `cwd`) becomes a
//!   [`Job`] for the [`holder`](crate::holder); each argument is checked here, so a bad one is an error
//!   reply and no shell is touched
//! - **Out:** the holder's `shell-result` and `shell-refused` lines become the reply a runner gives
//!   (`ok`, `result`, and `cwd` or `cwd_outside`; or `ok` false with an `error`)
//! - **The text:** the command's output; a failure adds its exit status; a command that outlived its
//!   timeout adds a note saying where it runs on and how to collect or stop it

use std::time::Duration;

use serde_json::{json, Value};

use microprotocol as tp;
use microprotocol_util as tpu;
use microprotocol_util::pyfmt::repr_str;

use crate::holder::Job;

/// the tools that run on the holder
pub const TOOLS: [&str; 3] = ["run-shell", "shell-wait", "shell-interrupt"];
/// the longest `timeout` taken, in seconds (a day)
const TIMEOUT_MAX: i64 = 86_400;
/// the timeout when the call gives none, in seconds
const TIMEOUT_DEFAULT: i64 = 60;

/// the job a `run-shell` request asks for, its answer to go to `call`
pub fn job(request: &Value, call: &str) -> Result<Job, String> {
    let args = request.get("args").and_then(Value::as_object).cloned().unwrap_or_default();
    let command = args.get("command").and_then(Value::as_str).unwrap_or("");
    if command.trim().is_empty() {
        return Err("run-shell needs a command".into());
    }
    let timeout = tp::int_arg(&args, "timeout", TIMEOUT_DEFAULT).map_err(|e| format!("ValueError: {e}"))?;
    if timeout < 0 {
        return Err("timeout must not be negative".into());
    }
    let text = |key: &str| args.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    let count = |key: &str| -> Result<Option<u64>, String> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_u64()
                .filter(|n| *n > 0)
                .map(Some)
                .ok_or_else(|| format!("{key} must be a positive whole number")),
        }
    };
    let flag = |key: &str| args.get(key).and_then(Value::as_bool).unwrap_or(false);
    if args.get("whole").is_some_and(|w| !w.is_null() && !w.is_boolean()) {
        return Err("whole must be true or false".into());
    }
    // as the runner does: a bad cwd is an error, and running at the root instead would hide a harness bug
    let cwd = match request.get("cwd") {
        None | Some(Value::Null) => tpu::workdir::ROOT.to_string(),
        Some(Value::String(c)) => tpu::workdir::normalise(c).ok_or_else(|| {
            format!("ValueError: cwd must be a path relative to the microspace root, inside it: {}", repr_str(c))
        })?,
        Some(_) => return Err("ValueError: cwd must be a string".into()),
    };
    // absent means sandboxed: the host shell is only for a call the human approved
    let sandboxed = match request.get("sandboxed") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("ValueError: sandboxed must be a boolean".into()),
    };
    Ok(Job {
        call: call.into(),
        command: command.into(),
        cwd,
        // `shell` names a shell as `name` does, and wins when both are given
        name: text("shell").or_else(|| text("name")),
        sandboxed,
        timeout: Duration::from_secs(timeout.min(TIMEOUT_MAX) as u64),
        filter: text("filter"),
        head: count("head")?,
        tail: count("tail")?,
        resume: flag("resume"),
        whole: flag("whole"),
    })
}

/// the shell and the timeout a `shell-wait` or `shell-interrupt` request asks for; `default_secs` is the
/// timeout when it gives none
pub fn wait_args(request: &Value, tool: &str, default_secs: i64) -> Result<(String, Duration), String> {
    let args = request.get("args").and_then(Value::as_object).cloned().unwrap_or_default();
    let shell = args.get("shell").and_then(Value::as_str).filter(|s| !s.is_empty());
    let Some(shell) = shell else {
        return Err(format!("{tool} needs a shell: its id or its name"));
    };
    let timeout = tp::int_arg(&args, "timeout", default_secs).map_err(|e| format!("ValueError: {e}"))?;
    if timeout < 0 {
        return Err("timeout must not be negative".into());
    }
    Ok((shell.to_owned(), Duration::from_secs(timeout.min(TIMEOUT_MAX) as u64)))
}

/// the exec reply for a `shell-result` line; `note` (a line of the harness's own, like a failed
/// `resume`) goes after the text
pub fn reply(line: &Value, note: Option<&str>) -> Value {
    let mut text = String::new();
    let dropped = line["dropped"].as_u64().unwrap_or(0);
    if dropped > 0 {
        text.push_str(&format!("[{dropped} bytes dropped before this output]\n"));
    }
    text.push_str(line["output"].as_str().unwrap_or(""));
    let shell = shell_name(line);
    let state = line["state"].as_str().unwrap_or("done");
    let mut reply = json!({"ok": true});
    match state {
        "done" => {
            let status = line["status"].as_i64().unwrap_or(0);
            if status != 0 {
                add_line(&mut text, &format!("exit status {status}"));
            }
            if let Some(cwd) = line["cwd"].as_str() {
                reply["cwd"] = json!(cwd);
            } else if let Some(outside) = line["cwd_outside"].as_str() {
                reply["cwd_outside"] = json!(outside);
            }
        }
        other => {
            let what = if other == "queued" { "still queued" } else { "still running" };
            add_line(
                &mut text,
                &format!("{what} in shell {shell}: shell-wait on it to collect the rest, shell-interrupt to stop it"),
            );
        }
    }
    if let Some(note) = note {
        add_line(&mut text, note);
    }
    reply["result"] = json!(text);
    reply
}

/// the exec reply for a `shell-refused` line
pub fn refusal(line: &Value) -> Value {
    refusal_of(line, "run-shell")
}

/// [`refusal`] for `tool`
pub fn refusal_of(line: &Value, tool: &str) -> Value {
    let detail = line["detail"].as_str().filter(|d| !d.is_empty());
    let reason = line["reason"].as_str().unwrap_or("other");
    json!({"ok": false, "error": format!("{tool}: {}", detail.unwrap_or(reason))})
}

/// what a line from the holder's sink answers: the exec's id (from the call `exec-<id>`) and its reply;
/// none for a line of another call or of no known shape. `note` goes to a result only
#[cfg(test)]
pub fn answer(line: &Value, note: Option<&str>) -> Option<(u64, Value)> {
    answer_of(line, note, "run-shell")
}

/// [`answer`] for `tool`: its refusals name it
pub fn answer_of(line: &Value, note: Option<&str>, tool: &str) -> Option<(u64, Value)> {
    let id = line["call"].as_str()?.strip_prefix("exec-")?.parse::<u64>().ok()?;
    match line["type"].as_str()? {
        "shell-refused" => Some((id, refusal_of(line, tool))),
        "shell-result" => Some((id, reply(line, note))),
        _ => None,
    }
}

/// how a note names the shell: its label with the id, or the id
fn shell_name(line: &Value) -> String {
    let id = line["shell"].as_str().unwrap_or("?");
    match line["label"].as_str() {
        Some(label) => format!("{label} ({id})"),
        None => id.to_owned(),
    }
}

/// `line` after `text`, on a line of its own
fn add_line(text: &mut String, line: &str) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(line);
}

#[cfg(test)]
mod tests;
