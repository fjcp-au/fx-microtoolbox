//! The ask channel (docs/technical-design.md, "The ask channel"): how a built-in that needs its harness
//! (`ask-human`, `end-agent`, a slash command's tool) talks to it.
//!
//! - `--serve` makes a socketpair for the call, keeps one end and gives the other to the runner as fd 3
//!   ([`ASK_FD`]), which the runner's built-in child inherits
//! - the built-in writes one JSON line `{"kind": ..., "body": ...}`; `--serve` sends it up as [`ToolsUp::Ask`] with the
//!   call's id, and the harness's [`ToolsDown::Answer`] goes down as `{"ok": ..., "body": ...}`
//! - there is no timeout here: the answer, or the end of the call, ends the wait
//! - only calls of a tool that may ask get the pair ([`may_ask`]); the harness checks each ask again

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use microprotocol::tool_ask::{AskKind, CommandEntry, ToolsUp, HARNESS_COMMAND_TOOL, TOOL_ASKS};
use serde_json::{json, Value};

pub use microprotocol::tool_ask::ASK_FD;

/// the asks of the calls in flight: the toolbox's end of each call's socket, by the call's id
#[derive(Default)]
pub struct Asks {
    open: Mutex<HashMap<u64, UnixStream>>,
}

/// keep fd 3 occupied (a `/dev/null` placeholder, close-on-exec) when nothing else holds it, so no spawn
/// of ours (its own pipes) ever lands on fd 3 and the child's `dup2` onto 3 replaces only the child's copy;
/// true when fd 3 is held afterwards
pub fn reserve_ask_fd() -> bool {
    // SAFETY: plain fd calls on descriptors this function opens or probes
    unsafe {
        if libc::fcntl(ASK_FD, libc::F_GETFD) >= 0 {
            return true;
        }
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null < 0 {
            return false;
        }
        // the lowest free descriptor may be fd 3 itself: keep it (it is close-on-exec already)
        if null == ASK_FD {
            return true;
        }
        let held = libc::dup2(null, ASK_FD);
        libc::close(null);
        if held != ASK_FD {
            return false;
        }
        let flags = libc::fcntl(ASK_FD, libc::F_GETFD);
        flags >= 0 && libc::fcntl(ASK_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC) >= 0
    }
}

/// whether a call of `tool` gets the ask channel: a tool of the fixed table, or one of the commands the
/// harness sent
pub fn may_ask(tool: &str, commands: &[CommandEntry]) -> bool {
    tool == HARNESS_COMMAND_TOOL || TOOL_ASKS.iter().any(|(name, ..)| *name == tool) || commands.iter().any(|c| c.name == tool)
}

/// the request of a call of a command tool, as the runner gets it: the `harness-command` built-in, with the tool's
/// name as its `command` and the call's arguments as its `arguments`; `None` for any other tool. The arguments are
/// checked against the command's schema first (an object; the required keys; the keys and types the schema
/// names), and a bad call is the `Err` text, which the call answers as its error
pub fn command_request(request: &Value, commands: &[CommandEntry]) -> Option<Result<Value, String>> {
    let (name, entry) = request["tool"].as_str().and_then(|name| Some((name, commands.iter().find(|c| c.name == name)?)))?;
    let arguments = request.get("args").filter(|a| !a.is_null()).cloned().unwrap_or_else(|| json!({}));
    if let Err(why) = check_arguments(&entry.schema, &arguments) {
        return Some(Err(format!("/{name}: {why}")));
    }
    let mut rewritten = request.clone();
    rewritten["tool"] = json!(HARNESS_COMMAND_TOOL);
    rewritten["args"] = json!({"command": name, "arguments": arguments});
    Some(Ok(rewritten))
}

/// the arguments against an object schema: the shape the harness would refuse anyway, caught before the ask
fn check_arguments(schema: &Value, arguments: &Value) -> Result<(), String> {
    let Value::Object(given) = arguments else {
        return Err("the arguments must be an object".into());
    };
    for key in schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if !given.contains_key(key) {
            return Err(format!("missing required argument `{key}`"));
        }
    }
    let properties = schema["properties"].as_object();
    for (key, value) in given {
        match properties.and_then(|p| p.get(key)) {
            Some(property) => check_value(key, property, value)?,
            None if properties.is_some() && schema["additionalProperties"] == json!(false) => return Err(format!("unknown argument `{key}`")),
            None => {}
        }
    }
    Ok(())
}

fn check_value(key: &str, property: &Value, value: &Value) -> Result<(), String> {
    let types: Vec<&str> = match &property["type"] {
        Value::String(t) => vec![t.as_str()],
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let fits = |t: &&str| match *t {
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|f| f.fract() == 0.0),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => true,
    };
    if !types.is_empty() && !types.iter().any(fits) {
        return Err(format!("argument `{key}` must be of type {}", types.join(" or ")));
    }
    match property["enum"].as_array() {
        Some(allowed) if !allowed.contains(value) => Err(format!("argument `{key}` is not one of the allowed values")),
        _ => Ok(()),
    }
}

/// one ask line of a built-in, as the frame that goes up; a line that is not a JSON object goes up as
/// `unknown` with no body, for the harness to refuse
fn ask_frame(call_id: u64, line: &str) -> Option<Value> {
    let Ok(Value::Object(mut ask)) = serde_json::from_str::<Value>(line.trim()) else {
        return serde_json::to_value(ToolsUp::Ask { call_id, kind: AskKind::Unknown, body: Value::Null }).ok();
    };
    let kind = serde_json::from_value(ask.remove("kind").unwrap_or(Value::Null)).unwrap_or(AskKind::Unknown);
    let body = ask.remove("body").unwrap_or(Value::Null);
    serde_json::to_value(ToolsUp::Ask { call_id, kind, body }).ok()
}

/// the line a built-in reads for an answer
fn answer_line(ok: bool, body: &Value) -> String {
    json!({"ok": ok, "body": body}).to_string()
}

/// the built-in's side: one ask on the channel the runner gave it as fd 3, and the harness's answer
/// (`ok`, `body`). Marks fd 3 close-on-exec first, so nothing the built-in starts inherits it. An error says
/// the channel is missing (the built-in was not run by a harness) or dropped
pub fn ask_up(kind: &str, body: Value) -> Result<(bool, Value), String> {
    ask_up_on(ASK_FD, kind, body)
}

/// [`ask_up`] on a given fd: it must be open and a socket, else there is no channel (a one-shot run may hold
/// something unrelated on fd 3)
fn ask_up_on(fd: i32, kind: &str, body: Value) -> Result<(bool, Value), String> {
    use std::os::fd::FromRawFd;
    let none = || "no channel to the harness (this tool runs only under one)".to_string();
    // SAFETY: fcntl and fstat on a number only read or set flags, and fill the struct they are given; a closed fd answers -1
    let stream = unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(none());
        }
        let mut stat: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut stat) != 0 || stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return Err(none());
        }
        libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        // SAFETY: it is an open socket; ManuallyDrop leaves it open for the process to end
        std::mem::ManuallyDrop::new(UnixStream::from_raw_fd(fd))
    };
    ask_on(&stream, kind, body)
}

/// [`ask_up`] on a given stream
fn ask_on(stream: &UnixStream, kind: &str, body: Value) -> Result<(bool, Value), String> {
    let mut line = json!({"kind": kind, "body": body}).to_string();
    line.push('\n');
    (&*stream).write_all(line.as_bytes()).map_err(|e| format!("the channel to the harness is closed: {e}"))?;
    let mut answer = String::new();
    match BufReader::new(stream).read_line(&mut answer) {
        Ok(n) if n > 0 => {}
        _ => return Err("the harness dropped the channel before it answered".into()),
    }
    let answer: Value = serde_json::from_str(answer.trim()).map_err(|e| format!("an unreadable answer from the harness: {e}"))?;
    Ok((answer["ok"].as_bool().unwrap_or(false), answer["body"].clone()))
}

impl Asks {
    /// make the socket for the call `call_id`: the end for its runner comes back, and each ask line read
    /// from the other goes to `up` as a frame
    pub fn open(&self, call_id: u64, up: impl Fn(Value) + Send + 'static) -> std::io::Result<OwnedFd> {
        let (ours, theirs) = UnixStream::pair()?;
        let reading = ours.try_clone()?;
        self.lock().insert(call_id, ours);
        std::thread::spawn(move || {
            for line in BufReader::new(reading).lines() {
                let Ok(line) = line else { return };
                if let Some(frame) = ask_frame(call_id, &line) {
                    up(frame);
                }
            }
        });
        Ok(theirs.into())
    }

    /// the harness's answer to the call's ask: written to the built-in; nothing if the call has ended
    pub fn answer(&self, call_id: u64, ok: bool, body: &Value) {
        // written outside the lock: a built-in that never reads must not block the control thread's other calls
        let socket = self.lock().get(&call_id).and_then(|socket| socket.try_clone().ok());
        if let Some(mut socket) = socket {
            let _ = socket.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = writeln!(socket, "{}", answer_line(ok, body));
        }
    }

    /// the call has ended (or is cancelled): the built-in, if it still reads, sees the end of the file
    pub fn close(&self, call_id: u64) {
        if let Some(socket) = self.lock().remove(&call_id) {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, UnixStream>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests;
