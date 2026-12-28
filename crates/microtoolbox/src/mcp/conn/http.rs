//! The streamable-HTTP wire of a `Conn` (MCP 2026-07-28, and the 2025
//! revisions' version of it). Every message is its own POST to the one
//! endpoint, on its own thread; what comes back is handed to the connection's
//! `dispatch` as if a server had written it on a pipe.
//!
//! - **Proxy:** the requests go through the session's enforcing proxy, so the
//!   network rules decide which hosts a server may reach. The proxy is given
//!   to the client, never read from the environment: the toolbox is not
//!   sandboxed, and `no_proxy` must not let a server around the rules.
//! - **Headers:** the spec's static `headers` go on every request (they hold
//!   credentials; no message, note or log line shows a value). The client's
//!   own (`Content-Type`, `Accept`, `MCP-Protocol-Version`, `Mcp-Method`,
//!   `Mcp-Name`, `Mcp-Param-*`, `Mcp-Session-Id`) win over a static header of
//!   the same name.
//! - **Answers:** `application/json` is one response (or a batch); a
//!   `text/event-stream` is read event by event until the response to the
//!   request, with any notification before it handled as usual. 202 is the
//!   answer to a notification.
//! - **Sessions:** 2026-07-28 has none. A 2025 server may name one in the
//!   `initialize` answer's `Mcp-Session-Id`; it is sent back on every request
//!   after, a 404 on it means the session ended (the connection is then dead,
//!   and the next call reconnects), and stopping sends a DELETE.
//! - **Redirects** are not followed: a static header would go to wherever the
//!   server says.
//! - **Cancel:** the waiting caller is released at once, and what the server
//!   sends after is dropped at its next event. A thread blocked on a server
//!   that has sent nothing stays until the read timeout.
//! - **`x-mcp-header`:** a tool parameter marked with it is mirrored into an
//!   `Mcp-Param-{name}` header; a tool whose marks break the spec's rules is
//!   left out of the list, with a note.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use microprotocol::mcp::McpTool;
use serde_json::{json, Value};

use super::{lock, Failure, Ring, Shared, Wire, LINE_LIMIT, META_VERSION};
use crate::builtins::helpers::{proxy_note, rule_note};

/// the longest body (or event) read from a server
const BODY_LIMIT: u64 = 32 * 1024 * 1024;
/// how much of an error body is read, and how much of it is quoted
const ERROR_BODY: u64 = 16 * 1024;
const ERROR_QUOTED: usize = 200;
/// the largest integer a header carries (JavaScript's safe range)
const SAFE_INTEGER: i64 = (1 << 53) - 1;

/// where the server is, and how to get there
pub struct Target<'a> {
    pub url: &'a str,
    /// static request headers: names and values, secret
    pub headers: &'a BTreeMap<String, String>,
    /// the session proxy's URL
    pub proxy: &'a str,
    pub connect: Duration,
    /// how long a read waits for the server
    pub read: Duration,
}

/// a tool parameter mirrored into a header
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamHeader {
    /// the property names from the schema root
    path: Vec<String>,
    /// the name after `Mcp-Param-`
    name: String,
}

/// why the server refused a request that carried an OAuth header
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// a 401: the header is not accepted (expired, revoked)
    Unauthorized,
    /// a 403 `insufficient_scope`, with the scope the server challenged
    Scope(Option<String>),
}

pub(super) struct Http {
    agent: ureq2::Agent,
    url: String,
    /// the url as errors show it: no credentials, no query
    shown: String,
    headers: Vec<(String, String)>,
    /// the OAuth `Authorization` value: a secret, never shown; it goes after the static headers
    authorization: Mutex<Option<String>>,
    /// the last refusal that was about the OAuth header, until taken
    denied: Mutex<Option<Denied>>,
    session: Mutex<Option<String>>,
    /// the revision of a connection with no `_meta` on its requests
    version: Mutex<Option<String>>,
    /// per tool, from its last list
    params: Mutex<HashMap<String, Vec<ParamHeader>>>,
    /// the requests in flight, and whether each is cancelled
    inflight: Mutex<HashMap<u64, bool>>,
    pub(super) closed: AtomicBool,
}

impl Http {
    pub(super) fn new(target: &Target) -> Result<Http, String> {
        let parsed = url::Url::parse(target.url).map_err(|e| format!("the server's url is not valid: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(format!("the server's url must be http or https, with a host: {}", shown_url(&parsed)));
        }
        let mut headers = Vec::new();
        for (name, value) in target.headers {
            // never the value: it is a credential
            if !is_token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
                return Err(format!("the header {name:?} is not a valid HTTP header"));
            }
            headers.push((name.clone(), value.clone()));
        }
        let proxy = ureq2::Proxy::new(target.proxy).map_err(|e| format!("the session proxy {} is not usable: {e}", target.proxy))?;
        let mut builder = ureq2::AgentBuilder::new()
            .timeout_connect(target.connect)
            .timeout_read(target.read)
            .timeout_write(target.connect)
            .redirects(0)
            .user_agent(concat!("fx-microtoolbox/", env!("CARGO_PKG_VERSION")))
            .proxy(proxy);
        if let Ok(tls) = native_tls::TlsConnector::new() {
            builder = builder.tls_connector(Arc::new(tls));
        }
        Ok(Http {
            agent: builder.build(),
            url: target.url.to_string(),
            shown: shown_url(&parsed),
            headers,
            authorization: Mutex::new(None),
            denied: Mutex::new(None),
            session: Mutex::new(None),
            version: Mutex::new(None),
            params: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
        })
    }

    /// the `Authorization` value later requests carry (none: the static headers alone); no reconnect
    pub(super) fn set_authorization(&self, value: Option<String>) {
        *lock(&self.authorization) = value;
    }

    /// the refusal about the OAuth header seen since the last call, if any
    pub(super) fn take_denied(&self) -> Option<Denied> {
        lock(&self.denied).take()
    }

    /// the revision a `_meta`-less request is sent under (a 2025 server's)
    pub(super) fn set_version(&self, version: &str) {
        *lock(&self.version) = Some(version.to_string());
    }

    /// the client's own headers for a message
    fn mcp_headers(&self, message: &Value) -> Vec<(String, String)> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let params = message.get("params");
        let modern = params.and_then(|p| p.get("_meta")).and_then(|m| m.get(META_VERSION)).and_then(Value::as_str);
        let mut out = Vec::new();
        match modern {
            Some(version) => {
                out.push(("MCP-Protocol-Version".to_string(), version.to_string()));
                if !method.is_empty() {
                    out.push(("Mcp-Method".to_string(), method.to_string()));
                }
                let name_key = match method {
                    "tools/call" | "prompts/get" => Some("name"),
                    "resources/read" => Some("uri"),
                    _ => None,
                };
                if let Some(name) = name_key.and_then(|k| params?.get(k)?.as_str()) {
                    out.push(("Mcp-Name".to_string(), header_value(name)));
                }
                if method == "tools/call" {
                    out.extend(self.param_headers(params));
                }
            }
            None => {
                if let Some(version) = lock(&self.version).clone() {
                    out.push(("MCP-Protocol-Version".to_string(), version));
                }
            }
        }
        if method != "initialize" {
            if let Some(session) = lock(&self.session).clone() {
                out.push(("Mcp-Session-Id".to_string(), session));
            }
        }
        out
    }

    /// the `Mcp-Param-*` headers of a `tools/call`
    fn param_headers(&self, params: Option<&Value>) -> Vec<(String, String)> {
        let Some(params) = params else { return vec![] };
        let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
        let marks = lock(&self.params).get(tool).cloned().unwrap_or_default();
        marks
            .iter()
            .filter_map(|mark| {
                let mut at = params.get("arguments")?;
                for key in &mark.path {
                    at = at.get(key)?;
                }
                Some((format!("Mcp-Param-{}", mark.name), header_value(&param_text(at)?)))
            })
            .collect()
    }

    /// keep the tools the spec allows, remember how each mirrors into headers
    pub(super) fn accept_tools(&self, tools: Vec<McpTool>, notes: &Mutex<Ring>) -> Vec<McpTool> {
        let mut marks = HashMap::new();
        let mut kept = Vec::new();
        for tool in tools {
            match param_headers_of(&tool.input_schema) {
                Ok(found) => {
                    marks.insert(tool.name.clone(), found);
                    kept.push(tool);
                }
                Err(why) => lock(notes).push(&format!("(http) the tool {} is left out: {why}", tool.name)),
            }
        }
        *lock(&self.params) = marks;
        kept
    }

    /// send a message on its own thread. False when the wire is closed
    pub(super) fn post(&self, shared: &Arc<Shared>, message: &Value) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        let request = message.get("method").and(message.get("id")).and_then(Value::as_u64);
        if let Some(id) = request {
            lock(&self.inflight).insert(id, false);
        }
        let (shared, message) = (Arc::clone(shared), message.clone());
        std::thread::spawn(move || {
            if let Wire::Http(http) = &shared.wire {
                http.exchange(&shared, &message, request);
            }
        });
        true
    }

    /// stop listening for what a request gets
    pub(super) fn cancel(&self, id: u64) {
        if let Some(cancelled) = lock(&self.inflight).get_mut(&id) {
            *cancelled = true;
        }
    }

    fn cancelled(&self, id: u64) -> bool {
        lock(&self.inflight).get(&id).copied().unwrap_or(true)
    }

    /// end the session of a 2025 server, if it gave one: a DELETE, waited for
    /// at most `wait`
    pub(super) fn end_session(&self, wait: Duration) {
        let Some(session) = lock(&self.session).take() else { return };
        let mut request = self.agent.delete(&self.url);
        for (name, value) in &self.headers {
            request = request.set(name, value);
        }
        if let Some(value) = lock(&self.authorization).clone() {
            request = request.set("Authorization", &value);
        }
        request = request.set("Mcp-Session-Id", &session);
        if let Some(version) = lock(&self.version).clone() {
            request = request.set("MCP-Protocol-Version", &version);
        }
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(request.call());
        });
        let _ = rx.recv_timeout(wait);
    }

    /// one message, start to finish; a request that got no answer is failed
    fn exchange(&self, shared: &Arc<Shared>, message: &Value, request: Option<u64>) {
        let outcome = self.round_trip(shared, message, request);
        if let Some(id) = request {
            lock(&self.inflight).remove(&id);
            if let Err(failure) = outcome {
                shared.fail(id, failure);
            }
        } else if let Err(failure) = outcome {
            let method = message.get("method").and_then(Value::as_str).unwrap_or("a reply");
            lock(&shared.ring).push(&format!("(http) {method} was not delivered: {failure}"));
        }
    }

    fn round_trip(&self, shared: &Arc<Shared>, message: &Value, request: Option<u64>) -> Result<(), Failure> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let mut post = self.agent.post(&self.url);
        for (name, value) in &self.headers {
            post = post.set(name, value);
        }
        if let Some(value) = lock(&self.authorization).clone() {
            post = post.set("Authorization", &value);
        }
        post = post.set("Content-Type", "application/json").set("Accept", "application/json, text/event-stream");
        for (name, value) in self.mcp_headers(message) {
            post = post.set(&name, &value);
        }
        let response = match post.send_string(&message.to_string()) {
            Ok(response) => response,
            Err(ureq2::Error::Status(code, response)) => return self.refused(shared, method, request, code, response),
            Err(ureq2::Error::Transport(failure)) => return Err(self.transport_failure(&failure)),
        };
        if method == "initialize" {
            if let Some(session) = response.header("mcp-session-id").filter(|s| !s.is_empty()) {
                *lock(&self.session) = Some(session.to_string());
            }
        }
        let status = response.status();
        if (300..400).contains(&status) {
            return Err(Failure::Http(format!("the server redirected the request (HTTP {status}); set the server's url to where it ends up")));
        }
        let Some(id) = request else { return Ok(()) };
        if status == 202 || status == 204 {
            return Err(Failure::Http(format!("the server answered {status}, with no body, to a request")));
        }
        match response.content_type().to_ascii_lowercase().as_str() {
            "application/json" => self.json_body(shared, response, id),
            "text/event-stream" => self.stream(shared, response, id),
            other => Err(Failure::Http(format!("the server answered with content type {other:?}, not JSON or an event stream"))),
        }
    }

    fn json_body(&self, shared: &Arc<Shared>, response: ureq2::Response, id: u64) -> Result<(), Failure> {
        let mut body = Vec::new();
        response.into_reader().take(BODY_LIMIT + 1).read_to_end(&mut body).map_err(|e| self.read_failure(&e))?;
        if body.len() as u64 > BODY_LIMIT {
            return Err(Failure::Http("the server's answer is longer than the limit".into()));
        }
        let parsed: Value = serde_json::from_slice(&body).map_err(|_| Failure::Http("the server's answer is not JSON".into()))?;
        for message in messages_of(&parsed) {
            shared.dispatch(message);
        }
        if shared.pending_has(id) && !self.cancelled(id) {
            return Err(Failure::Http("the server's answer held no response to the request".into()));
        }
        Ok(())
    }

    fn stream(&self, shared: &Arc<Shared>, response: ureq2::Response, id: u64) -> Result<(), Failure> {
        let outcome = read_events(BufReader::new(response.into_reader()), |data| {
            if self.cancelled(id) {
                return false;
            }
            let Ok(parsed) = serde_json::from_str::<Value>(data) else { return true };
            for message in messages_of(&parsed) {
                shared.dispatch(message);
            }
            shared.pending_has(id)
        });
        if !shared.pending_has(id) || self.cancelled(id) {
            return Ok(());
        }
        match outcome {
            Err(e) => Err(self.read_failure(&e)),
            Ok(()) => Err(Failure::Http("the server's response stream ended before it answered".into())),
        }
    }

    /// the server refused with a status: its JSON-RPC error if the body is
    /// one, else a description
    fn refused(&self, shared: &Arc<Shared>, method: &str, request: Option<u64>, code: u16, response: ureq2::Response) -> Result<(), Failure> {
        self.note_denied(code, response.header("www-authenticate"));
        let mut body = Vec::new();
        let _ = response.into_reader().take(ERROR_BODY).read_to_end(&mut body);
        let body = String::from_utf8_lossy(&body).into_owned();
        if let Some(error) = serde_json::from_str::<Value>(&body).ok().and_then(|v| v.get("error").filter(|e| e.is_object()).cloned()) {
            return match request {
                Some(id) => {
                    shared.dispatch(json!({"jsonrpc": "2.0", "id": id, "error": error}));
                    Ok(())
                }
                None => Err(Failure::Rpc {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: error.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
                    data: Value::Null,
                }),
            };
        }
        if code == 404 && method != "initialize" && lock(&self.session).take().is_some() {
            // the session ended: this connection is over, the next call makes a new one
            if let Some(id) = request {
                shared.fail(id, Failure::Http("the server ended the session (404); the next call reconnects".into()));
            }
            shared.die();
            return Ok(());
        }
        let quoted: String = body.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").chars().take(ERROR_QUOTED).collect();
        let mut text = format!("the server answered HTTP {code}");
        if !quoted.is_empty() {
            text.push_str(&format!(": {quoted}"));
        }
        match code {
            401 | 403 => text.push_str(" (check the server's headers and credentials)"),
            400 | 404 | 405 if matches!(method, "server/discover" | "initialize") => {
                text.push_str(" (if this server uses the older HTTP+SSE transport, this client does not support it)");
            }
            _ => {}
        }
        if code == 403 || code == 407 {
            text.push_str(&rule_note(&self.url, "request", "an HTTP 403 may be the session proxy refusing"));
        }
        Err(Failure::Http(self.redact(text)))
    }

    /// remember a 401, or a 403 that challenges a scope, when the request carried the OAuth header
    fn note_denied(&self, code: u16, challenge: Option<&str>) {
        if lock(&self.authorization).is_none() {
            return;
        }
        let denied = match code {
            401 => Denied::Unauthorized,
            403 if challenge.is_some_and(|c| c.contains("insufficient_scope")) => Denied::Scope(challenge.and_then(challenged_scope)),
            _ => return,
        };
        *lock(&self.denied) = Some(denied);
    }

    fn transport_failure(&self, failure: &ureq2::Transport) -> Failure {
        let kind = failure.kind();
        let mut text = if kind == ureq2::ErrorKind::BadHeader {
            "a configured header is not valid for the request".to_string()
        } else {
            let detail = failure.message().map(|m| format!(": {m}")).unwrap_or_default();
            let source = std::error::Error::source(failure).map(|s| format!(" ({s})")).unwrap_or_default();
            format!("could not reach the server: {kind}{detail}{source}")
        };
        if kind == ureq2::ErrorKind::ProxyConnect || failure.to_string().contains("Proxy failed to connect") {
            text.push_str(&proxy_note(&self.url, "request"));
        }
        Failure::Network(self.redact(text))
    }

    fn read_failure(&self, e: &std::io::Error) -> Failure {
        let timed_out = matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock);
        let text = if timed_out { "the server sent nothing for too long".to_string() } else { format!("reading the server's answer failed: {e}") };
        Failure::Network(self.redact(text))
    }

    /// no credentials or query in anything shown
    fn redact(&self, text: String) -> String {
        text.replace(&self.url, &self.shown)
    }
}

/// the `scope="..."` of a `WWW-Authenticate` challenge
fn challenged_scope(challenge: &str) -> Option<String> {
    let rest = &challenge[challenge.find("scope=")? + 6..];
    let scope = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => rest.split([',', ' ']).next()?,
    };
    Some(scope.to_string()).filter(|s| !s.is_empty())
}

/// the url without credentials, query or fragment
fn shown_url(parsed: &url::Url) -> String {
    let mut shown = parsed.clone();
    shown.set_query(None);
    shown.set_fragment(None);
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.to_string()
}

/// the messages in a parsed body: one, or a batch
fn messages_of(parsed: &Value) -> Vec<Value> {
    match parsed {
        Value::Array(list) => list.iter().filter(|m| m.is_object()).cloned().collect(),
        other if other.is_object() => vec![other.clone()],
        _ => vec![],
    }
}

/// `1*tchar` (RFC 9110)
fn is_token(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// a value as a header carries it: as is when plain, else base64 of its UTF-8
/// in the spec's `=?base64?...?=` form (also a plain value that looks like it)
fn header_value(value: &str) -> String {
    let plain = value.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        && !value.starts_with([' ', '\t'])
        && !value.ends_with([' ', '\t'])
        && !(value.starts_with("=?base64?") && value.ends_with("?="));
    if plain {
        value.to_string()
    } else {
        format!("=?base64?{}?=", base64::engine::general_purpose::STANDARD.encode(value))
    }
}

/// an argument's text, when it is a string, a boolean or a safe integer
fn param_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => n.as_i64().filter(|i| i.abs() <= SAFE_INTEGER).map(|i| i.to_string()),
        _ => None,
    }
}

/// the `x-mcp-header` marks of a tool's input schema, or why they are not
/// valid (the tool is then not used)
fn param_headers_of(schema: &Value) -> Result<Vec<ParamHeader>, String> {
    let mut found = Vec::new();
    let root: &[String] = &[];
    collect_marks(schema, Some(root), &mut found)?;
    let mut seen: Vec<String> = Vec::new();
    for mark in &found {
        let lower = mark.name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(format!("x-mcp-header {:?} is used twice", mark.name));
        }
        seen.push(lower);
    }
    Ok(found)
}

/// `path`: the property chain to this schema when it is statically reachable
/// from the root, else None (under `items`, `oneOf` and the like, where a mark
/// is not allowed)
fn collect_marks(schema: &Value, path: Option<&[String]>, found: &mut Vec<ParamHeader>) -> Result<(), String> {
    let Some(schema) = schema.as_object() else { return Ok(()) };
    if let Some(mark) = schema.get("x-mcp-header") {
        let Some(path) = path.filter(|p| !p.is_empty()) else {
            return Err("x-mcp-header is on a schema that is not a property reachable from the root".into());
        };
        let name = mark.as_str().ok_or("x-mcp-header is not a string")?;
        if !is_token(name) {
            return Err(format!("x-mcp-header {name:?} is not a valid header name"));
        }
        if !matches!(schema.get("type").and_then(Value::as_str), Some("string" | "integer" | "boolean")) {
            return Err(format!("x-mcp-header {name:?} is on a parameter that is not a string, integer or boolean"));
        }
        found.push(ParamHeader { path: path.to_vec(), name: name.to_string() });
    }
    for (key, value) in schema {
        match key.as_str() {
            "properties" => {
                for (property, sub) in value.as_object().into_iter().flatten() {
                    let below = path.map(|p| p.iter().cloned().chain([property.clone()]).collect::<Vec<_>>());
                    collect_marks(sub, below.as_deref(), found)?;
                }
            }
            "items" | "prefixItems" | "oneOf" | "anyOf" | "allOf" | "not" | "if" | "then" | "else" | "additionalProperties"
            | "contains" | "propertyNames" | "unevaluatedProperties" | "unevaluatedItems" => collect_under(value, found)?,
            "$defs" | "definitions" | "patternProperties" | "dependentSchemas" => {
                for sub in value.as_object().into_iter().flat_map(|m| m.values()) {
                    collect_marks(sub, None, found)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// a schema, or a list of them, where a mark is not allowed
fn collect_under(value: &Value, found: &mut Vec<ParamHeader>) -> Result<(), String> {
    match value {
        Value::Array(list) => list.iter().try_for_each(|sub| collect_marks(sub, None, found)),
        other => collect_marks(other, None, found),
    }
}

/// the events of a server-sent event stream, by their `data`: comment lines
/// and the other fields are ignored. `on_event` says whether to go on
fn read_events(mut reader: impl BufRead, mut on_event: impl FnMut(&str) -> bool) -> std::io::Result<()> {
    let (mut data, mut has_data, mut line) = (String::new(), false, Vec::new());
    loop {
        line.clear();
        let n = (&mut reader).take(LINE_LIMIT).read_until(b'\n', &mut line)?;
        if n == 0 {
            if has_data {
                on_event(&data);
            }
            return Ok(());
        }
        if line.last() != Some(&b'\n') && n as u64 >= LINE_LIMIT {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "a line longer than the limit"));
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if text.is_empty() {
            if has_data {
                let more = on_event(&data);
                data.clear();
                has_data = false;
                if !more {
                    return Ok(());
                }
            }
            continue;
        }
        if text.starts_with(':') {
            continue;
        }
        let (field, value) = text.split_once(':').map(|(f, v)| (f, v.strip_prefix(' ').unwrap_or(v))).unwrap_or((text, ""));
        if field == "data" {
            if has_data {
                data.push('\n');
            }
            data.push_str(value);
            has_data = true;
            if data.len() as u64 > BODY_LIMIT {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "an event longer than the limit"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(header: &str) -> String {
        let inner = header.strip_prefix("=?base64?").and_then(|h| h.strip_suffix("?=")).expect("a base64 value");
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(inner).unwrap()).unwrap()
    }

    #[test]
    fn header_values_are_plain_or_base64() {
        assert_eq!(header_value("us-west1"), "us-west1");
        assert_eq!(header_value("a b\tc"), "a b\tc");
        assert_eq!(header_value(""), "");
        assert_eq!(header_value("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?=");
        assert_eq!(header_value(" padded "), "=?base64?IHBhZGRlZCA=?=");
        for odd in ["line1\nline2", "=?base64?literal?=", "tab\t", "\u{7f}", "é"] {
            assert_eq!(decoded(&header_value(odd)), odd);
        }
        // only the whole sentinel form is special
        assert_eq!(header_value("=?base64?literal"), "=?base64?literal");
    }

    #[test]
    fn a_parameter_is_text_when_it_is_a_string_a_boolean_or_a_safe_integer() {
        assert_eq!(param_text(&json!("x")).as_deref(), Some("x"));
        assert_eq!(param_text(&json!(true)).as_deref(), Some("true"));
        assert_eq!(param_text(&json!(-7)).as_deref(), Some("-7"));
        assert_eq!(param_text(&json!(1.5)), None);
        assert_eq!(param_text(&json!(1u64 << 60)), None);
        assert_eq!(param_text(&json!(null)), None);
        assert_eq!(param_text(&json!([1])), None);
    }

    #[test]
    fn marks_are_found_on_reachable_properties() {
        let schema = json!({"type": "object", "properties": {
            "region": {"type": "string", "x-mcp-header": "Region"},
            "query": {"type": "string"},
            "opts": {"type": "object", "properties": {"n": {"type": "integer", "x-mcp-header": "N"}}},
        }});
        let found = param_headers_of(&schema).unwrap();
        assert!(found.contains(&ParamHeader { path: vec!["region".into()], name: "Region".into() }));
        assert!(found.contains(&ParamHeader { path: vec!["opts".into(), "n".into()], name: "N".into() }));
        assert_eq!(found.len(), 2);
        assert_eq!(param_headers_of(&json!({})).unwrap(), vec![]);
    }

    #[test]
    fn marks_that_break_the_rules_are_refused() {
        let on = |sub: Value| json!({"type": "object", "properties": {"a": sub}});
        let bad = [
            on(json!({"type": "number", "x-mcp-header": "A"})),
            on(json!({"x-mcp-header": "A"})),
            on(json!({"type": "string", "x-mcp-header": ""})),
            on(json!({"type": "string", "x-mcp-header": "A B"})),
            on(json!({"type": "string", "x-mcp-header": "A\r\nB"})),
            on(json!({"type": "string", "x-mcp-header": 5})),
            on(json!({"type": "array", "items": {"type": "string", "x-mcp-header": "A"}})),
            on(json!({"oneOf": [{"type": "string", "x-mcp-header": "A"}]})),
            json!({"type": "object", "properties": {"a": {"type": "string", "x-mcp-header": "A"}, "b": {"type": "string", "x-mcp-header": "a"}}}),
            json!({"type": "string", "x-mcp-header": "Root"}),
        ];
        for schema in bad {
            assert!(param_headers_of(&schema).is_err(), "{schema}");
        }
    }

    fn events(text: &str) -> Vec<String> {
        let mut seen = Vec::new();
        read_events(text.as_bytes(), |data| {
            seen.push(data.to_string());
            true
        })
        .unwrap();
        seen
    }

    #[test]
    fn events_are_their_data_lines() {
        assert_eq!(events(": a comment\n\nid: 1\nevent: message\ndata: {\"a\":1}\n\ndata:two\ndata: lines\n\n"), vec!["{\"a\":1}", "two\nlines"]);
        // the last event needs no blank line; CRLF is fine
        assert_eq!(events("data: x\r\n\r\ndata: y"), vec!["x", "y"]);
        assert!(events(":\n\n\n").is_empty());
    }

    #[test]
    fn reading_events_stops_when_told_to() {
        let mut count = 0;
        read_events("data: a\n\ndata: b\n\ndata: c\n\n".as_bytes(), |_| {
            count += 1;
            count < 2
        })
        .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn a_url_is_shown_without_credentials_or_query() {
        let parsed = url::Url::parse("https://user:pw@host.example/mcp?key=SECRET#f").unwrap();
        assert_eq!(shown_url(&parsed), "https://host.example/mcp");
    }

    #[test]
    fn header_names_are_tokens() {
        assert!(is_token("X-Api-Key") && is_token("a.b_c"));
        assert!(!is_token("") && !is_token("a b") && !is_token("a:b") && !is_token("é"));
    }

    fn http_with(headers: &[(&str, &str)]) -> Result<Http, String> {
        let headers: BTreeMap<String, String> = headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Http::new(&Target { url: "http://127.0.0.1:9/mcp?k=s", headers: &headers, proxy: "http://127.0.0.1:9", connect: Duration::from_secs(1), read: Duration::from_secs(1) })
    }

    #[test]
    fn the_challenged_scope_is_read_quoted_or_unquoted_and_none_when_absent() {
        assert_eq!(challenged_scope(r#"Bearer error="insufficient_scope", scope="a b""#).as_deref(), Some("a b"));
        assert_eq!(challenged_scope("Bearer error=insufficient_scope, scope=files.read").as_deref(), Some("files.read"));
        assert_eq!(challenged_scope("Bearer error=insufficient_scope scope=files.read other=1").as_deref(), Some("files.read"));
        assert_eq!(challenged_scope(r#"Bearer error="insufficient_scope""#), None);
        assert_eq!(challenged_scope(r#"Bearer scope="""#), None);
    }

    #[test]
    fn a_refusal_is_noted_only_for_a_request_that_carried_the_header_and_only_when_about_it() {
        let http = http_with(&[]).unwrap();
        // no header set: nothing is noted
        http.note_denied(401, None);
        assert_eq!(http.take_denied(), None);
        http.set_authorization(Some("Bearer t".into()));
        // no challenge: a 403 is not a scope refusal
        http.note_denied(403, None);
        assert_eq!(http.take_denied(), None);
        http.note_denied(403, Some(r#"Bearer error="other""#));
        assert_eq!(http.take_denied(), None);
        http.note_denied(500, Some("Bearer error=insufficient_scope"));
        assert_eq!(http.take_denied(), None);
        http.note_denied(401, None);
        assert_eq!(http.take_denied(), Some(Denied::Unauthorized));
        assert_eq!(http.take_denied(), None, "taken once");
        http.note_denied(403, Some(r#"Bearer error="insufficient_scope", scope="a""#));
        assert_eq!(http.take_denied(), Some(Denied::Scope(Some("a".into()))));
        http.note_denied(403, Some(r#"Bearer error="insufficient_scope""#));
        assert_eq!(http.take_denied(), Some(Denied::Scope(None)));
    }

    #[test]
    fn a_target_is_checked_and_a_bad_header_never_shows_its_value() {
        assert!(http_with(&[("X-Key", "secret")]).is_ok());
        let bad = http_with(&[("X-Key", "se\ncret")]).err().unwrap();
        assert!(bad.contains("X-Key") && !bad.contains("cret"), "{bad}");
        assert!(http_with(&[("X Key", "v")]).is_err());
        let headers = BTreeMap::new();
        let target = |url| Http::new(&Target { url, headers: &headers, proxy: "http://127.0.0.1:9", connect: Duration::from_secs(1), read: Duration::from_secs(1) });
        assert!(target("ftp://example.com/").err().unwrap().contains("http or https"));
        assert!(target("not a url").is_err());
    }

    #[test]
    fn a_challenge_gives_its_scope_quoted_or_not() {
        assert_eq!(challenged_scope(r#"Bearer error="insufficient_scope", scope="a b""#), Some("a b".into()));
        assert_eq!(challenged_scope("Bearer error=insufficient_scope, scope=read"), Some("read".into()));
        assert_eq!(challenged_scope("Bearer error=insufficient_scope"), None);
        assert_eq!(challenged_scope(r#"Bearer scope="""#), None);
    }

    #[test]
    fn the_message_decides_the_headers() {
        let http = http_with(&[]).unwrap();
        let tools = vec![McpTool {
            name: "t".into(),
            title: None,
            description: None,
            input_schema: json!({"type": "object", "properties": {"r": {"type": "string", "x-mcp-header": "Region"}}}),
            annotations: None,
        }];
        let notes = Mutex::new(Ring::default());
        assert_eq!(http.accept_tools(tools, &notes).len(), 1);
        let call = json!({"method": "tools/call", "params": {"name": "t", "arguments": {"r": "世界"},
                          "_meta": {META_VERSION: "2026-07-28"}}});
        let headers: HashMap<String, String> = http.mcp_headers(&call).into_iter().collect();
        assert_eq!(headers["MCP-Protocol-Version"], "2026-07-28");
        assert_eq!(headers["Mcp-Method"], "tools/call");
        assert_eq!(headers["Mcp-Name"], "t");
        assert_eq!(decoded(&headers["Mcp-Param-Region"]), "世界");
        assert!(!headers.contains_key("Mcp-Session-Id"));
        // a 2025 server: its revision and session, on everything but `initialize`
        http.set_version("2025-11-25");
        *lock(&http.session) = Some("abc".into());
        let plain: HashMap<String, String> = http.mcp_headers(&json!({"method": "tools/list"})).into_iter().collect();
        assert_eq!((plain["MCP-Protocol-Version"].as_str(), plain["Mcp-Session-Id"].as_str()), ("2025-11-25", "abc"));
        assert!(!http.mcp_headers(&json!({"method": "initialize"})).iter().any(|(n, _)| n == "Mcp-Session-Id"));
        assert!(!plain.contains_key("Mcp-Method"));
    }
}
