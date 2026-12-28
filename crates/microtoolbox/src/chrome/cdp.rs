//! A minimal Chrome DevTools Protocol client over `--remote-debugging-pipe`: JSON messages, each
//! ended by a NUL byte, on one stream to Chrome and one from it. Raw `serde_json`, no CDP crate.
//!
//! Only an allow-list of methods can be sent (`ALLOWED`): page navigation and the accessibility
//! tree, input events, screenshots and tab management. There is no script evaluation, no cookie,
//! storage or network-body method, and `call` refuses any other method before it is written.
//!
//! A reader thread splits the stream and hands every reply and event to the caller's channel,
//! except the ones that cannot wait for a caller: it answers each paused main-frame request
//! (`Fetch.requestPaused`) itself, continuing it or failing it by the host rules in `State`, and
//! it closes a popup the moment it appears. So a click that navigates after the tool call has
//! returned is still held.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::policy::{host_of, same_host, Config};

/// every CDP method this client will send
pub const ALLOWED: &[&str] = &[
    "Target.createTarget", "Target.attachToTarget", "Target.getTargets", "Target.closeTarget", "Target.setDiscoverTargets",
    "Page.enable", "Page.navigate", "Page.captureScreenshot", "Page.getLayoutMetrics", "Page.getNavigationHistory",
    "Page.navigateToHistoryEntry", "Page.bringToFront", "Page.stopLoading", "Page.getFrameTree",
    "Accessibility.enable", "Accessibility.getFullAXTree", "Accessibility.getPartialAXTree",
    "DOM.getDocument", "DOM.getOuterHTML", "DOM.scrollIntoViewIfNeeded", "DOM.getBoxModel", "DOM.describeNode", "DOM.focus",
    "DOM.getNodeForLocation",
    "Input.dispatchMouseEvent", "Input.dispatchKeyEvent", "Input.insertText",
    "Browser.getVersion", "Browser.getWindowForTarget", "Browser.setDownloadBehavior", "Browser.close",
    "Fetch.enable", "Fetch.disable", "Fetch.continueRequest", "Fetch.failRequest",
];

pub const CALL_TIMEOUT: Duration = Duration::from_secs(20);

/// what the reader thread needs to judge a paused request or a new tab, kept in step by the broker
#[derive(Default)]
pub struct State {
    pub config: Config,
    /// hosts a human approved (a `chrome-open` on them) in this browser's life
    pub approved: Vec<String>,
    /// the flat session of each of our tabs -> its target id (the main frame's id)
    pub sessions: HashMap<String, String>,
    /// the target ids of the tabs the agent opened
    pub ours: HashSet<String>,
    /// what happened that the agent should be told with its next result
    pub notes: Vec<String>,
    /// the flat sessions whose last main-frame request was failed: the tab shows no approved page until
    /// the next main-frame request that goes through
    pub blocked: HashSet<String>,
}

impl State {
    pub fn host_ok(&self, host: &str) -> bool {
        self.config.allows(host) || self.approved.iter().any(|a| same_host(a, host))
    }

    /// whether to let a paused request go on; a held one is noted. `Some(false)` is a request to fail
    pub fn judge_request(&mut self, session: &str, params: &Value) -> bool {
        let frame = params["frameId"].as_str().unwrap_or("");
        let main = self.sessions.get(session).is_some_and(|t| t == frame);
        let url = params["request"]["url"].as_str().unwrap_or("");
        if !main {
            // a subframe, or a tab that is not ours: only a deny-listed host is refused (in any frame)
            if let Some(why) = url::Url::parse(url).ok().and_then(|u| self.config.denied(&u)) {
                self.notes.push(format!("held: a frame of the page tried to load {url} --- {why}"));
                return false;
            }
            return true;
        }
        let verdict = self.judge_main(url);
        match &verdict {
            Ok(()) => {
                self.blocked.remove(session);
            }
            Err(note) => {
                self.notes.push(note.clone());
                self.blocked.insert(session.to_string());
            }
        }
        verdict.is_ok()
    }

    /// a main-frame navigation: Ok to let it go on, or the note saying why it is held
    fn judge_main(&self, url: &str) -> Result<(), String> {
        let Ok(parsed) = url::Url::parse(url) else {
            return Err(format!("held: a navigation to {url:?} (not a URL)"));
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!("held: a navigation to a {:?} URL", parsed.scheme()));
        }
        let host = parsed.host_str().unwrap_or("").to_lowercase();
        if let Some(why) = self.config.denied(&parsed) {
            return Err(format!("held: the page went to {url} --- {why}"));
        }
        if self.host_ok(&host) {
            return Ok(());
        }
        Err(format!("held: the page tried to go to {url}, a host not yet approved ({host}); going on needs a new chrome-open call, which a human approves"))
    }
}

struct Shared {
    writer: Mutex<Box<dyn Write + Send>>,
    next: AtomicU64,
    state: Mutex<State>,
}

impl Shared {
    fn send(&self, method: &str, params: Value, session: Option<&str>) -> Result<u64, String> {
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        let mut bytes = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
        bytes.push(0);
        let mut w = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        w.write_all(&bytes).and_then(|_| w.flush()).map_err(|e| format!("Chrome is gone ({e})"))?;
        Ok(id)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub struct Cdp {
    shared: Arc<Shared>,
    rx: Receiver<Value>,
    seen: VecDeque<Value>,
}

impl Cdp {
    /// start the reader thread over Chrome's output stream
    pub fn new(writer: Box<dyn Write + Send>, mut reader: Box<dyn Read + Send>) -> Cdp {
        let shared = Arc::new(Shared { writer: Mutex::new(writer), next: AtomicU64::new(0), state: Mutex::new(State::default()) });
        let (tx, rx) = mpsc::channel();
        let theirs = Arc::clone(&shared);
        std::thread::spawn(move || {
            let (mut buf, mut chunk) = (Vec::new(), vec![0u8; 65536]);
            loop {
                let n = match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(i) = buf.iter().position(|&b| b == 0) {
                    let msg: Vec<u8> = buf.drain(..=i).collect();
                    let Ok(v) = serde_json::from_slice::<Value>(&msg[..msg.len() - 1]) else { continue };
                    if handle_event(&theirs, &v) && tx.send(v).is_err() {
                        return;
                    }
                }
            }
        });
        Cdp { shared, rx, seen: VecDeque::new() }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.shared.state()
    }

    /// send one allow-listed method and wait for its reply
    pub fn call(&mut self, method: &str, params: Value, session: Option<&str>) -> Result<Value, String> {
        self.call_with_timeout(method, params, session, CALL_TIMEOUT)
    }

    /// as `call`, waiting at most `timeout` for the reply
    pub fn call_with_timeout(&mut self, method: &str, params: Value, session: Option<&str>, timeout: Duration) -> Result<Value, String> {
        if !ALLOWED.contains(&method) {
            return Err(format!("the CDP method {method} is not on the allow-list"));
        }
        let id = self.shared.send(method, params, session)?;
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let msg = match self.rx.recv_timeout(left) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => return Err(format!("{method}: Chrome did not answer in {} s", timeout.as_secs_f32())),
                Err(RecvTimeoutError::Disconnected) => return Err("Chrome has closed".into()),
            };
            if msg["id"] == json!(id) {
                return match msg.get("error") {
                    Some(e) => Err(format!("{method}: {}", e["message"].as_str().unwrap_or("an error"))),
                    None => Ok(msg["result"].clone()),
                };
            }
            self.keep(msg);
        }
    }

    fn keep(&mut self, msg: Value) {
        if msg.get("method").is_some() {
            self.seen.push_back(msg);
            if self.seen.len() > 2000 {
                self.seen.pop_front();
            }
        }
    }

    /// forget the events so far: call before an action whose events are waited for
    pub fn clear_events(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            self.keep(m);
        }
        self.seen.clear();
    }

    /// the first event of this name that `accept` takes, already seen or yet to come
    pub fn wait_event(&mut self, name: &str, accept: impl Fn(&Value) -> bool, timeout: Duration) -> Option<Value> {
        if let Some(i) = self.seen.iter().position(|m| m["method"] == name && accept(m)) {
            return self.seen.remove(i);
        }
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let msg = self.rx.recv_timeout(left).ok()?;
            if msg["method"] == name && accept(&msg) {
                return Some(msg);
            }
            self.keep(msg);
        }
    }

    /// whether Chrome's stream is still open
    pub fn alive(&mut self) -> bool {
        loop {
            match self.rx.try_recv() {
                Ok(m) => self.keep(m),
                Err(mpsc::TryRecvError::Empty) => return true,
                Err(mpsc::TryRecvError::Disconnected) => return false,
            }
        }
    }
}

/// act on an event that cannot wait for a caller; true when it should also reach the caller
fn handle_event(shared: &Shared, msg: &Value) -> bool {
    let session = msg["sessionId"].as_str().unwrap_or("");
    match msg["method"].as_str() {
        Some("Fetch.requestPaused") => {
            let params = &msg["params"];
            let request = params["requestId"].as_str().unwrap_or("");
            let go = shared.state().judge_request(session, params);
            let _ = if go {
                shared.send("Fetch.continueRequest", json!({"requestId": request}), Some(session))
            } else {
                shared.send("Fetch.failRequest", json!({"requestId": request, "errorReason": "BlockedByClient"}), Some(session))
            };
            false
        }
        Some("Target.targetCreated") => {
            let info = &msg["params"]["targetInfo"];
            let (id, opener) = (info["targetId"].as_str().unwrap_or(""), info["openerId"].as_str().unwrap_or(""));
            let popup = info["type"] == "page" && !opener.is_empty() && !shared.state().ours.contains(id);
            if popup {
                let url = info["url"].as_str().unwrap_or("");
                let host = host_of(url).unwrap_or_default();
                shared.state().notes.push(format!("a popup was closed unseen{}", if host.is_empty() { String::new() } else { format!(" (it was opening {host})") }));
                let _ = shared.send("Target.closeTarget", json!({"targetId": id}), None);
            }
            true
        }
        _ => true,
    }
}

#[cfg(test)]
pub mod fake {
    //! a fake Chrome for the tests: answers CDP calls from a closure, over real byte streams
    use super::*;
    use std::os::unix::net::UnixStream;

    pub type Log = Arc<Mutex<Vec<(String, Value)>>>;
    pub type Handler = dyn FnMut(&str, &Value, Option<&str>) -> (Value, Vec<Value>) + Send;

    /// a Cdp whose far end is `handler`: it gets (method, params, session) and returns the result and any events to emit
    pub fn cdp(mut handler: Box<Handler>) -> (Cdp, Log) {
        let (mine, theirs) = UnixStream::pair().unwrap();
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        let (mut from_us, mut to_us) = (theirs.try_clone().unwrap(), theirs);
        std::thread::spawn(move || {
            let (mut buf, mut chunk) = (Vec::new(), vec![0u8; 65536]);
            loop {
                let n = match from_us.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                while let Some(i) = buf.iter().position(|&b| b == 0) {
                    let raw: Vec<u8> = buf.drain(..=i).collect();
                    let m: Value = serde_json::from_slice(&raw[..raw.len() - 1]).unwrap();
                    let method = m["method"].as_str().unwrap_or("").to_string();
                    seen.lock().unwrap().push((method.clone(), m["params"].clone()));
                    let (result, events) = handler(&method, &m["params"], m["sessionId"].as_str());
                    let mut out = vec![];
                    if let Some(id) = m.get("id") {
                        let mut reply = json!({"id": id});
                        match result.get("__error") {
                            Some(e) => reply["error"] = json!({"message": e}),
                            None => reply["result"] = result.clone(),
                        }
                        // `__withhold`: Chrome never answers this call
                        if result.get("__withhold").is_none() {
                            out.push(reply);
                        }
                    }
                    out.extend(events);
                    for o in out {
                        let mut b = serde_json::to_vec(&o).unwrap();
                        b.push(0);
                        if to_us.write_all(&b).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        (Cdp::new(Box::new(mine.try_clone().unwrap()), Box::new(mine)), log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allow_listed_methods_are_sent() {
        let (mut cdp, log) = fake::cdp(Box::new(|_, _, _| (json!({"ok": 1}), vec![])));
        for refused in ["Runtime.evaluate", "Network.getCookies", "Storage.getCookies", "Network.getResponseBody", "Page.setDownloadBehavior",
                        "DOM.setFileInputFiles", "Browser.grantPermissions", "Target.exposeDevToolsProtocol"] {
            let e = cdp.call(refused, json!({}), None).unwrap_err();
            assert!(e.contains("not on the allow-list"), "{e}");
        }
        assert!(log.lock().unwrap().is_empty(), "a refused method is never written");
        assert_eq!(cdp.call("Browser.getVersion", json!({}), None).unwrap(), json!({"ok": 1}));
        assert!(ALLOWED.iter().all(|m| !m.starts_with("Runtime.") && !m.contains("Cookie") && !m.starts_with("Network.")));
    }

    #[test]
    fn replies_match_by_id_and_events_wait_in_order() {
        let (mut cdp, _) = fake::cdp(Box::new(|m, _, _| match m {
            "Page.navigate" => (json!({"frameId": "F"}), vec![json!({"method": "Page.loadEventFired", "params": {"n": 1}})]),
            "DOM.getDocument" => (json!({"__error": "no document"}), vec![]),
            _ => (json!({}), vec![]),
        }));
        assert_eq!(cdp.call("Page.navigate", json!({"url": "x"}), Some("S")).unwrap()["frameId"], "F");
        // the event came after the reply and is kept for the waiter
        let ev = cdp.wait_event("Page.loadEventFired", |_| true, Duration::from_secs(2)).unwrap();
        assert_eq!(ev["params"]["n"], 1);
        assert!(cdp.wait_event("Page.loadEventFired", |_| true, Duration::from_millis(50)).is_none());
        assert_eq!(cdp.call("DOM.getDocument", json!({}), None).unwrap_err(), "DOM.getDocument: no document");
    }

    #[test]
    fn a_closed_stream_means_chrome_is_gone() {
        let (mine, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut cdp = Cdp::new(Box::new(mine.try_clone().unwrap()), Box::new(mine));
        assert!(cdp.alive());
        drop(theirs);
        let end = Instant::now() + Duration::from_secs(3);
        while cdp.alive() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!cdp.alive());
        assert!(cdp.call("Browser.getVersion", json!({}), None).is_err());
    }

    fn state() -> State {
        let mut s = State { config: Config::from_lookup(|_| None), ..State::default() };
        s.config.allow = vec!["allowed.example".into()];
        s.approved = vec!["www.opened.example".into()];
        s.sessions.insert("S".into(), "T1".into());
        s
    }

    fn paused(frame: &str, url: &str) -> Value {
        json!({"requestId": "R", "frameId": frame, "request": {"url": url}})
    }

    #[test]
    fn a_main_frame_navigation_to_an_unapproved_host_is_held() {
        let mut s = state();
        assert!(s.judge_request("S", &paused("T1", "https://opened.example/page")), "approved, www aside");
        assert!(s.judge_request("S", &paused("T1", "https://docs.allowed.example/")), "the allow list covers subdomains");
        assert!(s.judge_request("S", &paused("SUB", "https://elsewhere.example/ad")), "a subframe is not held");
        assert!(s.notes.is_empty() && s.blocked.is_empty());
        assert!(!s.judge_request("S", &paused("T1", "https://elsewhere.example/x")));
        assert!(s.blocked.contains("S"), "a held navigation leaves the tab blocked");
        assert!(s.judge_request("S", &paused("T1", "https://opened.example/page")));
        assert!(!s.blocked.contains("S"), "until a navigation goes through");
        s.notes.clear();
        assert!(!s.judge_request("S", &paused("T1", "https://elsewhere.example/x")));
        assert!(!s.judge_request("S", &paused("T1", "https://accounts.google.com/signin")));
        assert!(!s.judge_request("S", &paused("T1", "file:///etc/passwd")));
        assert!(!s.judge_request("S", &paused("T1", "javascript:alert(1)")));
        assert_eq!(s.notes.len(), 4);
        assert!(s.notes[0].contains("elsewhere.example") && s.notes[0].contains("a new chrome-open call"), "{:?}", s.notes);
        assert!(s.notes[1].contains("deny list"));
    }

    #[test]
    fn a_deny_listed_host_is_refused_in_any_frame_and_other_subframes_go_on() {
        let mut s = state();
        assert!(!s.judge_request("S", &paused("SUB", "https://accounts.google.com/o/oauth2")), "a subframe on a denied host");
        assert!(s.notes[0].contains("deny list"), "{:?}", s.notes);
        assert!(s.blocked.is_empty(), "a subframe does not block the tab");
        assert!(!s.judge_request("OTHER", &paused("X", "https://claude.ai/")), "a tab that is not ours");
        assert!(s.judge_request("S", &paused("SUB", "about:blank")));
        assert!(s.judge_request("S", &paused("SUB", "https://cdn.example/x")));
    }

    #[test]
    fn the_reader_answers_a_paused_request_and_closes_a_popup_itself() {
        let (mut cdp, log) = fake::cdp(Box::new(|m, _, _| match m {
            "Page.navigate" => (json!({}), vec![
                json!({"method": "Fetch.requestPaused", "sessionId": "S", "params": paused("T1", "https://elsewhere.example/x")}),
                json!({"method": "Fetch.requestPaused", "sessionId": "S", "params": paused("T1", "https://opened.example/ok")}),
                json!({"method": "Target.targetCreated", "params": {"targetInfo": {"targetId": "P", "type": "page", "openerId": "T1", "url": "https://ad.example/"}}}),
            ]),
            _ => (json!({}), vec![]),
        }));
        *cdp.state() = state();
        cdp.call("Page.navigate", json!({"url": "x"}), Some("S")).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while log.lock().unwrap().len() < 4 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let sent: Vec<String> = log.lock().unwrap().iter().map(|(m, p)| format!("{m} {}", p["errorReason"].as_str().or(p["targetId"].as_str()).unwrap_or(""))).collect();
        assert!(sent.contains(&"Fetch.failRequest BlockedByClient".to_string()), "{sent:?}");
        assert!(sent.contains(&"Fetch.continueRequest ".to_string()), "{sent:?}");
        assert!(sent.contains(&"Target.closeTarget P".to_string()), "{sent:?}");
        let notes = cdp.state().notes.clone();
        assert!(notes.iter().any(|n| n.contains("popup")) && notes.iter().any(|n| n.contains("held")), "{notes:?}");
    }
}
