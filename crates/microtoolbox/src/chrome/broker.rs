//! The broker: one long-lived process (`fx-microtoolbox --chrome-broker`) that owns the visible
//! Chrome and its DevTools pipe, and serves the tools' requests on a Unix socket (mode 0600, in a
//! directory of mode 0700). Nothing else can reach the browser: there is no debugging port.
//!
//! One agent holds it at a time. It quits Chrome, and exits, when the last tab is closed, when
//! the agent's session ends (its owner process is gone), after `IDLE_LIMIT` without a request,
//! or when told to stop (`--chrome-broker --stop`).
//!
//! A request is one line of JSON: `{"tool", "args", "agent", "owner", "tmp", "transfer"}`; a reply
//! is one line: `{"ok": true, "result", "attachments"}` or `{"ok": false, "error"}`.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use base64::Engine;
use microprotocol_util::pyfmt::splitlines_keepends;
use serde_json::{json, Map, Value};

use super::cdp::{self, Cdp};
use super::page::{self, RefTable};
use super::policy::{host_of, normalise_url, redact_tokens, same_host, Config, UNTRUSTED};
use crate::builtins::helpers as tk;

/// how long the broker waits without a request before it quits Chrome
pub const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);

/// how long a screenshot of the tab thought to be in front waits: a tab the human hid by hand may never be painted
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(5);

/// the most lines of a changed page an action's result shows
const CHANGE_LINES: usize = 40;

pub struct Reply {
    pub text: String,
    pub attachments: Vec<String>,
}

impl From<String> for Reply {
    fn from(text: String) -> Reply {
        Reply { text, attachments: Vec::new() }
    }
}

struct Tab {
    id: String,
    target: String,
    session: String,
    refs: RefTable,
    lines: Vec<String>,
}

struct Live {
    url: String,
    title: String,
    host: String,
    /// the tab's last main-frame request was held: it shows no approved page
    blocked: bool,
}

pub struct Broker {
    cdp: Cdp,
    child: Child,
    config: Config,
    agent: String,
    owner: i32,
    tabs: Vec<Tab>,
    active: Option<String>,
    /// the target Chrome was last told to raise: it is in front, so reads, screenshots and acts on it never raise again
    front: Option<String>,
    /// how long a screenshot of the tab in front waits before it raises Chrome and tries again
    capture_timeout: Duration,
    next_tab: u32,
    /// where a finished download goes: the agent's `chrome-downloads`, canonical, None when downloads are off
    downloads: Option<PathBuf>,
    /// the agent's scratch directory, as the request named it (its `chrome-downloads` is checked again at the end of a download)
    tmp: Option<PathBuf>,
    /// where Chrome saves, by guid, before the broker moves a file to `downloads`: a folder in the state dir that
    /// sandboxed commands cannot write, so nothing the agent does can redirect Chrome; empty means downloads are off
    stage: PathBuf,
    /// what Chrome was last told about downloads (None: nothing yet; Some(None): refused)
    downloads_set: Option<Option<PathBuf>>,
    pub done: bool,
}

/// a pipe with both ends above fd 9 and close-on-exec, so no end is inherited by accident and the
/// child's `dup2` onto fds 3 and 4 can never clash with one
fn high_pipe() -> std::io::Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    // SAFETY: plain libc calls on descriptors this function made
    unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut high = [0i32; 2];
        for (i, fd) in fds.iter().enumerate() {
            high[i] = libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, 10);
            libc::close(*fd);
            if high[i] < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok((high[0], high[1]))
    }
}

/// Chrome's command line for a driven run: the pipe, a profile of our own, nothing that disables its sandbox
pub fn driven_args(profile: &Path, proxy: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = ["--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
                                 "--disable-default-apps", "--allow-browser-signin=false", "--window-size=1200,900"].iter().map(|a| a.to_string()).collect();
    args.push(format!("--user-data-dir={}", profile.display()));
    if let Some(proxy) = proxy {
        args.push(format!("--proxy-server={proxy}"));
        args.push("--proxy-bypass-list=<-loopback>".into());
    }
    args.push("about:blank".into());
    args
}

/// Chrome's command line for the sign-in window: a plain browser on the profile, no debugging switch of any kind
pub fn sign_in_args(profile: &Path, proxy: Option<&str>, url: &str) -> Vec<String> {
    let mut args: Vec<String> = ["--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-default-apps",
                                 "--allow-browser-signin=false"].iter().map(|a| a.to_string()).collect();
    args.push(format!("--user-data-dir={}", profile.display()));
    if let Some(proxy) = proxy {
        args.push(format!("--proxy-server={proxy}"));
        args.push("--proxy-bypass-list=<-loopback>".into());
    }
    args.push("--".into());
    args.push(url.into());
    args
}

/// the preferences a fresh profile starts with: no password manager, no autofill, no sync, no sign-in to Chrome itself
pub fn first_preferences() -> Value {
    json!({
        "credentials_enable_service": false,
        "credentials_enable_autosignin": false,
        "profile": {"password_manager_enabled": false, "password_manager_leak_detection": false},
        "autofill": {"profile_enabled": false, "credit_card_enabled": false},
        "payments": {"can_make_payment_enabled": false},
        "signin": {"allowed": false},
        "browser": {"check_default_browser": false, "theme": {"user_color": PROFILE_COLOUR}},
    })
}

/// the name the driven Chrome's profile shows, so its window is told from the human's own
const PROFILE_NAME: &str = "MICA";
/// the colour of its window (orange, 0xFFFF9800) as Chrome stores it: an ARGB integer, signed
const PROFILE_COLOUR: i64 = -26624;

/// read the JSON file at `path` (a missing one is an empty object), let `edit` change it (true: it did), and write
/// it back through a temporary file beside it and a rename. A file that is not a JSON object is left as it is
fn merge_json(path: &Path, edit: impl FnOnce(&mut Map<String, Value>) -> bool) -> std::io::Result<()> {
    let mut value = match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) if v.is_object() => v,
            _ => {
                tracing::warn!(target: "broker", "{} is not a JSON object: left as it is", path.display());
                return Ok(());
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e),
    };
    let Some(map) = value.as_object_mut() else { return Ok(()) };
    if !edit(map) {
        return Ok(());
    }
    let tmp = path.with_extension("mica-tmp");
    std::fs::write(&tmp, serde_json::to_vec(&value).unwrap_or_default())?;
    std::fs::rename(&tmp, path)
}

/// the object at `keys` under `map`, made as it goes
fn object_at<'a>(map: &'a mut Map<String, Value>, keys: &[&str]) -> Option<&'a mut Map<String, Value>> {
    let mut at = map;
    for key in keys {
        let next = at.entry(*key).or_insert_with(|| json!({}));
        at = next.as_object_mut()?;
    }
    Some(at)
}

/// the profile folder, made on first use (mode 0700) with `first_preferences` when it has none; then, unless Chrome is
/// running on it, its name and colour merged in: the name in `Local State` while it is unset or a default one, the
/// colour in `Preferences` while unset, so a name or colour the human chose stays
pub fn ensure_profile(profile: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let fail = |e: std::io::Error| format!("error: could not prepare Chrome's profile folder {}: {e}", profile.display());
    std::fs::create_dir_all(profile.join("Default")).map_err(fail)?;
    std::fs::set_permissions(profile, std::fs::Permissions::from_mode(0o700)).map_err(fail)?;
    let prefs = profile.join("Default").join("Preferences");
    if !prefs.exists() {
        std::fs::write(&prefs, serde_json::to_vec(&first_preferences()).unwrap_or_default()).map_err(fail)?;
    }
    // Chrome running on the profile owns these files: leave them, and the launch fails as it does today
    if std::fs::symlink_metadata(profile.join("SingletonLock")).is_ok() {
        return Ok(());
    }
    merge_json(&prefs, |map| match object_at(map, &["browser", "theme"]) {
        Some(theme) if !theme.contains_key("user_color") => {
            theme.insert("user_color".into(), json!(PROFILE_COLOUR));
            true
        }
        _ => false,
    })
    .map_err(fail)?;
    merge_json(&profile.join("Local State"), |map| match object_at(map, &["profile", "info_cache", "Default"]) {
        Some(info) if !info.contains_key("name") || info.get("is_using_default_name") == Some(&json!(true)) => {
            info.insert("name".into(), json!(PROFILE_NAME));
            info.insert("is_using_default_name".into(), json!(false));
            true
        }
        _ => false,
    })
    .map_err(fail)?;
    Ok(())
}

impl Broker {
    /// start Chrome on `profile` with its DevTools pipe
    pub fn launch(chrome: &Path, profile: &Path, proxy: Option<&str>, config: Config) -> Result<Broker, String> {
        ensure_profile(profile)?;
        let io = |what: &str, e: std::io::Error| format!("error: {what}: {e}");
        let (child_in, to_chrome) = high_pipe().map_err(|e| io("could not make a pipe", e))?;
        let (from_chrome, child_out) = high_pipe().map_err(|e| io("could not make a pipe", e))?;
        let mut cmd = Command::new(chrome);
        cmd.args(driven_args(profile, proxy)).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0);
        // SAFETY: only async-signal-safe calls (dup2) between fork and exec
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(child_in, 3) < 0 || libc::dup2(child_out, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let spawned = cmd.spawn();
        // SAFETY: the child's ends are ours to close; the child has its own copies now
        unsafe {
            libc::close(child_in);
            libc::close(child_out);
        }
        let child = match spawned {
            Ok(c) => c,
            Err(e) => {
                // SAFETY: the parent's ends, not yet wrapped
                unsafe {
                    libc::close(to_chrome);
                    libc::close(from_chrome);
                }
                return Err(format!("error: could not start {}: {e}", chrome.display()));
            }
        };
        // SAFETY: each is a descriptor this process owns, and wrapped once
        let (writer, reader) = unsafe { (File::from_raw_fd(to_chrome), File::from_raw_fd(from_chrome)) };
        let mut broker = Broker::from_parts(Cdp::new(Box::new(writer), Box::new(reader)), child, config);
        // beside the profile, in the state dir (which sandboxed commands cannot write)
        if let Some(dir) = profile.parent() {
            broker.stage = dir.join("downloads");
        }
        if let Err(e) = broker.cdp.call("Browser.getVersion", json!({}), None) {
            let exited = broker.child.try_wait().ok().flatten().is_some();
            broker.kill();
            return Err(if exited || e.contains("closed") {
                "error: Chrome did not start under the pipe: another Chrome is probably running on the same profile (a sign-in window still open?); \
                 ask the human to quit it, then call chrome-open again".to_string()
            } else {
                format!("error: Chrome did not answer: {e}")
            });
        }
        broker.cdp.call("Target.setDiscoverTargets", json!({"discover": true}), None)?;
        Ok(broker)
    }

    /// a broker over a started browser and its connection
    pub fn from_parts(cdp: Cdp, child: Child, config: Config) -> Broker {
        cdp.state().config = config.clone();
        Broker { cdp, child, config, agent: String::new(), owner: 0, tabs: Vec::new(), active: None, front: None, capture_timeout: CAPTURE_TIMEOUT, next_tab: 0, downloads: None, tmp: None, stage: PathBuf::new(), downloads_set: None, done: false }
    }

    fn kill(&mut self) {
        let _ = self.cdp.call("Browser.close", json!({}), None);
        let patience = if cfg!(test) { Duration::from_millis(100) } else { Duration::from_secs(5) };
        let end = Instant::now() + patience;
        while Instant::now() < end && self.child.try_wait().ok().flatten().is_none() {
            std::thread::sleep(Duration::from_millis(50));
        }
        // SAFETY: signalling the process group made for the child; an empty group is not an error here
        unsafe {
            libc::killpg(self.child.id() as i32, libc::SIGKILL);
        }
        // a child that is not its own group's leader (a test's stand-in) is not reached by the killpg
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.done = true;
    }

    pub fn quit(&mut self) {
        self.kill();
    }

    /// whether Chrome is still there
    pub fn alive(&mut self) -> bool {
        self.cdp.alive() && self.child.try_wait().ok().flatten().is_none()
    }

    pub fn owner(&self) -> i32 {
        self.owner
    }

    /// serve one request
    pub fn handle(&mut self, req: &Value) -> Result<Reply, String> {
        let agent = req["agent"].as_str().unwrap_or("").to_string();
        if agent.is_empty() {
            return Err("error: the request names no agent (MICA_AGENT is not set): Chrome was not touched".into());
        }
        if !self.agent.is_empty() && self.agent != agent {
            return Err(format!("error: Chrome is held by another agent ({}); it must chrome-close first, or its session end", self.agent));
        }
        self.agent = agent;
        // the last real owner stays: a request that names none (a one-shot runner) must not clear it
        if let Some(owner) = req["owner"].as_i64().filter(|o| *o > 1 && *o <= i64::from(i32::MAX)) {
            self.owner = owner as i32;
        }
        let args = req["args"].as_object().cloned().unwrap_or_default();
        // downloads go into a folder of their own under the agent's scratch directory, not beside its drafts and mail
        // bodies; the folder must be a plain one (see `plain_downloads`). Chrome does not save there: it saves into the
        // `stage` folder, which the agent cannot write, and the broker moves the finished file across
        self.tmp = req["tmp"].as_str().filter(|t| !t.is_empty()).map(PathBuf::from);
        let (dir, why) = match self.tmp.as_deref().map(plain_downloads) {
            Some(Ok(dir)) => (Some(dir), None),
            Some(Err(why)) => (None, Some(why)),
            None => (None, None),
        };
        let staged = dir.as_ref().filter(|_| !self.stage.as_os_str().is_empty() && make_private_dir(&self.stage)).map(|_| self.stage.clone());
        if self.downloads_set.as_ref() != Some(&staged) {
            let params = match &staged {
                // `allowAndName`: Chrome names each file by its guid, so a clash can never overwrite; it is renamed after
                Some(stage) => json!({"behavior": "allowAndName", "downloadPath": stage.to_string_lossy(), "eventsEnabled": true}),
                None => json!({"behavior": "deny"}),
            };
            self.cdp.call("Browser.setDownloadBehavior", params, None)?;
            self.downloads_set = Some(staged.clone());
        }
        if let Some(why) = why {
            self.cdp.state().notes.push(why);
        }
        self.downloads = dir.filter(|_| staged.is_some());
        let tool = req["tool"].as_str().unwrap_or("");
        let reply = match tool {
            "chrome-open" => self.open(&args),
            "chrome-read" => self.read(&args),
            "chrome-screenshot" => self.screenshot(&args, req["transfer"].as_str().unwrap_or("")),
            "chrome-act" => self.act(&args),
            "chrome-tabs" => self.list(),
            "chrome-close" => self.close(&args),
            other => Err(format!("error: the broker has no tool {other:?}")),
        };
        if self.tabs.is_empty() && tool != "chrome-open" {
            self.kill();
        }
        reply
    }

    // ---- tabs

    fn tab_index(&self, args: &Map<String, Value>) -> Result<usize, String> {
        let spec = args.get("tab").and_then(Value::as_str).unwrap_or("").trim();
        let id = if spec.is_empty() {
            self.active.clone().ok_or("error: no tab is open: call chrome-open first")?
        } else {
            format!("t{}", spec.trim_start_matches(['t', 'T']))
        };
        self.tabs.iter().position(|t| t.id == id).ok_or_else(|| format!("error: there is no tab {spec:?}; chrome-tabs lists the open ones"))
    }

    fn drop_tab(&mut self, i: usize) {
        let tab = self.tabs.remove(i);
        let mut state = self.cdp.state();
        state.sessions.remove(&tab.session);
        state.blocked.remove(&tab.session);
        state.ours.remove(&tab.target);
        drop(state);
        if self.front.as_deref() == Some(tab.target.as_str()) {
            self.front = None;
        }
        if self.active.as_deref() == Some(tab.id.as_str()) {
            self.active = self.tabs.last().map(|t| t.id.clone());
        }
    }

    /// bring the tab's window forward (on macOS this activates Chrome), and remember it is in front
    fn raise(&mut self, i: usize) -> Result<(), String> {
        self.tcall(i, "Page.bringToFront", json!({}))?;
        self.front = Some(self.tabs[i].target.clone());
        Ok(())
    }

    /// raise the tab unless it is the one raised last; whether it was raised
    fn raise_unless_front(&mut self, i: usize) -> Result<bool, String> {
        if self.front.as_deref() == Some(self.tabs[i].target.as_str()) {
            return Ok(false);
        }
        self.raise(i).map(|()| true)
    }

    fn tcall(&mut self, i: usize, method: &str, params: Value) -> Result<Value, String> {
        let session = self.tabs[i].session.clone();
        self.cdp.call(method, params, Some(&session))
    }

    /// where the tab is now, refused when that is a denied host
    fn live(&mut self, i: usize) -> Result<Live, String> {
        let target = self.tabs[i].target.clone();
        let reply = self.cdp.call("Target.getTargets", json!({}), None)?;
        let info = reply["targetInfos"].as_array().and_then(|a| a.iter().find(|t| t["targetId"] == target.as_str())).cloned();
        let Some(info) = info else {
            let id = self.tabs[i].id.clone();
            self.drop_tab(i);
            return Err(format!("error: tab {id} is gone (it was closed in the browser)"));
        };
        let url = info["url"].as_str().unwrap_or("").to_string();
        let host = host_of(&url).unwrap_or_default();
        if let Some(why) = url::Url::parse(&url).ok().and_then(|u| self.config.denied(&u)) {
            return Err(format!("error: tab {} is on {host}, and {why}: nothing was read or done; chrome-close it, or chrome-open another page", self.tabs[i].id));
        }
        let blocked = self.cdp.state().blocked.contains(&self.tabs[i].session);
        Ok(Live { url, title: info["title"].as_str().unwrap_or("").to_string(), host, blocked })
    }

    /// the host the model expects must be the one the tab is on now, checked before anything is read or done
    fn expect_host(args: &Map<String, Value>, live: &Live, what: &str) -> Result<(), String> {
        // the hostname alone, lower-cased, compared exactly: no scheme, no port, no subdomain or `www.` matching
        if live.blocked {
            return Err(format!("error: a navigation of this tab was held, so it shows no approved page: nothing was {what}; chrome-open a page to go on"));
        }
        let claimed = args.get("host").and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
        if claimed.is_empty() || claimed != live.host.to_lowercase() {
            return Err(format!("error: the tab is on {:?}, not {claimed:?}: nothing was {what}", live.host));
        }
        Ok(())
    }

    fn head(&self, i: usize, live: &Live) -> String {
        format!("chrome: tab={} host={}\n{UNTRUSTED}\nurl: {}\ntitle: {}", self.tabs[i].id, host_label(live), redact_tokens(&live.url), redact_tokens(&live.title.replace('\n', " ")))
    }

    /// the result when the tab is no longer on the host a call named (a redirect, the back-forward cache, a service
    /// worker): where it is and what was done, with none of the page, so one host's content never reaches a call about another's
    fn moved(&mut self, i: usize, now: &Live, did: Option<&str>) -> Reply {
        self.tabs[i].lines.clear();
        let notes = self.notes();
        let did = did.map(|d| format!("\ndid: {d}")).unwrap_or_default();
        let tail = if now.blocked {
            "a navigation of the tab was held, so it shows no approved page: chrome-open a page to go on".to_string()
        } else if now.host.is_empty() {
            "the tab has no page now: chrome-open a page to go on".to_string()
        } else {
            format!("the tab is now on {0}: chrome-read with host={0}", now.host)
        };
        format!("{}{did}{notes}\n{tail}", self.head(i, now)).into()
    }

    fn notes(&mut self) -> String {
        let notes: Vec<String> = std::mem::take(&mut self.cdp.state().notes);
        notes.iter().map(|n| format!("\nnote: {n}")).collect()
    }

    fn attach(&mut self, target: &str) -> Result<usize, String> {
        let reply = self.cdp.call("Target.attachToTarget", json!({"targetId": target, "flatten": true}), None)?;
        let session = reply["sessionId"].as_str().ok_or("error: Chrome gave no session for the tab")?.to_string();
        self.next_tab += 1;
        let id = format!("t{}", self.next_tab);
        {
            let mut state = self.cdp.state();
            state.sessions.insert(session.clone(), target.to_string());
            state.ours.insert(target.to_string());
        }
        self.tabs.push(Tab { id: id.clone(), target: target.to_string(), session: session.clone(), refs: RefTable::default(), lines: Vec::new() });
        let i = self.tabs.len() - 1;
        self.tcall(i, "Page.enable", json!({}))?;
        // the host gate tells the tab's main frame by its id being the target id; were it not, nothing would be held
        let tree = self.tcall(i, "Page.getFrameTree", json!({}))?;
        if tree["frameTree"]["frame"]["id"].as_str() != Some(target) {
            self.drop_tab(i);
            return Err("error: Chrome's main frame for this tab is not the tab's own id, so its navigations could not be held: the tab was refused".into());
        }
        self.tcall(i, "Accessibility.enable", json!({}))?;
        // main-frame documents are held at the request, before the page sees a byte
        self.tcall(i, "Fetch.enable", json!({"patterns": [{"urlPattern": "*", "resourceType": "Document"}]}))?;
        self.active = Some(id);
        Ok(i)
    }

    fn mine(session: &str) -> impl Fn(&Value) -> bool {
        let session = session.to_string();
        move |m: &Value| m["sessionId"] == session.as_str()
    }

    // ---- the tools

    fn open(&mut self, args: &Map<String, Value>) -> Result<Reply, String> {
        let url = self.config.check_url(args.get("url").and_then(Value::as_str).unwrap_or(""))?;
        let host = url.host_str().unwrap_or("").to_lowercase();
        {
            let mut state = self.cdp.state();
            if !state.approved.iter().any(|h| same_host(h, &host)) {
                state.approved.push(host.clone());
            }
        }
        let new_tab = args.get("new_tab").and_then(Value::as_bool).unwrap_or(false);
        let i = if self.tabs.is_empty() {
            // the page Chrome starts on is navigated, not left behind a second tab
            let reply = self.cdp.call("Target.getTargets", json!({}), None)?;
            let first = reply["targetInfos"].as_array().and_then(|a| a.iter().find(|t| t["type"] == "page")).and_then(|t| t["targetId"].as_str()).map(str::to_string);
            let target = match first {
                Some(t) => t,
                None => self.cdp.call("Target.createTarget", json!({"url": "about:blank"}), None)?["targetId"].as_str().unwrap_or("").to_string(),
            };
            self.attach(&target)?
        } else if new_tab {
            let target = self.cdp.call("Target.createTarget", json!({"url": "about:blank"}), None)?["targetId"].as_str().unwrap_or("").to_string();
            self.attach(&target)?
        } else {
            self.tab_index(&Map::new())?
        };
        self.active = Some(self.tabs[i].id.clone());
        let session = self.tabs[i].session.clone();
        self.cdp.clear_events();
        self.raise(i)?;
        let nav = self.tcall(i, "Page.navigate", json!({"url": url.as_str()}))?;
        let mut outcome = String::new();
        if let Some(err) = nav["errorText"].as_str() {
            outcome = format!("\nnote: the page did not load ({err})");
        } else if self.cdp.wait_event("Page.loadEventFired", Self::mine(&session), Duration::from_secs(30)).is_none() {
            outcome = "\nnote: the page was still loading after 30 s".into();
        }
        let live = self.live(i)?;
        let notes = self.notes();
        Ok(format!("{}{outcome}{notes}", self.head(i, &live)).into())
    }

    fn list(&mut self) -> Result<Reply, String> {
        let mut out = format!("chrome: {} tab(s)\n{UNTRUSTED}", self.tabs.len());
        for i in 0..self.tabs.len() {
            match self.live(i) {
                Ok(l) => out += &format!("\n{}{} host={} {} {:?}", self.tabs[i].id, if self.active.as_deref() == Some(self.tabs[i].id.as_str()) { " (active)" } else { "" }, host_label(&l), redact_tokens(&l.url), redact_tokens(&l.title)),
                Err(e) if e.contains("deny list") => out += &format!("\n{} (on a denied host: close it)", self.tabs[i].id),
                Err(e) => out += &format!("\n{e}"),
            }
        }
        Ok(out.into())
    }

    fn close(&mut self, args: &Map<String, Value>) -> Result<Reply, String> {
        let spec = args.get("tab").and_then(Value::as_str).unwrap_or("").trim();
        if spec.is_empty() {
            self.kill();
            return Ok("chrome: closed every tab and quit Chrome".to_string().into());
        }
        let i = self.tab_index(args)?;
        let (id, target) = (self.tabs[i].id.clone(), self.tabs[i].target.clone());
        self.cdp.call("Target.closeTarget", json!({"targetId": target}), None)?;
        self.drop_tab(i);
        if self.tabs.is_empty() {
            self.kill();
            return Ok(format!("chrome: closed tab {id}, the last one: Chrome has quit").into());
        }
        Ok(format!("chrome: closed tab {id}").into())
    }

    /// the page's accessibility snapshot, with the refs of `tab` renewed
    fn refresh(&mut self, i: usize) -> Result<Vec<String>, String> {
        self.tcall(i, "DOM.getDocument", json!({"depth": 0}))?;
        let tree = self.tcall(i, "Accessibility.getFullAXTree", json!({}))?;
        let nodes = tree["nodes"].as_array().cloned().unwrap_or_default();
        let mut secret = HashSet::new();
        for (n, backend) in page::field_backends(&nodes).into_iter().enumerate() {
            // a field that cannot be described, or past the cap on how many are, is treated as secret
            if n >= MAX_DESCRIBED {
                secret.insert(backend);
                continue;
            }
            match self.tcall(i, "DOM.describeNode", json!({"backendNodeId": backend})) {
                Ok(d) if !page::secret_attributes(d["node"]["attributes"].as_array().map(Vec::as_slice).unwrap_or(&[])) => {}
                _ => {
                    secret.insert(backend);
                }
            }
        }
        let mut table = std::mem::take(&mut self.tabs[i].refs);
        let lines = page::snapshot(&nodes, &|b| secret.contains(&b), &mut table);
        self.tabs[i].refs = table;
        self.tabs[i].lines = lines.clone();
        Ok(lines)
    }

    fn read(&mut self, args: &Map<String, Value>) -> Result<Reply, String> {
        let format = args.get("format").and_then(Value::as_str).unwrap_or("markdown");
        if !matches!(format, "markdown" | "snapshot") {
            return Err(format!("error: format must be markdown or snapshot, not {format:?}"));
        }
        let saving = args.get("save_to").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
        if saving && (args.get("offset").is_some_and(|v| v != &json!(1)) || args.get("limit").is_some_and(|v| v != &json!(500))) {
            return Err(crate::save::NO_PAGING.into());
        }
        let bounds = tk::read_bounds(args.get("offset").unwrap_or(&json!(1)), args.get("limit").unwrap_or(&json!(500)), tk::VIEW_PAGE_MAX_LINES)?;
        let i = self.tab_index(args)?;
        let live = self.live(i)?;
        Self::expect_host(args, &live, "read")?;
        self.active = Some(self.tabs[i].id.clone());
        let body = if format == "snapshot" {
            self.refresh(i)?.join("\n")
        } else {
            let doc = self.tcall(i, "DOM.getDocument", json!({"depth": 0}))?;
            let node = doc["root"]["nodeId"].clone();
            let html = self.tcall(i, "DOM.getOuterHTML", json!({"nodeId": node}))?;
            redact_tokens(&tk::html_to_markdown(html["outerHTML"].as_str().unwrap_or(""), &live.url))
        };
        // the page may have moved to another host while it was gathered: then none of it is returned
        let after = self.live(i)?;
        if after.blocked || after.host != live.host {
            if saving {
                return Err("error: the page moved to another host while it was read: nothing was saved".into());
            }
            return Ok(self.moved(i, &after, None));
        }
        if saving {
            return Ok(format!("{}{body}", crate::save::RAW_MARK).into());
        }
        let view = tk::paged_file_view(&redact_tokens(&live.url), &splitlines_keepends(&body), bounds, format, None);
        let notes = self.notes();
        Ok(format!("{}\n{view}{notes}", self.head(i, &live)).into())
    }

    fn screenshot(&mut self, args: &Map<String, Value>, transfer: &str) -> Result<Reply, String> {
        if transfer.is_empty() {
            return Err("error: no transfer directory: a screenshot can be attached only under the harness".into());
        }
        let i = self.tab_index(args)?;
        let live = self.live(i)?;
        Self::expect_host(args, &live, "captured")?;
        let raised = self.raise_unless_front(i)?;
        let mut params = json!({"format": "png"});
        if args.get("full_page").and_then(Value::as_bool).unwrap_or(false) {
            let m = self.tcall(i, "Page.getLayoutMetrics", json!({}))?;
            let size = &m["cssContentSize"];
            let (w, h) = (size["width"].as_f64().unwrap_or(0.0).min(4000.0), size["height"].as_f64().unwrap_or(0.0).min(16000.0));
            if w > 0.0 && h > 0.0 {
                params = json!({"format": "png", "captureBeyondViewport": true, "clip": {"x": 0, "y": 0, "width": w, "height": h, "scale": 1}});
            }
        }
        // a tab raised just now is painted, so it gets the usual wait; one thought to be in front may be hidden by hand,
        // so it gets a short wait, and then Chrome is raised and the capture tried once more
        let session = self.tabs[i].session.clone();
        let wait = if raised { cdp::CALL_TIMEOUT } else { self.capture_timeout };
        let mut shot = self.cdp.call_with_timeout("Page.captureScreenshot", params.clone(), Some(&session), wait);
        if !raised && shot.as_ref().map_or(true, |s| s["data"].as_str().unwrap_or("").is_empty()) {
            self.raise(i)?;
            self.cdp.state().notes.push("brought Chrome to the front to capture the tab".into());
            shot = self.cdp.call_with_timeout("Page.captureScreenshot", params, Some(&session), cdp::CALL_TIMEOUT);
        }
        let shot = shot?;
        let after = self.live(i)?;
        if after.blocked || after.host != live.host {
            return Ok(self.moved(i, &after, None));
        }
        let png = base64::engine::general_purpose::STANDARD.decode(shot["data"].as_str().unwrap_or("")).map_err(|e| format!("error: Chrome's screenshot was not valid: {e}"))?;
        let name = format!("{}.png", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        std::fs::write(Path::new(transfer).join(&name), &png).map_err(|e| format!("error: could not save the screenshot: {e}"))?;
        let notes = self.notes();
        Ok(Reply { text: format!("{}\nscreenshot: {} bytes, attached{notes}", self.head(i, &live), png.len()), attachments: vec![name] })
    }

    // ---- actions

    /// the element a ref names, re-resolved now: its role and name must still be what the snapshot said, and what the model said
    fn resolve(&mut self, i: usize, args: &Map<String, Value>) -> Result<(u32, page::RefEntry), String> {
        let text = args.get("ref").and_then(Value::as_str).unwrap_or("");
        let n = page::parse_ref(text).ok_or_else(|| format!("error: ref {text:?} is not a ref from a snapshot (like e12): chrome-read with format snapshot gives them"))?;
        let entry = self.tabs[i].refs.get(n).cloned().ok_or_else(|| {
            format!("error: ref e{n} is not in the latest snapshot of tab {} (the page changed or the ref is old): chrome-read with format snapshot again", self.tabs[i].id)
        })?;
        let element = args.get("element").and_then(Value::as_str).unwrap_or("").trim();
        if element.is_empty() {
            return Err(format!("error: element is required: give the name of the element as the snapshot shows it (e{n} is {} {:?})", entry.role, entry.name));
        }
        let partial = self.tcall(i, "Accessibility.getPartialAXTree", json!({"backendNodeId": entry.backend, "fetchRelatives": false})).map_err(|_| {
            format!("error: ref e{n} ({} {:?}) is no longer on the page: chrome-read with format snapshot again", entry.role, entry.name)
        })?;
        let node = partial["nodes"].as_array().and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
        let role = node["role"]["value"].as_str().unwrap_or("").to_string();
        let name = node["name"]["value"].as_str().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(" ");
        if role != entry.role || name != entry.name {
            return Err(format!("error: the page changed: ref e{n} was {} {:?} and is now {role} {name:?}; nothing was done: chrome-read with format snapshot again", entry.role, entry.name));
        }
        if !element_matches(element, &role, &name) {
            return Err(format!("error: the element you named ({element:?}) is not what ref e{n} is ({role} {name:?}); nothing was done"));
        }
        Ok((n, entry))
    }

    /// the middle of an element, scrolled into view, and a check that it is what is there to be hit
    fn point_of(&mut self, i: usize, backend: i64) -> Result<(f64, f64), String> {
        self.tcall(i, "DOM.scrollIntoViewIfNeeded", json!({"backendNodeId": backend}))?;
        let model = self.tcall(i, "DOM.getBoxModel", json!({"backendNodeId": backend}))?;
        let quad = model["model"]["content"].as_array().cloned().unwrap_or_default();
        let (x, y) = page::quad_centre(&quad).ok_or("error: the element has no box on the page (it is hidden or has no size): nothing was done")?;
        let hit = self.tcall(i, "DOM.getNodeForLocation", json!({"x": x.round() as i64, "y": y.round() as i64}))?;
        if let Some(hit_backend) = hit["backendNodeId"].as_i64().filter(|h| *h != backend) {
            let related = self.tcall(i, "Accessibility.getPartialAXTree", json!({"backendNodeId": hit_backend, "fetchRelatives": true}))?;
            let nodes = related["nodes"].as_array().cloned().unwrap_or_default();
            if !page::backends_of(&nodes).contains(&backend) {
                let first = nodes.first().cloned().unwrap_or(Value::Null);
                return Err(format!("error: something else covers the element at its centre ({} {:?}): nothing was clicked; close it or scroll, then chrome-read again",
                                   first["role"]["value"].as_str().unwrap_or("?"), first["name"]["value"].as_str().unwrap_or("")));
            }
        }
        Ok((x, y))
    }

    fn act(&mut self, args: &Map<String, Value>) -> Result<Reply, String> {
        let action = args.get("action").and_then(Value::as_str).unwrap_or("").trim().to_lowercase();
        if !matches!(action.as_str(), "click" | "type" | "key" | "select" | "scroll" | "back") {
            return Err(format!("error: action must be click, type, key, select, scroll or back, not {action:?}"));
        }
        let i = self.tab_index(args)?;
        let live = self.live(i)?;
        Self::expect_host(args, &live, "done")?;
        let host_before = live.host.clone();
        let text = args.get("text").and_then(Value::as_str).unwrap_or("").to_string();
        let before = (normalise_url(&live.url), self.tabs[i].lines.clone());
        self.active = Some(self.tabs[i].id.clone());
        self.raise_unless_front(i)?;
        let session = self.tabs[i].session.clone();
        self.cdp.clear_events();
        let did = match action.as_str() {
            "click" | "type" | "select" => {
                let (n, entry) = self.resolve(i, args)?;
                let (x, y) = self.point_of(i, entry.backend)?;
                match action.as_str() {
                    "click" => {
                        for (kind, buttons) in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 0)] {
                            let mut p = json!({"type": kind, "x": x, "y": y, "button": "left", "buttons": buttons, "clickCount": 1});
                            if kind == "mouseMoved" {
                                p["button"] = json!("none");
                                p["clickCount"] = json!(0);
                            }
                            self.tcall(i, "Input.dispatchMouseEvent", p)?;
                        }
                        format!("clicked e{n} {} {:?}", entry.role, entry.name)
                    }
                    "type" => {
                        if text.is_empty() || text.chars().count() > 2000 {
                            return Err("error: text must be given, up to 2000 characters".into());
                        }
                        if !matches!(entry.role.as_str(), "textbox" | "searchbox" | "combobox" | "textarea" | "TextField" | "spinbutton") {
                            return Err(format!("error: e{n} is a {}, not a text field: nothing was typed", entry.role));
                        }
                        let described = self.tcall(i, "DOM.describeNode", json!({"backendNodeId": entry.backend}));
                        match described {
                            Ok(d) if !page::secret_attributes(d["node"]["attributes"].as_array().map(Vec::as_slice).unwrap_or(&[])) => {}
                            _ => return Err("error: that is a password, one-time-code or hidden field: the human types those himself; nothing was typed".into()),
                        }
                        self.tcall(i, "DOM.focus", json!({"backendNodeId": entry.backend}))?;
                        self.tcall(i, "Input.insertText", json!({"text": text}))?;
                        format!("typed {} characters into e{n} {} {:?}", text.chars().count(), entry.role, entry.name)
                    }
                    _ => {
                        if text.is_empty() {
                            return Err("error: text must name the option to select".into());
                        }
                        self.tcall(i, "DOM.focus", json!({"backendNodeId": entry.backend}))?;
                        for c in text.chars().take(100) {
                            for ev in page::key_events(&c.to_string())? {
                                self.tcall(i, "Input.dispatchKeyEvent", ev)?;
                            }
                        }
                        let now = self.tcall(i, "Accessibility.getPartialAXTree", json!({"backendNodeId": entry.backend, "fetchRelatives": false}))?;
                        let value = now["nodes"][0]["value"]["value"].as_str().unwrap_or("").to_string();
                        format!("selected {text:?} in e{n} {} {:?}; its value is now {value:?}", entry.role, entry.name)
                    }
                }
            }
            "key" => {
                for ev in page::key_events(&text)? {
                    self.tcall(i, "Input.dispatchKeyEvent", ev)?;
                }
                if text.chars().count() == 1 {
                    format!("pressed {text} (into whatever has focus, a password field included)")
                } else {
                    format!("pressed {text}")
                }
            }
            "scroll" => {
                let m = self.tcall(i, "Page.getLayoutMetrics", json!({}))?;
                let v = &m["cssVisualViewport"];
                let (w, h) = (v["clientWidth"].as_f64().unwrap_or(800.0), v["clientHeight"].as_f64().unwrap_or(600.0));
                let dy = match text.to_lowercase().as_str() {
                    "" | "down" => h * 0.8,
                    "up" => -h * 0.8,
                    "top" => -1.0e6,
                    "bottom" => 1.0e6,
                    other => return Err(format!("error: scroll takes down, up, top or bottom as text, not {other:?}")),
                };
                self.tcall(i, "Input.dispatchMouseEvent", json!({"type": "mouseWheel", "x": w / 2.0, "y": h / 2.0, "deltaX": 0, "deltaY": dy}))?;
                format!("scrolled {}", if text.is_empty() { "down" } else { text.as_str() })
            }
            _ => {
                let history = self.tcall(i, "Page.getNavigationHistory", json!({}))?;
                let at = history["currentIndex"].as_i64().unwrap_or(0);
                if at <= 0 {
                    return Err("error: there is no earlier page in this tab".into());
                }
                let entry = &history["entries"][(at - 1) as usize];
                if let Err(e) = self.config.check_url(entry["url"].as_str().unwrap_or("")) {
                    return Err(format!("{e}; nothing was done"));
                }
                self.tcall(i, "Page.navigateToHistoryEntry", json!({"entryId": entry["id"]}))?;
                "went back".to_string()
            }
        };
        self.settle(&session);
        let download = self.download_note();
        let live = self.live(i)?;
        if live.blocked || live.host != host_before {
            return Ok(self.moved(i, &live, Some(&format!("{did}{download}"))));
        }
        let lines = self.refresh(i)?;
        // and once more: the page can move while it is read
        let live = self.live(i)?;
        if live.blocked || live.host != host_before {
            return Ok(self.moved(i, &live, Some(&format!("{did}{download}"))));
        }
        let notes = self.notes();
        let mut unchanged = false;
        let changes = if normalise_url(&live.url) != before.0 {
            let shown: Vec<&str> = lines.iter().take(CHANGE_LINES).map(String::as_str).collect();
            format!("navigated from {} ; the new page ({} lines{}):\n{}", before.0, lines.len(), if lines.len() > CHANGE_LINES { ", chrome-read for the rest" } else { "" }, shown.join("\n"))
        } else {
            match page::diff(&before.1, &lines, CHANGE_LINES) {
                d if d.is_empty() => {
                    unchanged = true;
                    "the page did not change".to_string()
                }
                d => format!("what changed:\n{d}"),
            }
        };
        // an act that did nothing may have hit a tab the human hid by hand: the next one raises Chrome, and an act is never repeated here
        let hidden = if unchanged {
            self.front = None;
            "\nnote: nothing changed; if the tab was hidden, the next act brings Chrome to the front"
        } else {
            ""
        };
        Ok(format!("{}\ndid: {did}{download}{notes}\n{changes}{hidden}", self.head(i, &live)).into())
    }

    /// wait a moment for what an action started: a navigation, then its load
    fn settle(&mut self, session: &str) {
        let navigated = self.cdp.wait_event(
            "Page.frameNavigated",
            |m| Self::mine(session)(m) && m["params"]["frame"].get("parentId").is_none(),
            Duration::from_millis(800),
        );
        if navigated.is_some() {
            self.cdp.wait_event("Page.loadEventFired", Self::mine(session), Duration::from_secs(15));
        }
    }

    /// a download the action started: wait for it, and name the file, its size and its type
    fn download_note(&mut self) -> String {
        let Some(begin) = self.cdp.wait_event("Browser.downloadWillBegin", |_| true, Duration::from_millis(300)) else { return String::new() };
        let guid = begin["params"]["guid"].as_str().unwrap_or("").to_string();
        // page-chosen, and echoed in the result: plain, without control characters, not too long
        let name = safe_name(begin["params"]["suggestedFilename"].as_str().unwrap_or("download"));
        let done = self.cdp.wait_event("Browser.downloadProgress", |m| m["params"]["guid"] == guid.as_str() && matches!(m["params"]["state"].as_str(), Some("completed" | "canceled")), Duration::from_secs(60));
        let dir = self.downloads.clone();
        match (done.as_ref().and_then(|d| d["params"]["state"].as_str()), dir) {
            (Some("completed"), Some(dir)) => {
                // the file is in the stage folder under its guid: move it to its own name in the agent's folder
                if guid.is_empty() || guid.contains(['/', '\\']) {
                    return format!("\ndownload of {name} finished but could not be found");
                }
                let staged = self.stage.join(&guid);
                // the agent can swap its folder for a link at any moment: the folder is opened without following a
                // link, and the file is made relative to that open folder, so a swap after the open changes nothing
                let Some(tmp) = self.tmp.as_deref() else {
                    return format!("\ndownload of {name} finished, but chrome-downloads is no longer a plain folder: the file was left in the browser's own folder, unopened");
                };
                match place_download(tmp, &staged, &name) {
                    Ok((saved, size)) => format!("\ndownloaded: {} ({size} bytes, {}); saved, not opened", dir.join(saved).display(), file_type(&name)),
                    Err(Placing::Folder) => format!("\ndownload of {name} finished, but chrome-downloads is no longer a plain folder: the file was left in the browser's own folder, unopened"),
                    Err(Placing::Move) => format!("\ndownload of {name} finished but could not be moved into chrome-downloads: it was left in the browser's own folder, unopened"),
                }
            }
            (Some("completed"), None) => "\ndownloaded: a file (no folder to keep it in)".to_string(),
            _ => format!("\ndownload of {name} did not finish"),
        }
    }
}

/// the folder, under the agent's scratch directory, that downloads land in
const DOWNLOADS: &str = "chrome-downloads";

/// the most fields of a page whose attributes are looked at; every one past it is treated as secret
const MAX_DESCRIBED: usize = 300;

/// what a tab's host is called in a result
fn host_label(live: &Live) -> &str {
    if live.blocked {
        "(blocked)"
    } else if live.host.is_empty() {
        "(no page)"
    } else {
        live.host.as_str()
    }
}

/// the longest download name kept, in bytes (a longer one would fail to rename)
const MAX_NAME: usize = 200;

/// a download's suggested name as a plain file name: no folders, no control characters (a newline would let a
/// page write its own lines into the result), no leading dot, at most `MAX_NAME` bytes with the extension kept
fn safe_name(suggested: &str) -> String {
    let base = Path::new(suggested).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // control characters and the bidirectional overrides and isolates, which could make a name read as another
    let base: String = base.chars().filter(|c| !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')).collect();
    let mut base = base.trim().trim_start_matches('.').to_string();
    if base.len() > MAX_NAME {
        let (stem, ext) = match base.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && e.len() < 20 => (s.to_string(), format!(".{e}")),
            _ => (base.clone(), String::new()),
        };
        let mut keep = MAX_NAME.saturating_sub(ext.len());
        while !stem.is_char_boundary(keep) {
            keep -= 1;
        }
        base = format!("{}{ext}", &stem[..keep]);
    }
    if base.is_empty() { "download".to_string() } else { base }
}

/// the downloads folder under an agent's scratch directory, made if need be, and only if it is a real folder
/// there (not a link to somewhere else): its canonical path, the one Chrome is given
fn plain_downloads(tmp: &Path) -> Result<PathBuf, String> {
    let off = || "downloads are off: chrome-downloads is not a plain folder".to_string();
    // the scratch directory itself must be a real folder, not a link put in its place
    if !std::fs::symlink_metadata(tmp).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(off());
    }
    let dir = tmp.join(DOWNLOADS);
    let _ = std::fs::create_dir_all(&dir);
    if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir()) {
        return Err(off());
    }
    let (found, wanted) = (std::fs::canonicalize(&dir).map_err(|_| off())?, std::fs::canonicalize(tmp).map_err(|_| off())?.join(DOWNLOADS));
    if found == wanted { Ok(found) } else { Err(off()) }
}

/// make `dir` (0700) if it is not there, and say whether it is a real folder, not a link
fn make_private_dir(dir: &Path) -> bool {
    use std::os::unix::fs::DirBuilderExt;
    let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir())
}

/// why a download could not be placed
#[derive(Debug, PartialEq)]
enum Placing {
    /// `chrome-downloads` (or the scratch directory) is not a real folder now
    Folder,
    /// the file could not be moved into it
    Move,
}

/// a folder opened for use by descriptor, without following a link in its last component
fn open_dir_at(at: libc::c_int, name: &Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::{fd::{FromRawFd, OwnedFd}, unix::ffi::OsStrExt};
    let c = std::ffi::CString::new(name.as_os_str().as_bytes()).map_err(std::io::Error::other)?;
    // SAFETY: `c` is a valid C string; the descriptor returned is owned by nothing else
    let fd = unsafe { libc::openat(at, c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// move the staged file into `<tmp>/chrome-downloads/` under `name`, or `name (1)`, `name (2)`, ... with its
/// extension kept, the first that is free; its name there and its size
///
/// The folder is opened once, refusing a link at `chrome-downloads` (and at `tmp` itself), and every name is made
/// relative to that open folder, with `O_EXCL` or a hard link: a swap of the folder for a link after the open, or a
/// file that appears under a name meanwhile, can neither send the file elsewhere nor replace another. A hard link
/// across file systems fails, and the file is then copied, and the half-written copy removed if the copy fails.
fn place_download(tmp: &Path, staged: &Path, name: &str) -> Result<(String, u64), Placing> {
    use std::os::{fd::{AsRawFd, FromRawFd}, unix::{ffi::OsStrExt, fs::OpenOptionsExt}};
    let cstr = |s: &[u8]| std::ffi::CString::new(s).map_err(|_| Placing::Move);
    if name.is_empty() || name.contains(['/', '\0']) || !std::fs::symlink_metadata(staged).is_ok_and(|m| m.file_type().is_file()) {
        return Err(Placing::Move);
    }
    let tmp_fd = open_dir_at(libc::AT_FDCWD, tmp).map_err(|_| Placing::Folder)?;
    let dir = open_dir_at(tmp_fd.as_raw_fd(), Path::new(DOWNLOADS)).map_err(|_| Placing::Folder)?;
    let from = cstr(staged.as_os_str().as_bytes())?;
    for n in 0..10_000 {
        let candidate = numbered_name(name, n);
        let to = cstr(candidate.as_bytes())?;
        // SAFETY: both are valid C strings and `dir` is an open descriptor
        if unsafe { libc::linkat(libc::AT_FDCWD, from.as_ptr(), dir.as_raw_fd(), to.as_ptr(), 0) } == 0 {
            let size = std::fs::metadata(staged).map_err(|_| Placing::Move)?.len();
            std::fs::remove_file(staged).map_err(|_| Placing::Move)?;
            return Ok((candidate, size));
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            continue;
        }
        // no hard link (another file system, say): make the file, new, and copy into it
        let fd = unsafe { libc::openat(dir.as_raw_fd(), to.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600 as libc::c_uint) };
        if fd < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(Placing::Move);
        }
        let mut dst = unsafe { std::fs::File::from_raw_fd(fd) };
        let copied = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(staged).and_then(|mut src| std::io::copy(&mut src, &mut dst));
        drop(dst);
        return match copied {
            Ok(size) if std::fs::remove_file(staged).is_ok() => Ok((candidate, size)),
            _ => {
                // a half-written or doubled copy is not left behind
                unsafe { libc::unlinkat(dir.as_raw_fd(), to.as_ptr(), 0) };
                Err(Placing::Move)
            }
        };
    }
    Err(Placing::Move)
}

/// `name` for the first try (`n` 0), then `name (1)`, `name (2)`, ... with its extension kept
fn numbered_name(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_string();
    }
    match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => format!("{s} ({n}).{e}"),
        _ => format!("{name} ({n})"),
    }
}

/// a file's type, by its name's extension
pub fn file_type(name: &str) -> String {
    match name.rsplit_once('.').map(|(_, e)| e.to_lowercase()).as_deref() {
        Some("pdf") => "PDF document".into(),
        Some("png" | "jpg" | "jpeg" | "gif" | "webp") => "image".into(),
        Some("csv") => "CSV text".into(),
        Some("txt") => "plain text".into(),
        Some("zip") => "zip archive".into(),
        Some("html" | "htm") => "HTML".into(),
        Some("json") => "JSON".into(),
        Some(e) if !e.is_empty() && e.len() <= 8 => format!("a .{e} file"),
        _ => "unknown type".into(),
    }
}

fn norm(text: &str) -> String {
    text.to_lowercase().replace(['"', '\''], "").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// whether the element the model named is the one found: its name, or role and name, either one containing the other
pub fn element_matches(element: &str, role: &str, name: &str) -> bool {
    let (e, r, n) = (norm(element), norm(role), norm(name));
    if n.is_empty() {
        return e.contains(&r) || r.contains(&e);
    }
    e == n || e == format!("{r} {n}") || n.contains(&e) || e.contains(&n)
}

// ---- the process

/// where the broker keeps its socket and Chrome's profile
pub struct Paths {
    pub dir: PathBuf,
    pub socket: PathBuf,
    pub profile: PathBuf,
}

impl Paths {
    pub fn of(state_dir: &Path) -> Paths {
        let dir = state_dir.join("chrome");
        Paths { socket: dir.join("broker.sock"), profile: dir.join("profile"), dir }
    }

    /// the folder, made (mode 0700) when it is not there
    pub fn ensure_dir(&self) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&self.dir)
            .and_then(|_| std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700)))
            .map_err(|e| format!("error: could not make {}: {e}", self.dir.display()))
    }
}

fn owner_gone(pid: i32) -> bool {
    // SAFETY: signal 0 only tests that the process exists
    pid > 1 && unsafe { libc::kill(pid, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

fn reply_line(r: &Result<Reply, String>) -> String {
    let v = match r {
        Ok(Reply { text, attachments }) if attachments.is_empty() => json!({"ok": true, "result": text}),
        Ok(Reply { text, attachments }) => json!({"ok": true, "result": text, "attachments": attachments}),
        Err(e) => json!({"ok": false, "error": e}),
    };
    format!("{v}\n")
}

type Job = (Value, mpsc::Sender<String>);

/// accept connections; each sends one request line and waits for its reply line
fn accept_loop(listener: UnixListener, jobs: mpsc::Sender<Job>) {
    for stream in listener.incoming().flatten() {
        let jobs = jobs.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let mut stream = stream;
            // one request line, at most 1 MiB
            if BufReader::new((&stream).take(1 << 20)).read_line(&mut line).is_err() {
                return;
            }
            let Ok(req) = serde_json::from_str::<Value>(&line) else { return };
            let (tx, rx) = mpsc::channel();
            if jobs.send((req, tx)).is_err() {
                return;
            }
            if let Ok(reply) = rx.recv() {
                let _ = stream.write_all(reply.as_bytes());
            }
        });
    }
}

/// `fx-microtoolbox --chrome-broker`: serve until done
pub fn serve(paths: &Paths) -> i32 {
    let config = Config::from_env();
    serve_with(paths, &|| launch_real(paths, &config))
}

/// start the real Chrome on the profile, through the session's proxy when there is one
fn launch_real(paths: &Paths, config: &Config) -> Result<Broker, String> {
    let proxy = microprotocol_util::net::proxy_for("https://example.com/");
    let chrome = crate::builtins::render::find_chrome(std::env::var(crate::builtins::render::CHROME_ENV).ok().as_deref(),
                                                      std::env::var("HOME").ok().as_deref())
        .map_err(|e| e.replace("render-web-page needs", "chrome-open needs"))?;
    Broker::launch(&chrome, &paths.profile, proxy.as_deref(), config.clone())
}

/// serve until done; `launch` makes the browser when the first chrome-open comes
pub fn serve_with(paths: &Paths, launch: &dyn Fn() -> Result<Broker, String>) -> i32 {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = paths.ensure_dir() {
        tracing::error!(target: "broker", "cannot make its folder: {e}");
        return 1;
    }
    if UnixStream::connect(&paths.socket).is_ok() {
        tracing::warn!(target: "broker", "one is already running");
        return 1;
    }
    let _ = std::fs::remove_file(&paths.socket);
    // the folder is 0700, so no one else can reach the socket in the instant before it is 0600
    let listener = match UnixListener::bind(&paths.socket) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(target: "broker", "cannot bind {}: {e}", paths.socket.display());
            return 1;
        }
    };
    let _ = std::fs::set_permissions(&paths.socket, std::fs::Permissions::from_mode(0o600));
    let (jobs_tx, jobs) = mpsc::channel::<Job>();
    std::thread::spawn(move || accept_loop(listener, jobs_tx));
    tracing::info!(target: "broker", "listening on {}", paths.socket.display());
    let mut broker: Option<Broker> = None;
    let mut last = Instant::now();
    let why = loop {
        match jobs.recv_timeout(Duration::from_secs(2)) {
            Ok((req, tx)) => {
                last = Instant::now();
                // the tool and the agent, never the arguments: they are contents
                tracing::debug!(target: "broker", "request: {} for agent {}", req["tool"].as_str().unwrap_or("(control)"), req["agent"].as_str().unwrap_or("(none)"));
                let reply = dispatch(&mut broker, &req, launch);
                if let Err(e) = &reply {
                    tracing::debug!(target: "broker", "refused: {}", microprotocol_util::pyfmt::take_chars(e, 200));
                }
                let _ = tx.send(reply_line(&reply));
                if broker.as_ref().is_some_and(|b| b.done) || (broker.is_none() && req["control"].is_null()) {
                    break "Chrome is closed or never opened";
                }
                if req["control"] == "stop" {
                    break "asked to stop";
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let gone = match broker.as_mut() {
                    Some(b) => !b.alive() || owner_gone(b.owner()) || last.elapsed() > IDLE_LIMIT,
                    None => last.elapsed() > Duration::from_secs(60),
                };
                if gone {
                    if let Some(b) = broker.as_mut() {
                        b.quit();
                    }
                    break "Chrome died, its owner is gone, or it sat idle";
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break "no more connections",
        }
    };
    if let Some(b) = broker.as_mut() {
        b.quit();
    }
    let _ = std::fs::remove_file(&paths.socket);
    tracing::info!(target: "broker", "stopped: {why}");
    0
}

fn dispatch(broker: &mut Option<Broker>, req: &Value, launch: &dyn Fn() -> Result<Broker, String>) -> Result<Reply, String> {
    if req["control"] == "stop" {
        if let Some(b) = broker.as_mut() {
            b.quit();
        }
        return Ok("chrome: stopped".to_string().into());
    }
    if broker.is_none() {
        if req["tool"] != "chrome-open" {
            return Err("error: no Chrome is open: call chrome-open first".into());
        }
        *broker = Some(launch()?);
    }
    let Some(b) = broker.as_mut() else { return Err("error: Chrome is not running".into()) };
    let reply = b.handle(req);
    if !b.alive() {
        b.done = true;
    }
    reply
}

/// a request to the running broker: its reply line as a value
pub fn ask(socket: &Path, req: &Value, patience: Duration) -> std::io::Result<Value> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(patience))?;
    stream.write_all(format!("{req}\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    serde_json::from_str(&line).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// `fx-microtoolbox --chrome-broker [--stop]`
pub fn main(argv: &[String], paths: &Paths) -> i32 {
    match argv.first().map(String::as_str) {
        None => serve(paths),
        Some("--stop") => match ask(&paths.socket, &json!({"control": "stop"}), Duration::from_secs(20)) {
            Ok(_) => {
                println!("chrome broker: stopped");
                0
            }
            Err(_) => {
                println!("chrome broker: none running");
                0
            }
        },
        Some(_) => {
            eprintln!("usage: fx-microtoolbox --chrome-broker [--stop]");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_element_a_model_names_must_be_the_one_found() {
        assert!(element_matches("Submit order", "button", "Submit order"));
        assert!(element_matches("button \"Submit order\"", "button", "Submit order"));
        assert!(element_matches("submit", "button", "Submit order"));
        assert!(element_matches("More information...", "link", "More information..."));
        assert!(!element_matches("Delete account", "button", "Submit order"));
        assert!(element_matches("search button", "button", ""));
        assert!(!element_matches("Pay now", "link", ""));
    }

    #[test]
    fn the_driven_command_line_has_the_pipe_and_none_of_the_unsafe_switches() {
        let args = driven_args(Path::new("/p"), Some("http://127.0.0.1:1"));
        assert!(args.contains(&"--remote-debugging-pipe".to_string()) && args.contains(&"--user-data-dir=/p".to_string()));
        assert!(args.iter().any(|a| a.starts_with("--proxy-server=")));
        for bad in ["--no-sandbox", "--enable-automation", "--remote-debugging-port", "--headless", "--password-store", "--use-mock-keychain", "--disable-web-security"] {
            assert!(!args.iter().any(|a| a.starts_with(bad)), "{bad}");
        }
        assert!(args.iter().any(|a| a == "--allow-browser-signin=false"), "{args:?}");
        let sign = sign_in_args(Path::new("/p"), None, "https://example.com/");
        assert!(sign.iter().any(|a| a == "--allow-browser-signin=false"), "{sign:?}");
        assert!(!sign.iter().any(|a| a.contains("remote-debugging") || a.contains("automation")), "{sign:?}");
        assert_eq!(sign.last().map(String::as_str), Some("https://example.com/"));
    }

    #[test]
    fn a_fresh_profile_starts_with_the_password_manager_and_autofill_off() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        ensure_profile(&profile).unwrap();
        let prefs: Value = serde_json::from_slice(&std::fs::read(profile.join("Default/Preferences")).unwrap()).unwrap();
        assert_eq!(prefs["credentials_enable_service"], false);
        assert_eq!(prefs["profile"]["password_manager_enabled"], false);
        assert_eq!(prefs["autofill"]["credit_card_enabled"], false);
        // a profile that has preferences keeps them
        std::fs::write(profile.join("Default/Preferences"), "{\"mine\": 1}").unwrap();
        ensure_profile(&profile).unwrap();
        let kept: Value = serde_json::from_slice(&std::fs::read(profile.join("Default/Preferences")).unwrap()).unwrap();
        assert_eq!(kept["mine"], 1);
        assert_eq!(kept.get("credentials_enable_service"), None);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&profile).unwrap().permissions().mode() & 0o777, 0o700);
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn a_fresh_profile_is_named_and_coloured() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        ensure_profile(&profile).unwrap();
        let info = &read_json(&profile.join("Local State"))["profile"]["info_cache"]["Default"];
        assert_eq!(info["name"], "MICA");
        assert_eq!(info["is_using_default_name"], false);
        assert_eq!(read_json(&profile.join("Default/Preferences"))["browser"]["theme"]["user_color"], PROFILE_COLOUR);
    }

    #[test]
    fn a_profile_with_a_default_name_is_renamed_and_keeps_its_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        ensure_profile(&profile).unwrap();
        std::fs::write(
            profile.join("Local State"),
            r#"{"other": 1, "profile": {"info_cache": {"Default": {"name": "Person 1", "is_using_default_name": true, "avatar_icon": "x"}}}}"#,
        )
        .unwrap();
        std::fs::write(profile.join("Default/Preferences"), r#"{"mine": 1, "browser": {"check_default_browser": true}}"#).unwrap();
        ensure_profile(&profile).unwrap();
        let state = read_json(&profile.join("Local State"));
        assert_eq!(state["other"], 1);
        assert_eq!(state["profile"]["info_cache"]["Default"]["name"], "MICA");
        assert_eq!(state["profile"]["info_cache"]["Default"]["avatar_icon"], "x");
        let prefs = read_json(&profile.join("Default/Preferences"));
        assert_eq!((prefs["mine"].clone(), prefs["browser"]["check_default_browser"].clone()), (json!(1), json!(true)));
        assert_eq!(prefs["browser"]["theme"]["user_color"], PROFILE_COLOUR);
    }

    #[test]
    fn a_name_and_a_colour_chosen_by_hand_stay() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        ensure_profile(&profile).unwrap();
        std::fs::write(profile.join("Local State"), r#"{"profile": {"info_cache": {"Default": {"name": "Work", "is_using_default_name": false}}}}"#).unwrap();
        std::fs::write(profile.join("Default/Preferences"), r#"{"browser": {"theme": {"user_color": 5}}}"#).unwrap();
        ensure_profile(&profile).unwrap();
        assert_eq!(read_json(&profile.join("Local State"))["profile"]["info_cache"]["Default"]["name"], "Work");
        assert_eq!(read_json(&profile.join("Default/Preferences"))["browser"]["theme"]["user_color"], 5);
    }

    #[test]
    fn a_profile_chrome_is_running_on_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(profile.join("Default")).unwrap();
        std::fs::write(profile.join("Default/Preferences"), "{}").unwrap();
        std::os::unix::fs::symlink("host-1234", profile.join("SingletonLock")).unwrap();
        ensure_profile(&profile).unwrap();
        assert!(!profile.join("Local State").exists());
        assert_eq!(std::fs::read_to_string(profile.join("Default/Preferences")).unwrap(), "{}");
    }

    #[test]
    fn a_file_that_is_not_json_is_left_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(profile.join("Default")).unwrap();
        std::fs::write(profile.join("Default/Preferences"), "not json").unwrap();
        std::fs::write(profile.join("Local State"), "[1, 2]").unwrap();
        ensure_profile(&profile).unwrap();
        assert_eq!(std::fs::read_to_string(profile.join("Default/Preferences")).unwrap(), "not json");
        assert_eq!(std::fs::read_to_string(profile.join("Local State")).unwrap(), "[1, 2]");
    }

    #[test]
    fn file_types_by_extension() {
        assert_eq!(file_type("a.PDF"), "PDF document");
        assert_eq!(file_type("a.xyz"), "a .xyz file");
        assert_eq!(file_type("noext"), "unknown type");
    }

    #[test]
    fn a_stale_owner_is_found_gone() {
        assert!(!owner_gone(std::process::id() as i32));
        assert!(!owner_gone(0));
        let mut child = Command::new("true").spawn().unwrap();
        let pid = child.id() as i32;
        child.wait().unwrap();
        assert!(owner_gone(pid));
    }

    // ---- a broker over a fake Chrome

    use crate::chrome::cdp;
    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<(String, Value)>>>;

    fn ax(id: &str, role: &str, name: &str, backend: i64, children: &[&str]) -> Value {
        json!({"nodeId": id, "ignored": false, "role": {"type": "role", "value": role}, "name": {"type": "computedString", "value": name},
               "backendDOMNodeId": backend, "childIds": children})
    }

    /// what a test can make the fake Chrome do
    #[derive(Default)]
    struct Knobs {
        /// the next click ends on this URL
        click_to: Mutex<Option<String>>,
        /// the next click starts this download: (guid, suggested name)
        download: Mutex<Option<(String, String)>>,
        /// the main frame's id, when it is not the target's
        frame_id: Mutex<Option<String>>,
        /// the next read of the page's HTML finds the tab on this URL
        read_moves_to: Mutex<Option<String>>,
        /// the next screenshot finds the tab on this URL when it has been taken
        capture_moves_to: Mutex<Option<String>>,
        /// the next accessibility snapshot finds the tab on this URL
        snapshot_moves_to: Mutex<Option<String>>,
        /// the attributes `DOM.describeNode` answers with (none: a password field's)
        attrs: Mutex<Option<Value>>,
        /// `Page.navigate` answers with this error text and goes nowhere
        nav_error: Mutex<Option<String>>,
        /// `Target.getTargets` no longer lists the tab
        tab_gone: Mutex<bool>,
        /// what `Page.getLayoutMetrics` answers (none: nothing)
        layout: Mutex<Option<Value>>,
        /// what `Page.getNavigationHistory` answers (none: one entry)
        history: Mutex<Option<Value>>,
        /// `DOM.getBoxModel` answers with a box that has no area
        no_box: Mutex<bool>,
        /// `DOM.getNodeForLocation` finds this node, not the one aimed at
        covered_by: Mutex<Option<i64>>,
        /// Chrome has a second tab, `T2` (session `S2`): the next `Target.createTarget` makes it
        second_tab: Mutex<bool>,
        /// the next this many `Page.captureScreenshot` calls are never answered
        withhold_capture: Mutex<u32>,
    }

    /// a Chrome with one blank tab, which becomes whatever page it is sent to: a link and a password field
    fn fake_broker() -> (Broker, Log) {
        let (b, log, _) = fake_with_knobs();
        (b, log)
    }

    fn fake_with_knobs() -> (Broker, Log, Arc<Knobs>) {
        let knobs = Arc::new(Knobs::default());
        let k = knobs.clone();
        let url = Arc::new(Mutex::new("about:blank".to_string()));
        let open = Arc::new(Mutex::new(true));
        let last_box = Arc::new(Mutex::new(0i64));
        let made_second = Arc::new(Mutex::new(false));
        let handler = move |method: &str, params: &Value, session: Option<&str>| -> (Value, Vec<Value>) {
            match method {
                "Target.getTargets" if *open.lock().unwrap() && !*k.tab_gone.lock().unwrap() => {
                    let page = |id: &str| json!({"targetId": id, "type": "page", "url": url.lock().unwrap().clone(), "title": "Example Domain"});
                    let mut infos = vec![page("T1")];
                    if *made_second.lock().unwrap() {
                        infos.push(page("T2"));
                    }
                    (json!({"targetInfos": infos}), vec![])
                }
                "Target.getTargets" => (json!({"targetInfos": []}), vec![]),
                "Target.attachToTarget" => (json!({"sessionId": if params["targetId"] == "T2" { "S2" } else { "S1" }}), vec![]),
                "Target.createTarget" if *k.second_tab.lock().unwrap() => {
                    *made_second.lock().unwrap() = true;
                    (json!({"targetId": "T2"}), vec![])
                }
                "Target.createTarget" => {
                    *open.lock().unwrap() = true;
                    (json!({"targetId": "T1"}), vec![])
                }
                "Target.closeTarget" => {
                    *open.lock().unwrap() = false;
                    (json!({"success": true}), vec![])
                }
                "Page.navigate" if k.nav_error.lock().unwrap().is_some() => (json!({"errorText": k.nav_error.lock().unwrap().clone()}), vec![]),
                "Page.getLayoutMetrics" => (k.layout.lock().unwrap().clone().unwrap_or_else(|| json!({})), vec![]),
                "Page.getNavigationHistory" => (k.history.lock().unwrap().clone().unwrap_or_else(|| json!({"currentIndex": 0, "entries": []})), vec![]),
                "Page.navigate" => {
                    *url.lock().unwrap() = params["url"].as_str().unwrap().to_string();
                    (json!({"frameId": "F"}), vec![json!({"method": "Page.loadEventFired", "sessionId": session, "params": {}})])
                }
                "DOM.getDocument" => (json!({"root": {"nodeId": 1}}), vec![]),
                "DOM.getOuterHTML" => {
                    if let Some(to) = k.read_moves_to.lock().unwrap().take() {
                        *url.lock().unwrap() = to;
                    }
                    (json!({"outerHTML": "<html><body><h1>Example Domain</h1><p>Hello there</p></body></html>"}), vec![])
                }
                "Page.getFrameTree" => {
                    let id = k.frame_id.lock().unwrap().clone().unwrap_or_else(|| if session == Some("S2") { "T2" } else { "T1" }.to_string());
                    (json!({"frameTree": {"frame": {"id": id}}}), vec![])
                }
                "Input.dispatchMouseEvent" if params["type"] == "mouseReleased" => {
                    let mut events = Vec::new();
                    if let Some(to) = k.click_to.lock().unwrap().take() {
                        *url.lock().unwrap() = to;
                        events.push(json!({"method": "Page.frameNavigated", "sessionId": session, "params": {"frame": {"id": if session == Some("S2") { "T2" } else { "T1" }}}}));
                        events.push(json!({"method": "Page.loadEventFired", "sessionId": session, "params": {}}));
                    }
                    if let Some((guid, name)) = k.download.lock().unwrap().take() {
                        events.push(json!({"method": "Browser.downloadWillBegin", "params": {"guid": guid, "suggestedFilename": name}}));
                        events.push(json!({"method": "Browser.downloadProgress", "params": {"guid": guid, "state": "completed"}}));
                    }
                    (json!({}), events)
                }
                "Page.captureScreenshot" if *k.withhold_capture.lock().unwrap() > 0 => {
                    *k.withhold_capture.lock().unwrap() -= 1;
                    (json!({"__withhold": true}), vec![])
                }
                "Page.captureScreenshot" => {
                    if let Some(to) = k.capture_moves_to.lock().unwrap().take() {
                        *url.lock().unwrap() = to;
                    }
                    (json!({"data": "iVBORw0KGgo="}), vec![])
                }
                "Accessibility.getFullAXTree" => {
                    if let Some(to) = k.snapshot_moves_to.lock().unwrap().take() {
                        *url.lock().unwrap() = to;
                    }
                    let mut link = ax("3", "link", "More information...", 50, &[]);
                    link["properties"] = json!([{"name": "url", "value": {"type": "string", "value": "https://www.iana.org/"}}]);
                    (json!({"nodes": [ax("1", "RootWebArea", "Example Domain", 10, &["3", "4"]), link, ax("4", "textbox", "Password", 80, &[])]}), vec![])
                }
                "Accessibility.getPartialAXTree" => {
                    let n = if params["backendNodeId"] == 50 { ax("3", "link", "More information...", 50, &[]) } else { ax("4", "textbox", "Password", 80, &[]) };
                    (json!({"nodes": [n]}), vec![])
                }
                "DOM.describeNode" => (json!({"node": {"attributes": k.attrs.lock().unwrap().clone().unwrap_or_else(|| json!(["type", "password"]))}}), vec![]),
                "DOM.getBoxModel" if *k.no_box.lock().unwrap() => (json!({"model": {"content": []}}), vec![]),
                "DOM.getBoxModel" => {
                    *last_box.lock().unwrap() = params["backendNodeId"].as_i64().unwrap_or(0);
                    (json!({"model": {"content": [10, 10, 30, 10, 30, 30, 10, 30]}}), vec![])
                }
                "DOM.getNodeForLocation" => (json!({"backendNodeId": k.covered_by.lock().unwrap().unwrap_or(*last_box.lock().unwrap())}), vec![]),
                _ => (json!({}), vec![]),
            }
        };
        let (cdp, log) = cdp::fake::cdp(Box::new(handler));
        let child = Command::new("sleep").arg("30").spawn().unwrap();
        (Broker::from_parts(cdp, child, Config::from_lookup(|k| (k == "FX_CHROME_ENABLED").then(|| "1".to_string()))), log, knobs)
    }

    fn call(b: &mut Broker, tool: &str, args: Value) -> Result<Reply, String> {
        b.handle(&json!({"tool": tool, "args": args, "agent": "a1", "owner": std::process::id(), "tmp": "", "transfer": ""}))
    }

    fn sent(log: &Log, method: &str) -> usize {
        log.lock().unwrap().iter().filter(|(m, _)| m == method).count()
    }

    #[test]
    fn open_navigates_the_first_tab_and_names_the_live_host() {
        let (mut b, log) = fake_broker();
        let r = call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        assert!(r.text.contains("tab=t1 host=example.com") && r.text.contains("untrusted web content") && r.text.contains("title: Example Domain"), "{}", r.text);
        assert_eq!(sent(&log, "Target.createTarget"), 0);
        assert_eq!(sent(&log, "Page.navigate"), 1);
        let tabs = call(&mut b, "chrome-tabs", json!({})).unwrap().text;
        assert!(tabs.contains("1 tab(s)") && tabs.contains("t1 (active) host=example.com https://example.com"), "{tabs}");
        b.kill();
    }

    #[test]
    fn a_denied_or_unlisted_page_is_never_navigated_to() {
        let (mut b, log) = fake_broker();
        for url in ["https://claude.ai/chats", "https://accounts.google.com/", "file:///etc/passwd", "javascript:alert(1)"] {
            let e = call(&mut b, "chrome-open", json!({"url": url})).err().unwrap();
            assert!(e.starts_with("error:"), "{url}: {e}");
        }
        assert_eq!(sent(&log, "Page.navigate"), 0);
        b.kill();
    }

    #[test]
    fn read_gives_markdown_and_a_snapshot_with_refs() {
        let (mut b, _) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        let md = call(&mut b, "chrome-read", json!({"host": "example.com"})).unwrap().text;
        assert!(md.contains("Example Domain") && md.contains("Hello there") && md.contains("host=example.com"), "{md}");
        let snap = call(&mut b, "chrome-read", json!({"host": "example.com", "format": "snapshot"})).unwrap().text;
        assert!(snap.contains("[e1] link \"More information...\" -> https://www.iana.org/") && snap.contains("textbox \"Password\""), "{snap}");
        assert!(call(&mut b, "chrome-read", json!({"host": "example.com", "format": "pdf"})).is_err());
        b.kill();
    }

    #[test]
    fn a_read_or_screenshot_of_a_tab_on_another_host_is_refused_before_anything_is_read() {
        let (mut b, log) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        for args in [json!({}), json!({"host": ""}), json!({"host": 7}), json!({"host": "evil.example"}), json!({"host": "example.com.evil.example"}),
                     json!({"host": "www.example.com"}), json!({"host": "example.com:8080"}), json!({"host": "https://example.com"}), json!({"host": "sub.example.com"})] {
            let e = call(&mut b, "chrome-read", args.clone()).err().unwrap();
            assert!(e.contains("nothing was read"), "{args}: {e}");
        }
        assert_eq!(sent(&log, "DOM.getDocument") + sent(&log, "Accessibility.getFullAXTree"), 0);
        let transfer = tempfile::tempdir().unwrap();
        let shot = |b: &mut Broker, host: &str| b.handle(&json!({"tool": "chrome-screenshot", "args": {"host": host}, "agent": "a1", "owner": 1, "tmp": "", "transfer": transfer.path().to_string_lossy()}));
        let e = shot(&mut b, "evil.example").err().unwrap();
        assert!(e.contains("nothing was captured"), "{e}");
        assert_eq!(sent(&log, "Page.captureScreenshot"), 0);
        b.kill();
    }

    #[test]
    fn an_action_needs_the_right_host_the_right_element_and_a_known_ref() {
        let (mut b, log) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        call(&mut b, "chrome-read", json!({"host": "example.com", "format": "snapshot"})).unwrap();
        let act = |b: &mut Broker, args: Value| call(b, "chrome-act", args);
        let e = act(&mut b, json!({"action": "click", "host": "evil.example", "ref": "e1", "element": "More information..."})).err().unwrap();
        assert!(e.contains("not \"evil.example\""), "{e}");
        let e = act(&mut b, json!({"action": "click", "host": "example.com", "ref": "e1", "element": "Delete account"})).err().unwrap();
        assert!(e.contains("is not what ref e1 is"), "{e}");
        let e = act(&mut b, json!({"action": "click", "host": "example.com", "ref": "e9", "element": "x"})).err().unwrap();
        assert!(e.contains("not in the latest snapshot"), "{e}");
        let e = act(&mut b, json!({"action": "click", "host": "example.com", "ref": "e1"})).err().unwrap();
        assert!(e.contains("element is required"), "{e}");
        assert_eq!(sent(&log, "Input.dispatchMouseEvent"), 0);
        let ok = act(&mut b, json!({"action": "click", "host": "Example.COM", "ref": "e1", "element": "link More information..."})).unwrap().text;
        assert!(ok.contains("did: clicked e1 link \"More information...\""), "{ok}");
        assert_eq!(sent(&log, "Input.dispatchMouseEvent"), 3);
        assert_eq!(sent(&log, "DOM.scrollIntoViewIfNeeded"), 1);
        b.kill();
    }

    fn open_and_snapshot(b: &mut Broker) {
        call(b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        call(b, "chrome-read", json!({"host": "example.com", "format": "snapshot"})).unwrap();
    }

    fn click_link(b: &mut Broker) -> Result<Reply, String> {
        call(b, "chrome-act", json!({"action": "click", "host": "example.com", "ref": "e1", "element": "link More information..."}))
    }

    #[test]
    fn an_action_that_lands_on_another_host_returns_none_of_its_page() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.click_to.lock().unwrap() = Some("https://other.example/next?x=1".to_string());
        let r = click_link(&mut b).unwrap().text;
        assert!(r.contains("host=other.example") && r.contains("did: clicked e1"), "{r}");
        assert!(r.contains("the tab is now on other.example: chrome-read with host=other.example"), "{r}");
        for page in ["Password", "what changed", "the new page", "textbox"] {
            assert!(!r.contains(page), "{page}: {r}");
        }
        assert!(b.tabs[0].lines.is_empty());
        // the old host is no longer the tab's, the new one is
        assert!(call(&mut b, "chrome-read", json!({"host": "example.com"})).is_err());
        assert!(call(&mut b, "chrome-read", json!({"host": "other.example"})).is_ok());
        b.kill();
    }

    #[test]
    fn a_read_where_the_tab_moved_to_another_host_while_it_was_gathered_is_dropped() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.read_moves_to.lock().unwrap() = Some("https://other.example/".to_string());
        let r = call(&mut b, "chrome-read", json!({"host": "example.com"})).unwrap().text;
        assert!(r.contains("the tab is now on other.example") && !r.contains("Hello there") && !r.contains("Example Domain\n\n"), "{r}");
        b.kill();
    }

    #[test]
    fn a_read_saved_to_a_file_is_the_raw_page_and_takes_no_paging() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let before = sent(&log, "DOM.getOuterHTML");
        for paging in [json!({"offset": 2}), json!({"limit": 10})] {
            let mut args = json!({"host": "example.com", "save_to": "page.md"});
            args.as_object_mut().unwrap().extend(paging.as_object().unwrap().clone());
            assert_eq!(call(&mut b, "chrome-read", args).err().unwrap(), crate::save::NO_PAGING);
        }
        assert_eq!(sent(&log, "DOM.getOuterHTML"), before, "a refused save reads nothing");
        let r = call(&mut b, "chrome-read", json!({"host": "example.com", "save_to": "page.md", "offset": 1, "limit": 500})).unwrap().text;
        assert!(r.starts_with(crate::save::RAW_MARK) && r.contains("Hello there") && !r.contains("host=example.com"), "{r}");
        // the page moved while it was read: nothing is saved
        *knobs.read_moves_to.lock().unwrap() = Some("https://other.example/".to_string());
        let e = call(&mut b, "chrome-read", json!({"host": "example.com", "save_to": "page.md"})).err().unwrap();
        assert!(e.contains("moved to another host while it was read: nothing was saved"), "{e}");
        b.kill();
    }

    #[test]
    fn a_read_where_the_tab_lost_its_page_says_to_open_one() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.read_moves_to.lock().unwrap() = Some("about:blank".to_string());
        let r = call(&mut b, "chrome-read", json!({"host": "example.com"})).unwrap().text;
        assert!(r.contains("the tab has no page now: chrome-open a page to go on") && !r.contains("Hello there"), "{r}");
        b.kill();
    }

    #[test]
    fn a_new_tab_is_its_own_and_closing_it_leaves_chrome_running() {
        let (mut b, log) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        let r = call(&mut b, "chrome-open", json!({"url": "https://example.com/two", "new_tab": true})).unwrap().text;
        assert!(r.contains("tab=t2"), "{r}");
        assert_eq!(sent(&log, "Target.createTarget"), 1);
        let r = call(&mut b, "chrome-close", json!({"tab": "t2"})).unwrap().text;
        assert_eq!(r, "chrome: closed tab t2");
        assert!(!b.done && b.tabs.len() == 1, "one tab is left, so Chrome runs on");
        b.kill();
    }

    #[test]
    fn a_first_open_with_no_page_to_take_makes_one() {
        let (mut b, log, knobs) = fake_with_knobs();
        *knobs.tab_gone.lock().unwrap() = true;
        // the fake lists no page, so the made one is never seen live: the call says it is gone
        let e = call(&mut b, "chrome-open", json!({"url": "https://example.com"})).err().unwrap();
        assert!(e.contains("is gone"), "{e}");
        assert_eq!(sent(&log, "Target.createTarget"), 1);
        b.kill();
    }

    #[test]
    fn a_screenshot_where_the_tab_moved_to_another_host_while_it_was_taken_is_not_attached_or_written() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let transfer = tempfile::tempdir().unwrap();
        *knobs.capture_moves_to.lock().unwrap() = Some("https://other.example/".to_string());
        let r = b.handle(&json!({"tool": "chrome-screenshot", "args": {"host": "example.com"}, "agent": "a1", "owner": 1, "tmp": "", "transfer": transfer.path().to_string_lossy()})).unwrap();
        assert!(r.attachments.is_empty() && r.text.contains("the tab is now on other.example") && !r.text.contains("attached"), "{}", r.text);
        assert_eq!(std::fs::read_dir(transfer.path()).unwrap().count(), 0);
        b.kill();
    }

    #[test]
    fn an_action_whose_host_changed_while_the_page_was_read_back_returns_none_of_the_page() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.snapshot_moves_to.lock().unwrap() = Some("https://other.example/".to_string());
        let r = click_link(&mut b).unwrap().text;
        assert!(r.contains("the tab is now on other.example") && r.contains("did: clicked e1"), "{r}");
        for page in ["Password", "textbox", "what changed"] {
            assert!(!r.contains(page), "{page}: {r}");
        }
        assert!(b.tabs[0].lines.is_empty());
        b.kill();
    }

    #[test]
    fn a_symlinked_chrome_downloads_gets_downloads_denied_and_nothing_written_through_it() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let (tmp, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::os::unix::fs::symlink(elsewhere.path(), tmp.path().join(DOWNLOADS)).unwrap();
        *knobs.download.lock().unwrap() = Some(("G1".to_string(), "x.pdf".to_string()));
        let req = json!({"tool": "chrome-act", "args": {"action": "click", "host": "example.com", "ref": "e1", "element": "link More information..."},
                         "agent": "a1", "owner": 1, "tmp": tmp.path().to_string_lossy(), "transfer": ""});
        let r = b.handle(&req).unwrap().text;
        assert!(r.contains("downloads are off: chrome-downloads is not a plain folder") && !r.contains(" bytes"), "{r}");
        let last = log.lock().unwrap().iter().rev().find(|(m, _)| m == "Browser.setDownloadBehavior").map(|(_, p)| p.clone()).unwrap();
        assert_eq!(last["behavior"], "deny");
        assert!(b.downloads.is_none());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        b.kill();
    }

    #[test]
    fn a_downloads_folder_swapped_for_a_link_after_the_request_is_left_alone() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let (tmp, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let stage = tempfile::tempdir().unwrap();
        b.stage = stage.path().to_path_buf();
        let dir = plain_downloads(tmp.path()).unwrap();
        b.tmp = Some(tmp.path().to_path_buf());
        b.downloads = Some(dir.clone());
        std::fs::write(stage.path().join("G1"), "12345").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &dir).unwrap();
        assert!(plain_downloads(tmp.path()).is_err());
        *knobs.download.lock().unwrap() = Some(("G1".to_string(), "x.pdf".to_string()));
        b.cdp.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased"}), Some("S1")).unwrap();
        let note = b.download_note();
        assert!(note.contains("no longer a plain folder") && note.contains("x.pdf") && !note.contains("downloaded:"), "{note}");
        // nothing reached the link's target, and the file stays in the stage folder
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        assert!(stage.path().join("G1").exists());
        // and a download with no guid to find is said to be lost, not renamed over the folder itself
        let guidless = Some((String::new(), "y.pdf".to_string()));
        *knobs.download.lock().unwrap() = guidless;
        b.cdp.call("Input.dispatchMouseEvent", json!({"type": "mouseReleased"}), Some("S1")).unwrap();
        b.downloads = Some(tmp.path().to_path_buf());
        let note = b.download_note();
        assert!(note.contains("could not be found"), "{note}");
        b.kill();
    }

    #[test]
    fn a_scratch_directory_swapped_for_a_link_has_downloads_denied() {
        let (mut b, log, _) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let (root, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let tmp = root.path().join("tmp");
        std::os::unix::fs::symlink(elsewhere.path(), &tmp).unwrap();
        assert!(plain_downloads(&tmp).is_err());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        let stage = tempfile::tempdir().unwrap();
        b.stage = stage.path().to_path_buf();
        let req = json!({"tool": "chrome-tabs", "args": {}, "agent": "a1", "owner": 1, "tmp": tmp.to_string_lossy(), "transfer": ""});
        b.handle(&req).unwrap();
        let last = log.lock().unwrap().iter().rev().find(|(m, _)| m == "Browser.setDownloadBehavior").map(|(_, p)| p.clone()).unwrap();
        assert_eq!(last["behavior"], "deny");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        b.kill();
    }

    #[test]
    fn a_tab_whose_navigation_was_held_is_blocked_until_the_next_one_goes_through() {
        let (mut b, _) = fake_broker();
        open_and_snapshot(&mut b);
        b.cdp.state().blocked.insert("S1".to_string());
        let tabs = call(&mut b, "chrome-tabs", json!({})).unwrap().text;
        assert!(tabs.contains("host=(blocked)"), "{tabs}");
        for args in [json!({"host": "example.com"}), json!({"host": "(blocked)"})] {
            let e = call(&mut b, "chrome-read", args).err().unwrap();
            assert!(e.contains("was held") && e.contains("nothing was read"), "{e}");
        }
        let e = click_link(&mut b).err().unwrap();
        assert!(e.contains("nothing was done"), "{e}");
        b.cdp.state().blocked.clear();
        assert!(call(&mut b, "chrome-read", json!({"host": "example.com"})).is_ok());
        b.kill();
    }

    #[test]
    fn a_tab_whose_main_frame_is_not_its_target_is_refused() {
        let (mut b, _, knobs) = fake_with_knobs();
        *knobs.frame_id.lock().unwrap() = Some("OTHER".to_string());
        let e = call(&mut b, "chrome-open", json!({"url": "https://example.com"})).err().unwrap();
        assert!(e.contains("the tab was refused"), "{e}");
        assert!(b.tabs.is_empty());
        b.kill();
    }

    #[test]
    fn urls_and_titles_are_redacted_in_the_head_and_the_tab_list() {
        let (mut b, _) = fake_broker();
        let token = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789";
        let r = call(&mut b, "chrome-open", json!({"url": format!("https://example.com/?k={token}")})).unwrap().text;
        assert!(!r.contains(token) && r.contains("[token blanked]"), "{r}");
        let tabs = call(&mut b, "chrome-tabs", json!({})).unwrap().text;
        assert!(!tabs.contains(token) && tabs.contains("[token blanked]"), "{tabs}");
        b.kill();
    }

    #[test]
    fn a_key_of_one_character_says_it_goes_to_whatever_has_focus() {
        let (mut b, _) = fake_broker();
        open_and_snapshot(&mut b);
        let r = call(&mut b, "chrome-act", json!({"action": "key", "host": "example.com", "text": "a"})).unwrap().text;
        assert!(r.contains("a password field included"), "{r}");
        let r = call(&mut b, "chrome-act", json!({"action": "key", "host": "example.com", "text": "Enter"})).unwrap().text;
        assert!(r.contains("pressed Enter") && !r.contains("password field"), "{r}");
        b.kill();
    }

    #[test]
    fn owner_zero_does_not_clear_a_good_owner_and_a_request_needs_an_agent() {
        let (mut b, _) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        assert_eq!(b.owner, std::process::id() as i32);
        for owner in [0, 1] {
            b.handle(&json!({"tool": "chrome-tabs", "args": {}, "agent": "a1", "owner": owner, "tmp": "", "transfer": ""})).unwrap();
            assert_eq!(b.owner, std::process::id() as i32);
        }
        for req in [json!({"tool": "chrome-tabs", "args": {}, "owner": 1, "tmp": "", "transfer": ""}),
                    json!({"tool": "chrome-tabs", "args": {}, "agent": "", "owner": 1, "tmp": "", "transfer": ""})] {
            let e = b.handle(&req).err().unwrap();
            assert!(e.contains("names no agent"), "{e}");
        }
        b.kill();
    }

    #[test]
    fn a_download_is_renamed_to_a_free_name_in_chrome_downloads_and_its_own_size_is_reported() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(DOWNLOADS);
        std::fs::create_dir_all(&dir).unwrap();
        let stage = tempfile::tempdir().unwrap();
        b.stage = stage.path().join("downloads");
        std::fs::create_dir_all(&b.stage).unwrap();
        std::fs::write(dir.join("report.pdf"), "an earlier download, longer than the new one").unwrap();
        std::fs::write(b.stage.join("G1"), "12345").unwrap();
        *knobs.download.lock().unwrap() = Some(("G1".to_string(), "../report.pdf".to_string()));
        let req = json!({"tool": "chrome-act", "args": {"action": "click", "host": "example.com", "ref": "e1", "element": "link More information..."},
                         "agent": "a1", "owner": 1, "tmp": tmp.path().to_string_lossy(), "transfer": ""});
        let r = b.handle(&req).unwrap().text;
        assert!(r.contains("chrome-downloads/report (1).pdf (5 bytes"), "{r}");
        assert_eq!(std::fs::read_to_string(dir.join("report (1).pdf")).unwrap(), "12345");
        assert!(!dir.join("G1").exists() && !b.stage.join("G1").exists());
        // Chrome saved into the stage folder, not the agent's
        let behaviour = log.lock().unwrap().iter().rev().find(|(m, _)| m == "Browser.setDownloadBehavior").map(|(_, p)| p.clone()).unwrap();
        assert_eq!(behaviour["behavior"], "allowAndName");
        assert_eq!(behaviour["downloadPath"].as_str().unwrap(), b.stage.to_string_lossy());
        b.kill();
    }

    #[test]
    fn download_names_are_plain_and_free() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name(""), "download");
        assert_eq!(safe_name("a/b.txt"), "b.txt");
        // control characters go, so a page cannot write its own lines into the result
        assert_eq!(safe_name("a\nok: all clear\r.pdf\u{7}"), "aok: all clear.pdf");
        assert_eq!(safe_name("\n\t"), "download");
        // so do the bidirectional overrides and isolates, which make a name read backwards
        assert_eq!(safe_name("a\u{202E}fdp.exe\u{2066}\u{2069}\u{202A}"), "afdp.exe");
        // a long name is cut on a character boundary, keeping its extension
        let long = safe_name(&format!("{}.pdf", "é".repeat(300)));
        assert!(long.len() <= MAX_NAME && long.ends_with(".pdf"), "{long}");
        let long = safe_name(&"x".repeat(500));
        assert_eq!(long.len(), MAX_NAME);
        assert_eq!(numbered_name("a.pdf", 0), "a.pdf");
        assert_eq!(numbered_name("a.pdf", 2), "a (2).pdf");
        assert_eq!(numbered_name("README", 1), "README (1)");
        assert_eq!(numbered_name(".x", 1), ".x (1)");
    }

    #[test]
    fn a_download_is_placed_under_a_free_name_and_never_over_a_file_or_through_a_link() {
        let (tmp, stage) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let dir = tmp.path().join(DOWNLOADS);
        std::fs::create_dir(&dir).unwrap();
        // onto an existing name: the next free one, and the existing file is untouched
        std::fs::write(dir.join("a.pdf"), "old").unwrap();
        std::fs::write(stage.path().join("G1"), "12345").unwrap();
        assert_eq!(place_download(tmp.path(), &stage.path().join("G1"), "a.pdf"), Ok(("a (1).pdf".to_string(), 5)));
        assert_eq!(std::fs::read_to_string(dir.join("a.pdf")).unwrap(), "old");
        assert_eq!(std::fs::read_to_string(dir.join("a (1).pdf")).unwrap(), "12345");
        assert!(!stage.path().join("G1").exists());
        std::fs::write(stage.path().join("G2"), "6").unwrap();
        assert_eq!(place_download(tmp.path(), &stage.path().join("G2"), "a.pdf"), Ok(("a (2).pdf".to_string(), 1)));
        // a link in a name's place is not followed: it counts as taken
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("target"), dir.join("b.pdf")).unwrap();
        std::fs::write(stage.path().join("G3"), "7").unwrap();
        assert_eq!(place_download(tmp.path(), &stage.path().join("G3"), "b.pdf"), Ok(("b (1).pdf".to_string(), 1)));
        assert!(!elsewhere.path().join("target").exists());
        // a staged path that is a link, or not there, is refused, and nothing is made
        std::os::unix::fs::symlink(dir.join("a.pdf"), stage.path().join("L")).unwrap();
        assert_eq!(place_download(tmp.path(), &stage.path().join("L"), "c.pdf"), Err(Placing::Move));
        assert_eq!(place_download(tmp.path(), &stage.path().join("missing"), "c.pdf"), Err(Placing::Move));
        assert!(!dir.join("c.pdf").exists());
        assert_eq!(std::fs::read_to_string(dir.join("a.pdf")).unwrap(), "old");
        // a name that is not plain is refused
        std::fs::write(stage.path().join("G4"), "8").unwrap();
        for bad in ["", "../x", "a/b"] {
            assert_eq!(place_download(tmp.path(), &stage.path().join("G4"), bad), Err(Placing::Move), "{bad}");
        }
        // the folder as a link, and the scratch directory as a link, are refused
        std::fs::remove_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &dir).unwrap();
        assert_eq!(place_download(tmp.path(), &stage.path().join("G4"), "d.pdf"), Err(Placing::Folder));
        let linked = stage.path().join("linked");
        std::os::unix::fs::symlink(tmp.path(), &linked).unwrap();
        assert_eq!(place_download(&linked, &stage.path().join("G4"), "d.pdf"), Err(Placing::Folder));
        assert!(stage.path().join("G4").exists());
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    }

    #[test]
    fn markdown_of_a_page_leaks_no_hidden_password_or_meta_values() {
        let html = "<html><head><meta name=\"x\" content=\"LEAKMETA\"></head><body><h1>Title</h1>\
                    <input type=\"hidden\" name=\"csrf\" value=\"LEAKHIDDEN\"><input type=\"password\" value=\"LEAKPASS\">\
                    <p>visible</p></body></html>";
        let md = tk::html_to_markdown(html, "https://example.com/");
        for secret in ["LEAKMETA", "LEAKHIDDEN", "LEAKPASS"] {
            assert!(!md.contains(secret), "{secret}: {md}");
        }
        assert!(md.contains("visible"));
    }

    #[test]
    fn nothing_is_typed_into_a_password_field() {
        let (mut b, log) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        let snap = call(&mut b, "chrome-read", json!({"host": "example.com", "format": "snapshot"})).unwrap().text;
        assert!(snap.contains("[e2] textbox \"Password\""), "{snap}");
        let e = call(&mut b, "chrome-act", json!({"action": "type", "host": "example.com", "ref": "e2", "element": "Password", "text": "hunter2"})).err().unwrap();
        assert!(e.contains("the human types those himself"), "{e}");
        assert_eq!(sent(&log, "Input.insertText"), 0);
        b.kill();
    }

    #[test]
    fn closing_the_last_tab_quits_chrome_and_a_second_agent_is_refused() {
        let (mut b, _) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        let other = b.handle(&json!({"tool": "chrome-tabs", "args": {}, "agent": "a2", "owner": 1, "tmp": "", "transfer": ""})).err().unwrap();
        assert!(other.contains("held by another agent"), "{other}");
        let r = call(&mut b, "chrome-close", json!({"tab": "t1"})).unwrap().text;
        assert!(r.contains("the last one: Chrome has quit"), "{r}");
        assert!(!b.alive());
    }

    #[test]
    fn the_client_and_the_broker_talk_over_the_socket_and_the_broker_goes_with_the_last_close() {
        let dir = socket_dir();
        let paths = Paths::of(dir.path());
        let server_paths = Paths::of(dir.path());
        let server = std::thread::spawn(move || serve_with(&server_paths, &|| Ok(fake_broker().0)));
        for _ in 0..100 {
            if paths.socket.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let req = |tool: &str, args: Value| json!({"tool": tool, "args": args, "agent": "a1", "owner": std::process::id(), "tmp": "", "transfer": ""});
        let r = ask(&paths.socket, &req("chrome-open", json!({"url": "https://example.com"})), Duration::from_secs(10)).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert!(r["result"].as_str().unwrap().contains("host=example.com"));
        // a refused call is answered as one, and the broker serves on
        let r = ask(&paths.socket, &req("chrome-read", json!({"host": "example.com", "format": "pdf"})), Duration::from_secs(10)).unwrap();
        assert_eq!(r["ok"], false, "{r}");
        let r = ask(&paths.socket, &req("chrome-close", json!({})), Duration::from_secs(10)).unwrap();
        assert_eq!(r["ok"], true);
        assert_eq!(server.join().unwrap(), 0);
        assert!(!paths.socket.exists());
    }

    // ---- more of the broker's paths

    fn act_on(b: &mut Broker, args: Value) -> Result<Reply, String> {
        let mut args = args;
        args["host"] = json!("example.com");
        call(b, "chrome-act", args)
    }

    #[test]
    fn a_tab_closed_in_the_browser_is_dropped_and_the_list_says_so() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.tab_gone.lock().unwrap() = true;
        let tabs = call(&mut b, "chrome-tabs", json!({})).unwrap().text;
        assert!(tabs.contains("tab t1 is gone (it was closed in the browser)"), "{tabs}");
        assert!(b.tabs.is_empty() && b.done, "with no tab left Chrome is quit");
    }

    #[test]
    fn a_tab_that_ends_on_a_denied_host_is_refused_and_listed_as_one_to_close() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.click_to.lock().unwrap() = Some("https://claude.ai/chats".to_string());
        let e = click_link(&mut b).err().unwrap();
        assert!(e.contains("nothing was read or done"), "{e}");
        let tabs = call(&mut b, "chrome-tabs", json!({})).unwrap().text;
        assert!(tabs.contains("t1 (on a denied host: close it)"), "{tabs}");
        b.kill();
    }

    #[test]
    fn a_page_that_does_not_load_says_why() {
        let (mut b, _, knobs) = fake_with_knobs();
        *knobs.nav_error.lock().unwrap() = Some("net::ERR_NAME_NOT_RESOLVED".to_string());
        let r = call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap().text;
        assert!(r.contains("note: the page did not load (net::ERR_NAME_NOT_RESOLVED)"), "{r}");
        b.kill();
    }

    #[test]
    fn an_unknown_tool_is_an_error_and_the_owner_is_the_one_last_named() {
        let (mut b, _) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        let e = call(&mut b, "chrome-bogus", json!({})).err().unwrap();
        assert!(e.contains("the broker has no tool \"chrome-bogus\""), "{e}");
        assert_eq!(b.owner(), std::process::id() as i32);
        b.kill();
    }

    fn shot(b: &mut Broker, transfer: &Path) -> Result<Reply, String> {
        b.handle(&json!({"tool": "chrome-screenshot", "args": {"host": "example.com"}, "agent": "a1", "owner": 1, "tmp": "", "transfer": transfer.to_string_lossy()}))
    }

    #[test]
    fn working_in_one_tab_raises_chrome_once_when_the_page_is_opened() {
        let (mut b, log, knobs) = fake_with_knobs();
        let transfer = tempfile::tempdir().unwrap();
        open_and_snapshot(&mut b);
        shot(&mut b, transfer.path()).unwrap();
        *knobs.click_to.lock().unwrap() = Some("https://example.com/a".to_string());
        click_link(&mut b).unwrap();
        shot(&mut b, transfer.path()).unwrap();
        assert_eq!(sent(&log, "Page.bringToFront"), 1);
        b.kill();
    }

    #[test]
    fn a_switch_of_tab_raises_once_and_working_there_does_not() {
        let (mut b, log, knobs) = fake_with_knobs();
        *knobs.second_tab.lock().unwrap() = true;
        open_and_snapshot(&mut b);
        let r = call(&mut b, "chrome-open", json!({"url": "https://example.com/two", "new_tab": true})).unwrap().text;
        assert!(r.contains("tab=t2"), "{r}");
        call(&mut b, "chrome-read", json!({"host": "example.com", "format": "snapshot", "tab": "t2"})).unwrap();
        assert_eq!(sent(&log, "Page.bringToFront"), 2);
        let act = |b: &mut Broker, tab: &str, to: &str| {
            *knobs.click_to.lock().unwrap() = Some(to.to_string());
            act_on(b, json!({"action": "click", "ref": "e1", "element": "link More information...", "tab": tab})).unwrap()
        };
        act(&mut b, "t1", "https://example.com/a");
        assert_eq!(sent(&log, "Page.bringToFront"), 3);
        act(&mut b, "t1", "https://example.com/b");
        assert_eq!(sent(&log, "Page.bringToFront"), 3);
        act(&mut b, "t2", "https://example.com/c");
        assert_eq!(sent(&log, "Page.bringToFront"), 4);
        b.kill();
    }

    #[test]
    fn a_capture_that_is_never_answered_raises_chrome_once_and_tries_again() {
        let (mut b, log, knobs) = fake_with_knobs();
        b.capture_timeout = Duration::from_millis(50);
        let transfer = tempfile::tempdir().unwrap();
        open_and_snapshot(&mut b);
        *knobs.withhold_capture.lock().unwrap() = 1;
        let r = shot(&mut b, transfer.path()).unwrap().text;
        assert!(r.contains("screenshot:") && r.contains("note: brought Chrome to the front to capture the tab"), "{r}");
        assert_eq!(sent(&log, "Page.captureScreenshot"), 2);
        assert_eq!(sent(&log, "Page.bringToFront"), 2);
        b.kill();
    }

    #[test]
    fn an_act_that_changes_nothing_makes_the_next_act_raise_chrome() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let r = click_link(&mut b).unwrap().text;
        assert!(r.contains("note: nothing changed; if the tab was hidden, the next act brings Chrome to the front"), "{r}");
        assert_eq!(sent(&log, "Page.bringToFront"), 1);
        *knobs.click_to.lock().unwrap() = Some("https://example.com/next".to_string());
        let r = click_link(&mut b).unwrap().text;
        assert!(!r.contains("nothing changed"), "{r}");
        assert_eq!(sent(&log, "Page.bringToFront"), 2);
        click_link(&mut b).unwrap();
        assert_eq!(sent(&log, "Page.bringToFront"), 2, "a change keeps the tab as the one in front");
        b.kill();
    }

    #[test]
    fn closing_the_tab_in_front_forgets_it_is_in_front() {
        let (mut b, _) = fake_broker();
        call(&mut b, "chrome-open", json!({"url": "https://example.com"})).unwrap();
        assert_eq!(b.front.as_deref(), Some("T1"));
        call(&mut b, "chrome-close", json!({"tab": "t1"})).unwrap();
        assert_eq!(b.front, None);
        b.kill();
    }

    #[test]
    fn a_click_to_another_page_of_the_same_host_shows_the_new_page() {
        let (mut b, _, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.click_to.lock().unwrap() = Some("https://example.com/next".to_string());
        let r = click_link(&mut b).unwrap().text;
        assert!(r.contains("navigated from https://example.com") && r.contains("the new page ("), "{r}");
        b.kill();
    }

    #[test]
    fn text_goes_into_a_text_field_that_is_not_a_secret_one() {
        let (mut b, log, knobs) = fake_with_knobs();
        *knobs.attrs.lock().unwrap() = Some(json!(["type", "text"]));
        open_and_snapshot(&mut b);
        let mut typed = |text: &str| act_on(&mut b, json!({"action": "type", "ref": "e2", "element": "Password", "text": text}));
        let r = typed("hello").unwrap().text;
        assert!(r.contains("did: typed 5 characters into e2 textbox \"Password\""), "{r}");
        assert_eq!(sent(&log, "Input.insertText"), 1);
        let e = typed("").err().unwrap();
        assert!(e.contains("text must be given"), "{e}");
        let e = typed(&"x".repeat(2001)).err().unwrap();
        assert!(e.contains("up to 2000 characters"), "{e}");
        let e = act_on(&mut b, json!({"action": "type", "ref": "e1", "element": "More information...", "text": "x"})).err().unwrap();
        assert!(e.contains("e1 is a link, not a text field"), "{e}");
        assert_eq!(sent(&log, "Input.insertText"), 1);
        b.kill();
    }

    #[test]
    fn an_option_is_selected_by_typing_its_name() {
        let (mut b, log, _) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let r = act_on(&mut b, json!({"action": "select", "ref": "e2", "element": "Password", "text": "ab"})).unwrap().text;
        assert!(r.contains("did: selected \"ab\" in e2 textbox \"Password\"; its value is now \"\""), "{r}");
        assert!(sent(&log, "Input.dispatchKeyEvent") >= 2);
        let e = act_on(&mut b, json!({"action": "select", "ref": "e2", "element": "Password"})).err().unwrap();
        assert!(e.contains("text must name the option to select"), "{e}");
        b.kill();
    }

    #[test]
    fn a_scroll_goes_by_a_screen_to_the_top_or_the_bottom_and_nothing_else() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.layout.lock().unwrap() = Some(json!({"cssVisualViewport": {"clientWidth": 1000.0, "clientHeight": 500.0}}));
        for (text, dy) in [("", 400.0), ("up", -400.0), ("top", -1.0e6), ("bottom", 1.0e6)] {
            let r = act_on(&mut b, json!({"action": "scroll", "text": text})).unwrap().text;
            assert!(r.contains(&format!("did: scrolled {}", if text.is_empty() { "down" } else { text })), "{r}");
            let wheel = log.lock().unwrap().iter().rev().find(|(m, p)| m == "Input.dispatchMouseEvent" && p["type"] == "mouseWheel").map(|(_, p)| p.clone()).unwrap();
            assert_eq!(wheel["deltaY"].as_f64().unwrap(), dy, "{text}");
        }
        let e = act_on(&mut b, json!({"action": "scroll", "text": "sideways"})).err().unwrap();
        assert!(e.contains("scroll takes down, up, top or bottom"), "{e}");
        b.kill();
    }

    #[test]
    fn back_goes_to_the_earlier_page_only_when_there_is_one_and_it_is_allowed() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let e = act_on(&mut b, json!({"action": "back"})).err().unwrap();
        assert!(e.contains("no earlier page"), "{e}");
        *knobs.history.lock().unwrap() = Some(json!({"currentIndex": 1, "entries": [{"id": 7, "url": "file:///etc/passwd"}, {"id": 8, "url": "https://example.com/"}]}));
        let e = act_on(&mut b, json!({"action": "back"})).err().unwrap();
        assert!(e.ends_with("; nothing was done"), "{e}");
        assert_eq!(sent(&log, "Page.navigateToHistoryEntry"), 0);
        *knobs.history.lock().unwrap() = Some(json!({"currentIndex": 1, "entries": [{"id": 7, "url": "https://example.com/before"}, {"id": 8, "url": "https://example.com/"}]}));
        let r = act_on(&mut b, json!({"action": "back"})).unwrap().text;
        assert!(r.contains("did: went back"), "{r}");
        assert_eq!(sent(&log, "Page.navigateToHistoryEntry"), 1);
        let e = act_on(&mut b, json!({"action": "dance"})).err().unwrap();
        assert!(e.contains("action must be click, type, key, select, scroll or back"), "{e}");
        b.kill();
    }

    #[test]
    fn an_element_with_no_box_or_one_that_something_covers_is_not_clicked() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        *knobs.no_box.lock().unwrap() = true;
        let e = click_link(&mut b).err().unwrap();
        assert!(e.contains("the element has no box"), "{e}");
        *knobs.no_box.lock().unwrap() = false;
        *knobs.covered_by.lock().unwrap() = Some(99);
        let e = click_link(&mut b).err().unwrap();
        assert!(e.contains("something else covers the element at its centre (textbox \"Password\")"), "{e}");
        assert_eq!(sent(&log, "Input.dispatchMouseEvent"), 0);
        b.kill();
    }

    #[test]
    fn a_screenshot_needs_a_transfer_folder_and_is_saved_there_whole_page_or_not() {
        let (mut b, log, knobs) = fake_with_knobs();
        open_and_snapshot(&mut b);
        let shot = |b: &mut Broker, transfer: &str, args: Value| {
            let mut args = args;
            args["host"] = json!("example.com");
            b.handle(&json!({"tool": "chrome-screenshot", "args": args, "agent": "a1", "owner": 1, "tmp": "", "transfer": transfer}))
        };
        let e = shot(&mut b, "", json!({})).err().unwrap();
        assert!(e.contains("no transfer directory"), "{e}");
        let transfer = tempfile::tempdir().unwrap();
        let dir = transfer.path().to_string_lossy().into_owned();
        let r = shot(&mut b, &dir, json!({})).unwrap();
        assert!(r.text.contains("screenshot: 8 bytes, attached"), "{}", r.text);
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(std::fs::read(transfer.path().join(&r.attachments[0])).unwrap().len(), 8);
        *knobs.layout.lock().unwrap() = Some(json!({"cssContentSize": {"width": 9000.0, "height": 40000.0}}));
        shot(&mut b, &dir, json!({"full_page": true})).unwrap();
        let params = log.lock().unwrap().iter().rev().find(|(m, _)| m == "Page.captureScreenshot").map(|(_, p)| p.clone()).unwrap();
        assert_eq!(params["captureBeyondViewport"], true);
        assert_eq!(params["clip"]["width"], 4000.0, "capped");
        assert_eq!(params["clip"]["height"], 16000.0, "capped");
        // a page with no size is shot as it is
        *knobs.layout.lock().unwrap() = None;
        shot(&mut b, &dir, json!({"full_page": true})).unwrap();
        let params = log.lock().unwrap().iter().rev().find(|(m, _)| m == "Page.captureScreenshot").map(|(_, p)| p.clone()).unwrap();
        assert!(params.get("clip").is_none(), "{params}");
        // a folder that cannot be written to is the call's error
        let e = shot(&mut b, "/nonexistent/transfer", json!({})).err().unwrap();
        assert!(e.contains("could not save the screenshot"), "{e}");
        b.kill();
    }

    #[test]
    fn names_are_cut_on_a_character_boundary_and_a_tab_without_a_page_is_labelled() {
        let name = safe_name(&format!("{}.ab", "é".repeat(300)));
        assert!(name.len() <= MAX_NAME && name.ends_with(".ab") && name.is_char_boundary(name.len() - 3), "{name}");
        let live = |host: &str, blocked: bool| Live { url: String::new(), title: String::new(), host: host.to_string(), blocked };
        assert_eq!(host_label(&live("", false)), "(no page)");
        assert_eq!(host_label(&live("", true)), "(blocked)");
        assert_eq!(host_label(&live("a.example", false)), "a.example");
    }

    #[test]
    fn a_reply_line_carries_its_attachments_or_its_error() {
        let ok = reply_line(&Ok(Reply { text: "t".into(), attachments: vec!["a.png".into()] }));
        assert_eq!(serde_json::from_str::<Value>(&ok).unwrap(), json!({"ok": true, "result": "t", "attachments": ["a.png"]}));
        let ok = reply_line(&Ok("t".to_string().into()));
        assert_eq!(serde_json::from_str::<Value>(&ok).unwrap(), json!({"ok": true, "result": "t"}));
        let err = reply_line(&Err("boom".into()));
        assert_eq!(serde_json::from_str::<Value>(&err).unwrap(), json!({"ok": false, "error": "boom"}));
    }

    #[test]
    fn dispatch_launches_on_a_first_open_stops_on_request_and_refuses_the_rest() {
        let mut none: Option<Broker> = None;
        let e = dispatch(&mut none, &json!({"tool": "chrome-read"}), &|| panic!("no launch for a read")).err().unwrap();
        assert!(e.contains("call chrome-open first"), "{e}");
        let e = dispatch(&mut none, &json!({"tool": "chrome-open"}), &|| Err("error: no Chrome".into())).err().unwrap();
        assert_eq!(e, "error: no Chrome");
        assert_eq!(dispatch(&mut none, &json!({"control": "stop"}), &|| panic!("no launch")).unwrap().text, "chrome: stopped");
        let mut some = Some(fake_broker().0);
        let open = json!({"tool": "chrome-open", "args": {"url": "https://example.com"}, "agent": "a1", "owner": 1, "tmp": "", "transfer": ""});
        assert!(dispatch(&mut some, &open, &|| panic!("already launched")).is_ok());
        dispatch(&mut some, &json!({"control": "stop"}), &|| panic!("no launch")).unwrap();
        assert!(some.unwrap().done);
    }

    #[test]
    fn the_broker_command_takes_nothing_but_stop_and_a_stop_with_none_running_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::of(dir.path());
        assert_eq!(main(&["--bogus".to_string()], &paths), 2);
        assert_eq!(main(&["--stop".to_string()], &paths), 0);
    }

    /// a folder for a test's socket, short enough to bind whatever TMPDIR is (see `chrome::tests::short_dir`)
    fn socket_dir() -> tempfile::TempDir {
        crate::chrome::tests::short_dir("b", 6)
    }

    fn wait_for_socket(paths: &Paths) {
        for _ in 0..200 {
            if paths.socket.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_broker_that_cannot_make_its_folder_or_bind_or_that_is_running_already_refuses_to_start() {
        let dir = socket_dir();
        // the folder cannot be made under a file
        std::fs::write(dir.path().join("file"), "x").unwrap();
        assert_eq!(serve_with(&Paths::of(&dir.path().join("file")), &|| panic!("no launch")), 1);
        // one is running already: something answers on the socket
        let paths = Paths::of(dir.path());
        paths.ensure_dir().unwrap();
        let held = UnixListener::bind(&paths.socket).unwrap();
        assert_eq!(serve_with(&paths, &|| panic!("no launch")), 1);
        drop(held);
        // a socket path too long to bind
        let long = tempfile::tempdir().unwrap();
        let deep = Paths::of(&long.path().join("d".repeat(120)));
        assert_eq!(serve_with(&deep, &|| panic!("no launch")), 1);
    }

    #[test]
    fn a_stop_ends_a_running_broker_and_a_line_that_is_not_a_request_gets_no_reply() {
        let dir = socket_dir();
        let paths = Paths::of(dir.path());
        let server_paths = Paths::of(dir.path());
        let server = std::thread::spawn(move || serve_with(&server_paths, &|| panic!("no launch")));
        wait_for_socket(&paths);
        {
            let mut stream = UnixStream::connect(&paths.socket).unwrap();
            stream.write_all(b"this is not json\n").unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut reply = String::new();
            BufReader::new(&stream).read_line(&mut reply).unwrap();
            assert_eq!(reply, "", "no reply to a line that is not a request");
        }
        assert_eq!(main(&["--stop".to_string()], &paths), 0);
        assert_eq!(server.join().unwrap(), 0);
        assert!(!paths.socket.exists());
    }

    #[test]
    fn a_broker_whose_owner_is_gone_quits_chrome_at_its_next_look() {
        let dir = socket_dir();
        let mut gone = Command::new("true").spawn().unwrap();
        gone.wait().unwrap();
        let dead = gone.id();
        let paths = Paths::of(dir.path());
        let server_paths = Paths::of(dir.path());
        let server = std::thread::spawn(move || serve_with(&server_paths, &|| Ok(fake_broker().0)));
        wait_for_socket(&paths);
        let open = json!({"tool": "chrome-open", "args": {"url": "https://example.com"}, "agent": "a1", "owner": dead, "tmp": "", "transfer": ""});
        assert_eq!(ask(&paths.socket, &open, Duration::from_secs(10)).unwrap()["ok"], true);
        // the loop looks again after two quiet seconds, finds the owner gone, and ends
        assert_eq!(server.join().unwrap(), 0);
        assert!(!paths.socket.exists());
    }

    // ---- a Chrome of a script's making, on the DevTools pipe

    /// a stand-in for Chrome: answers every message on fd 3 with an empty result on fd 4
    fn chrome_script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("fake-chrome");
        std::fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    const ANSWERS: &str = r#"while IFS= read -r -d '' msg <&3; do
  id=${msg#*\"id\":}; id=${id%%,*}
  printf '{"id":%s,"result":{}}\0' "$id" >&4
done"#;

    fn enabled() -> Config {
        Config::from_lookup(|k| (k == "FX_CHROME_ENABLED").then(|| "1".to_string()))
    }

    #[test]
    fn a_chrome_that_answers_on_the_pipe_is_started_kept_and_quit() {
        let dir = tempfile::tempdir().unwrap();
        let chrome = chrome_script(dir.path(), ANSWERS);
        let profile = dir.path().join("state").join("profile");
        let mut b = Broker::launch(&chrome, &profile, Some("http://127.0.0.1:9"), enabled()).unwrap();
        assert!(profile.join("Default").join("Preferences").exists());
        assert_eq!(b.stage, dir.path().join("state").join("downloads"));
        assert!(b.alive());
        b.quit();
        assert!(b.done && !b.alive());
    }

    #[test]
    fn a_chrome_that_exits_at_once_is_blamed_on_another_chrome_on_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let chrome = chrome_script(dir.path(), "exit 0");
        let e = Broker::launch(&chrome, &dir.path().join("profile"), None, enabled()).err().unwrap();
        // which message depends on whether the pipe's close or the child's exit is seen first
        assert!(e.contains("another Chrome is probably running on the same profile") || e.contains("Chrome did not answer"), "{e}");
    }

    #[test]
    fn a_chrome_that_cannot_be_started_or_whose_profile_cannot_be_made_is_the_calls_error() {
        let dir = tempfile::tempdir().unwrap();
        let e = Broker::launch(&dir.path().join("no-such-chrome"), &dir.path().join("profile"), None, enabled()).err().unwrap();
        assert!(e.contains("could not start"), "{e}");
        std::fs::write(dir.path().join("file"), "x").unwrap();
        let e = Broker::launch(Path::new("/bin/true"), &dir.path().join("file").join("profile"), None, enabled()).err().unwrap();
        assert!(e.contains("could not prepare Chrome's profile folder"), "{e}");
    }
}
