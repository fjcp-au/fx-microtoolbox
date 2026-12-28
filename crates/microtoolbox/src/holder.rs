//! The shell holder: the toolbox spawns and holds the agent's shells (the design's mito-1,
//! `fx-agents-arch/docs/2026-12-03-agent-owns-its-shells-design.md`).
//!
//! - **The tree:** MICA, the toolbox (`--serve`), a shell process (`fx-microtoolbox --shell`, which runs
//!   bash under `sandbox-exec` when sandboxed), the command
//! - **One reader thread per shell:** it turns the process's stdout frames into [`Event`]s, drives the
//!   shell's [`Queue`], and answers what the queue says (results go to the [`Sink`])
//! - **The process:** spawned as its own process group leader, so a stop can kill the group; its argv is
//!   the session policy's (`--rules`, `--links`, the proxy ports) with the shell's own flags
//! - **The link fd** (`MICA_SHELLS_FD`) and the toolbox's token never pass to a shell
//! - **A tick** (every `TICK`) answers each waiting call whose timeout has come
//! - **Stopping** ([`Holder::stop_all`]): every shell is stopped at once, each by `stop::stop_tree`
//!   (snapshot of the descendants, SIGHUP, a grace, SIGKILL of the group and of the snapshot's survivors);
//!   it returns the commands that were running, for `stopped.json`
//! - **A result's directory:** inside the microspace as `workdir` form, else the absolute path
//!   (`cwd_outside`), as fx-macroharness's `place`
//! - **`run`:** the agent's `run-shell` (the shell is picked, opened on demand, and the command queued
//!   with the call waiting on it; the answer comes later through the sink)
//! - **`wait` and `interrupt`:** `shell-wait` collects the command left for the agent in a shell (named by id
//!   or label), now when it has ended; `shell-interrupt` sends the shell a ^C first and then waits, 5 seconds
//!   by default
//! - **`busy`:** the shells that run a command, for the agent's own restart
//! - **`reopen`:** the shells of `shells.json`, each rerun as a sandboxed shell with its old label (or
//!   `label-2`..), its command left for `shell-wait`
//! - **The identity:** `MICA_AGENT`, `MICA_HOME` and `MICA_AGENT_TMP` go into the environment of every command
//!   sent after it is set ([`Holder::set_identity`]), never into a shell process's own
//! - **The link up:** with a [`Link`] set ([`Holder::set_link`]) every shell's life goes to maha as `LinkUp` frames: opened,
//!   output, command, done, info and closed (the frames of one shell stay in order: each goes out under the map's lock)
//! - **The link down:** [`Holder::on_down`] takes maha's frames: open (the shell limit and one `!` apply; a refusal goes up
//!   as `shell-open-refused` with the `req`), close (never shell `1`), take-control, stop (only the running id), input,
//!   resize, and a human's line (queued as theirs, run where the shell is: the `shell-run` has an empty `cwd`)

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use microprotocol::shell::{self as wire, Event, Input, Origin, Refusal, Stdin};
use microprotocol::shell_link::{BusyShell, LinkDown, LinkUp, ResumeShell, StoppedShell, SHELLS_FD_ENV};
use microprotocol::ui_events::ResumedShell;
use microprotocol_util::workdir;
use serde_json::{Map, Value};

use crate::link::Link;
use crate::queue::{first_line, refused_line, result_in, Command as Queued, Queue, Told};
use crate::stop;

/// how often the waiting calls' timeouts are looked at
const TICK: Duration = Duration::from_millis(200);

/// the session policy's flags a shell process takes, each with a value
const PASSED: [&str; 4] = ["--rules", "--links", "--proxy-port", "--open-proxy-port"];

/// where the lines for MICA go (each a `shell-result` or `shell-refused` request line)
pub type Sink = Arc<dyn Fn(String) + Send + Sync>;

/// one open shell: its queue and its process
struct Held {
    queue: Queue,
    pid: i32,
    /// lines for the process, written by its own thread, so a full pipe never holds the map's lock;
    /// dropping it closes the process's stdin once the lines are written
    tx: Sender<String>,
    /// the last `shell-info` sent for it: a frame goes up only when the summary differs
    last_info: Option<wire::ShellInfo>,
}

impl Held {
    /// the `shell-info` frame for a summary that changed since the last one sent, and note it as sent
    fn info_change(&mut self) -> Option<LinkUp> {
        let info = self.queue.info();
        if self.last_info.as_ref() == Some(&info) {
            return None;
        }
        self.last_info = Some(info.clone());
        Some(LinkUp::Info { shell: self.queue.name.clone(), info })
    }

    /// queue lines for the process (in order)
    fn write(&self, lines: &[String]) {
        for line in lines {
            let _ = self.tx.send(line.clone());
        }
    }
}

pub struct Holder {
    /// the program each shell process runs: the toolbox itself, or a test's fake shell
    exe: std::io::Result<PathBuf>,
    policy_argv: Vec<String>,
    microspace: String,
    sink: Sink,
    shells: Mutex<BTreeMap<String, Held>>,
    workers: AtomicU64,
    /// the commands sent, for their ids
    commands: AtomicU64,
    /// the agent's identity, as the variables every command sent gets
    env: Mutex<BTreeMap<String, String>>,
    /// the link to maha, once there is one
    link: OnceLock<Link>,
    /// told the label of each shell whose `resume` command ended, to stop keeping it
    on_end: OnceLock<EndHook>,
}

/// what the holder calls with the label of a shell whose `resume` command ended
pub type EndHook = Arc<dyn Fn(&str) + Send + Sync>;

/// one `run-shell` call, as the holder takes it
#[derive(Debug)]
pub struct Job {
    /// the call's id: the answer names it
    pub call: String,
    pub command: String,
    /// the working directory, in `workdir` form
    pub cwd: String,
    /// a shell id or a label (a label no shell has opens a new shell with it); none: the first idle one
    pub name: Option<String>,
    /// false: the command runs in `!`, on the host (the caller has the human's approval)
    pub sandboxed: bool,
    pub timeout: Duration,
    pub filter: Option<String>,
    pub head: Option<u64>,
    pub tail: Option<u64>,
    /// the shell is kept to rerun at every start: it needs a label
    pub resume: bool,
    /// the result is not cut to the cap (`output-show`)
    pub whole: bool,
}

/// nothing ran: the refusal the agent is told
#[derive(Debug)]
pub struct Refused {
    pub reason: Refusal,
    pub detail: String,
}

impl Refused {
    fn new(reason: Refusal, detail: impl Into<String>) -> Self {
        Refused { reason, detail: detail.into() }
    }
}

/// where a job landed
#[derive(Debug, PartialEq, Eq)]
pub struct Started {
    pub shell: String,
    pub label: Option<String>,
    /// the absolute directory it runs in
    pub cwd: String,
}

/// the argv of a shell process: its own flags, then the policy's that it takes. `--rules` and
/// `--links` mean nothing to an unsandboxed shell and are left out
pub fn shell_argv(policy_argv: &[String], microspace: &str, cwd: &str, sandboxed: bool) -> Vec<String> {
    let mut argv: Vec<String> = [wire::PROCESS_FLAG, "--microspace", microspace, wire::CWD_FLAG, cwd]
        .map(String::from)
        .into();
    if !sandboxed {
        argv.push(wire::UNSANDBOXED_FLAG.into());
    }
    let mut at = 0;
    while at < policy_argv.len() {
        let flag = policy_argv[at].as_str();
        if let (true, Some(value)) = (PASSED.contains(&flag), policy_argv.get(at + 1)) {
            let sandboxed_only = matches!(flag, "--rules" | "--links" | "--proxy-port");
            if sandboxed || !sandboxed_only {
                argv.extend([flag.to_string(), value.clone()]);
            }
            at += 2;
        } else {
            at += 1;
        }
    }
    argv
}

/// a directory a shell reported, as a result names it: `(inside, outside)`
pub fn place(microspace: &str, cwd: &str) -> (Option<String>, Option<String>) {
    let dir = Path::new(cwd);
    let real = dir.canonicalize().unwrap_or_else(|_| dir.into());
    let root = Path::new(microspace);
    let real_root = root.canonicalize().unwrap_or_else(|_| root.into());
    match workdir::relative(&real_root, &real).or_else(|| workdir::relative(root, dir)) {
        Some(inside) => (Some(inside), None),
        None => (None, Some(cwd.to_owned())),
    }
}

/// the shell a job goes to, and the label to open it with when it is not open: a given id or label, else
/// shell `1` when it is free, else the first free open one, else a new one. The host shell `!` is only for
/// an unsandboxed call, which never takes a label
fn route(shells: &[&Queue], job: &Job) -> Result<(String, Option<String>), Refused> {
    let name = job.name.as_deref();
    if !job.sandboxed {
        return match name {
            None | Some(wire::UNSANDBOXED) => Ok((wire::UNSANDBOXED.into(), None)),
            Some(_) => Err(Refused::new(Refusal::BadLabel, "an unsandboxed command runs in shell `!`, which takes no name")),
        };
    }
    let free = |queue: &Queue| queue.free();
    match name {
        Some(wire::UNSANDBOXED) => Err(Refused::new(Refusal::SandboxedHost, "the sandboxed run-shell never runs in shell `!`")),
        Some(id) if wire::is_shell_id(id) => Ok((id.into(), None)),
        Some(label) if !wire::is_valid_label(label) => Err(Refused::new(
            Refusal::BadLabel,
            format!("`{label}` is not a name: use lower-case letters, digits and single hyphens, at most {} characters, and not a bare number", wire::LABEL_MAX),
        )),
        Some(label) => match shells.iter().find(|queue| queue.label.as_deref() == Some(label)) {
            Some(queue) => Ok((queue.name.clone(), None)),
            None => new_sandboxed(shells).map(|id| (id, Some(label.to_owned()))),
        },
        None => {
            let first = wire::FIRST;
            // a labelled shell is kept for its name: a call with no name never lands in one
            if shells.iter().find(|queue| queue.name == first).is_none_or(|queue| queue.label.is_none() && free(queue)) {
                return Ok((first.into(), None));
            }
            let idle = shells.iter().find(|queue| queue.sandboxed() && queue.label.is_none() && free(queue));
            match idle {
                Some(queue) => Ok((queue.name.clone(), None)),
                None => new_sandboxed(shells).map(|id| (id, None)),
            }
        }
    }
}

/// the lowest sandboxed id not open; refused `busy` when all are
fn new_sandboxed(shells: &[&Queue]) -> Result<String, Refused> {
    (1..=wire::MAX_SANDBOXED)
        .map(|n| n.to_string())
        .find(|id| !shells.iter().any(|queue| &queue.name == id))
        .ok_or_else(|| {
            let mut detail = String::new();
            let _ = write!(detail, "shells 1 to {} are all open: shell-wait on one, or name one to queue behind it", wire::MAX_SANDBOXED);
            Refused::new(Refusal::Busy, detail)
        })
}

/// the id of the open shell `given` names: an id as itself, anything else as a label
fn resolve(shells: &BTreeMap<String, Held>, given: &str) -> Option<String> {
    if wire::is_shell_id(given) {
        return shells.contains_key(given).then(|| given.to_owned());
    }
    shells.values().find(|held| held.queue.label.as_deref() == Some(given)).map(|held| held.queue.name.clone())
}

/// a label for a shell brought back: `label` while no open shell has it, else `label-2`, `label-3`.. (its
/// start cut to fit); none for a label not in the form, or none free
fn free_label(shells: &[&Queue], label: &str) -> Option<String> {
    let taken = |label: &str| shells.iter().any(|queue| queue.label.as_deref() == Some(label));
    if !wire::is_valid_label(label) {
        return None;
    }
    if !taken(label) {
        return Some(label.to_owned());
    }
    (2..=wire::MAX_SANDBOXED + 1).find_map(|n| {
        let suffix = format!("-{n}");
        let start: String = label.chars().take(wire::LABEL_MAX - suffix.len()).collect();
        let label = format!("{}{suffix}", start.trim_end_matches('-'));
        (wire::is_valid_label(&label) && !taken(&label)).then_some(label)
    })
}

/// the commands `call` waited on keep running and are left for `shell-wait`, as after a timeout; true when
/// a call was waiting
fn abandon_in(shells: &mut BTreeMap<String, Held>, call: &str) -> bool {
    let mut found = false;
    for held in shells.values_mut() {
        for command in &mut held.queue.commands {
            if command.waiting.as_ref().is_some_and(|(waiting, _)| waiting == call) {
                command.waiting = None;
                command.uncollected = true;
                found = true;
            }
        }
    }
    found
}

/// where a shell brought back opens: its saved directory (relative to the microspace's root, or absolute for
/// one outside it), the root when that is gone
fn reopen_dir(microspace: &str, saved: &str) -> String {
    let kept = Path::new(saved);
    let dir = if kept.is_absolute() { kept.to_path_buf() } else { workdir::resolve(Path::new(microspace), saved) };
    let dir = if dir.is_dir() { dir } else { Path::new(microspace).to_path_buf() };
    dir.to_string_lossy().into_owned()
}

/// true when one of the agent's own commands runs in the shell (a human's `$` line does not count)
fn agent_runs(queue: &Queue) -> bool {
    queue.commands.iter().any(|c| c.agents() && c.running())
}

/// `shell-wait`: the command left for the agent in shell `given` is collected, now if it has ended, else the
/// call waits on it until `timeout`. Refused `no-shell` for a shell not open, `idle` when nothing is left
/// for the agent in it
fn wait_on(shells: &mut BTreeMap<String, Held>, microspace: &str, call: &str, given: &str, timeout: Duration, now: Instant) -> Told {
    let mut told = Told::default();
    let mut refuse = |reason: Refusal, detail: String| told.results.push(refused_line(call, reason, &detail));
    let Some(name) = resolve(shells, given) else {
        refuse(Refusal::NoShell, format!("no shell {given} is open"));
        return told;
    };
    let held = shells.get_mut(&name).expect("just resolved");
    let Some(at) = held.queue.commands.iter().position(|c| c.uncollected && c.waiting.is_none()) else {
        if held.queue.commands.iter().any(|c| c.uncollected && c.waiting.is_some()) {
            refuse(Refusal::Busy, format!("another call is already waiting on the command in shell {name}"));
        } else {
            refuse(Refusal::Idle, format!("nothing of the agent's runs in shell {name}, or waits to be collected"));
        }
        return told;
    };
    held.queue.commands[at].waiting = Some((call.into(), now + timeout));
    if held.queue.commands[at].ended() {
        let mut command = held.queue.commands.remove(at);
        let label = held.queue.label.clone();
        told.results.push(result_in(&|cwd| place(microspace, cwd), (&name, label), &mut command, call));
    }
    told
}

/// the link frames one event of a shell's process makes, taken before the queue changes the command
/// (the `shell-info` frames follow the queue's change: [`Holder::sync_info`])
/// - output goes up as it came
/// - a start makes `command`
/// - an end makes `done`, only for a command that ran (one whose `command` went up): never for a queued or
///   cancelled one, or an id not known
/// - an exit makes `closed`
fn frames(queue: &Queue, shell: &str, event: &Event) -> Vec<LinkUp> {
    let shell = shell.to_owned();
    let command = |id: &str| queue.commands.iter().find(|c| c.id == id);
    match event {
        Event::Output { data, .. } => vec![LinkUp::Output { shell, data: data.clone() }],
        Event::Started { id } => command(id)
            .map(|c| LinkUp::Command { shell, id: id.clone(), command: c.command.clone(), origin: c.origin, call: c.call.clone() })
            .into_iter()
            .collect(),
        Event::Done { id, status, cwd } => command(id)
            .filter(|c| c.running())
            .map(|c| {
                let ran = c.started.elapsed().unwrap_or_default();
                let duration_ms = u64::try_from(ran.as_millis()).unwrap_or(u64::MAX);
                LinkUp::Done { shell, id: id.clone(), status: *status, duration_ms, cwd: Some(cwd.clone()) }
            })
            .into_iter()
            .collect(),
        Event::Exited { status } => vec![LinkUp::Closed { shell, status: Some(*status) }],
        _ => vec![],
    }
}

/// the `shell-run` line for a human's `$` or `$$` line, which runs where the shell is (an empty `cwd`: the process does not `cd`)
fn human_line(id: &str, command: String, origin: Origin, stdin: Stdin, env: BTreeMap<String, String>) -> String {
    serde_json::to_string(&Input::Run { id: id.to_owned(), command, origin, stdin, cwd: String::new(), filter: None, head: None, tail: None, env })
        .expect("a shell frame is JSON")
}

pub(crate) fn note(event: &str, detail: &str) {
    let mut fields = Map::new();
    fields.insert("event".into(), Value::String(event.into()));
    fields.insert("detail".into(), Value::String(detail.into()));
    crate::report::note("shells", fields);
}

/// the log line for one shell brought back: its label, its command and the folder it runs in
fn resume_line(label: &str, command: &str, cwd: &str) -> String {
    format!("resuming shell {label} in {cwd}: {command}")
}

impl Holder {
    /// a holder with no shells, whose shells run the toolbox itself (tests; serve gives its own program)
    #[cfg(test)]
    pub fn new(policy_argv: Vec<String>, microspace: String, sink: Sink) -> Arc<Holder> {
        Holder::with_exe(std::env::current_exe(), policy_argv, microspace, sink)
    }

    /// a holder with no shells, whose shells run `exe`: the toolbox itself, or a test's fake shell. `policy_argv`
    /// is the session's (the serve policy params)
    pub(crate) fn with_exe(exe: std::io::Result<PathBuf>, policy_argv: Vec<String>, microspace: String, sink: Sink) -> Arc<Holder> {
        let holder = Arc::new(Holder {
            exe,
            policy_argv,
            microspace,
            sink,
            shells: Mutex::new(BTreeMap::new()),
            workers: AtomicU64::new(0),
            commands: AtomicU64::new(0),
            env: Mutex::new(BTreeMap::new()),
            link: OnceLock::new(),
            on_end: OnceLock::new(),
        });
        let ticking = Arc::downgrade(&holder);
        std::thread::spawn(move || {
            while let Some(holder) = ticking.upgrade() {
                holder.tick(Instant::now());
                drop(holder);
                std::thread::sleep(TICK);
            }
        });
        holder
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Held>> {
        self.shells.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// the ids of the open shells
    pub fn names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    pub fn is_open(&self, name: &str) -> bool {
        self.lock().contains_key(name)
    }

    /// start shell `name` (`1`.., or `!` unsandboxed) in `cwd`, with an optional label. An error when it is
    /// already open or the process will not start
    pub fn open(self: &Arc<Self>, name: &str, label: Option<&str>, cwd: &str) -> Result<(), String> {
        let mut shells = self.lock();
        self.open_in(&mut shells, name, label, cwd, "")
    }

    /// the hook for a `resume` command that ended: set once; a second one is ignored. A clean stop never calls it
    /// (`stop_all` empties the map first, so the late end finds no shell)
    pub fn set_on_end(&self, hook: EndHook) {
        let _ = self.on_end.set(hook);
    }

    /// the link frames go to: set once; a second one is ignored
    pub fn set_link(&self, link: Link) {
        let _ = self.link.set(link);
    }

    /// queue frames for maha, if there is a link
    fn emit(&self, frames: impl IntoIterator<Item = LinkUp>) {
        if let Some(link) = self.link.get() {
            for frame in frames {
                link.send(&frame);
            }
        }
    }

    /// send a `shell-info` for every shell whose summary changed: called wherever a queue may have changed
    fn sync_info(&self, shells: &mut BTreeMap<String, Held>) {
        self.emit(shells.values_mut().filter_map(Held::info_change));
    }

    /// [`Holder::open`], on the map already locked; `req` is the token of the link's `shell-open` that asked
    fn open_in(self: &Arc<Self>, shells: &mut BTreeMap<String, Held>, name: &str, label: Option<&str>, cwd: &str, req: &str) -> Result<(), String> {
        let sandboxed = name != wire::UNSANDBOXED;
        if shells.contains_key(name) {
            return Err(format!("shell {name} is already open"));
        }
        let exe = self.exe.as_ref().map_err(|e| format!("cannot find the toolbox: {e}"))?;
        let mut child = Command::new(exe)
            .args(shell_argv(&self.policy_argv, &self.microspace, cwd, sandboxed))
            .env_remove(SHELLS_FD_ENV)
            .env_remove(microprotocol::TOOLBOX_TOKEN_ENV)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start shell {name}: {e}"))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(format!("cannot start shell {name}: no pipes"));
        };
        let worker = format!("shell-{}", self.workers.fetch_add(1, Ordering::Relaxed) + 1);
        let (tx, rx) = channel::<String>();
        std::thread::spawn(move || {
            let mut stdin = stdin;
            while let Ok(line) = rx.recv() {
                if writeln!(stdin, "{line}").and_then(|()| stdin.flush()).is_err() {
                    return;
                }
            }
        });
        shells.insert(
            name.to_owned(),
            Held { queue: Queue::new(name, label, &worker), pid: child.id() as i32, tx, last_info: None },
        );
        self.emit([LinkUp::Opened { shell: name.to_owned(), cwd: cwd.to_owned(), sandboxed, label: label.map(str::to_owned), req: req.to_owned() }]);
        self.sync_info(shells);
        let reading = Arc::clone(self);
        let name = name.to_owned();
        std::thread::spawn(move || reading.read(&name, stdout, child));
        Ok(())
    }

    /// pick the shell for `job` (opening it when it is not open yet), queue its command with the call
    /// waiting on it, and send it down. The answer comes through the sink: a `shell-result` when the
    /// command ends or the timeout does, a `shell-refused` when the shell ends first.
    /// `before` sees where the job landed, before its command is sent: nothing can answer first
    pub fn run(self: &Arc<Self>, job: Job, before: impl FnOnce(&Started)) -> Result<Started, Refused> {
        let cwd = workdir::resolve(Path::new(&self.microspace), &job.cwd).to_string_lossy().into_owned();
        let mut shells = self.lock();
        let (shell, new_label) = route(&shells.values().map(|held| &held.queue).collect::<Vec<_>>(), &job)?;
        let label = match shells.get(&shell) {
            Some(held) => held.queue.label.clone(),
            None => new_label.clone(),
        };
        if job.resume && !job.sandboxed {
            return Err(Refused::new(Refusal::BadLabel, "resume is only for a sandboxed shell"));
        }
        if job.resume && label.is_none() {
            return Err(Refused::new(Refusal::BadLabel, "resume needs a name for the shell (the `name` argument), so it can be told apart when it comes back"));
        }
        if !shells.contains_key(&shell) {
            self.open_in(&mut shells, &shell, new_label.as_deref(), &cwd, "").map_err(|e| Refused::new(Refusal::Failed, e))?;
        }
        let started = Started { shell, label, cwd };
        before(&started);
        let Started { shell, label, cwd } = started;
        let held = shells.get_mut(&shell).expect("the shell was just opened");
        let id = format!("h{}", self.commands.fetch_add(1, Ordering::Relaxed) + 1);
        let mut queued = Queued::new(&id, &job.command, Origin::Agent, &job.call);
        queued.waiting = Some((job.call.clone(), Instant::now() + job.timeout));
        queued.filter = job.filter.clone();
        queued.head = job.head;
        queued.tail = job.tail;
        queued.resume = job.resume.then(|| cwd.clone());
        queued.whole = job.whole;
        held.queue.commands.push(queued);
        let line = serde_json::to_string(&Input::Run {
            id,
            command: job.command,
            origin: Origin::Agent,
            stdin: Stdin::None,
            cwd: cwd.clone(),
            filter: job.filter,
            head: job.head,
            tail: job.tail,
            env: self.identity(),
        })
        .expect("a shell frame is JSON");
        let mut out = Vec::new();
        held.queue.send(line, &mut out);
        held.write(&out);
        self.sync_info(&mut shells);
        Ok(Started { shell, label, cwd })
    }

    /// the agent's identity for every command sent from now on (`MICA_AGENT`, the older `MICA_CONVERSATION`,
    /// `MICA_HOME`, `MICA_AGENT_TMP`, `MICA_MICROAGENT_CONFIG` the package, which a rename moves); an empty value leaves its variable as it was
    pub fn set_identity(&self, agent: &str, home: &str, tmp: &str, package: &str) {
        let mut env = self.env.lock().unwrap_or_else(|e| e.into_inner());
        let mut put = |keys: &[&str], value: &str| {
            if !value.is_empty() && !value.contains('\0') {
                for key in keys {
                    env.insert((*key).to_owned(), value.to_owned());
                }
            }
        };
        put(&[microprotocol_util::AGENT_ENV_VAR, microprotocol_util::CONVERSATION_ENV_VAR], agent);
        put(&[crate::shell::HOME_ENV_VAR], home);
        put(&[microprotocol_util::AGENT_TMP_ENV_VAR], tmp);
        put(&[microprotocol_util::locations::MICROAGENT_CONFIG_ENV_VAR], package);
    }

    fn identity(&self) -> BTreeMap<String, String> {
        self.env.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `shell-wait`: collect the command left for the agent in shell `given` (an id or a label); the answer
    /// goes through the sink, now when the command has ended, else when it does or at `timeout`
    pub fn wait(&self, call: &str, given: &str, timeout: Duration) {
        let told = {
            let mut shells = self.lock();
            let told = wait_on(&mut shells, &self.microspace, call, given, timeout, Instant::now());
            self.sync_info(&mut shells);
            told
        };
        self.tell(told);
    }

    /// `shell-interrupt`: a ^C to shell `given`, then a wait as [`Holder::wait`]
    pub fn interrupt(&self, call: &str, given: &str, timeout: Duration) {
        let told = {
            let mut shells = self.lock();
            if let Some(held) = resolve(&shells, given).and_then(|name| shells.get_mut(&name)) {
                // only the agent's own command is stopped: never one the human typed
                if agent_runs(&held.queue) {
                    if let Some(line) = held.queue.interrupt() {
                        held.write(&[line]);
                    }
                }
            }
            let told = wait_on(&mut shells, &self.microspace, call, given, timeout, Instant::now());
            self.sync_info(&mut shells);
            told
        };
        self.tell(told);
    }

    /// the shells that run a command (or hold one queued), each with the running command's first line
    pub fn busy(&self) -> Vec<BusyShell> {
        let shells = self.lock();
        shells
            .values()
            .filter_map(|held| {
                let commands = &held.queue.commands;
                let shown = commands.iter().find(|c| c.running()).or_else(|| commands.iter().find(|c| c.queued()))?;
                Some(BusyShell {
                    shell: held.queue.name.clone(),
                    label: held.queue.label.clone(),
                    command: first_line(&shown.command),
                    resume: shown.resume.is_some(),
                })
            })
            .collect()
    }

    /// rerun the shells of `shells.json`: each a new sandboxed shell with its old label (`free_label`), in its
    /// old directory (the root when it is gone), its command queued as the agent's with `resume` kept and no
    /// call waiting, so it runs on for `shell-wait`. Returns what came back, and a note for each that could not
    pub fn reopen(self: &Arc<Self>, remembered: &[ResumeShell]) -> (Vec<ResumedShell>, Vec<String>) {
        let mut resumed = Vec::new();
        let mut notes = Vec::new();
        for shell in remembered {
            let mut shells = self.lock();
            let queues: Vec<&Queue> = shells.values().map(|held| &held.queue).collect();
            let Some(label) = free_label(&queues, &shell.label) else {
                notes.push(format!("shell {} wasn't brought back: no label for it is free", shell.label));
                continue;
            };
            let name = match new_sandboxed(&queues) {
                Ok(name) => name,
                Err(_) => {
                    notes.push(format!("shell {} wasn't brought back: shells 1 to {} are open", shell.label, wire::MAX_SANDBOXED));
                    continue;
                }
            };
            let cwd = reopen_dir(&self.microspace, &shell.cwd);
            if let Err(e) = self.open_in(&mut shells, &name, Some(&label), &cwd, "") {
                notes.push(format!("shell {} wasn't brought back: {e}", shell.label));
                continue;
            }
            note("resume", &resume_line(&label, &shell.command, &cwd));
            let held = shells.get_mut(&name).expect("the shell was just opened");
            let id = format!("h{}", self.commands.fetch_add(1, Ordering::Relaxed) + 1);
            let mut queued = Queued::new(&id, &shell.command, Origin::Agent, "");
            queued.uncollected = true;
            queued.resume = Some(cwd.clone());
            held.queue.commands.push(queued);
            let line = serde_json::to_string(&Input::Run {
                id,
                command: shell.command.clone(),
                origin: Origin::Agent,
                stdin: Stdin::None,
                cwd,
                filter: None,
                head: None,
                tail: None,
                env: self.identity(),
            })
            .expect("a shell frame is JSON");
            let mut out = Vec::new();
            held.queue.send(line, &mut out);
            held.write(&out);
            self.sync_info(&mut shells);
            resumed.push(ResumedShell { label, command: shell.command.clone() });
        }
        (resumed, notes)
    }

    /// one shell's frames until its process ends; the exit is an event too, when the process gave none
    fn read(&self, name: &str, stdout: impl std::io::Read, mut child: Child) {
        let mut exited = false;
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let Ok(event) = serde_json::from_str::<Event>(&line) else { continue };
            exited |= matches!(event, Event::Exited { .. });
            self.on_event(name, event);
        }
        let status = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        if !exited {
            self.on_event(name, Event::Exited { status: i64::from(status) });
        }
    }

    /// one frame of a shell's process: the queue takes it, the lines it wants sent go down, and what it
    /// answers goes up. A shell that exited leaves the holder
    fn on_event(&self, name: &str, event: Event) {
        let exited = matches!(event, Event::Exited { .. });
        let told = {
            let mut shells = self.lock();
            let Some(held) = shells.get_mut(name) else { return };
            let (microspace, now) = (self.microspace.clone(), Instant::now());
            // maha's frames: what the event says, taken before the queue changes the command
            let up = frames(&held.queue, name, &event);
            // output changes the summary only by waking a sleeper
            let output = matches!(event, Event::Output { .. }) && held.queue.status() != microprotocol::worker::WorkerStatus::Sleeping;
            let (mut told, down) = held.queue.event(event, now, &|cwd| place(&microspace, cwd));
            // under the map's lock, as `run` keeps a shell: a record is never forgotten after a newer one is kept
            if let Some(hook) = self.on_end.get() {
                for label in std::mem::take(&mut told.ended) {
                    hook(&label);
                }
            }
            held.write(&down);
            self.emit(up);
            if exited {
                shells.remove(name);
            } else if !output {
                self.sync_info(&mut shells);
            }
            told
        };
        self.tell(told);
    }

    fn tell(&self, told: Told) {
        for note_text in &told.notes {
            note("shell", note_text);
        }
        for line in told.results {
            (self.sink)(line);
        }
    }

    /// answer the calls whose timeout has come
    pub fn tick(&self, now: Instant) {
        let mut all = Told::default();
        {
            let mut shells = self.lock();
            for held in shells.values_mut() {
                let told = held.queue.due(now);
                all.results.extend(told.results);
                all.notes.extend(told.notes);
            }
            self.sync_info(&mut shells);
        }
        self.tell(all);
    }

    /// stop `call` waiting on its command: the command runs on, as after a timeout; true when a call was waiting
    pub fn abandon(&self, call: &str) -> bool {
        abandon_in(&mut self.lock(), call)
    }

    /// run `f` on shell `name`'s queue and send the lines it pushes to the process; `None` when it is not open
    pub fn with_queue<R>(&self, name: &str, f: impl FnOnce(&mut Queue, &mut Vec<String>) -> R) -> Option<R> {
        let mut shells = self.lock();
        let held = shells.get_mut(name)?;
        let mut out = Vec::new();
        let result = f(&mut held.queue, &mut out);
        held.write(&out);
        self.sync_info(&mut shells);
        Some(result)
    }

    /// one frame from maha, the link down: the human's side of the shells
    /// - `shell-open`: the next sandboxed shell, or `!`; refused `busy` at the limit (or `!` open), `failed` when
    ///   it will not start; `shell-opened` echoes `req`
    /// - `shell-close`: stop the shell and what runs below it, but never shell `1`
    /// - `shell-stop`: a ^C, only when `id` is the shell's running command
    /// - `shell-input`, `shell-resize` and the size of `shell-take-control`: down to the process
    /// - `shell-line`: the human's `$` or `$$` line, queued as theirs; dropped for a shell not open
    pub fn on_down(self: &Arc<Self>, down: LinkDown) {
        match down {
            LinkDown::Open { req, sandboxed, rows, cols } => self.open_for_link(&req, sandboxed, rows.zip(cols)),
            LinkDown::Close { shell } => {
                let pid = if shell == "1" { None } else { self.lock().get(&shell).map(|held| held.pid).filter(|pid| *pid > 0) };
                if let Some(pid) = pid {
                    // the stop waits a grace period: not under the lock, nor on the link's thread
                    std::thread::spawn(move || stop::stop_tree(pid));
                }
            }
            LinkDown::TakeControl { shell, rows, cols } => {
                if let Some((rows, cols)) = rows.zip(cols) {
                    self.send_input(&shell, &Input::Resize { rows, cols });
                }
            }
            LinkDown::Stop { shell, id } => {
                self.with_queue(&shell, |queue, out| {
                    if queue.commands.iter().any(|c| c.running() && c.id == id) {
                        out.extend(queue.interrupt());
                    }
                });
            }
            LinkDown::Input { shell, data } => self.send_input(&shell, &Input::Input { data }),
            LinkDown::Resize { shell, rows, cols } => self.send_input(&shell, &Input::Resize { rows, cols }),
            LinkDown::Line { shell, id, command, origin, stdin, .. } => {
                if origin == Origin::Agent {
                    return;
                }
                let env = self.identity();
                let mut shells = self.lock();
                let Some(held) = shells.get_mut(&shell) else { return };
                if held.queue.commands.iter().any(|c| c.id == id) {
                    return;
                }
                held.queue.commands.push(Queued::new(&id, &command, origin, ""));
                let line = human_line(&id, command, origin, stdin, env);
                let mut out = Vec::new();
                held.queue.send(line, &mut out);
                held.write(&out);
                self.sync_info(&mut shells);
            }
            LinkDown::Unknown => {}
        }
    }

    /// a frame for shell `shell`'s process, when the shell is open
    fn send_input(&self, shell: &str, input: &Input) {
        let line = serde_json::to_string(input).expect("a shell frame is JSON");
        self.with_queue(shell, |queue, out| queue.send(line, out));
    }

    /// `shell-open` from the link: open the shell, or answer `shell-open-refused`
    fn open_for_link(self: &Arc<Self>, req: &str, sandboxed: bool, size: Option<(u16, u16)>) {
        let refuse = |reason: Refusal, detail: String| self.emit([LinkUp::OpenRefused { sandboxed, reason, detail, req: req.to_owned() }]);
        let mut shells = self.lock();
        let name = if sandboxed {
            match new_sandboxed(&shells.values().map(|held| &held.queue).collect::<Vec<_>>()) {
                Ok(name) => name,
                Err(refused) => return refuse(refused.reason, refused.detail),
            }
        } else if shells.contains_key(wire::UNSANDBOXED) {
            return refuse(Refusal::Busy, "the unsandboxed shell is already open".into());
        } else {
            wire::UNSANDBOXED.to_owned()
        };
        let cwd = self.microspace.clone();
        if let Err(e) = self.open_in(&mut shells, &name, None, &cwd, req) {
            return refuse(Refusal::Failed, e);
        }
        if let Some((rows, cols)) = size {
            let line = serde_json::to_string(&Input::Resize { rows, cols }).expect("a shell frame is JSON");
            let held = shells.get_mut(&name).expect("the shell was just opened");
            let mut out = Vec::new();
            held.queue.send(line, &mut out);
            held.write(&out);
        }
    }

    /// stop every shell and everything below it, all at once, and wait for it: the commands that were
    /// running, each as its shell's label (its id when it has none) and text. Every call waiting on a shell
    /// is refused. Each stop snapshots the tree while the shell's stdin is still open: closing it first would
    /// make the shell exit and orphan the commands of another session
    pub fn stop_all(&self) -> Vec<StoppedShell> {
        let held: Vec<Held> = std::mem::take(&mut *self.lock()).into_values().collect();
        self.emit(held.iter().map(|h| LinkUp::Closed { shell: h.queue.name.clone(), status: None }));
        let mut stopped = Vec::new();
        let mut all = Told::default();
        for h in &held {
            let running = h.queue.commands.iter().find(|c| c.running());
            if let Some(command) = running {
                let label = h.queue.label.clone().unwrap_or_else(|| h.queue.name.clone());
                stopped.push(StoppedShell { label, command: command.command.clone() });
            }
        }
        let pids: Vec<i32> = held.iter().map(|h| h.pid).collect();
        let mut open = Vec::new();
        for mut h in held {
            let told = h.queue.gone("the toolbox is stopping");
            all.results.extend(told.results);
            open.push(h.tx);
        }
        self.tell(all);
        let stopping: Vec<_> = pids.into_iter().map(|pid| std::thread::spawn(move || stop::stop_tree(pid))).collect();
        for thread in stopping {
            let _ = thread.join();
        }
        drop(open);
        stopped
    }
}

#[cfg(test)]
pub(crate) mod tests;
