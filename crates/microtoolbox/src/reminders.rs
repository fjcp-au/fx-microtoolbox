//! Reminders: an agent's own `reminders.json`, in its package (`<slug>.agent/`).
//!
//! - **The store:** `{"version": 1, "reminders": [...]}`, read and written here alone, under a lock
//!   (`reminders.json.lock`, `flock`), whole through `reminders.json.tmp` and a rename; an unreadable one
//!   is moved aside to `reminders.json.bad`
//! - **The tools** `reminder-set` and `reminder-cancel`: run in the runner (which is not sandboxed: the
//!   sandbox refuses every write at or under `*.agent/`, and this is the one narrow exception). The package
//!   is never an argument: it is found from the agent's own home and stamp ([`find_package`])
//! - **The command** `fx-microtoolbox reminders ran|skip|enable|exit|cancel|import --package P ...`: for the harness
//!   (`ran`, at the start of a reminder's turn; `skip`, when it was due with its agent inactive; `enable`, the switch on or off,
//!   `--on` or `--off`; `exit`, when a call reminder's run ends) and the macro harness (`cancel`, `import`)
//! - **A call reminder** holds a tool call (`call`: `{tool, args}`, with an optional `timeout`) instead of a prompt;
//!   this store holds and checks the fields, and the harness and the macro harness run it
//!
//! The schedule forms, the next-due maths and the limits are `microprotocol::scheduled_prompt`'s.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use microprotocol::scheduled_prompt::{
    first_due, format_in, next_after, parse_time, Local, Schedule, ScheduleError, Zone, LABEL_MAX, MAX_SCHEDULES_PER_AGENT,
};
use microprotocol_util::clock::utc_compact;

#[cfg(test)]
mod tests;

/// the store, in the agent's package
pub const FILE: &str = "reminders.json";
/// a new reminder's first firing is at least this far ahead (a minute, as the shortest `every`)
const FIRST_FIRING_MIN_SECS: i64 = 60;
/// where an unreadable store is moved aside
pub const BAD: &str = "reminders.json.bad";
const LOCK: &str = "reminders.json.lock";
const TMP: &str = "reminders.json.tmp";
const VERSION: u32 = 1;

/// one reminder, as the file holds it (the fields of `ScheduledPrompt`, less what the package gives)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reminder {
    pub id: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub schedule: Schedule,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub next_due: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ran: Option<String>,
    /// the tool call this reminder makes at each due time, in place of a prompt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<Call>,
    /// seconds a `call` may run: 1 to [`TIMEOUT_MAX`], and only for a `call` (60 when unset)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
    /// the exit code of the last run of a `call` (`-1` for a timeout or a lost run)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<i32>,
    /// whether the reminder is on: off, it keeps its schedule and is never fired (written only when off)
    #[serde(default = "on", skip_serializing_if = "is_on")]
    pub enabled: bool,
}

fn on() -> bool {
    true
}

fn is_on(enabled: &bool) -> bool {
    *enabled
}

/// a tool call a reminder makes: `run-shell`, or a curated script by its tool name, with the arguments the agent would pass
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub tool: String,
    #[serde(default)]
    pub args: Map<String, Value>,
}

/// the longest a `call` may run, in seconds
pub const TIMEOUT_MAX: i64 = 600;
/// the feature a toolbox lists in `--features` when it holds and checks call reminders
pub const FEATURE: &str = "reminder-calls";
/// the keys of `run-shell` a stored call may not carry: the reminder's `timeout` is the one, and each run has a fresh shell
const SHELL_KEYS_REFUSED: [&str; 4] = ["timeout", "shell", "name", "resume"];

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    #[serde(default)]
    reminders: Vec<Reminder>,
}

// ---- finding the package ---------------------------------------------------------------------

/// the length of an agent's start stamp (`2026-12-03-225134+0800`)
const STAMP_LEN: usize = 22;

/// the agent's own package: in its home, or in `<home>/agents/` (`MICA_HOME`, which comes with every call, so a moved package
/// is found) the one `*.agent/` whose `agent.json` `stamp` begins the agent id (`MICA_AGENT`, the stamp and
/// then its slug). Else the spawn-time `MICA_MICROAGENT_CONFIG`. An error says why there is none
pub fn find_package(home: Option<&str>, agent: Option<&str>, spawned: Option<&str>) -> Result<PathBuf, String> {
    let agent = agent.filter(|a| !a.is_empty());
    if let (Some(home), Some(agent)) = (home.filter(|h| !h.is_empty()), agent) {
        let stamp = agent.get(..STAMP_LEN).unwrap_or(agent);
        let mut found = Vec::new();
        let home_dir = Path::new(home);
        let mut folders = vec![fs::read_dir(home_dir).map_err(|e| format!("cannot read the agent's home: {e}"))?];
        // an unreadable or missing agents/ folder is just no packages there
        folders.extend(fs::read_dir(home_dir.join(microprotocol_util::locations::AGENTS_FOLDER)).ok());
        for entry in folders.into_iter().flatten().flatten() {
            let path = entry.path();
            if !is_package_name(&path) {
                continue;
            }
            let Ok(text) = fs::read_to_string(path.join("agent.json")) else { continue };
            let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            if json["stamp"].as_str().is_some_and(|s| s == stamp) {
                found.push(path);
            }
        }
        return match found.len() {
            1 => Ok(found.remove(0)),
            0 => Err("this agent has no package (an agent of the old store, or an anonymous session), so it can't hold reminders".into()),
            _ => Err("more than one package in the agent's home has this agent's stamp".into()),
        };
    }
    match spawned.filter(|s| !s.is_empty()) {
        Some(path) => Ok(PathBuf::from(path)),
        None => Err("this agent has no package, so it can't hold reminders".into()),
    }
}

/// whether a folder is named like a package, `<slug>.agent`. The tests run in a sandbox that refuses to
/// create any `*.agent`, so there a `<slug>-agent` counts too
fn is_package_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.ends_with(".agent") || (cfg!(test) && name.ends_with("-agent"))
}

/// a package folder the command may write: a `*.agent` directory with an `agent.json`
pub(crate) fn check_package(package: &Path) -> Result<(), String> {
    if is_package_name(package) && package.join("agent.json").is_file() {
        Ok(())
    } else {
        Err(format!("{} is not an agent package", package.display()))
    }
}

// ---- the store -------------------------------------------------------------------------------

/// the store held open under its lock: [`Locked::load`], then [`Locked::save`]
struct Locked {
    package: PathBuf,
    _lock: File,
}

impl Locked {
    fn open(package: &Path) -> Result<Locked, String> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(package.join(LOCK))
            .map_err(|e| format!("cannot open the lock: {e}"))?;
        // SAFETY: flock on an open descriptor we own; the lock goes when the file closes
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(format!("cannot lock the reminders: {}", std::io::Error::last_os_error()));
        }
        Ok(Locked { package: package.to_path_buf(), _lock: lock })
    }

    /// the reminders; none when there is no file. A file that won't parse is moved aside (and an audit entry
    /// made), and the second value says so. A file of another version is left alone, and is an error
    fn load(&self) -> Result<(Vec<Reminder>, Option<String>), String> {
        let path = self.package.join(FILE);
        let read = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<StoreFile>(&text).map_err(|e| e.to_string()),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), None)),
            Err(e) => Err(e.to_string()),
        };
        let why = match read {
            Ok(store) if store.version == VERSION => return Ok((store.reminders, None)),
            Ok(store) => {
                return Err(format!("{} is version {}, not {VERSION}: left alone, as a newer toolbox wrote it", path.display(), store.version))
            }
            Err(why) => why,
        };
        let moved = match fs::rename(&path, self.package.join(BAD)) {
            Ok(()) => format!("moved aside to {BAD}"),
            Err(e) => format!("not moved aside: {e}"),
        };
        let note = format!("{}: {why}; {moved}", path.display());
        let mut fields = Map::new();
        fields.insert("event".into(), Value::String("unreadable".into()));
        fields.insert("detail".into(), Value::String(note.clone()));
        crate::report::note("reminder", fields);
        Ok((Vec::new(), Some(note)))
    }

    /// write whole (a temporary file in the package, then a rename); an empty list removes the file
    fn save(&self, reminders: &[Reminder]) -> Result<(), String> {
        let path = self.package.join(FILE);
        if reminders.is_empty() {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("cannot write the reminders: {e}")),
                _ => Ok(()),
            };
        }
        let store = StoreFile { version: VERSION, reminders: reminders.to_vec() };
        let mut text = serde_json::to_string_pretty(&store).map_err(|e| e.to_string())?;
        text.push('\n');
        let tmp = self.package.join(TMP);
        (|| {
            let mut file = File::create(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, &path)
        })()
        .map_err(|e| format!("cannot write the reminders: {e}"))
    }
}

/// the reminders of a package (for the tests)
#[cfg(test)]
fn read_all(package: &Path) -> Vec<Reminder> {
    Locked::open(package).and_then(|l| l.load()).map(|loaded| loaded.0).unwrap_or_default()
}

// ---- the text --------------------------------------------------------------------------------

/// `text`, then the note of a file moved aside, when there is one
fn with_note(text: String, bad: Option<String>) -> String {
    match bad {
        Some(why) => format!("{text}\n(note: the old file was unreadable: {why})"),
        None => text,
    }
}

/// a reminder's label: the one given, else the prompt's first words; at most [`LABEL_MAX`] characters, cut at a word where it can be
fn label_for(label: &str, prompt: &str) -> String {
    let given = label.trim();
    let text = if given.is_empty() { prompt.trim() } else { given };
    let text = text.lines().next().unwrap_or("");
    if text.chars().count() <= LABEL_MAX {
        return text.to_owned();
    }
    let clipped: String = text.chars().take(LABEL_MAX).collect();
    match clipped.rfind(' ') {
        Some(space) if space > 0 => clipped[..space].trim_end().to_owned(),
        _ => clipped,
    }
}

/// a schedule in a few words: `at 2026-11-27T18:00:00+11:00`, `every 2h`, `daily 18:00`
fn schedule_words(schedule: &Schedule) -> String {
    match (&schedule.at, &schedule.every, &schedule.calendar) {
        (Some(at), _, _) => format!("at {at}"),
        (_, Some(every), _) => format!("every {every}"),
        (_, _, Some(rule)) => rule.clone(),
        _ => String::new(),
    }
}

/// the reminders left, one line each (or that there are none)
fn listing(reminders: &[Reminder]) -> String {
    if reminders.is_empty() {
        return "no reminders".into();
    }
    reminders
        .iter()
        .map(|r| {
            let call = r.call.as_ref().map(|c| format!("  [calls {}]", c.tool)).unwrap_or_default();
            let off = if r.enabled { "" } else { "  (off)" };
            format!("{}  \"{}\"  ({})  next due {}{call}{off}", r.id, r.label, schedule_words(&r.schedule), r.next_due)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// a new reminder's id, unique among the agent's: `rm-` and the UTC time it was made, with `-2`, `-3`, ... in the same second
fn new_id(reminders: &[Reminder], now: i64) -> String {
    let base = format!("rm-{}", utc_compact(now));
    let taken = |id: &str| reminders.iter().any(|r| r.id == id);
    if !taken(&base) {
        return base;
    }
    (2..).map(|n| format!("{base}-{n}")).find(|id| !taken(id)).expect("an unused suffix")
}

// ---- the operations --------------------------------------------------------------------------

/// the optional text argument `key`: none when absent, null or empty; an error when it is not text
fn text_arg(args: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone()).filter(|s| !s.trim().is_empty())),
        Some(_) => Err(format!("error: {key} must be text")),
    }
}

/// `reminder-set`: make a reminder; its id and next due time, or why not
/// (`error: past`, `bad-schedule`, `too-soon`, `too-many`: the macro harness's refusal names)
pub fn set(package: &Path, args: &Map<String, Value>, now: i64, zone: &dyn Zone) -> String {
    set_with(package, args, now, zone, &crate::runner::script_known)
}

/// [`set`], with how a curated script's tool name is known
fn set_with(package: &Path, args: &Map<String, Value>, now: i64, zone: &dyn Zone, known: &dyn Fn(&str) -> bool) -> String {
    match try_set(package, args, now, zone, known) {
        Ok(text) | Err(text) => text,
    }
}

/// the `call` and `timeout` arguments, checked: the call as it is stored. `unsandboxed` that is not `true` is stored as `false`,
/// so a stored call never widens what the live call would get
fn call_args(args: &Map<String, Value>, known: &dyn Fn(&str) -> bool) -> Result<(Option<Call>, Option<u32>), String> {
    let bad = |why: String| Err(format!("error: bad-call: {why}"));
    let timeout = match args.get("timeout") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64().filter(|t| (1..=TIMEOUT_MAX).contains(t)) {
            Some(t) => Some(u32::try_from(t).unwrap_or(u32::MAX)),
            None => return bad(format!("timeout is a whole number of seconds, 1 to {TIMEOUT_MAX}")),
        },
    };
    let call = match args.get("call") {
        None | Some(Value::Null) => {
            return if timeout.is_some() { bad("a timeout is for a call".into()) } else { Ok((None, None)) };
        }
        Some(Value::Object(call)) => call,
        Some(_) => return bad("call is an object: {tool, args}".into()),
    };
    if let Some(extra) = call.keys().find(|k| !matches!(k.as_str(), "tool" | "args")) {
        return bad(format!("call has no key {extra:?}: only tool and args"));
    }
    let tool = match call.get("tool") {
        Some(Value::String(t)) if !t.trim().is_empty() => t.trim().to_owned(),
        _ => return bad("call needs a tool: run-shell, or a curated script's tool name".into()),
    };
    let mut call_args = match call.get("args") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(a)) => a.clone(),
        Some(_) => return bad("call args is an object".into()),
    };
    if tool == "run-shell" {
        if let Some(key) = SHELL_KEYS_REFUSED.iter().find(|k| call_args.contains_key(**k)) {
            return bad(format!("a run-shell call takes no {key}: the reminder's timeout is the one, and each run has a fresh shell"));
        }
        if !matches!(call_args.get("command"), Some(Value::String(c)) if !c.trim().is_empty()) {
            return bad("a run-shell call needs a command".into());
        }
    } else if !known(&tool) {
        return bad(format!("no curated script named {tool:?}"));
    }
    if call_args.contains_key("unsandboxed") && call_args.get("unsandboxed") != Some(&Value::Bool(true)) {
        call_args.insert("unsandboxed".into(), Value::Bool(false));
    }
    Ok((Some(Call { tool, args: call_args }), timeout))
}

fn try_set(package: &Path, args: &Map<String, Value>, now: i64, zone: &dyn Zone, known: &dyn Fn(&str) -> bool) -> Result<String, String> {
    let (call, timeout) = call_args(args, known)?;
    let prompt = match (text_arg(args, "prompt")?, &call) {
        (Some(prompt), _) => prompt,
        (None, Some(_)) => String::new(),
        (None, None) => return Err("error: bad-schedule: a reminder needs a prompt".into()),
    };
    if prompt.contains(['\n', '\r']) {
        return Err("error: bad-schedule: the prompt is one line: no newline".into());
    }
    let label = text_arg(args, "label")?.unwrap_or_default();
    // a call with no prompt and no label is named by what it runs
    let label = match (&call, label.trim().is_empty() && prompt.trim().is_empty()) {
        (Some(c), true) => {
            let what = c.args.get("command").and_then(Value::as_str).unwrap_or(&c.tool);
            format!("{}: {}", c.tool, what)
        }
        _ => label,
    };
    let schedule = Schedule { at: text_arg(args, "at")?, every: text_arg(args, "every")?, calendar: text_arg(args, "calendar")?, grace: None };
    if let Err(e) = schedule.check_reminder() {
        let kind = if matches!(e, ScheduleError::TooSoon) { "too-soon" } else { "bad-schedule" };
        return Err(format!("error: {kind}: {}", e.reminder_detail()));
    }
    let due = first_due(&schedule, now, zone).ok_or("error: bad-schedule: the schedule has no time to come")?;
    if schedule.at.is_some() && due <= now {
        return Err("error: past: at is in the past".into());
    }
    // the first firing is at least a minute ahead, for every form: a nearer time is refused, never moved
    if due - now < FIRST_FIRING_MIN_SECS {
        return Err("error: too-soon: the first firing is at least 1m ahead: a time less than a minute away is refused".into());
    }
    check_package(package).map_err(|e| format!("error: {e}"))?;
    let store = Locked::open(package).map_err(|e| format!("error: {e}"))?;
    let (mut reminders, bad) = store.load().map_err(|e| format!("error: {e}"))?;
    if reminders.len() >= MAX_SCHEDULES_PER_AGENT {
        return Err(format!("error: too-many: an agent holds at most {MAX_SCHEDULES_PER_AGENT} reminders; cancel one first"));
    }
    let id = new_id(&reminders, now);
    let next_due = format_in(due, zone);
    reminders.push(Reminder {
        id: id.clone(),
        label: label_for(&label, &prompt),
        prompt,
        schedule,
        created: format_in(now, zone),
        next_due: next_due.clone(),
        last_ran: None,
        call,
        timeout,
        last_exit: None,
        enabled: true,
    });
    store.save(&reminders).map_err(|e| format!("error: {e}"))?;
    Ok(with_note(format!("reminder {id} set; next due {next_due}"), bad))
}

/// `reminder-cancel`: cancel one, or with no id only list; the reminders left
pub fn cancel(package: &Path, id: Option<&str>) -> Result<String, String> {
    check_package(package).map_err(|e| format!("error: {e}"))?;
    let store = Locked::open(package).map_err(|e| format!("error: {e}"))?;
    let (mut reminders, bad) = store.load().map_err(|e| format!("error: {e}"))?;
    let Some(id) = id.filter(|id| !id.is_empty()) else { return Ok(with_note(listing(&reminders), bad)) };
    let before = reminders.len();
    reminders.retain(|r| r.id != id);
    if reminders.len() == before {
        return Err(with_note(format!("error: no-reminder: no reminder {id}\n{}", listing(&reminders)), bad));
    }
    store.save(&reminders).map_err(|e| format!("error: {e}"))?;
    Ok(with_note(format!("cancelled {id}; left:\n{}", listing(&reminders)), bad))
}

/// `reminders ran`: the reminder's turn has started. Sets `last_ran`, and the next due after `now` (so a Mac
/// asleep for a day runs a recurring one once, not once per missed time), or removes a one-off. An id
/// that is gone is not an error
pub fn ran(package: &Path, id: &str, now: i64, zone: &dyn Zone) -> Result<String, String> {
    check_package(package)?;
    let store = Locked::open(package)?;
    let (mut reminders, bad) = store.load()?;
    let Some(at) = reminders.iter().position(|r| r.id == id) else { return Ok(with_note(format!("no reminder {id}: nothing to do"), bad)) };
    let created = parse_time(&reminders[at].created).unwrap_or(now);
    match next_after(&reminders[at].schedule, created, now, zone) {
        Some(next) => {
            reminders[at].last_ran = Some(format_in(now, zone));
            reminders[at].next_due = format_in(next, zone);
        }
        None => {
            reminders.remove(at);
        }
    }
    store.save(&reminders)?;
    Ok(with_note(format!("ran {id}"), bad))
}

/// `reminders skip`: a due time passed with the agent inactive, so the reminder did not run. Moves the next due
/// to after `now` as `ran` does, but leaves `last_ran` alone, or removes a one-off. An id that is gone is not an error
pub fn skip(package: &Path, id: &str, now: i64, zone: &dyn Zone) -> Result<String, String> {
    check_package(package)?;
    let store = Locked::open(package)?;
    let (mut reminders, bad) = store.load()?;
    let Some(at) = reminders.iter().position(|r| r.id == id) else { return Ok(with_note(format!("no reminder {id}: nothing to do"), bad)) };
    let created = parse_time(&reminders[at].created).unwrap_or(now);
    match next_after(&reminders[at].schedule, created, now, zone) {
        Some(next) => reminders[at].next_due = format_in(next, zone),
        None => {
            reminders.remove(at);
        }
    }
    store.save(&reminders)?;
    Ok(with_note(format!("skipped {id}"), bad))
}

/// `reminders enable`: switch a reminder on or off. Off keeps `next_due`. On sets it to the next slot after
/// `now`, so no run is missed in a burst; a one-off whose time has passed is refused (`error: passed:`) and stays off.
/// An id that is gone is not an error
pub fn enable(package: &Path, id: &str, on: bool, now: i64, zone: &dyn Zone) -> Result<String, String> {
    check_package(package)?;
    let store = Locked::open(package)?;
    let (mut reminders, bad) = store.load()?;
    let Some(at) = reminders.iter().position(|r| r.id == id) else { return Ok(with_note(format!("no reminder {id}: nothing to do"), bad)) };
    if on {
        // a one-off has no next slot: it is still ahead (and keeps its time), or it has passed
        if let Some(when) = reminders[at].schedule.at.as_deref() {
            if parse_time(when).is_none_or(|t| t <= now) {
                return Err(with_note(format!("error: passed: reminder {id} is a one-off whose time has passed"), bad));
            }
        } else {
            let created = parse_time(&reminders[at].created).unwrap_or(now);
            let Some(next) = next_after(&reminders[at].schedule, created, now, zone) else {
                return Err(with_note(format!("error: no-next: reminder {id} has no next time"), bad));
            };
            reminders[at].next_due = format_in(next, zone);
        }
    }
    reminders[at].enabled = on;
    store.save(&reminders)?;
    Ok(with_note(format!("{id} {}", if on { "on" } else { "off" }), bad))
}

/// `reminders exit`: the run of a call reminder has ended with `code`. Sets `last_exit` only. An id that is gone is not an error
pub fn exit(package: &Path, id: &str, code: i32) -> Result<String, String> {
    check_package(package)?;
    let store = Locked::open(package)?;
    let (mut reminders, bad) = store.load()?;
    let Some(at) = reminders.iter().position(|r| r.id == id) else { return Ok(with_note(format!("no reminder {id}: nothing to do"), bad)) };
    reminders[at].last_exit = Some(code);
    store.save(&reminders)?;
    Ok(with_note(format!("exit {code} of {id}"), bad))
}

/// `reminders import`: add the entries of an old `schedules.json` entry list (`prompts`, or `reminders`, or a bare
/// list) that the agent doesn't already hold by id, up to the limit; `grace` is dropped
pub fn import(package: &Path, file: &Path) -> Result<String, String> {
    check_package(package)?;
    let text = fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    let json: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    let entries = match &json {
        Value::Array(list) => list.clone(),
        other => other["reminders"].as_array().or_else(|| other["prompts"].as_array()).cloned().ok_or("no list of reminders in the file")?,
    };
    let store = Locked::open(package)?;
    let (mut reminders, bad) = store.load()?;
    let (mut added, mut skipped) = (0, 0);
    for entry in entries {
        let Ok(mut reminder) = serde_json::from_value::<Reminder>(entry) else {
            skipped += 1;
            continue;
        };
        let refused = reminder.id.is_empty()
            || reminders.iter().any(|r| r.id == reminder.id)
            || reminders.len() >= MAX_SCHEDULES_PER_AGENT
            || reminder.call.is_some()
            || reminder.schedule.check_reminder().is_err();
        if refused {
            skipped += 1;
            continue;
        }
        reminder.schedule.grace = None;
        // an entry maha can't fire (no next due, or one that won't parse) gets one from its schedule, or is skipped
        if parse_time(&reminder.next_due).is_none() {
            let created = parse_time(&reminder.created).unwrap_or_else(now_epoch);
            let Some(due) = first_due(&reminder.schedule, created, &Local) else {
                skipped += 1;
                continue;
            };
            reminder.next_due = format_in(due, &Local);
        }
        reminder.label = label_for(&reminder.label, &reminder.prompt);
        reminders.push(reminder);
        added += 1;
    }
    if added > 0 {
        store.save(&reminders)?;
    }
    Ok(with_note(format!("imported {added}, skipped {skipped}"), bad))
}

// ---- the callers -----------------------------------------------------------------------------

/// now, in UTC epoch seconds
fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// the runner's `reminder-set` and `reminder-cancel`: the package from the agent's own identity, never an argument
pub fn run_tool(tool: &str, args: &Map<String, Value>) -> String {
    let env = |name: &str| std::env::var(name).ok();
    let package = match find_package(env("MICA_HOME").as_deref(), env("MICA_AGENT").as_deref(), env("MICA_MICROAGENT_CONFIG").as_deref()) {
        Ok(package) => package,
        Err(why) => return format!("error: {why}"),
    };
    match tool {
        "reminder-set" => set(&package, args, now_epoch(), &Local),
        _ => match text_arg(args, "id") {
            Ok(id) => cancel(&package, id.as_deref()).unwrap_or_else(|e| e),
            Err(e) => e,
        },
    }
}

/// `fx-microtoolbox reminders ran|exit|cancel|import --package P [--id X] [--code N] [--file F]`
pub fn main(argv: &[String]) -> i32 {
    let usage = || {
        eprintln!("usage: fx-microtoolbox reminders ran --package P --id X | skip --package P --id X | enable --package P --id X --on|--off | exit --package P --id X --code N | cancel --package P --id X | import --package P --file F");
        2
    };
    let Some(verb) = argv.first() else { return usage() };
    let mut given: std::collections::BTreeMap<&str, &str> = Default::default();
    let is_switch = |a: &&String| a.as_str() == "--on" || a.as_str() == "--off";
    let switches: Vec<&String> = argv[1..].iter().filter(is_switch).collect();
    let mut rest = argv[1..].iter().filter(|a| !is_switch(a));
    while let Some(flag) = rest.next() {
        let (Some(name), Some(value)) = (flag.strip_prefix("--"), rest.next()) else { return usage() };
        given.insert(name, value);
    }
    let Some(package) = given.get("package").map(Path::new) else { return usage() };
    let code = given.get("code").map(|c| c.parse::<i32>());
    let result = match (verb.as_str(), given.get("id"), given.get("file")) {
        ("exit", Some(id), None) => match code {
            Some(Ok(code)) => exit(package, id, code),
            _ => return usage(),
        },
        _ if code.is_some() || (!switches.is_empty() && verb.as_str() != "enable") => return usage(),
        ("ran", Some(id), None) => ran(package, id, now_epoch(), &Local),
        ("cancel", Some(id), None) => cancel(package, Some(id)),
        ("skip", Some(id), None) => skip(package, id, now_epoch(), &Local),
        ("enable", Some(id), None) => match switches.as_slice() {
            [one] => enable(package, id, one.as_str() == "--on", now_epoch(), &Local),
            _ => return usage(),
        },
        ("import", None, Some(file)) => import(package, Path::new(file)),
        _ => return usage(),
    };
    match result {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(why) => {
            tracing::error!(target: "reminders", "{why}");
            1
        }
    }
}
