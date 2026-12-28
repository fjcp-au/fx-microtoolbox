//! The toolbox's plain log (`$(user-state)/logs/fx-microtoolbox/`), through `microprotocol-log`
//! (fx-microprotocol `docs/logging.md`); the design is fx-agents-arch's `2026-12-05-better-logging-design.md`.
//!
//! - **Who writes the file:** the long-lived toolbox (`--serve`) and the Chrome broker; every other
//!   process (a runner, a built-in, a viewer, an editor, a shell, the reminder and shell stores) is a
//!   worker or a one-shot child and writes to stderr alone (`init_stderr`), as the toolbox logs each call for it
//! - **The level and the agent** come from the harness: `--log-level LEVEL` and `--log-agent ADDRESS` on the
//!   command line (any mode takes them, in any place), else the environment rows `FX_LOG_LEVEL` and
//!   `FX_LOG_AGENT`, else info and no agent
//! - **Down the tree:** the toolbox gives the same two flags to each runner, and the runner gives them as rows to a
//!   built-in (the Chrome broker is started by one, and reads them the same way)
//! - **The old sandbox-failures log** is moved into the new folder once, at the toolbox's first start on this code

use std::path::Path;
use std::sync::OnceLock;

use microprotocol_log::{Level, Options};
use microprotocol_util::clock::{days_from_civil, LocalTime};

/// the program's folder under `$(user-state)/logs/`
pub const PROGRAM: &str = "fx-microtoolbox";

pub const LEVEL_FLAG: &str = "--log-level";
pub const AGENT_FLAG: &str = "--log-agent";
pub const LEVEL_ENV: &str = "FX_LOG_LEVEL";
pub const AGENT_ENV: &str = "FX_LOG_AGENT";

/// the level and the agent this process was started with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub level: Level,
    pub agent: Option<String>,
}

/// an argv without the logging flags, and the level and the agent they gave
type Flagged = (Vec<String>, Option<String>, Option<String>);

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// the settings this process started with (none before `start`, or in a test)
pub fn settings() -> Option<&'static Settings> {
    SETTINGS.get()
}

/// which processes write the file
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sink {
    /// `$(user-state)/logs/fx-microtoolbox/`, and stderr
    File,
    /// stderr alone
    Stderr,
}

/// the argv without `--log-level` and `--log-agent` and their values, and those values
pub fn take_flags(argv: &[String]) -> Result<Flagged, String> {
    let (mut rest, mut level, mut agent) = (Vec::new(), None, None);
    let mut it = argv.iter();
    while let Some(token) = it.next() {
        match token.as_str() {
            LEVEL_FLAG => level = Some(it.next().ok_or_else(|| format!("missing value for {LEVEL_FLAG}"))?.clone()),
            AGENT_FLAG => agent = Some(it.next().ok_or_else(|| format!("missing value for {AGENT_FLAG}"))?.clone()),
            _ => rest.push(token.clone()),
        }
    }
    Ok((rest, level, agent))
}

/// the level (flag, else row, else info) and the agent (flag, else row); an unknown level is an error naming it
pub fn resolve(level_flag: Option<&str>, agent_flag: Option<&str>, level_row: Option<&str>, agent_row: Option<&str>)
               -> Result<Settings, String> {
    let level = microprotocol_log::resolve(level_flag, level_row.filter(|v| !v.is_empty())).map_err(|e| e.to_string())?;
    let agent = agent_flag.or(agent_row).filter(|a| !a.is_empty()).map(String::from);
    Ok(Settings { level, agent })
}

/// the flags `serve` gives a runner (none when it was started with none)
pub fn child_flags() -> Vec<String> {
    let Some(settings) = settings() else { return Vec::new() };
    let mut flags = vec![LEVEL_FLAG.to_string(), settings.level.as_str().to_string()];
    if let Some(agent) = &settings.agent {
        flags.extend([AGENT_FLAG.to_string(), agent.clone()]);
    }
    flags
}

/// the environment rows a runner gives a built-in (none when it was started with none)
pub fn child_rows() -> Vec<(&'static str, String)> {
    settings().map(child_rows_of).unwrap_or_default()
}

/// the rows for these settings
pub fn child_rows_of(settings: &Settings) -> Vec<(&'static str, String)> {
    let mut rows = vec![(LEVEL_ENV, settings.level.as_str().to_string())];
    if let Some(agent) = &settings.agent {
        rows.push((AGENT_ENV, agent.clone()));
    }
    rows
}

/// `start` for the mode the argv names: the toolbox and the Chrome broker write the file, the diagnostics
/// (`--version`, `--check-data`, `--features`, `--profile`) log nothing, and every other mode is a worker
pub fn start_for(argv: &[String]) -> Result<Vec<String>, String> {
    let (rest, _, _) = take_flags(argv)?;
    match sink_for(&rest) {
        None => Ok(rest),
        Some(sink) => start(sink, argv),
    }
}

/// the sink the mode (the argv without the logging flags) gets; none for the diagnostics
pub fn sink_for(rest: &[String]) -> Option<Sink> {
    match rest.first().map(String::as_str) {
        Some("--version" | "--check-data" | "--features" | "--profile") => None,
        Some("--serve" | "--chrome-broker") => Some(Sink::File),
        _ => Some(Sink::Stderr),
    }
}

/// runs a long-lived worker (the viewer, the editor, a shell) with an info line at its start and at its end
///
/// - to stderr, as every worker's lines are; no arguments are named, as they are a call's content
/// - the `--profile` diagnostic says nothing
pub fn worker(target: &'static str, argv: &[String], run: impl FnOnce() -> i32) -> i32 {
    let quiet = argv.iter().any(|a| a == "--profile");
    if !quiet {
        tracing::info!(target: "worker", "{target} started");
    }
    let code = run();
    if !quiet {
        tracing::info!(target: "worker", "{target} ended with exit code {code}");
    }
    code
}

/// the line of a failed worker's stderr that says why: the last line that is not a log line below warning
///
/// - a log line (`TIME LEVEL pid N [agent A] TARGET: TEXT`) at warning or above gives its text alone
/// - a line that is no log line is the worker's own message and is given as it is
/// - none of these (only debug and info lines) gives none
pub fn error_tail(stderr: &str) -> Option<String> {
    stderr.trim().lines().rev().find_map(|line| match parse_log_line(line) {
        None => Some(line.to_string()),
        Some((level, text)) => matches!(level, "warning" | "error" | "critical").then(|| text.to_string()),
    })
}

/// the level and the text of a formatted log line
fn parse_log_line(line: &str) -> Option<(&str, &str)> {
    fn next<'a>(rest: &mut &'a str) -> Option<&'a str> {
        let (word, tail) = rest.split_once(' ')?;
        *rest = tail;
        Some(word)
    }
    let mut rest = line;
    let time = next(&mut rest)?.as_bytes();
    let level = next(&mut rest)?;
    if time.len() < 19 || time[4] != b'-' || time[7] != b'-' || time[10] != b'T' || next(&mut rest)? != "pid" {
        return None;
    }
    next(&mut rest)?.parse::<u32>().ok()?;
    if rest.starts_with("agent ") {
        next(&mut rest)?;
        next(&mut rest)?;
    }
    let text = rest.split_once(": ").map_or(rest, |(_, text)| text);
    Some((level, text))
}

/// installs the subscriber for this process, and returns the argv without the logging flags
///
/// - a bad level or a flag with no value is an error to print and exit on
/// - a log folder that cannot be made is not an error: the lines go to stderr alone
pub fn start(sink: Sink, argv: &[String]) -> Result<Vec<String>, String> {
    let (rest, level, agent) = take_flags(argv)?;
    let settings = resolve(level.as_deref(), agent.as_deref(), std::env::var(LEVEL_ENV).ok().as_deref(),
                           std::env::var(AGENT_ENV).ok().as_deref())?;
    install(sink, &settings);
    let _ = SETTINGS.set(settings);
    Ok(rest)
}

fn install(sink: Sink, settings: &Settings) {
    let mut options = Options::new(settings.level).stderr(true);
    if let Some(agent) = &settings.agent {
        options = options.agent(agent.clone());
    }
    let started = match sink {
        Sink::File => microprotocol_log::init(PROGRAM, options.clone()),
        Sink::Stderr => microprotocol_log::init_stderr(options.clone()),
    };
    if let (Err(e), Sink::File) = (started, sink) {
        eprintln!("{}: no log folder: {e}", microprotocol::TOOLBOX_BIN);
        let _ = microprotocol_log::init_stderr(options);
    }
}

/// one warning line per denial a sandboxed call's reply lists (`sandbox_denials`): target `sandbox`
///
/// - the tool's name and the denial's own text; the command stays out, as it is a call's content
pub fn log_denials(tool: &str, reply: &serde_json::Value) {
    let Some(denials) = reply["sandbox_denials"].as_array() else { return };
    for denial in denials.iter().filter_map(|d| d.as_str()) {
        tracing::warn!(target: "sandbox", "{tool}: {denial}");
    }
}

/// the toolbox's first start on this code: the old `sandbox-failures.log` moves into the log folder
///
/// - only in a process that started its logging (`start`), so a test never moves a real file
pub fn move_in_old_logs() {
    if settings().is_none() {
        return;
    }
    let Ok(dir) = microprotocol_log::log_dir(PROGRAM) else { return };
    if let Some(name) = move_in_old_failures(&microprotocol_util::sandbox_failures_log(), &dir) {
        tracing::info!(target: "serve", "moved the old sandbox-failures.log in as {name}");
    }
}

/// moves the old `sandbox-failures.log` into `dir`, named for its first line's time (its modification time when
/// there is none), once: the old file is gone after; returns the new name when it moved
///
/// - a file of that name already there leaves the old one where it is
pub fn move_in_old_failures(old: &Path, dir: &Path) -> Option<String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let meta = std::fs::metadata(old).ok().filter(|m| m.is_file())?;
    let first = std::fs::read_to_string(old).ok().and_then(|text| text.lines().next().map(String::from));
    let time = first.as_deref().and_then(local_time_of_line).or_else(|| meta.modified().ok().map(LocalTime::at))?;
    let name = microprotocol_log::file_name(&time);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).ok()?;
    let to = dir.join(&name);
    // a link fails when the name is taken, where a rename would replace the file
    std::fs::hard_link(old, &to).ok()?;
    let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600));
    let _ = std::fs::remove_file(old);
    Some(name)
}

/// the time a line `YYYY-MM-DD HH:MM:SS :: ...` begins with, in the machine's zone at that moment
fn local_time_of_line(line: &str) -> Option<LocalTime> {
    let stamp = line.get(..19)?;
    let b = stamp.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b' ' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| stamp.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let wall = days_from_civil(y, mo as u32, d as u32) * 86_400 + h * 3600 + mi * 60 + s;
    // the offset in force then: a guess from now's, corrected once at the guessed instant
    let guess = wall - LocalTime::now().offset;
    let offset = LocalTime::at(epoch_time(guess)).offset;
    let epoch = wall - offset;
    Some(microprotocol_log::local_time(epoch, 0, offset))
}

fn epoch_time(epoch: i64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(epoch.max(0) as u64)
}

#[cfg(test)]
mod tests;
