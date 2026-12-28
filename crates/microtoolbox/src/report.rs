//! Reported scripts: after every run of a script curated in the `reported`
//! tier (`reported-scripts/`, called through `run-reported-script`), one
//! `script-run` entry is written to the audit log (`microprotocol_util::audit`): the run's fields
//! (script, tier, sandboxed, arguments, exit code, error, duration, clock) and the `call_id` of the call
//! that ran it, which is the one miha's `tool-call` entry of the same call carries. It has no
//! `run_id`: the run log (`reports/runs.jsonl`) is no longer written, and a reader joins by `call_id`.
//! The entry is made when the run ends, or fails to start. The model never sees it, and an entry that
//! cannot be written never fails the run: it is logged to stderr and the result goes back as usual.
//!
//! The tier is the directory the script is curated in; the front-matter
//! `report:` key is retired (`runner::report_key_warning`) and never makes a record.

use std::path::{Path, PathBuf};
use std::time::Duration;

use microprotocol_sandbox::scripts::{run_tier_for, TrustedScript};
use std::collections::BTreeMap;

use microprotocol_util::audit::{self, Tier};
use microprotocol_util::clock::LocalTime;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::session::{RunOutcome, SessionPolicy};

/// the id of the call this runner serves (the core's: miha's, or Claude's tool-use id): the runner's
/// `--call-id` flag, none when not given or empty
pub fn call_id() -> Option<String> {
    crate::runner::flags().call_id.clone().filter(|id| !id.is_empty())
}

/// a run, as the runner saw it
pub struct Run<'a> {
    pub script: &'a TrustedScript,
    /// the tool it was called through (`run-reported-script` for a reported run)
    pub tool: &'a str,
    /// the arguments as published (before `--flag` tokens)
    pub arguments: &'a Map<String, Value>,
    pub outcome: &'a RunOutcome,
    pub duration: Duration,
    /// the id of the call that ran it, as the core gave it (none with no session)
    pub call_id: Option<&'a str>,
    /// the sha256 of the script file, taken before it ran (`sha_of_file`); none when it could not be read
    pub sha: Option<String>,
    /// the sha256 of the script's `_` helper files, taken before it ran (`helpers_sha_of`); none when it has no
    /// helpers or they could not be read
    pub helpers_sha: Option<String>,
}

/// one reported run, as the `script-run` entry takes it: the fields that are not skipped are the entry's own
/// fields, in this order (the entry's bytes are unchanged since the run log was written); `at`, `microspace`
/// and `conversation` belong to the entry itself, so they are not serialized into its fields
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Record {
    /// when the run finished, in the machine's zone with its offset: `2026-11-17 12:35:02+11:00`
    #[serde(skip)]
    pub at: String,
    pub script: String,
    /// the sha256, in hex, of the script file as it was when it ran (since fx-microprotocol 6.9.0)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    /// the sha256, in hex, of the script's `_` helper files as they were when it ran (since fx-microprotocol 6.14.0);
    /// left out when it has none
    #[serde(skip_serializing_if = "Option::is_none")]
    pub helpers_sha: Option<String>,
    pub tier: Tier,
    /// always false for a reported script: it runs on the host
    pub sandboxed: bool,
    /// the arguments as published, each value capped (see `audit::arguments_of`)
    pub arguments: BTreeMap<String, String>,
    /// the microspace's root
    #[serde(skip)]
    pub microspace: String,
    /// the conversation's id, when the environment gives one
    #[serde(skip)]
    pub conversation: Option<String>,
    /// the script's exit code; null when it never ran to an exit (it failed to start, or was killed)
    pub exit_code: Option<i32>,
    /// why there is no exit code, or what went wrong around the run
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
    /// always `"wall"`: `duration_ms` counts the Mac's sleep, which an entry without this field leaves out (191031)
    pub clock: &'static str,
    /// true when the script's front matter asks for each run to be pushed to the human (since fx-microprotocol 6.14.0);
    /// written only when true
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub notify: bool,
}

/// the sha256, in hex, of a script file; none when it cannot be read
pub fn sha_of_file(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|bytes| crate::viewer::read::sha256_hex(&bytes))
}

/// the sha256, in hex, of a script's `_` helper files, those in the folder the script file is in
/// (`audit::helpers_sha`, the one definition of the bytes hashed); none when it has none or one cannot be read.
/// A script file that is a symlink is followed, as the run follows it (and as `sha_of_file` reads it), so the
/// helpers are those beside the file it points to; when the path cannot be resolved, the folder it is named in
pub fn helpers_sha_of(script: &Path) -> Option<String> {
    let resolved = std::fs::canonicalize(script).ok();
    audit::helpers_sha(resolved.as_deref().unwrap_or(script).parent()?)
}

/// the line a reported script's result ends with when its front matter says `notify: true`
pub const NOTIFY_NOTE: &str = "(The human is notified of each run of this script.)";

/// whether a call through this tool is a reported run (the only kind logged)
pub fn is_reported(tool: &str) -> bool {
    run_tier_for(tool) == Tier::Reported
}

/// the record of a run, finished at `now`: a reported script runs on the host, so `sandboxed` is always false
pub fn record_of(run: &Run, policy: &SessionPolicy, conversation: Option<String>, now: &LocalTime) -> Record {
    Record {
        at: now.ymd_hms_offset(),
        script: run.script.name.clone(),
        sha: run.sha.clone(),
        helpers_sha: run.helpers_sha.clone(),
        tier: run_tier_for(run.tool),
        sandboxed: false,
        arguments: audit::arguments_of(run.arguments),
        microspace: policy.microspace.clone(),
        conversation,
        exit_code: run.outcome.exit_code,
        error: run.outcome.error.clone(),
        duration_ms: u64::try_from(run.duration.as_millis()).unwrap_or(u64::MAX),
        clock: "wall",
        notify: run.script.notify,
    }
}

/// the audit log's folder: `$(user-state)/audit`, or in a test the one it set (none: nothing is written,
/// so no test ever touches the real log)
#[cfg(not(test))]
fn audit_log_dir() -> Option<PathBuf> {
    Some(audit::audit_dir())
}

#[cfg(test)]
fn audit_log_dir() -> Option<PathBuf> {
    tests::AUDIT.with(|a| a.borrow().clone())
}

/// write the `script-run` audit entry of `run` when it is a reported run (a call through
/// `run-reported-script`); a write that fails is logged to stderr and otherwise ignored
pub fn after_run(run: &Run, policy: &SessionPolicy) {
    if !is_reported(run.tool) {
        return;
    }
    // `MICA_AGENT` first, then the old `MICA_CONVERSATION` (an empty value is unset)
    let conversation = microprotocol_util::agent_id();
    let now = LocalTime::now();
    let record = record_of(run, policy, conversation, &now);
    if let Some(dir) = audit_log_dir() {
        audit_logged(&dir, &record, run.call_id, &now);
    }
}

/// the `script-run` entry's fields of a record, and the `call_id`; `at`, `microspace` and `conversation`
/// (the entry's own) are not among them
pub fn audit_fields(record: &Record, call_id: Option<&str>) -> Map<String, Value> {
    let Ok(Value::Object(mut fields)) = serde_json::to_value(record) else { return Map::new() };
    if let Some(call_id) = call_id.filter(|id| !id.is_empty()) {
        fields.insert("call_id".into(), Value::String(call_id.to_string()));
    }
    fields
}

/// the `script-run` audit entry of a record, in `dir`; its failure only logged. The log's files are
/// protected (`chflags uappnd`) unless a test is writing them. The agent's address is not known here (the
/// environment carries the conversation's id alone), so the entry has none
fn audit_logged(dir: &Path, record: &Record, call_id: Option<&str>, now: &LocalTime) {
    let who = audit::Who::new(None, record.conversation.as_deref(), &record.microspace);
    let stamp = audit::Stamp { epoch: now.epoch, at: record.at.clone() };
    if let Err(e) = audit::append_to(dir, &stamp, &who, "script-run", audit_fields(record, call_id), !cfg!(test)) {
        tracing::error!(target: "report", "could not append the audit entry of {} to {}: {e}", record.script, dir.display());
    }
}

/// an audit entry of `kind` with `fields`, for the agent of this process (`MICA_AGENT`, in the microspace
/// `MICA_MICROSPACE_ROOT`); a write that fails is only logged to stderr
pub fn note(kind: &str, fields: Map<String, Value>) {
    let Some(dir) = audit_log_dir() else { return };
    let now = LocalTime::now();
    let microspace = std::env::var(microprotocol_util::locations::MICROSPACE_ENV_VAR).unwrap_or_default();
    let who = audit::Who::new(None, microprotocol_util::agent_id().as_deref(), &microspace);
    let stamp = audit::Stamp { epoch: now.epoch, at: now.ymd_hms_offset() };
    if let Err(e) = audit::append_to(&dir, &stamp, &who, kind, fields, !cfg!(test)) {
        tracing::error!(target: "report", "could not append the audit entry {kind} to {}: {e}", dir.display());
    }
}

#[cfg(test)]
pub mod tests;
