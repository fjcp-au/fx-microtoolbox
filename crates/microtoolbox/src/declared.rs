//! The declared-process mode: runs one curated Python script of a microspace, as a declared process of
//! fx-macroharness (`sandboxed = true` in the microspace's `services.toml`), under the microspace's sandbox.
//!
//! ```text
//! fx-microtoolbox --declared SCRIPT --microspace ROOT --python PATH --rules R --env E [--env-lists L] [--links K] [-- ARG ...]
//! ```
//!
//! With `--profile` before the arguments it prints the seatbelt profile it would run under, and stops.
//!
//! - **The policy:** the flags', as the executor takes miha's (`SessionPolicy::from_argv`); with no `--rules` it refuses, and never
//!   falls back to a folder shell's chain; no proxy, so no network
//! - **The run:** it compiles the profile and replaces itself (exec) with `sandbox-exec -p PROFILE PYTHON -I SCRIPT ARG ...`,
//!   so the harness's pid, stdin, stdout and stderr are the script's
//! - **The environment:** `child_env(policy, true)`: what the env lists pass, plus `FX_MACROHARNESS_PROCESS` as the harness set it
//! - **A chain that won't load:** it exits 2 with the reason on stderr, which is the process's log

use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;

use microprotocol_util as tpu;

use crate::session::{child_env, sandbox_argv, seatbelt_profile, SessionPolicy, SANDBOX_EXEC};

/// the command-line flag that starts it
pub const FLAG: &str = "--declared";

/// the variable maha sets to say which declared process this is
pub const PROCESS_ENV: &str = "FX_MACROHARNESS_PROCESS";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    script: String,
    microspace: String,
    python: String,
    /// the session policy's parameters as given (`--rules`, `--env`, `--env-lists`, `--links`), for `SessionPolicy::from_argv`
    policy: Vec<String>,
    /// print the profile and stop (diagnostic)
    profile: bool,
    /// everything after `--`: the script's own arguments
    script_args: Vec<String>,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let Some(script) = argv.first().filter(|s| !s.starts_with("--")) else {
        return Err(format!("{FLAG} needs the script's path"));
    };
    args.script = script.clone();
    let mut has_rules = false;
    let mut at = 1;
    while let Some(token) = argv.get(at) {
        let value = argv.get(at + 1).cloned();
        match token.as_str() {
            "--" => {
                args.script_args = argv[at + 1..].to_vec();
                break;
            }
            "--profile" => {
                args.profile = true;
                at += 1;
                continue;
            }
            "--microspace" => args.microspace = value.ok_or("missing value for --microspace")?,
            "--python" => args.python = value.ok_or("missing value for --python")?,
            "--rules" | "--env" | "--env-lists" | "--links" => {
                let value = value.ok_or_else(|| format!("missing value for {token}"))?;
                has_rules |= token == "--rules";
                args.policy.extend([token.clone(), value]);
            }
            _ => return Err(format!("unexpected {FLAG} parameter {}", tpu::pyfmt::repr_str(token))),
        }
        at += 2;
    }
    if !args.microspace.starts_with('/') {
        return Err(format!("{FLAG} needs --microspace, the microspace root as an absolute path"));
    }
    if !args.python.starts_with('/') {
        return Err(format!("{FLAG} needs --python, the interpreter as an absolute path"));
    }
    if !args.script.starts_with('/') {
        return Err(format!("{FLAG} needs the script as an absolute path"));
    }
    // never the folder shell's chain: it lacks the head denies the agents' chain has
    if !has_rules {
        return Err(format!("{FLAG} needs --rules, the chain to run under"));
    }
    Ok(args)
}

/// the policy the flags give, as the executor takes miha's: no proxy, so no network
fn policy(args: &Args) -> Result<SessionPolicy, String> {
    let mut argv = args.policy.clone();
    argv.extend(["--shell".into(), "/bin/bash".into(), "--microspace".into(), args.microspace.clone(), "--python".into(), args.python.clone()]);
    SessionPolicy::from_argv(&argv)
}

/// the command the toolbox replaces itself with
fn command(args: &Args, profile: &str) -> Vec<String> {
    let mut run = vec![args.python.clone(), "-I".into(), args.script.clone()];
    run.extend(args.script_args.iter().cloned());
    sandbox_argv(profile, run)
}

/// the child's environment: the sandboxed child's, and the harness's process name when it set one
fn environment(policy: &SessionPolicy, process: Option<String>) -> BTreeMap<String, String> {
    let mut env = child_env(policy, true);
    if let Some(name) = process {
        env.insert(PROCESS_ENV.into(), name);
    }
    env
}

pub fn main(argv: &[String]) -> i32 {
    crate::logging::worker("declared", argv, || run(argv))
}

fn run(argv: &[String]) -> i32 {
    let fail = |message: String| -> i32 {
        eprintln!("{}: {FLAG}: {message}", microprotocol::TOOLBOX_BIN);
        2
    };
    let args = match parse_args(argv) {
        Ok(args) => args,
        Err(e) => return fail(e),
    };
    tpu::freeze_microspace(Some(&args.microspace));
    let policy = match policy(&args) {
        Ok(policy) => policy,
        Err(e) => return fail(e),
    };
    let profile = match seatbelt_profile(&policy) {
        Ok(profile) => profile,
        Err(e) => return fail(e),
    };
    if args.profile {
        print!("{profile}");
        return 0;
    }
    let argv = command(&args, &profile);
    let env = environment(&policy, std::env::var(PROCESS_ENV).ok());
    // exec: the script keeps this process's pid and its stdin, stdout and stderr
    let e = std::process::Command::new(&argv[0]).args(&argv[1..]).env_clear().envs(&env).exec();
    fail(format!("cannot start {SANDBOX_EXEC}: {e}"))
}

#[cfg(test)]
mod tests;
