//! The open-file-viewer process: it reads one file for a human's viewer (a viewer
//! session of fx-macroharness), from inside a sandbox, and sends it again
//! whenever it changes.
//!
//! ```text
//! fx-microtoolbox --open-file-viewer <path relative to the microspace root> --microspace <absolute root>
//! ```
//!
//! With `--profile` it prints the seatbelt profile it would run under, and stops.
//!
//! Frames are JSON lines: down on stdout, up on stdin (viewer/session.rs);
//! it ends when stdin closes, or on SIGTERM.
//!
//! It runs in two steps, in one process:
//!
//! - **outside the sandbox,** it finds the microspace's rule chain (the
//!   global and microspace `[toolbox]` rules, as MICA freezes them for the
//!   AI's tools; or `--rules`, the chain in the runner's wire form), compiles
//!   the viewer's seatbelt profile from the chain's read rules, and replaces
//!   itself with `sandbox-exec -p <profile>` running this binary again
//! - **inside it** (`--sandboxed`), it reads, watches and serves. The profile
//!   allows no write and no network, whatever the rules say, and nothing in
//!   this step opens a file before the sandbox is on
//!
//! A chain that can't be loaded doesn't stop it: it enters the sandbox with
//! no rules at all and reports the state `error`.

pub(crate) mod read;
pub(crate) mod session;
pub(crate) mod watch;
pub(crate) mod wiki;

use std::os::unix::process::CommandExt;

use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol_sandbox::policy::SandboxRule;

use crate::session::{checked_links, compile_sandbox_rules, links_of, toolbox_exe, Fence, SANDBOX_EXEC};

/// the profile template; {{RULES}} is filled in by viewer_profile
pub const VIEWER_PROFILE: &str = include_str!("../assets/viewer.sb");

/// the command-line flag that starts it
pub const FLAG: &str = "--open-file-viewer";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    path: String,
    microspace: String,
    rules: Option<String>,
    /// the declared links as JSON (`--links`): the path-only ones are fenced in the profile
    links: Option<String>,
    sandboxed: bool,
    load_error: Option<String>,
    /// print the profile and stop (diagnostic)
    profile: bool,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let Some(path) = argv.first().filter(|p| !p.starts_with("--")) else {
        return Err("--open-file-viewer needs the file's path, relative to the microspace root".into());
    };
    args.path = path.clone();
    let mut rest = argv[1..].iter();
    while let Some(token) = rest.next() {
        let mut value = || rest.next().cloned().ok_or_else(|| format!("missing value for {token}"));
        match token.as_str() {
            "--microspace" => args.microspace = value()?,
            "--rules" => args.rules = Some(value()?),
            "--links" => args.links = Some(checked_links(value()?)?),
            "--load-error" => args.load_error = Some(value()?),
            "--sandboxed" => args.sandboxed = true,
            "--profile" => args.profile = true,
            _ => return Err(format!("unexpected open-file-viewer parameter {}", tpu::pyfmt::repr_str(token))),
        }
    }
    if !args.microspace.starts_with('/') {
        return Err("--open-file-viewer needs --microspace, the microspace root as an absolute path".into());
    }
    Ok(args)
}

/// the read side of a chain: what each rule says about reading files. Write
/// and network rules say nothing; a rule for every operation is a read rule
/// for every path
pub fn read_rules(rules: &[SandboxRule]) -> Vec<SandboxRule> {
    rules.iter().filter_map(|rule| match rule.op.as_str() {
        "files-read" => Some(rule.clone()),
        "files-*" => Some(SandboxRule { op: "files-read".into(), ..rule.clone() }),
        "*" => Some(SandboxRule { op: "files-read".into(), path: None, resolved: None, ..rule.clone() }),
        _ => None,
    }).collect()
}

/// the viewer's profile for a chain: its read rules, between the plumbing
/// and the standing denies of writes and the network
pub fn viewer_profile(rules: &[SandboxRule], links: &[tps::links::DeclaredLink]) -> Result<String, String> {
    let exe = toolbox_exe()?;
    tps::policy::seatbelt_safe(&exe).map_err(|e| format!("error: the toolbox binary's path {e}"))?;
    let compiled = compile_sandbox_rules(&read_rules(rules), None).map_err(|e| format!("error: {e}"))?;
    Ok(Fence::new(&[], links)?.apply(&VIEWER_PROFILE.replace("{{TOOLBOX_EXE}}", &exe).replace("{{RULES}}", &compiled)))
}

/// the microspace's chain, as MICA freezes it for the AI's tools
fn load_rules(root: &str) -> Result<Vec<SandboxRule>, String> {
    tps::toolbox_config::load_toolbox_rules(root)
}

/// the chain to view under: `--rules` when given, the config's otherwise;
/// with the error to report when there is none to be had
fn chain(args: &Args, root: &str) -> (Vec<SandboxRule>, Option<String>) {
    let links = crate::session::fence_links(root, &links_of(&args.links));
    let loaded = match &args.rules {
        Some(json) => tps::policy::rules_from_json(json).map_err(|e| format!("error: --rules: {e}")),
        None => load_rules(root),
    };
    match loaded.and_then(|rules| links.and_then(|links| viewer_profile(&rules, &links)).map(|_| rules)) {
        Ok(rules) => (rules, None),
        Err(e) => (Vec::new(), Some(e)),
    }
}

/// the command the outside step replaces itself with
fn sandboxed_argv(args: &Args, root: &str) -> Result<Vec<String>, String> {
    let (rules, load_error) = chain(args, root);
    // a config that can't be read stops the links too; the viewer then still starts, with the given links and no rules,
    // and reports the error as its state
    let links = match crate::session::fence_links(root, &links_of(&args.links)) {
        Ok(links) => links,
        Err(_) if load_error.is_some() => links_of(&args.links),
        Err(e) => return Err(e),
    };
    let mut argv = vec![SANDBOX_EXEC.to_string(), "-p".into(), viewer_profile(&rules, &links)?, toolbox_exe()?, FLAG.into(),
                        args.path.clone(), "--microspace".into(), root.to_string(), "--rules".into(), tps::policy::rules_to_json(&rules),
                        "--sandboxed".into()];
    if let Some(e) = load_error {
        argv.extend(["--load-error".to_string(), e]);
    }
    if let Some(links) = &args.links {
        argv.extend(["--links".to_string(), links.clone()]);
    }
    Ok(argv)
}

pub fn main(argv: &[String]) -> i32 {
    crate::logging::worker("viewer", argv, || run_viewer(argv))
}

fn run_viewer(argv: &[String]) -> i32 {
    let fail = |message: String| -> i32 {
        microprotocol_log::critical!(target: "viewer", "cannot start: {message}");
        2
    };
    let args = match parse_args(argv) {
        Ok(args) => args,
        Err(e) => return fail(e),
    };
    let root = tpu::freeze_microspace(Some(&args.microspace));
    if args.profile {
        return match crate::session::fence_links(&root, &links_of(&args.links)).and_then(|links| viewer_profile(&chain(&args, &root).0, &links)) {
            Ok(profile) => {
                print!("{profile}");
                0
            }
            Err(e) => fail(e),
        };
    }
    if !args.sandboxed {
        let argv = match sandboxed_argv(&args, &root) {
            Ok(argv) => argv,
            Err(e) => return fail(e),
        };
        // exec: the sandboxed step keeps this process's stdin, stdout and pid
        let e = std::process::Command::new(&argv[0]).args(&argv[1..]).exec();
        return fail(format!("cannot start {SANDBOX_EXEC}: {e}"));
    }
    let rules = args.rules.as_deref().map(tps::policy::rules_from_json).and_then(Result::ok).unwrap_or_default();
    let document = session::Document::new(&root, &args.path, rules, args.load_error);
    match session::run(document, std::io::BufReader::new(std::io::stdin()), std::io::stdout().lock()) {
        Ok(()) => 0,
        // the harness went away mid-frame
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests;
