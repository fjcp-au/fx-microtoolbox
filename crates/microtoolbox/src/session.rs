//! The toolbox's session layer: the sandbox authority.
//!
//! The harness passes its FROZEN policy chain, toolbox env, shell, microspace
//! root and script interpreter as spawn parameters (`--rules`, `--env`,
//! `--shell`, `--microspace`, `--python`) --- never re-read from config here:
//! the microspace config is model-writable, and policy must not change under a
//! running session. This module compiles the chain into seatbelt profiles (the
//! kernel judges every sandboxed child), composes the proxy environment for
//! children, and executes run-shell commands and curated scripts --- each in
//! its own `sandbox-exec -p` wrapped process group.
//!
//! Enforcement lives in the kernel: no in-process policy checks on any
//! execution path, in a file session as in a folder session.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use microprotocol as tp;
use microprotocol_sandbox as tps;
use microprotocol_util as tpu;
use microprotocol_util::workdir;
use microprotocol_sandbox::policy::SandboxRule;
use microprotocol_util::{Completed, SpawnError};
use serde_json::{Map, Value};

use crate::file_mode::{self, FileMode};

/// sandbox-exec's binary: the wrapper around every sandboxed child (the profile
/// travels on the command line --- no on-disk artifact to race or swap).
/// deliberately not configurable: an override would be a sandbox off-switch.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// the pseudo-terminal master's device, and the pattern of its slaves
const PTMX: &str = "/dev/ptmx";
const TTYS_REGEX: &str = "^/dev/ttys[0-9]+$";

/// the profile template; {{RULES}} is filled in by seatbelt_profile
pub const SEATBELT_PROFILE: &str = include_str!("../assets/sandbox.sb");

/// rc-suppression flags and the env keys that would re-import an rc file past
/// them, per shell: user dotfiles must not change tool behavior.
fn hermetic(shell: &str) -> (&'static [&'static str], &'static [&'static str]) {
    let name = Path::new(shell).file_name().and_then(|n| n.to_str()).unwrap_or("");
    match name {
        "bash" | "rbash" => (&["--noprofile", "--norc"], &["BASH_ENV", "BASHRC", "ENV"]),
        "zsh" => (&["--no-rcs"], &[]),
        _ => (&[], &[]),
    }
}

/// what the harness freezes at startup and passes on every spawn.
#[derive(Debug, Clone)]
pub struct SessionPolicy {
    pub rules: Vec<SandboxRule>,
    /// the [toolbox.env] rows (name -> value, already expanded)
    pub env: BTreeMap<String, String>,
    pub shell: String,
    pub microspace: String,
    /// the session proxy's port; None means no proxy (network allows compile to nothing)
    pub proxy_port: Option<u16>,
    /// the session proxy's open listener, for unsandboxed children; None means
    /// they reach the network directly
    pub open_proxy_port: Option<u16>,
    /// the interpreter curated .py scripts run under, resolved by the harness
    pub python: Option<String>,
    /// a file session's (`--file`, `--file-made`): its tools write only its
    /// own files (file_mode.rs)
    pub file_mode: Option<FileMode>,
    /// the user's declared links (`--links`): what the unsandboxed file tools may follow; none when absent
    pub links: Vec<tps::links::DeclaredLink>,
    /// the environment lists (`--env-lists`; else read from the config chain): which of its own variables a
    /// sandboxed child inherits (`child_env`)
    pub env_lists: tps::env_lists::EnvLists,
}

/// the environment lists of the config files on disk for a microspace root: the user's files, the macrospace's,
/// then the microspace's, as `load_chrome` gathers them. Used when no `--env-lists` is given (a folder
/// shell, or a new toolbox under an older harness). A file that does not load gives the empty lists, so a
/// sandboxed child inherits nothing: failing closed. The warnings are the harness's to show
pub fn env_lists_from_chain(root: &str) -> tps::env_lists::EnvLists {
    match chain_tiers(root) {
        Ok(tiers) => tps::env_lists::read_env_lists(&tiers).0,
        Err(_) => tps::env_lists::EnvLists::default(),
    }
}

/// the config tiers of the chain for a microspace root, loaded from mitp's `tier_files`: the same chain serve's
/// `load_toolbox_session` reads
fn chain_tiers(root: &str) -> Result<Vec<tps::config_tiers::Tier>, String> {
    let root = tpu::locations::freeze_microspace(Some(root));
    let dotdir = Path::new(&root).join(tpu::locations::DEFAULT_DOTDIR);
    tps::config_tiers::load_tiers(&tps::config_tiers::tier_files(dotdir.is_dir().then_some(dotdir.as_path())))
}

/// one setting that moved from an environment variable to a config key: the key's value when set, else the
/// old variable's (with a deprecation line on stderr), else none
pub fn key_or_old_variable(key_value: Option<String>, key: &str, old_var: &str, old_value: Option<String>) -> Option<String> {
    if key_value.is_some() {
        return key_value;
    }
    let old = old_value.filter(|v| !v.is_empty())?;
    tracing::warn!(target: "session", "deprecated: the variable {old_var} is read for now; set {key} in the config instead");
    Some(old)
}

/// the rows the web-search and render-web-page built-ins take from the config keys `[toolbox.web-search]`
/// `engine` and `url` and `[toolbox.chrome]` `path`, each falling back to its old variable
pub fn setting_rows(root: &str, chrome_path: Option<String>) -> Vec<(String, String)> {
    let web = chain_tiers(root).and_then(|tiers| tps::web_search_config::resolve(&tiers)).unwrap_or_default();
    let var = |name: &str| std::env::var(name).ok();
    [
        (key_or_old_variable(web.engine, "[toolbox.web-search] engine", "MICA_WEB_SEARCH_ENGINE", var("MICA_WEB_SEARCH_ENGINE")), "MICA_WEB_SEARCH_ENGINE"),
        (key_or_old_variable(web.url, "[toolbox.web-search] url", "MICA_WEB_SEARCH_URL", var("MICA_WEB_SEARCH_URL")), "MICA_WEB_SEARCH_URL"),
        (key_or_old_variable(chrome_path, "[toolbox.chrome] path", "FX_CHROME_PATH", var("FX_CHROME_PATH")), "FX_CHROME_PATH"),
    ]
    .into_iter()
    .filter_map(|(value, name)| value.map(|v| (name.to_string(), v)))
    .collect()
}

impl SessionPolicy {
    /// parse the spawn parameters; every one is required except the proxy
    /// ports, --python, and a file session's --file and --file-made (one per
    /// file it made). unknown parameters are rejected (fail closed).
    pub fn from_argv(argv: &[String]) -> Result<Self, String> {
        let mut given: BTreeMap<&str, String> = BTreeMap::new();
        let (mut proxy_port, mut open_proxy_port) = (None, None);
        let mut python = None;
        let (mut file, mut made) = (None, Vec::new());
        let mut links = Vec::new();
        let mut env_lists = None;
        let mut transfer_dir = None;
        let port = |v: Option<String>, flag: &str| -> Result<Option<u16>, String> {
            let v = v.ok_or_else(|| format!("missing value for {flag}"))?;
            v.parse::<u16>().map(Some).map_err(|_| format!("invalid literal for int() with base 10: '{v}'"))
        };
        let mut i = 0;
        while i < argv.len() {
            let token = argv[i].as_str();
            let value = argv.get(i + 1).cloned();
            match token {
                "--proxy-port" => proxy_port = port(value, token)?,
                "--open-proxy-port" => open_proxy_port = port(value, token)?,
                "--python" => python = Some(value.ok_or("missing value for --python")?),
                file_mode::FILE_PARAM => file = Some(value.ok_or_else(|| format!("missing value for {token}"))?),
                file_mode::MADE_PARAM => made.push(value.ok_or_else(|| format!("missing value for {token}"))?),
                "--links" => links = tps::links::links_from_json(&value.ok_or("missing value for --links")?)?,
                "--env-lists" => env_lists = Some(tps::env_lists::lists_from_json(&value.ok_or("missing value for --env-lists")?)?),
                "--transfer-dir" => transfer_dir = Some(value.ok_or("missing value for --transfer-dir")?),
                "--rules" | "--env" | "--shell" | "--microspace" => {
                    given.insert(&token[2..], value.ok_or_else(|| format!("missing value for {token}"))?);
                }
                _ => return Err(format!("unexpected toolbox parameter {}", tpu::pyfmt::repr_str(token))),
            }
            i += 2;
        }
        let missing: Vec<&str> = ["rules", "env", "shell", "microspace"].into_iter().filter(|n| !given.contains_key(n)).collect();
        if !missing.is_empty() {
            return Err(format!("missing toolbox parameter(s): --{}", missing.join(", --")));
        }
        let env_raw: Value = serde_json::from_str(&given["env"]).map_err(|e| e.to_string())?;
        let Value::Object(env_map) = env_raw else { return Err("--env payload must be a JSON object".into()) };
        let mut env: BTreeMap<String, String> = env_map.into_iter().map(|(k, v)| (k, tpu::pyfmt::py_str(&v))).collect();
        // the Chrome tools' settings: the typed `[toolbox.chrome]` section, read once here, set last so nothing else
        // (an env row, the process's own environment, which `child_env` lets the rows override) can say otherwise
        let chrome = tps::toolbox_config::load_chrome(&given["microspace"]);
        let chrome_path = chrome.as_ref().ok().and_then(|c| c.path.clone());
        env.extend(setting_rows(&given["microspace"], chrome_path));
        // the transfer directory: the option, else the old variable (which the built-ins keep reading)
        match transfer_dir.filter(|d| !d.is_empty()) {
            Some(dir) => {
                env.insert("MICA_TRANSFER_DIR".into(), dir);
            }
            None => {
                key_or_old_variable(None, "--transfer-dir", "MICA_TRANSFER_DIR", std::env::var("MICA_TRANSFER_DIR").ok());
            }
        }
        env.extend(chrome_rows(chrome).into_iter().map(|(k, v)| (k.to_string(), v)));
        let rules = tps::policy::rules_from_json(&given["rules"])?;
        rules.iter().enumerate().try_for_each(|(i, rule)| rule_base(i, rule).map(|_| ()))?;
        let file_mode = match file {
            Some(file) if !file.is_empty() => Some(FileMode { file, made }),
            Some(_) => return Err(format!("{} must name the session's file", file_mode::FILE_PARAM)),
            None if !made.is_empty() => return Err(format!("{} needs {}", file_mode::MADE_PARAM, file_mode::FILE_PARAM)),
            None => None,
        };
        let env_lists = env_lists.unwrap_or_else(|| env_lists_from_chain(&given["microspace"]));
        Ok(SessionPolicy {
            rules,
            env,
            shell: given["shell"].clone(),
            microspace: given["microspace"].clone(),
            proxy_port,
            open_proxy_port,
            python,
            file_mode,
            links,
            env_lists,
        })
    }
}

/// the three env rows the Chrome tools read, from the loaded `[toolbox.chrome]` section; safe mode: if any config
/// level failed to load, Chrome is off (and its lists empty), never a shorter deny list
pub fn chrome_rows(loaded: Result<tps::chrome_config::ChromeConfig, String>) -> [(&'static str, String); 3] {
    match loaded {
        Ok(config) => config.env_rows(),
        Err(_) => tps::chrome_config::ChromeConfig::default().env_rows(),
    }
}

fn file_verbs(op: &str) -> &'static [&'static str] {
    match op {
        "files-read" => &["file-read*"],
        "files-write" => &["file-write*"],
        _ => &["file-read*", "file-write*"],
    }
}

/// the path a path rule compiles to: its `resolved`, the harness's one
/// resolution at startup (symlinks followed --- the kernel judges file opens at
/// the target). `path` is never re-resolved here: a symlink planted after
/// startup must not redirect a rule. None for a rule with no path to compile
/// (network, `pty`, `*`). refused: an action or op outside the vocabulary (an unknown
/// op would otherwise compile as read+write), a path rule without `resolved`
/// (the harness resolves every path rule at its startup), and a `resolved` that is not absolute or would break
/// out of its seatbelt string. a trailing `/` is dropped: the directory form
/// comes from `path`, and `/x//` would match nothing.
pub fn rule_base(index: usize, rule: &SandboxRule) -> Result<Option<&str>, String> {
    if !tps::policy::SANDBOX_ACTIONS.contains(&rule.action.as_str()) || !tps::policy::SANDBOX_OPS.contains(&rule.op.as_str()) {
        return Err(format!("sandbox rule {} ({} {}, from {}): unknown action or op --- expected one of {} and one of {}",
                           index + 1, tpu::pyfmt::repr_str(&rule.action), tpu::pyfmt::repr_str(&rule.op),
                           tps::policy::where_label(&rule.source), tps::policy::SANDBOX_ACTIONS.join(" "), tps::policy::SANDBOX_OPS.join(" ")));
    }
    let path = match (rule.op.as_str(), rule.path.as_deref()) {
        ("network" | "pty" | "*", _) | (_, None | Some("*")) => return Ok(None),
        // a `/**/` path is no one path: nothing is resolved, and the compile reads the rule's `path` (`anywhere_rule`)
        (_, Some(path)) if tps::policy::anywhere_tail(path).is_some() => return Ok(None),
        (_, Some(path)) => path,
    };
    let named = || format!("sandbox rule {} ({} {} {}, from {})", index + 1, rule.action, rule.op, tpu::pyfmt::repr_str(path),
                           tps::policy::where_label(&rule.source));
    let resolved = rule.resolved.as_deref().filter(|r| !r.is_empty()).ok_or_else(|| format!(
        "{} has no resolved path --- the harness resolves every path rule at its startup", named()))?;
    tps::policy::seatbelt_safe(resolved).map_err(|e| format!("{}: its resolved path {e}", named()))?;
    if !resolved.starts_with('/') {
        return Err(format!("{}: its resolved path {} is not absolute", named(), tpu::pyfmt::repr_str(resolved)));
    }
    Ok(Some(match resolved.trim_end_matches('/') {
        "" => "/",
        trimmed => trimmed,
    }))
}

/// compile the [toolbox] rules into seatbelt rules.
///
/// the config chain is first-match-wins; seatbelt is last-match-wins --- so the
/// chain is emitted in REVERSE and the first config rule becomes the
/// highest-priority (last) rule. directory rules (a `path` ending in `/`)
/// become a literal + subpath pair (the node and its descendants, no prefix
/// bleed into sibling names), compiled from the rule's `resolved`
/// (`rule_base`). with a proxy port, every network allow compiles to the one
/// localhost:PORT hole; with none it compiles to nothing (fail closed).
///
/// a file wildcard (`op = "*"`, or a files op whose path is `*` or absent)
/// compiles with no path filter, and the seatbelt ranks every path-filtered
/// rule above an unfiltered one, wherever each stands: last-match-wins holds
/// only among rules of the same kind. so the rules a wildcard shadows in the
/// chain (any later rule for the same file verb, which first-match-wins never
/// reaches) are dropped, still checked, never emitted: what is left above the
/// wildcard all comes after it in the profile, and outranks it as the chain
/// says. the wildcard stays unfiltered: as `(subpath "/")` a deny would also
/// outrank system.sb's filtered allows (dyld's libraries, /dev/null), and
/// every command would die at launch.
///
/// `pty` and `unix-sockets` are rules of their own kind: they never touch the
/// file verbs or the network hole, so no wildcard shadows them, and `*` does
/// not stand for them (`allow *` must not open every Unix socket). A `pty`
/// allow opens a terminal pair; its deny only closes `/dev/ptmx`, the way to
/// make one: a terminal the toolbox gave the command is an inherited
/// descriptor, and an ioctl deny on its tty would break `stty` and the window
/// size. `pty` takes no path, so the chain's first `pty` rule decides it
/// alone and the later ones are dropped (still checked, never emitted): a
/// deny that sat above an allow must not leave the allow's slave rule behind,
/// which opens every terminal of the user's, not only the command's own.
/// `unix-sockets` compiles on its resolved directory (`rule_base`), and
/// a rule with no directory is refused, as a path rule with no `resolved` is.
///
/// a `/**/` path (`PATH_ANYWHERE`: that relative path below any directory) is a deny of a files op alone, with
/// no `pattern`, and compiles to one case-insensitive regex per file verb (`anywhere_rule`); it is path-filtered,
/// so it ranks as the path rules do, and it is no wildcard.
pub fn compile_sandbox_rules(rules: &[SandboxRule], proxy_port: Option<u16>) -> Result<String, String> {
    let network_lines = |verb: &str| -> Vec<String> {
        match (verb, proxy_port) {
            // a network deny compiles to (deny network*) only when no proxy is
            // running: with one up, seatbelt's last-match-wins would apply the deny
            // AFTER the hole, severing every destination, the proxy included
            ("deny", None) => vec!["(deny network*)".into()],
            ("deny", Some(_)) => vec![],
            ("allow", Some(port)) if port != 0 => vec![format!("(allow network-outbound (remote ip \"localhost:{port}\"))")],
            _ => vec![],
        }
    };
    let path_rules = |verb: &str, path: &str, base: Option<&str>, file_verb: &str| -> Vec<String> {
        let Some(base) = base else { return vec![format!("({verb} {file_verb})")] };
        if path.ends_with('/') {
            if base == "/" {
                return vec![format!("({verb} {file_verb}\n  (literal \"{base}\"))")];
            }
            return vec![format!("({verb} {file_verb}\n  (literal \"{base}\"))"),
                        format!("({verb} {file_verb}\n  (subpath \"{base}/\"))")];
        }
        vec![format!("({verb} {file_verb}\n  (literal \"{base}\"))")]
    };

    // each file verb's first wildcard in the chain: the rules after it are shadowed
    let first_wildcard = |file_verb: &str| rules.iter().position(|rule| match rule.op.as_str() {
        "network" | "pty" | "unix-sockets" => false,
        "*" => true,
        op => file_verbs(op).contains(&file_verb) && rule.pattern.is_none() && matches!(rule.path.as_deref(), None | Some("*")),
    });
    let reached = |index: usize, file_verb: &str| first_wildcard(file_verb).is_none_or(|cut| index <= cut);
    let pty_lines = |verb: &str| -> Vec<String> {
        let ptmx = format!("({verb} file-read* file-write* file-ioctl\n  (literal \"{PTMX}\"))");
        // only an allow names the slave side: it is what a master opens
        let ttys = format!("({verb} file-read* file-write* file-ioctl\n  (regex #\"{TTYS_REGEX}\"))");
        if verb == "allow" { vec![ptmx, ttys] } else { vec![ptmx] }
    };
    let socket_lines = |verb: &str, dir: &str| -> Vec<String> {
        [("network-bind", "local"), ("network-inbound", "local"), ("network-outbound", "remote")].iter()
            .map(|(operation, side)| format!("({verb} {operation}\n  ({side} unix-socket (subpath \"{dir}\")))"))
            .collect()
    };

    // a pattern is for a file rule's deny alone; refused here as the parser refuses it, so a rule built by hand
    // can't compile to something else (an allow by regex, a network rule that reads as a wider one)
    for (index, rule) in rules.iter().enumerate() {
        if rule.pattern.is_some() {
            pattern_refusal(index, rule)?;
        }
        if rule.path.as_deref().is_some_and(|path| tps::policy::anywhere_tail(path).is_some()) {
            anywhere_refusal(index, rule)?;
        }
    }
    let first_pty = rules.iter().position(|rule| rule.op == "pty");
    let mut out: Vec<String> = Vec::new();
    for (index, rule) in rules.iter().enumerate().rev() {
        let verb = if rule.action == "allow" { "allow" } else { "deny" };
        match rule.op.as_str() {
            "network" => out.extend(network_lines(verb)),
            "pty" if Some(index) == first_pty => out.extend(pty_lines(verb)),
            "pty" => {}
            "unix-sockets" => {
                let dir = rule_base(index, rule)?.filter(|base| *base != "/").ok_or_else(|| format!(
                    "sandbox rule {} (unix-sockets, from {}) has no directory --- it takes one, such as $/tmp/",
                    index + 1, tps::policy::where_label(&rule.source)))?;
                out.extend(socket_lines(verb, dir));
            }
            "*" => {
                for file_verb in ["file-read*", "file-write*"].into_iter().filter(|v| reached(index, v)) {
                    out.push(format!("({verb} {file_verb})"));
                }
                out.extend(network_lines(verb));
            }
            files_op => {
                let path = rule.path.as_deref().unwrap_or("*");
                let base = rule_base(index, rule)?;
                for file_verb in file_verbs(files_op).iter().filter(|v| reached(index, v)) {
                    match rule.pattern.as_deref() {
                        None if tps::policy::anywhere_tail(path).is_some() => out.push(anywhere_rule(verb, file_verb, path)),
                        Some(pattern) => out.push(pattern_rule(verb, file_verb, path, base, pattern)),
                        None => out.extend(path_rules(verb, path, base, file_verb)),
                    }
                }
            }
        }
    }
    Ok(if out.is_empty() { String::new() } else { format!("{}\n", out.join("\n")) })
}

/// what this build can do that an older one could not, as `--features` prints it, one per line: a harness
/// holding a config that needs one refuses to start a toolbox without it (an old toolbox fails the flag,
/// which reads as no features). `rule-pattern`: a rule's `pattern`, which an older build would read as the
/// rule's path alone, a wider rule. `path-anywhere`: a `/**/` path, which an older build would read as a literal
/// path that exists nowhere, so its deny would match nothing. `path-only-links`: a declared link with no target,
/// which an older build would not read, and whose fence it would not set. `self-loaded-links`: every profile loads the
/// links itself (`fence_links`), so a process started with no `--links` still fences them. `agent-shells`: the
/// toolbox starts and holds the agent's shells (`run-shell`, `shell-wait` and `shell-interrupt` on the holder,
/// `shells_identity`, `busy_shells`), docs/agent-shells.md. `reminder-calls`: `reminder-set` takes a `call` and a
/// `timeout`, and `reminders exit` records a run's exit code. `installer-links-fenced`: wow's `current` link
/// (`~/.local/share/fx-agents/wow/current`) is fenced in every profile, as fx-microskills' is (014537)
pub const FEATURES: [&str; 10] = [
    tps::policy::TOOLBOX_FEATURE_PATTERN,
    tps::policy::TOOLBOX_FEATURE_ANYWHERE,
    tps::links::TOOLBOX_FEATURE_LINKS,
    tps::env_lists::TOOLBOX_FEATURE_ENV_LISTS,
    tps::links::TOOLBOX_FEATURE_PATH_ONLY_LINKS,
    tps::links::TOOLBOX_FEATURE_WITHIN_LINKS,
    tps::links::TOOLBOX_FEATURE_SELF_LOADED_LINKS,
    tp::shell_link::TOOLBOX_FEATURE_AGENT_SHELLS,
    crate::reminders::FEATURE,
    tps::links::TOOLBOX_FEATURE_INSTALLER_LINKS_FENCED,
];

/// why a `/**/` rule can't compile, if it can't: it is a `deny` of a files op, with no `pattern`, and its path must pass
/// the check the parser makes (`tps::policy::anywhere_path_error`). `unix-sockets` and the rest are refused as the
/// parser refuses them, so a rule built by hand can't compile to something else
fn anywhere_refusal(index: usize, rule: &SandboxRule) -> Result<(), String> {
    let named = || format!("sandbox rule {} ({} {} {}, from {})", index + 1, rule.action, rule.op,
                           tpu::pyfmt::repr_str(rule.path.as_deref().unwrap_or_default()), tps::policy::where_label(&rule.source));
    if !matches!(rule.op.as_str(), "files-read" | "files-write" | "files-*") {
        return Err(format!("{} takes no '/**/' path --- it is for a files-read, files-write or files-* rule", named()));
    }
    if rule.action != "deny" {
        return Err(format!("{}: a '/**/' path is for a deny rule", named()));
    }
    if rule.pattern.is_some() {
        return Err(format!("{}: a '/**/' path takes no pattern", named()));
    }
    let path = rule.path.as_deref().unwrap_or_default();
    tps::policy::anywhere_path_error(path).map_err(|e| format!("{}: {e}", named()))?;
    // for now: the file system folds the case and the Unicode form of a non-ASCII name, which a regex of bytes cannot
    // follow, so a decomposed name or a case variant would get past the deny; refused, which fails closed
    if !path.is_ascii() {
        return Err(format!("{}: a '/**/' path is ASCII only for now --- the file system folds the case and the form of a non-ASCII name, which the deny could not follow", named()));
    }
    Ok(())
}

/// the regex of a `/**/` path's tail, as the kernel's engine reads it (POSIX ERE, matched on the path it sees, symlinks
/// followed): `^/` then any run of directories, then the tail's segments, each letter as a bracket pair of its cases
/// (the file system is case-insensitive, and a `(?i)` is not in the portable subset; `s` and `k` also take the
/// non-ASCII characters APFS folds to them), every other ERE metacharacter escaped, and the end: a directory tail (a
/// trailing `/`) matches at a `/` or the path's end, a file tail at the path's end. The tail is ASCII
/// (`anywhere_refusal`)
fn anywhere_regex(tail: &str) -> String {
    let (body, directory) = match tail.strip_suffix('/') {
        Some(body) => (body, true),
        None => (tail, false),
    };
    let mut regex = String::from("^/(.*/)?");
    for c in body.chars() {
        match c {
            '.' | '\\' | '(' | ')' | '[' | ']' | '{' | '}' | '*' | '+' | '?' | '|' | '^' | '$' => { regex.push('\\'); regex.push(c) }
            // APFS folds U+017F (long s) to `s` and U+212A (Kelvin sign) to `k`, the only non-ASCII characters whose simple
            // fold is an ASCII letter; a bracket pair of bytes cannot hold them, so these two letters are an alternation
            's' | 'S' => regex.push_str("(s|S|\u{17f})"),
            'k' | 'K' => regex.push_str("(k|K|\u{212a})"),
            c if c.is_ascii_alphabetic() => regex.extend(['[', c.to_ascii_lowercase(), c.to_ascii_uppercase(), ']']),
            c => regex.push(c),
        }
    }
    regex.push_str(if directory { "(/|$)" } else { "$" });
    regex
}

/// a `/**/` deny as one seatbelt rule: `(regex #"...")` on the path the kernel sees, in the raw-string form of a
/// pattern rule. The parser has checked the tail (`anywhere_refusal`): no `"`, no control character
fn anywhere_rule(verb: &str, file_verb: &str, path: &str) -> String {
    let tail = tps::policy::anywhere_tail(path).unwrap_or_default();
    format!("({verb} {file_verb}\n  (regex #\"{}\"))", anywhere_regex(tail))
}

/// why a rule's `pattern` can't compile, if it can't: it is for a `deny` of a files op, and the pattern must pass the
/// check the parser makes (`tps::policy::pattern_error`: not empty, no `"` or control character, a valid regex)
fn pattern_refusal(index: usize, rule: &SandboxRule) -> Result<(), String> {
    let named = || format!("sandbox rule {} ({} {}, from {})", index + 1, rule.action, rule.op, tps::policy::where_label(&rule.source));
    if !matches!(rule.op.as_str(), "files-read" | "files-write" | "files-*") {
        return Err(format!("{} takes no pattern --- it is for a files-read, files-write or files-* rule", named()));
    }
    if rule.action != "deny" {
        return Err(format!("{}: a pattern is for a deny rule", named()));
    }
    let pattern = rule.pattern.as_deref().unwrap_or_default();
    // the subset refuses an unescaped `{` or `}` too (since fx-microprotocol 6.14.0: the kernel reads `n{2}o` as literal
    // text, the regex crate as a count)
    tps::policy::pattern_error(pattern).map_err(|e| format!("{}: {e}", named()))
}

/// a pattern rule as one seatbelt rule: `(regex #"...")` on the path the kernel sees, with the rule's `path`, when it
/// names one, as a scope (`require-all` of its subpath, or of its literal when it is no folder). The pattern is
/// unanchored as written, as the parser's docs say; it goes into the profile as written: `#"..."` is a raw string, so
/// a doubled backslash would mean a literal backslash and the deny would never fire (checked under the kernel, 2026-11-27).
/// A `"` or a control character is refused earlier (`pattern_error`). Seatbelt ranks every path-filtered rule alike and the last match wins, so the chain's
/// reverse order holds for these as for the path rules
fn pattern_rule(verb: &str, file_verb: &str, path: &str, base: Option<&str>, pattern: &str) -> String {
    let regex = format!("(regex #\"{pattern}\")");
    match base {
        None => format!("({verb} {file_verb}\n  {regex})"),
        Some(base) if path.ends_with('/') => format!("({verb} {file_verb}\n  (require-all (subpath \"{base}\") {regex}))"),
        Some(base) => format!("({verb} {file_verb}\n  (require-all (literal \"{base}\") {regex}))"),
    }
}

/// this toolbox binary, canonical: the built-in tools run as its children. an
/// unresolvable exe is an error --- never an empty path in the profile or argv
pub fn toolbox_exe() -> Result<String, String> {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| format!("error: cannot resolve the toolbox binary's own path: {e}"))
}

/// the curated-script interpreter's home (`<prefix>/bin/python3` -> `<prefix>`),
/// symlinks followed: the directory a sandboxed script needs to read (its
/// stdlib), named in the hint when it can't start. never granted here: the
/// config must allow it.
pub fn python_home(python: &str) -> String {
    let real = std::fs::canonicalize(python).unwrap_or_else(|_| PathBuf::from(python));
    real.parent().and_then(Path::parent).unwrap_or(Path::new("/")).to_string_lossy().into_owned()
}

/// the hint for a sandboxed .py script that failed the way an unreadable
/// interpreter fails: dyld refused its libraries (`Library not loaded`, and
/// `sandbox blocked` --- what a uv Python with its home denied does), the exec
/// refused (`execvp()` of it), or Python dying before the script ran (`Fatal
/// Python error`, e.g. no readable stdlib)
pub fn interpreter_hint(python: &str, stderr: &str) -> Option<String> {
    let unreadable = stderr.contains("Fatal Python error")
        || (stderr.contains("dyld") && stderr.contains("Library not loaded") && stderr.contains("sandbox blocked"))
        || stderr.lines().any(|l| l.contains("execvp()") && l.contains(python) && l.contains("Operation not permitted"));
    unreadable.then(|| format!(
        "(note: the script interpreter {python} could not start under the sandbox --- the toolbox grants it nothing, so \
         its home must be readable by the rules: add {{ action = \"allow\", op = \"files-read\", path = \"{}/\" }} to \
         the [toolbox] rules of the user-level config, $(user-config)/microspace.toml)", python_home(python)))
}

/// the compiled profile: the asset's plumbing with the policy chain reversed
/// into it. the toolbox binary is plumbing (a chain deny on it would break the
/// tool channel, not fence it) --- emitted ahead of the chain, so a chain deny
/// still wins by seatbelt's last-match-wins. the script interpreter is not:
/// what it needs to read, the config allows.
pub fn seatbelt_profile(policy: &SessionPolicy) -> Result<String, String> {
    let exe = toolbox_exe()?;
    tps::policy::seatbelt_safe(&exe).map_err(|e| format!("error: the toolbox binary's path {e}"))?;
    let rules = compile_sandbox_rules(&policy.rules, policy.proxy_port).map_err(|e| format!("error: {e}"))?;
    // the Chrome broker's folder (its socket, Chrome's profile) is fenced off from every sandboxed
    // command, whatever the chain allows: it is emitted after the chain, so it wins
    let chrome = crate::chrome::resolved_paths();
    let (chrome_dir, chrome_socket) = (chrome.dir.to_string_lossy().into_owned(), chrome.socket.to_string_lossy().into_owned());
    for path in [&chrome_dir, &chrome_socket] {
        tps::policy::seatbelt_safe(path).map_err(|e| format!("error: the Chrome broker's folder {e}"))?;
    }
    let fence = Fence::new(&[&chrome_dir], &fence_links(&policy.microspace, &policy.links)?)?;
    Ok(fence.apply(&SEATBELT_PROFILE.replace("{{TOOLBOX_EXE}}", &exe).replace("{{RULES}}", &rules)
        .replace("{{CHROME_DIR}}", &chrome_dir).replace("{{CHROME_SOCKET}}", &chrome_socket)))
}

/// the folders every profile fences off from a sandboxed command, whatever the chain allows (each profile
/// emits them after the chain, so they win): the audit log's and FXMacroscope's anchor's, both write-fenced
/// (reads are as the chain has them), with the folders above them
pub struct Fence {
    /// the audit log's folder: not writable (readable if the chain allows)
    pub audit: String,
    /// the folder FXMacroscope keeps its copy of the audit log's heads in: not writable (readable if the chain allows)
    pub anchor: String,
    /// `(deny file-write* (literal ...))` for each folder above a fenced one
    pub ancestors: String,
    /// the folder of the harnesses' records of what their processes fence: not writable, so no sandboxed command can
    /// write or delete a record (it is in `ancestors` as a deny)
    #[cfg_attr(not(test), allow(dead_code))] // only the tests read it: the profiles take it from `ancestors`
    pub records: String,
}

impl Fence {
    /// the fence; `more` are other fenced folders (the Chrome broker's) whose ancestors are denied too
    pub fn new(more: &[&str], links: &[tps::links::DeclaredLink]) -> Result<Fence, String> {
        let (audit, anchor) = (audit_fence_dir()?, anchor_fence_dir()?);
        let mut dirs = vec![audit.as_str(), anchor.as_str()];
        dirs.extend(more);
        let mut fenced_links = path_only_links(links)?;
        for installer_link in [current_fence_path(), last_known_good_fence_path(), wow_current_fence_path()] {
            if !fenced_links.contains(&installer_link) {
                fenced_links.push(installer_link);
            }
        }
        dirs.extend(fenced_links.iter().map(String::as_str));
        let records = records_fence_dir()?;
        dirs.push(records.as_str());
        let mut ancestors = fence_ancestors(&dirs)?;
        ancestors.push_str(&format!("(deny file-write* (subpath \"{records}\"))\n"));
        for link in &fenced_links {
            tps::policy::seatbelt_safe(link).map_err(|e| format!("error: the declared link {link} {e}"))?;
            ancestors.push_str(&format!("(deny file-write* (literal \"{link}\"))\n"));
        }
        Ok(Fence { audit, anchor, ancestors, records })
    }

    /// `profile` with the fence's placeholders (`{{AUDIT_DIR}}`, `{{ANCHOR_DIR}}`, `{{FENCE_ANCESTORS}}`) filled
    pub fn apply(&self, profile: &str) -> String {
        profile.replace("{{AUDIT_DIR}}", &self.audit).replace("{{ANCHOR_DIR}}", &self.anchor)
            .replace("{{FENCE_ANCESTORS}}", &self.ancestors)
    }
}

/// the links a profile fences: the ones it was given, and the ones it loads itself for the microspace `root`
/// (mitp's loader: the config tiers and the suite's own links), so a process started with no `--links` still
/// fences them. Only the fence takes these: what a process follows is `--links` alone. A config that does not
/// load is an error, so no profile is built with a fence that may be short
pub fn fence_links(root: &str, given: &[tps::links::DeclaredLink]) -> Result<Vec<tps::links::DeclaredLink>, String> {
    let (loaded, _warnings) = tps::toolbox_config::load_toolbox_links(root).map_err(|e| format!("error: the declared links: {e}"))?;
    let mut links = given.to_vec();
    for link in loaded {
        if !links.contains(&link) {
            links.push(link);
        }
    }
    Ok(links)
}

/// the folder of the harnesses' fenced-set records (`tps::links::FENCED_RECORDS_FOLDER`, under the state folder) as every
/// profile fences it: made on the host, as the harness would make it, then resolved, like the audit log's
pub fn records_fence_dir() -> Result<String, String> {
    let below = tps::links::FENCED_RECORDS_FOLDER.strip_prefix("$(user-state)/").unwrap_or("macroharness/fenced/").trim_end_matches('/');
    let wanted = microprotocol_util::locations::state_dir().join(below);
    let dir = match std::fs::create_dir_all(&wanted) {
        Ok(()) => microprotocol_util::realpath(&wanted),
        Err(_) => microprotocol_util::realpath(&microprotocol_util::locations::state_dir()).join(below),
    };
    let dir = dir.to_string_lossy().into_owned();
    tps::policy::seatbelt_safe(&dir).map_err(|e| format!("error: the fenced-set records' folder {e}"))?;
    Ok(dir)
}

/// a `--links` value, checked: the JSON of the declared links, kept as given
pub fn checked_links(json: String) -> Result<String, String> {
    tps::links::links_from_json(&json).map(|_| json)
}

/// the links of a checked `--links` value (none when absent)
pub fn links_of(json: &Option<String>) -> Vec<tps::links::DeclaredLink> {
    json.as_deref().and_then(|j| tps::links::links_from_json(j).ok()).unwrap_or_default()
}

/// the installer's `current` link (`~/.local/share/fx-microskills/current`, which leads to the installed release's
/// folder of rules and skills) as every profile fences it, whatever a microspace's rules allow and whether or not
/// the harness declares it: its folder resolved, the leaf kept (the leaf is the link itself). Nothing sandboxed may
/// re-point it, or one microspace could change what every other loads
pub fn current_fence_path() -> String {
    skills_link_fence_path("current")
}

/// the installer's `last-known-good` link beside `current` (the one a harness started from last known good reads),
/// fenced the same way in every profile, production's or not, so no sandboxed command can re-point either (131717's
/// sibling, 175405)
pub fn last_known_good_fence_path() -> String {
    skills_link_fence_path("last-known-good")
}

/// wow's `current` link (`~/.local/share/fx-agents/wow/current`, the way of working's release: the macrospace's rules and
/// the like), fenced the same way in every profile (014537)
pub fn wow_current_fence_path() -> String {
    share_link_fence_path(tps::links::WOW_SHARE, "current")
}

fn skills_link_fence_path(leaf: &str) -> String {
    share_link_fence_path(tps::links::SKILLS_SHARE, leaf)
}

fn share_link_fence_path(folder: &str, leaf: &str) -> String {
    let share = microprotocol_util::locations::home_dir().join(folder);
    // made first (on the host, as the installer would), so the fence names a folder that exists with its true spelling
    let _ = std::fs::create_dir_all(&share);
    microprotocol_util::realpath(&share).join(leaf).to_string_lossy().into_owned()
}

/// the declared links with no target (v7.18.0), as the kernel sees each one: the link's folder resolved, the leaf
/// kept (the leaf is the link itself, which a path resolution would follow), a trailing `/` dropped. Nothing
/// sandboxed may re-point one, so every profile fences each, and the folders above it (`Fence::new`)
fn path_only_links(links: &[tps::links::DeclaredLink]) -> Result<Vec<String>, String> {
    let mut paths = std::collections::BTreeSet::new();
    for link in links.iter().filter(|l| l.target.is_none()) {
        let path = Path::new(link.path.trim_end_matches('/'));
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("error: the declared link {} has no folder and name to fence", link.path));
        };
        paths.insert(microprotocol_util::realpath(parent).join(name).to_string_lossy().into_owned());
    }
    Ok(paths.into_iter().collect())
}

/// the folder of FXMacroscope's audit anchor (`$XDG_STATE_HOME/fx-macroscope`, else `~/.local/state/fx-macroscope`:
/// where it keeps `audit-anchor.json`, the heads it checks the log against) as every profile fences it, resolved
/// like the audit log's: the folder is made (on the host; empty, it is harmless to the app, which writes into it)
/// and then resolved itself, so a symlink already at that name, or a folder of another case (the disk is
/// case-insensitive, and a sandboxed `mkdir` of a case variant would otherwise be made and then written into by the
/// app, past a fence that names the other spelling), comes out as the real folder; if it can't be made, the base
/// resolved with `fx-macroscope` joined. The fence is the folder and not the file because the app saves by
/// writing a temporary file beside the anchor and renaming it over it, and nothing else of the suite's writes
/// there (its other state is under `fx-agents/`, its config and caches elsewhere). Not writable from a sandboxed
/// command, whatever the rules say: a command that could delete or rewrite the anchor, and the log with it, would
/// leave the Mac seeing nothing wrong. Reads stay as the chain has them. Coupled to FXMacroscope's anchor location
/// (`fx-macroscope/audit-anchor.json` under the state base, its `AppModel+Audit.swift`): if the app's anchor moves,
/// this fence moves with it
pub fn anchor_fence_dir() -> Result<String, String> {
    let state = microprotocol_util::locations::state_dir();
    let base = state.parent().map(Path::to_path_buf).unwrap_or(state);
    let wanted = base.join("fx-macroscope");
    let dir = match std::fs::create_dir_all(&wanted) {
        Ok(()) => microprotocol_util::realpath(&wanted),
        Err(_) => microprotocol_util::realpath(&base).join("fx-macroscope"),
    };
    let dir = dir.to_string_lossy().into_owned();
    tps::policy::seatbelt_safe(&dir).map_err(|e| format!("error: the audit anchor's folder {e}"))?;
    Ok(dir)
}

/// the audit log's folder (`$(user-state)/audit`) as every profile fences it: the folder is made (on the
/// host, where the log's writers would make it anyway), then resolved itself (symlinks followed, the
/// on-disk spelling), so the fence names the real folder whoever made it before the first start; if it
/// can't be made, the state folder resolved with `audit` joined, whether or not the folder is there.
/// Not writable from a sandboxed command, whatever the rules say (readable if the chain allows, since
/// 1.125.0): the profiles emit the write fence after the chain, so it wins (docs/audit-log.md, microprotocol)
pub fn audit_fence_dir() -> Result<String, String> {
    let wanted = microprotocol_util::audit::audit_dir();
    let dir = match std::fs::create_dir_all(&wanted) {
        Ok(()) => microprotocol_util::realpath(&wanted),
        Err(_) => microprotocol_util::realpath(&microprotocol_util::locations::state_dir()).join("audit"),
    };
    let dir = dir.to_string_lossy().into_owned();
    tps::policy::seatbelt_safe(&dir).map_err(|e| format!("error: the audit log's folder {e}"))?;
    Ok(dir)
}

/// the folders above the fenced ones, as seatbelt rules: `(deny file-write* (literal "..."))` for each
/// folder above any of `dirs`, up to and including `$HOME` when the folder is under it (else up to, not
/// including, `/`). A rename is checked on the path being renamed and not on what lies beneath it, so
/// without these a rule that allows writes to an ancestor lets a sandboxed `mv` take the fenced folder
/// out from under its fence. A `literal` matches only that folder's own entry: writes inside them are
/// not touched; only renaming, removing, `chmod` and `utimes` of the folders themselves are
pub fn fence_ancestors(dirs: &[&str]) -> Result<String, String> {
    let home = microprotocol_util::realpath(&microprotocol_util::locations::home_dir());
    let mut above = std::collections::BTreeSet::new();
    for dir in dirs {
        let dir = Path::new(dir);
        let stop = dir.starts_with(&home).then_some(home.as_path());
        for ancestor in dir.ancestors().skip(1).take_while(|a| a.parent().is_some()) {
            above.insert(ancestor.to_string_lossy().into_owned());
            if Some(ancestor) == stop {
                break;
            }
        }
    }
    let mut rules = String::new();
    for path in above {
        tps::policy::seatbelt_safe(&path).map_err(|e| format!("error: the folder {path} above a fenced folder {e}"))?;
        rules.push_str(&format!("(deny file-write* (literal \"{path}\"))\n"));
    }
    Ok(rules)
}

const PROXY_VARS: [&str; 3] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

/// the environment for a spawned child: the toolbox's own env with the
/// [toolbox.env] rows merged over it. proxy env is SANDBOX policy, not
/// configuration: sandboxed children are pointed at the session proxy (the
/// kernel allows them no other egress). unsandboxed children are pointed at
/// its open listener --- visibility, not enforcement: nothing is refused, and
/// the command can unset the variables --- unless the user's environment names
/// a proxy of its own, which they keep. this session's own values left over
/// (from a parent run) are stripped first. no TMPDIR is set here: that is
/// [toolbox.env]'s.
pub fn child_env(policy: &SessionPolicy, proxied: bool) -> BTreeMap<String, String> {
    child_env_of(policy, proxied, std::env::vars().collect())
}

/// the agent's working directory, told to a curated script: untrusted data for the script to check, never a
/// directory to start a host process in. a lexical join of the canonical root and the request's checked
/// relative `cwd`, never `realpath`'d
pub const CWD_ENV: &str = "MICA_CWD";

/// the variables of the parent's environment the toolbox sets or reads itself, so that no list can drop them:
/// the identity (and the path variables), the older conversation names and the transfer folder
const KEPT: [&str; 4] = ["MICA_CONVERSATION", "MICA_CONVERSATION_TMP", "MICA_TRANSFER_DIR", "MICA_MICROSPACE_TMP"];

/// `child_env` for a given parent environment. A sandboxed child (`proxied`) gets only what the lists let
/// through (`env_lists::filter_env`), plus the names the toolbox keeps; an unsandboxed one gets all of it
pub fn child_env_of(policy: &SessionPolicy, proxied: bool, parent: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = match proxied {
        true => {
            let (mut kept, _warnings) = tps::env_lists::filter_env(&parent, &policy.env_lists);
            for name in tps::env_lists::RESERVED.iter().copied().chain(KEPT) {
                if let Some(value) = parent.get(name) {
                    kept.insert(name.to_string(), value.clone());
                }
            }
            kept
        }
        false => parent,
    };
    // `freeze_microspace` sets no variable: the frozen root and dot directory reach a child from here
    env.extend(tpu::locations::microspace_env_pairs().into_iter().map(|(k, v)| (k.to_string(), v)));
    env.extend(policy.env.iter().map(|(k, v)| (k.clone(), v.clone())));
    for key in hermetic(&policy.shell).1 {
        env.remove(*key);
    }
    // the toolbox's socket credential is its own, never a child's
    env.remove(tp::TOOLBOX_TOKEN_ENV);
    // the agent's directory is the toolbox's to say (`run_script_outcome`), never inherited
    env.remove(CWD_ENV);
    // the toolbox's log level and agent are its own: a built-in is given them again in `script_env`
    env.remove(crate::logging::LEVEL_ENV);
    env.remove(crate::logging::AGENT_ENV);
    // port 0 is no proxy
    let local = |port: u16| format!("http://127.0.0.1:{port}");
    let live = |port: Option<u16>| port.filter(|p| *p != 0);
    let ours: Vec<String> = [live(policy.proxy_port), live(policy.open_proxy_port)].into_iter().flatten().map(local).collect();
    let proxy_var = |k: &str| PROXY_VARS.contains(&k.to_uppercase().as_str());
    env.retain(|k, v| !(proxy_var(k) && ours.contains(v)));
    let users_own = env.iter().any(|(k, v)| proxy_var(k) && !v.is_empty());
    let target = match proxied {
        true => live(policy.proxy_port),
        false if users_own => None,
        false => live(policy.open_proxy_port),
    };
    if let Some(port) = target {
        for var in PROXY_VARS {
            env.insert(var.to_lowercase(), local(port));
            env.insert(var.to_string(), local(port));
        }
    }
    env
}

/// the chain's network rules, as JSON, in a built-in's environment: the web
/// tools tell a host the rules deny from one the proxy could not reach. only
/// a built-in gets it; the rules are policy, not for a script's or a shell's
/// environment
pub const NETWORK_RULES_ENV: &str = "MICA_NETWORK_RULES";

/// `child_env` for one script: a built-in also gets the network rules
pub fn script_env(policy: &SessionPolicy, script: &tps::scripts::TrustedScript, sandboxed: bool) -> BTreeMap<String, String> {
    script_env_logging(policy, script, sandboxed, &crate::logging::child_rows())
}

/// `script_env` with the logging rows a built-in is given named (this process's own, in `script_env`)
fn script_env_logging(policy: &SessionPolicy, script: &tps::scripts::TrustedScript, sandboxed: bool,
                      logging_rows: &[(&'static str, String)]) -> BTreeMap<String, String> {
    let mut env = child_env(policy, sandboxed);
    // only the toolbox says a built-in runs on the host: whatever the environment brought is dropped first
    env.remove(crate::chrome::OWNER_ENV);
    if let (true, Some(owner)) = (script.builtin, &crate::runner::flags().owner_pid) {
        // the Chrome tools' owner: the serve process, named by `--owner-pid`; a built-in's row alone
        env.insert(crate::chrome::OWNER_ENV.into(), owner.clone());
    }
    // the log level and agent: a built-in logs at the toolbox's level (it started the Chrome broker, which does too); a
    // script's own environment is its own
    env.remove(crate::logging::LEVEL_ENV);
    env.remove(crate::logging::AGENT_ENV);
    if script.builtin {
        env.extend(logging_rows.iter().map(|(name, value)| (name.to_string(), value.clone())));
    }
    env.remove(crate::builtins::confined::ENV);
    env.remove(crate::builtins::confined::LINKS_ENV);
    if script.builtin && !sandboxed {
        env.insert(crate::builtins::confined::ENV.into(), "1".into());
        env.insert(crate::builtins::confined::LINKS_ENV.into(), tps::links::links_to_json(&policy.links));
    }
    if script.builtin {
        env.insert(NETWORK_RULES_ENV.into(), tps::policy::rules_to_json(&tps::proxy_wire::network_rules(&policy.rules)));
    }
    env
}

/// the profile travels on the command line: no on-disk artifact for a
/// sandboxed process to race or swap.
pub fn sandbox_argv(profile: &str, command: Vec<String>) -> Vec<String> {
    let mut argv = vec![SANDBOX_EXEC.to_string(), "-p".to_string(), profile.to_string()];
    argv.extend(command);
    argv
}

/// the one spawn every toolbox child goes through (unit tests substitute it);
/// with a sink, its output is also sent there as it arrives (`stream.rs`)
pub fn spawn(argv: &[String], stdin: Option<&str>, timeout: Duration, env: &BTreeMap<String, String>,
             sink: Option<tpu::OutputSink>) -> Result<Completed, SpawnError> {
    spawn_in(None, argv, stdin, timeout, env, sink)
}

/// `spawn`, starting the child in `dir` when given: the shared spawn has no working-directory setting, so a
/// plain `sh` (outside any profile) does a `cd`, then `exec`s the real argv
pub fn spawn_in(dir: Option<&Path>, argv: &[String], stdin: Option<&str>, timeout: Duration,
                env: &BTreeMap<String, String>, sink: Option<tpu::OutputSink>) -> Result<Completed, SpawnError> {
    #[cfg(test)]
    if let Some(result) = test_seam::fake_spawn(dir, argv, stdin, timeout, env, sink.is_some()) {
        return result;
    }
    let Some(dir) = dir else {
        return spawn_with_deadline(argv, stdin, timeout, env, sink);
    };
    // the wrapper would hide a program that can't start behind `sh`'s exit 126: fail as a direct spawn does
    if argv[0].contains('/') {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&argv[0]).map_err(SpawnError::Io)?;
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
            return Err(SpawnError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied)));
        }
    }
    let mut wrapped: Vec<String> = ["/bin/sh", "-c", r#"cd -P -- "$0" && exec "$@""#].iter().map(|s| s.to_string()).collect();
    wrapped.push(dir.to_string_lossy().into_owned());
    wrapped.extend(argv.iter().cloned());
    spawn_with_deadline(&wrapped, stdin, timeout, env, sink)
}

/// `Duration::MAX` is no deadline at all (a call that waits for a person): only an abort ends it
fn spawn_with_deadline(argv: &[String], stdin: Option<&str>, timeout: Duration, env: &BTreeMap<String, String>,
                       sink: Option<tpu::OutputSink>) -> Result<Completed, SpawnError> {
    if timeout == Duration::MAX {
        let opts = tpu::SpawnOptions { timeout: None, pass_fd: None };
        return tpu::spawn_child_with_options(argv, stdin, Some(env), sink, &opts);
    }
    tpu::spawn_child_with_sink(argv, stdin, timeout, Some(env), sink)
}

/// the stderr lines that read as a kernel denial: the C library's EPERM text
/// (`ls: x: Operation not permitted`), zsh's own (`zsh:1: operation not
/// permitted: x`, matched without regard to case) or Python's (`[Errno 1] ...`). stdout is
/// never consulted --- a test suite or a grep that merely PRINTS the phrase is
/// not a denial.
pub fn denial_lines(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| l.to_lowercase().contains("operation not permitted") || l.contains("[Errno 1]"))
        .collect()
}

/// the shared tail: exit code + streams, truncated; a failed sandboxed result
/// whose stderr reads as a kernel denial gets the EPERM hint and a debug line
/// (`log_denial`), naming `what` ran (the shell command or the script).
pub fn finalize(proc: &Completed, sandboxed: bool, what: &str) -> String {
    let mut result = tpu::proc_result(proc);
    let denials = denial_lines(&proc.stderr);
    if sandboxed && proc.code != 0 && !denials.is_empty() {
        log_denial(what, &denials.join(" | "));
        note_denials(&denials);
        match is_mail_tool(what) {
            true => result.push_str(&format!("\n(note: this macromail tool failed with EPERM: the sandbox denied {}. The \
                                 likely cause is an agent started before an fx-microskills install, so its sandbox \
                                 rules are out of date. Do not retry unsandboxed: use fx-macromail through run-shell, \
                                 and tell the human.)", denials.join(" | "))),
            false => result.push_str("\n(note: this failed with EPERM, which usually means the sandbox denied it. if the command is \
                                 correct, either add the matching allow rule to config.toml, or retry once with \
                                 run-shell with unsandboxed: true --- the human will be asked to approve.)"),
        }
    }
    result
}

/// whether `what` (a script's path, then its flags) is one of the macromail tools: a script named `mail-*`
fn is_mail_tool(what: &str) -> bool {
    let first = what.split_whitespace().next().unwrap_or("");
    std::path::Path::new(first).file_stem().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("mail-"))
}


/// most denial lines one call's reply carries, and the longest of them (characters)
pub const DENIALS_MAX: usize = 50;
pub const DENIAL_LINE_MAX: usize = 300;

thread_local! {
    static DENIALS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// remember the denial lines this call found (the ones `log_denial` writes), for the reply's `sandbox_denials`:
/// the runner is one call per process, and a thread's own list keeps in-process tests apart
pub fn note_denials(lines: &[&str]) {
    DENIALS.with(|d| {
        let mut d = d.borrow_mut();
        for line in lines {
            if d.len() < DENIALS_MAX {
                d.push(tpu::pyfmt::take_chars(line, DENIAL_LINE_MAX).to_string());
            }
        }
    });
}

/// the denial lines noted since the last take, in the order found (and none after)
pub fn take_denials() -> Vec<String> {
    DENIALS.with(|d| std::mem::take(&mut *d.borrow_mut()))
}

/// a denied call's command and denial, at debug (target `sandbox`): the command is a call's content. The
/// warning line of each denial is the toolbox's, from the reply's `sandbox_denials` (`logging::log_denials`),
/// since this runs in a one-shot child that writes no file
pub fn log_denial(command: &str, denial: &str) {
    tracing::debug!(target: "sandbox", "{} | {}", tpu::pyfmt::take_chars(command, 200), tpu::pyfmt::take_chars(denial, 300));
}

/// the outcome of one spawned call, as the runner reports it
pub enum CallError {
    /// the toolbox itself was told to stop (SIGTERM): exit without a reply
    Aborted,
    /// a runner-level failure (`{"ok": false}`, exit 1)
    Runner(String),
}

/// the short variable of every shell: the microspace root, the shell form of
/// the file tools' `$/`, which a shell cannot expand. There is no short form
/// of `$(tmp)/`: a variable that is there on one path and not on another (the
/// long-lived shells cannot know their conversation's scratch folder) is a trap
pub const MS_VAR: &str = "MS";

/// set `MS` in a shell's environment (always: a value of the same name from
/// outside is overridden); no trailing slash, so `$MS/x` reads as one
pub fn set_ms_var(env: &mut BTreeMap<String, String>, root: &Path) {
    env.insert(MS_VAR.into(), root.to_string_lossy().into_owned());
}

/// whether a command has `$/` at the start of a word: at its start, or after
/// whitespace, a quote, `=` or `(` --- the file tools' notation, which the
/// shell takes as literal text. `a$/b` (in a word) and `$(tmp)/` (no `$/`) are
/// not slips
pub fn dollar_slash_slip(command: &str) -> bool {
    let bytes = command.as_bytes();
    bytes.windows(2).enumerate().any(|(i, pair)| {
        pair == b"$/" && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b'"' | b'\'' | b'=' | b'('))
    })
}

/// the one line a run-shell result carries when its command slipped
pub const DOLLAR_SLASH_HINT: &str = "(hint: `$/` is the file tools' notation, not the shell's: in a command use a \
                                      relative path or `$MS/`.)";

/// where a run-shell command's shell finished
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalDir {
    /// inside the microspace: a working directory in `workdir`'s form
    Inside(String),
    /// outside it: the absolute directory, for the harness to refuse
    Outside(String),
    /// not reported: the shell timed out, exec'd away, replaced the EXIT trap,
    /// or never reached its command
    Unknown,
}

/// one run-shell call's outcome: the result text, and where the shell finished
pub struct ShellRun {
    pub result: String,
    pub final_dir: FinalDir,
}

/// the microspace root as the kernel sees it: the final directory is a
/// `pwd -P`, so the root it is compared against is canonical too
pub fn canonical_root(policy: &SessionPolicy) -> PathBuf {
    std::fs::canonicalize(&policy.microspace).unwrap_or_else(|_| PathBuf::from(&policy.microspace))
}

/// the directory a command starts in: the working directory, or the root when
/// it is no longer a directory (with a note for the result; the final
/// directory then brings the harness back to where the shell is)
pub fn start_dir(root: &Path, cwd: &str) -> (PathBuf, Option<String>) {
    let dir = workdir::resolve(root, cwd);
    if dir.is_dir() {
        return (dir, None);
    }
    (root.to_path_buf(), Some(format!("(note: the working directory {} is not a directory any more, so this ran at $/)",
                                      workdir::shown(cwd))))
}

/// a word the shell reads back verbatim
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// the script run-shell hands the shell: into the start directory, an EXIT
/// trap that reports the final one (`pwd -P` between two markers, on stderr,
/// leaving the exit status alone), then the command. a multi-line command is
/// a sequence of commands: the ERR trap stops the run at the first failing
/// top-level command (set -e's rules without the option).
pub fn shell_script(start: &Path, command: &str, marker: &str) -> String {
    let mut script = format!("cd -- {} || exit\ntrap 'printf \"%s%s%s\" {marker} \"$(pwd -P)\" {marker} >&2' EXIT\n",
                             sh_quote(&start.to_string_lossy()));
    if command.contains('\n') {
        script.push_str("trap 'exit $?' ERR\n");
    }
    script.push_str(command);
    script
}

/// cut the final-directory report out of stderr (the last one: the command's
/// own output cannot know the marker, which is fresh per call)
pub fn take_report(stderr: &mut String, marker: &str) -> Option<String> {
    let end = stderr.rfind(marker)?;
    let start = stderr[..end].rfind(marker)?;
    let dir = stderr[start + marker.len()..end].to_string();
    stderr.replace_range(start..end + marker.len(), "");
    Some(dir)
}

/// a reported directory, judged against the canonical root
pub fn final_dir(root: &Path, reported: Option<&str>) -> FinalDir {
    match reported {
        None | Some("") => FinalDir::Unknown,
        Some(dir) => match workdir::relative(root, Path::new(dir)) {
            Some(cwd) => FinalDir::Inside(cwd),
            None => FinalDir::Outside(dir.to_string()),
        },
    }
}

/// one run-shell call, in the conversation's working directory `cwd` (in
/// `workdir`'s form; the sandbox stays anchored to the microspace root
/// whatever it is): `sh -c` is the degenerate 'script' of the same machinery
/// every sandboxed child goes through. `sink`: its live output (`stream.rs`).
pub fn run_shell(policy: &SessionPolicy, command: &str, timeout: u64, sandboxed: bool, cwd: &str,
                 sink: Option<tpu::OutputSink>) -> Result<ShellRun, CallError> {
    let root = canonical_root(policy);
    let (start, note) = start_dir(&root, cwd);
    let marker = format!("__mica_cwd_{}__", uuid::Uuid::new_v4().simple());
    let mut argv = vec![policy.shell.clone()];
    argv.extend(hermetic(&policy.shell).0.iter().map(|s| s.to_string()));
    argv.push("-c".into());
    argv.push(shell_script(&start, command, &marker));
    if sandboxed {
        argv = sandbox_argv(&seatbelt_profile(policy).map_err(CallError::Runner)?, argv);
    }
    // the report is the toolbox's, not the command's: not in the live output either
    let sink = sink.map(|sink| crate::stream::without_report(sink, &marker));
    let mut env = child_env(policy, sandboxed);
    set_ms_var(&mut env, &root);
    match spawn(&argv, None, Duration::from_secs(timeout), &env, sink) {
        Ok(mut proc) => {
            let reported = take_report(&mut proc.stderr, &marker);
            let mut result = finalize(&proc, sandboxed, command);
            // the row names where the command ran, not the toolbox's own cwd
            if let Some(rest) = result.strip_prefix(&tpu::cwd_row()) {
                result = format!("cwd: {}{rest}", start.display());
            }
            if let Some(note) = note {
                result.push_str(&format!("\n{note}"));
            }
            if dollar_slash_slip(command) {
                result.push_str(&format!("\n{DOLLAR_SLASH_HINT}"));
            }
            Ok(ShellRun { result, final_dir: final_dir(&root, reported.as_deref()) })
        }
        Err(SpawnError::Timeout { .. }) => {
            Ok(ShellRun { result: format!("error: command timed out after {timeout}s"), final_dir: FinalDir::Unknown })
        }
        Err(SpawnError::Aborted) => Err(CallError::Aborted),
        Err(SpawnError::Io(e)) => Err(CallError::Runner(spawn_failure(&e, &argv[0]))),
    }
}

/// a spawn failure, as the runner reports it
pub fn spawn_failure(e: &std::io::Error, program: &str) -> String {
    let kind = match e.kind() {
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::PermissionDenied => "PermissionError",
        _ => "OSError",
    };
    format!("{kind}: {}", tpu::pyfmt::oserror(e, Some(program)))
}

/// one curated-script execution request
pub struct ScriptCall<'a> {
    pub script: &'a tps::scripts::TrustedScript,
    pub arguments: Map<String, Value>,
    pub stdin: Option<String>,
    /// the credentials for the script's `injected:` names (the request's
    /// `injected` field): written on its stdin's first line, never its argv
    pub injected: Map<String, Value>,
    /// the request's working directory (relative to the root, as sent): the script's `MICA_CWD`
    pub cwd: String,
}

/// the `-c` program a curated `.py` script runs under: the script's path is
/// argv[1] (never interpolated into code); its resolved directory --- symlinks
/// followed, as Python's own script directory is --- is APPENDED to sys.path,
/// so a sibling helper (`_git.py`) imports but a planted stdlib name
/// (`json.py`) never shadows the stdlib or site-packages; runpy then runs it as
/// `__main__`, with `__file__` the path and `sys.argv[0]` the path for the run
pub const SCRIPT_RUNNER: &str = "import os, runpy, sys\n\
                                 script = sys.argv.pop(1)\n\
                                 sys.path.append(os.path.dirname(os.path.realpath(script)))\n\
                                 runpy.run_path(script, run_name=\"__main__\")\n";

/// the argv that runs a curated script (before any sandbox wrapping): a
/// built-in tool runs as this binary; a `.py` script runs under the
/// harness-resolved interpreter with `-I` (neither the cwd --- the model's
/// microspace --- nor PYTHONPATH can resolve code), through `SCRIPT_RUNNER`,
/// which adds only the script's own directory, last. hashbangs never come into
/// play: the interpreter is explicit, the file never exec'd.
pub fn script_argv(policy: &SessionPolicy, script: &tps::scripts::TrustedScript, tail: Vec<String>) -> Result<Vec<String>, String> {
    let mut argv = if script.builtin {
        vec![toolbox_exe()?, "--builtin".into(), script.name.clone()]
    } else {
        let python = policy.python.clone().ok_or_else(|| format!(
            "error: no python interpreter for {} --- curated .py scripts run under python3; set [toolbox] \
             python-path in $(user-config)/microspace.local.toml (the value: `uv python find --managed-python`; \
             `uv python install 3.14` makes ~/.local/bin/python3.14) and restart", script.path.display()))?;
        vec![python, "-I".into(), "-c".into(), SCRIPT_RUNNER.into(), script.path.to_string_lossy().into_owned()]
    };
    argv.extend(tail);
    Ok(argv)
}

/// one curated-script execution: the published arguments become `--flag value`
/// tokens (never a composed command line); sandboxed scripts are wrapped in the
/// same profile as run-shell. the call is checked against the script's front
/// matter first (`script_call_error`: published arguments only, stdin only when
/// declared; `injected_call_error`: exactly the declared credentials, as
/// strings): the harness checks it too, but the toolbox is the boundary, and a
/// refused call spawns nothing. a script that declares `injected:` gets them as
/// its stdin's first line (`injected_stdin`), on every call; no credential
/// reaches argv, the environment, the log or the result. `sink`: its live
/// output (`stream.rs`).
#[cfg(test)]
pub fn run_script(policy: &SessionPolicy, call: ScriptCall, sandboxed: bool, sink: Option<tpu::OutputSink>)
                  -> Result<String, CallError> {
    run_script_outcome(policy, call, sandboxed, sink).0
}

/// how a curated-script run ended, for its audit entry (`report.rs`): the exit
/// code when the script ran to a normal exit, else why it did not
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunOutcome {
    /// the exit code; none when the script was refused, never spawned, timed
    /// out, was aborted or was killed by a signal
    pub exit_code: Option<i32>,
    /// what went wrong when there is no exit code
    pub error: Option<String>,
}

impl RunOutcome {
    /// a run that never reached a normal exit
    fn failed(error: impl Into<String>) -> Self {
        RunOutcome { exit_code: None, error: Some(error.into()) }
    }
}

/// `run_script`, and with its result how the run ended
pub fn run_script_outcome(policy: &SessionPolicy, call: ScriptCall, sandboxed: bool, sink: Option<tpu::OutputSink>)
                          -> (Result<String, CallError>, RunOutcome) {
    if call.script.builtin {
        // a built-in takes its request object on stdin (runner::run_script_tool),
        // never flags: it is called by its own tool name
        let message = format!("error: {name} is a built-in tool --- call it as {name}, not through run-safe-script, \
                               run-unsafe-script or run-reported-script", name = call.script.name);
        return (Ok(message.clone()), RunOutcome::failed(message));
    }
    if let Some(refused) = tps::scripts::script_call_error(call.script, &call.arguments, call.stdin.is_some())
        .or_else(|| tps::scripts::injected_call_error(call.script, &call.injected)) {
        return (Ok(refused.clone()), RunOutcome::failed(refused));
    }
    let stdin = match call.script.injected.is_empty() {
        true => call.stdin.clone(),
        false => Some(tps::scripts::injected_stdin(call.script, &call.injected, call.stdin.as_deref())),
    };
    let flags = tps::scripts::script_flags(&call.arguments);
    let what = std::iter::once(call.script.path.to_string_lossy().into_owned()).chain(flags.iter().cloned())
        .collect::<Vec<_>>().join(" ");
    let mut argv = match script_argv(policy, call.script, flags) {
        Ok(a) => a,
        Err(message) => return (Ok(message.clone()), RunOutcome::failed(message)),
    };
    if sandboxed {
        match seatbelt_profile(policy) {
            Ok(profile) => argv = sandbox_argv(&profile, argv),
            Err(e) => return (Err(CallError::Runner(e.clone())), RunOutcome::failed(e.to_string())),
        }
    }
    let timeout = call.script.timeout;
    // the script starts at the root, and is told where the agent is: the root when that folder is gone
    let root = canonical_root(policy);
    let (agent_dir, _) = start_dir(&root, &call.cwd);
    let mut env = script_env(policy, call.script, sandboxed);
    env.insert(CWD_ENV.into(), agent_dir.to_string_lossy().into_owned());
    match spawn_in(Some(&root), &argv, stdin.as_deref(), Duration::from_secs(timeout), &env, sink) {
        Ok(proc) => {
            let mut result = finalize(&proc, sandboxed, &what);
            let python = policy.python.as_deref().filter(|_| sandboxed && proc.code != 0 && !call.script.builtin);
            if let Some(hint) = python.and_then(|p| interpreter_hint(p, &proc.stderr)) {
                result.push_str(&format!("\n{hint}"));
            }
            let outcome = match proc.code >= 0 {
                true => RunOutcome { exit_code: Some(proc.code), error: None },
                false => RunOutcome::failed(format!("killed by a signal (code {})", proc.code)),
            };
            (Ok(result), outcome)
        }
        Err(SpawnError::Timeout { .. }) => {
            let message = format!("error: script timed out after {timeout}s");
            (Ok(message.clone()), RunOutcome::failed(message))
        }
        Err(SpawnError::Aborted) => (Err(CallError::Aborted), RunOutcome::failed("aborted")),
        Err(SpawnError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let message = format!("error: {} could not be spawned ({}) --- sandbox denial or file permissions",
                                  call.script.path.display(), tpu::pyfmt::strerror(&e));
            (Ok(message.clone()), RunOutcome::failed(message))
        }
        Err(SpawnError::Io(e)) => {
            let failure = spawn_failure(&e, &argv[0]);
            (Err(CallError::Runner(failure.clone())), RunOutcome::failed(failure.to_string()))
        }
    }
}

/// the spawn substitute for unit tests: a per-thread fake that records each
/// call and answers it (parallel tests never see each other's fakes)
#[cfg(test)]
pub mod test_seam {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::time::Duration;

    use microprotocol_util::{Completed, SpawnError};

    /// one recorded spawn
    #[derive(Debug, Clone)]
    pub struct SpawnCall {
        pub argv: Vec<String>,
        pub stdin: Option<String>,
        pub timeout: Duration,
        /// the directory the child was to start in
        pub dir: Option<std::path::PathBuf>,
        pub env: BTreeMap<String, String>,
        /// whether its output had a live sink
        pub streamed: bool,
    }

    type Fake = Box<dyn FnMut(&SpawnCall) -> Result<Completed, SpawnError>>;

    thread_local! {
        static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
        static CALLS: RefCell<Vec<SpawnCall>> = const { RefCell::new(Vec::new()) };
    }

    /// clears the fake (and the recorded calls) when dropped
    pub struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            FAKE.with(|f| f.borrow_mut().take());
            CALLS.with(|c| c.borrow_mut().clear());
        }
    }

    /// answer every spawn on this thread with `fake` until the guard drops
    pub fn install(fake: impl FnMut(&SpawnCall) -> Result<Completed, SpawnError> + 'static) -> Installed {
        FAKE.with(|f| *f.borrow_mut() = Some(Box::new(fake)));
        CALLS.with(|c| c.borrow_mut().clear());
        Installed
    }

    /// the spawns recorded on this thread since install
    pub fn calls() -> Vec<SpawnCall> {
        CALLS.with(|c| c.borrow().clone())
    }

    pub(super) fn fake_spawn(dir: Option<&Path>, argv: &[String], stdin: Option<&str>, timeout: Duration, env: &BTreeMap<String, String>,
                             streamed: bool) -> Option<Result<Completed, SpawnError>> {
        let call = SpawnCall { argv: argv.to_vec(), stdin: stdin.map(String::from), timeout, dir: dir.map(Path::to_path_buf), env: env.clone(), streamed };
        let result = FAKE.with(|f| f.borrow_mut().as_mut().map(|fake| fake(&call)))?;
        CALLS.with(|c| c.borrow_mut().push(call));
        Some(result)
    }
}

#[cfg(test)]
mod tests;

