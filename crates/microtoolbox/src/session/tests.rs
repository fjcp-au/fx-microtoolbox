//! The session: profile compilation, child env, sandboxed execution. Where a
//! test must not spawn, `test_seam`'s per-thread fake spawn stands in.

use std::path::{Path, PathBuf};
use std::sync::MutexGuard;

use super::test_seam::{self, SpawnCall};
use super::*;

// --- fixtures -------------------------------------------------------------------------

/// an empty tmp microspace, chdir'd into and
/// frozen as the root. holds the global serial lock; restores cwd and the
/// pinned env vars on drop.
struct Microspace {
    root: PathBuf,
    state: PathBuf,
    saved_cwd: Option<PathBuf>,
    saved_env: Vec<(String, Option<String>)>,
    _dir: tempfile::TempDir,
    _state_dir: tempfile::TempDir,
    _lock: MutexGuard<'static, ()>,
}

impl Microspace {
    fn new() -> Microspace {
        let lock = microprotocol_testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        let state_dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let saved_cwd = std::env::current_dir().ok();
        let saved_env = save_env(&[tpu::MICROSPACE_ENV_VAR, tpu::MICROSPACE_DOTDIR_ENV_VAR, "XDG_STATE_HOME",
                                   tpu::CONVERSATION_TMP_ENV_VAR, tpu::AGENT_TMP_ENV_VAR]);
        std::env::set_var("XDG_STATE_HOME", state_dir.path());
        std::env::remove_var(tpu::CONVERSATION_TMP_ENV_VAR); // a session's own value must not leak in
        std::env::remove_var(tpu::AGENT_TMP_ENV_VAR);
        std::env::set_current_dir(&root).unwrap();
        tpu::freeze_microspace(Some(&root.to_string_lossy()));
        Microspace { root, state: state_dir.path().to_path_buf(), saved_cwd, saved_env, _dir: dir, _state_dir: state_dir, _lock: lock }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// the old sandbox-failures log, which nothing writes now
    fn old_failures_log(&self) -> PathBuf {
        self.state.join(tpu::APP_DIR).join("sandbox-failures.log")
    }

    /// set (Some) or remove (None) env vars for the rest of this fixture's life
    fn set_env(&mut self, vars: &[(&str, Option<&str>)]) {
        for (k, v) in vars {
            if !self.saved_env.iter().any(|(s, _)| s == k) {
                self.saved_env.push((k.to_string(), std::env::var(k).ok()));
            }
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

impl Drop for Microspace {
    fn drop(&mut self) {
        restore_env(&self.saved_env);
        if let Some(cwd) = &self.saved_cwd {
            let _ = std::env::set_current_dir(cwd);
        }
    }
}

fn save_env(keys: &[&str]) -> Vec<(String, Option<String>)> {
    keys.iter().map(|k| (k.to_string(), std::env::var(k).ok())).collect()
}

fn restore_env(saved: &[(String, Option<String>)]) {
    for (k, v) in saved.iter().rev() {
        match v {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }
}

const PROXY_VARS_ALL: [&str; 6] = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"];

/// tests run inside a harness whose own injected proxy vars may saturate the
/// environment: remove them so assertions see only what child_env does
fn strip_ambient_proxy(ms: &mut Microspace) {
    let none: Vec<(&str, Option<&str>)> = PROXY_VARS_ALL.iter().map(|v| (*v, None)).collect();
    ms.set_env(&none);
}

const PYTHON: &str = "/usr/bin/python3";

/// a path rule as the harness sends it: `resolved` filled once, now
fn rule(action: &str, op: &str, path: &str) -> SandboxRule {
    let rule = SandboxRule::new(action, op).with_path(path);
    if path == "*" { rule } else { rule.with_resolved(&tps::policy::resolve_rule_path(path).1) }
}

fn compile(rules: &[SandboxRule], proxy_port: Option<u16>) -> String {
    compile_sandbox_rules(rules, proxy_port).unwrap()
}

fn net(action: &str, host: &str, port: Option<u16>) -> SandboxRule {
    SandboxRule::new(action, "network").with_host(host, port)
}

fn policy(rules: Vec<SandboxRule>, proxy_port: Option<u16>, env: &[(&str, &str)]) -> SessionPolicy {
    SessionPolicy {
        rules,
        env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        shell: "/bin/bash".into(),
        microspace: std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        proxy_port,
        open_proxy_port: None,
        python: Some(PYTHON.into()),
        file_mode: None,
        links: Vec::new(),
        env_lists: pass_all(),
    }
}

/// lists that let every name through, so a test of something else sees the whole environment
fn pass_all() -> tps::env_lists::EnvLists {
    tps::env_lists::EnvLists { default: vec!["*".into()], ..Default::default() }
}

fn plain() -> SessionPolicy {
    policy(vec![], None, &[])
}

fn with_shell(shell: &str) -> SessionPolicy {
    SessionPolicy { shell: shell.into(), ..plain() }
}

fn script(path: &Path, timeout: u64) -> tps::scripts::TrustedScript {
    tps::scripts::TrustedScript {
        name: path.file_stem().unwrap().to_string_lossy().into_owned(),
        description: "d".into(),
        path: path.to_path_buf(),
        source: "microspace".into(),
        timeout,
        arguments: vec![],
        stdin: String::new(),
        stdout: String::new(),
        injected: vec![],
        builtin: false,
        report: false,
        report_key: false,
        always: false,
        when: String::new(),
        notify: false,
        approve: false,
    }
}

/// the script with these published arguments, and a declared stdin when `stdin`
fn publishing(mut script: tps::scripts::TrustedScript, names: &[&str], stdin: bool) -> tps::scripts::TrustedScript {
    script.arguments = names.iter().map(|n| tps::scripts::ScriptArgument {
        name: n.to_string(), description: "d".into(), arg_type: "string".into(), required: false, items: serde_json::Value::Null,
    }).collect();
    script.stdin = if stdin { "text".into() } else { String::new() };
    script
}

fn call<'a>(script: &'a tps::scripts::TrustedScript, arguments: serde_json::Value, stdin: Option<&str>) -> ScriptCall<'a> {
    ScriptCall { script, arguments: arguments.as_object().cloned().unwrap_or_default(), stdin: stdin.map(String::from), injected: Map::new(), cwd: ".".into() }
}

/// conftest's fake_popen: every spawn completes with this code and output
fn fake(code: i32, stdout: &str, stderr: &str) -> test_seam::Installed {
    let (stdout, stderr) = (stdout.to_string(), stderr.to_string());
    test_seam::install(move |c: &SpawnCall| {
        Ok(Completed { argv: c.argv.clone(), code, stdout: stdout.clone(), stderr: stderr.clone() })
    })
}

/// conftest's timed_out_popen
fn fake_timeout() -> test_seam::Installed {
    test_seam::install(|_: &SpawnCall| Err(SpawnError::Timeout { stdout: String::new(), stderr: String::new() }))
}

fn last_argv() -> Vec<String> {
    test_seam::calls().last().expect("a spawn").argv.clone()
}

fn shell(policy: &SessionPolicy, command: &str, timeout: u64, sandboxed: bool) -> String {
    shell_in(policy, command, timeout, sandboxed, ".").result
}

fn shell_in(policy: &SessionPolicy, command: &str, timeout: u64, sandboxed: bool, cwd: &str) -> ShellRun {
    match run_shell(policy, command, timeout, sandboxed, cwd, None) {
        Ok(r) => r,
        Err(CallError::Runner(m)) => panic!("runner error: {m}"),
        Err(CallError::Aborted) => panic!("aborted"),
    }
}

/// the command's part of a run-shell script: past the cd and the EXIT trap
fn command_part(script: &str) -> &str {
    let mut lines = script.splitn(3, '\n');
    assert!(lines.next().unwrap().starts_with("cd -- '"), "{script}");
    assert!(lines.next().unwrap().starts_with("trap 'printf "), "{script}");
    lines.next().unwrap()
}

/// the argv with its script cut down to the command's part
fn argv_command(argv: Vec<String>) -> Vec<String> {
    let (last, rest) = argv.split_last().unwrap();
    rest.iter().cloned().chain([command_part(last).to_string()]).collect()
}

fn run(policy: &SessionPolicy, call: ScriptCall, sandboxed: bool) -> String {
    match run_script(policy, call, sandboxed, None) {
        Ok(r) => r,
        Err(CallError::Runner(m)) => panic!("runner error: {m}"),
        Err(CallError::Aborted) => panic!("aborted"),
    }
}

fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

// --- compile_sandbox_rules -------------------------------------------------------------

#[test]
fn test_compile_network_allow_and_deny() {
    let hole = compile(&[net("allow", "*", None)], Some(8123));
    assert_eq!(hole, "(allow network-outbound (remote ip \"localhost:8123\"))\n");
    assert_eq!(compile(&[net("deny", "*", None)], None), "(deny network*)\n");
}

#[test]
fn test_compile_no_proxy_means_no_hole_fail_closed() {
    assert_eq!(compile(&[net("allow", "*", None)], None), "");
    let out = compile(&[SandboxRule::new("allow", "*")], None);
    assert!(!out.contains("network"));
    assert_eq!(out, "(allow file-read*)\n(allow file-write*)\n");
}

#[test]
fn test_compile_star_op_all_three_verbs() {
    let out = compile(&[SandboxRule::new("allow", "*")], Some(8123));
    assert_eq!(out, "(allow file-read*)\n(allow file-write*)\n(allow network-outbound (remote ip \"localhost:8123\"))\n");
    let out = compile(&[SandboxRule::new("deny", "*")], None);
    assert_eq!(out, "(deny file-read*)\n(deny file-write*)\n(deny network*)\n");
}

#[test]
fn test_compile_star_op_network_deny_without_proxy_keeps_kernel_deny() {
    let out = compile(&[SandboxRule::new("deny", "*")], None);
    assert_eq!(out, "(deny file-read*)\n(deny file-write*)\n(deny network*)\n");
}

#[test]
fn the_rules_a_wildcard_shadows_are_dropped_per_file_verb() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let d = ms.path("d");
    let dir = |verb: &str, file_verb: &str| format!("({verb} {file_verb}\n  (literal \"{b}\"))\n({verb} {file_verb}\n  (subpath \"{b}/\"))\n",
                                                   b = d.display());
    // a write wildcard shadows the later write half only: the read half still compiles
    let out = compile(&[rule("deny", "files-write", "*"), rule("allow", "files-*", "d/")], None);
    assert_eq!(out, format!("{}(deny file-write*)\n", dir("allow", "file-read*")));
    // a files op with no path is a wildcard too
    let out = compile(&[SandboxRule::new("allow", "files-read"), rule("deny", "files-read", "d/")], None);
    assert_eq!(out, "(allow file-read*)\n");
    // op `*` shadows both file verbs, and a later `*` keeps only its network part
    let out = compile(&[SandboxRule::new("deny", "*"), rule("allow", "files-*", "d/"), SandboxRule::new("allow", "*")], Some(9));
    assert_eq!(out, "(allow network-outbound (remote ip \"localhost:9\"))\n(deny file-read*)\n(deny file-write*)\n");
    // rules ahead of the wildcard compile as before, after it in the profile
    let out = compile(&[rule("deny", "files-write", "d/"), rule("allow", "files-*", "*")], None);
    assert_eq!(out, format!("(allow file-read*)\n(allow file-write*)\n{}", dir("deny", "file-write*")));
    // a shadowed rule is still checked
    let bare = SandboxRule::new("deny", "files-write").with_path("/tmp/x/");
    assert!(compile_sandbox_rules(&[SandboxRule::new("allow", "*"), bare], None).unwrap_err().starts_with("sandbox rule 2 "));
}

const PTMX_ALLOW: &str = "(allow file-read* file-write* file-ioctl\n  (literal \"/dev/ptmx\"))\n\
                          (allow file-read* file-write* file-ioctl\n  (regex #\"^/dev/ttys[0-9]+$\"))\n";
const PTMX_DENY: &str = "(deny file-read* file-write* file-ioctl\n  (literal \"/dev/ptmx\"))\n";

fn sockets(verb: &str, dir: &Path) -> String {
    let dir = dir.display();
    format!("({verb} network-bind\n  (local unix-socket (subpath \"{dir}\")))\n\
             ({verb} network-inbound\n  (local unix-socket (subpath \"{dir}\")))\n\
             ({verb} network-outbound\n  (remote unix-socket (subpath \"{dir}\")))\n")
}

#[test]
fn the_pty_and_unix_socket_ops_compile_to_their_own_profile_text() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("s")).unwrap();
    let pty = |action: &str| SandboxRule::new(action, "pty");
    assert_eq!(compile(&[pty("allow")], None), PTMX_ALLOW);
    // a deny closes the way to make a terminal, and leaves the slaves alone (an inherited tty keeps its ioctls)
    assert_eq!(compile(&[pty("deny")], None), PTMX_DENY);
    assert_eq!(compile(&[rule("allow", "unix-sockets", "s/")], None), sockets("allow", &ms.path("s")));
    assert_eq!(compile(&[rule("deny", "unix-sockets", "s/")], None), sockets("deny", &ms.path("s")));
    // together they are just both texts: the sockets are no file rule, and the pty no network one
    let both = compile(&[pty("allow"), rule("allow", "unix-sockets", "s/")], Some(8123));
    assert_eq!(both, format!("{}{PTMX_ALLOW}", sockets("allow", &ms.path("s"))));
}

#[test]
fn the_pty_and_unix_socket_rules_follow_the_chain_and_no_wildcard_shadows_them() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("s")).unwrap();
    let pty = |action: &str| SandboxRule::new(action, "pty");
    // first match wins: emitted in reverse, so the chain's first rule is last in the profile
    // `pty` takes no path: the first rule decides it alone, and a deny above an allow leaves no slave rule behind
    assert_eq!(compile(&[pty("deny"), pty("allow")], None), PTMX_DENY);
    assert_eq!(compile(&[pty("allow"), pty("deny")], None), PTMX_ALLOW);
    assert_eq!(compile(&[SandboxRule::new("allow", "*"), pty("deny"), pty("allow")], None), format!("{PTMX_DENY}(allow file-read*)\n(allow file-write*)\n"));
    let chain = [rule("deny", "unix-sockets", "s/"), rule("allow", "unix-sockets", "s/")];
    assert_eq!(compile(&chain, None), format!("{}{}", sockets("allow", &ms.path("s")), sockets("deny", &ms.path("s"))));
    // a wildcard ahead of them shadows nothing of theirs, and `*` does not stand for them
    let out = compile(&[SandboxRule::new("allow", "*"), pty("deny"), rule("deny", "unix-sockets", "s/")], None);
    assert_eq!(out, format!("{}{PTMX_DENY}(allow file-read*)\n(allow file-write*)\n", sockets("deny", &ms.path("s"))));
    let out = compile(&[SandboxRule::new("allow", "*")], None);
    assert!(!out.contains("ptmx") && !out.contains("unix-socket"), "{out}");
    // a deny never severs the session proxy's hole: it is its own kind of rule, and the hole is ahead of it
    let chain = [pty("deny"), rule("deny", "unix-sockets", "s/"), net("allow", "*", None)];
    let out = compile(&chain, Some(8123));
    assert!(out.starts_with("(allow network-outbound (remote ip \"localhost:8123\"))\n"), "{out}");
    assert!(!out.contains("(deny network*)"), "{out}");
    assert_eq!(out.matches("localhost").count(), 1, "{out}");
}

/// one rule of a compiled profile, as `compile_sandbox_rules` writes it: `(allow|deny VERB [(literal|subpath "PATH")])`
struct Block {
    allow: bool,
    verb: String,
    node: Option<(bool, String)>, // (is a subpath, path)
}

fn blocks(profile: &str) -> Vec<Block> {
    // the session proxy's hole is `remote ip`: it covers no Unix socket and no file
    profile.split("\n(").map(|b| b.trim_start_matches('(').trim_end()).filter(|b| !b.is_empty() && !b.contains("remote ip")).map(|b| {
        let (head, rest) = b.split_once('\n').unwrap_or((b, ""));
        let (action, verb) = head.split_once(' ').unwrap();
        let node = rest.contains('"').then(|| {
            let path = rest.split('"').nth(1).unwrap().trim_end_matches('/');
            (rest.contains("subpath"), if path.is_empty() { "/".to_string() } else { path.to_string() })
        });
        Block { allow: action == "allow", verb: verb.trim().into(), node }
    }).collect()
}

/// the kernel's verdict on `verb` at `target`: the last rule that covers it decides, and none denies
fn allowed(profile: &str, verb: &str, target: &Path) -> bool {
    // `file-write*` covers `file-write-create`, and `network*` every network verb
    let covers = |b: &Block| {
        (b.verb == verb || b.verb.strip_suffix('*').is_some_and(|stem| verb.starts_with(stem)))
            && b.node.as_ref().is_none_or(|(sub, p)| if *sub { target.starts_with(p) } else { target == Path::new(p) })
    };
    blocks(profile).iter().rfind(|b| covers(b)).is_some_and(|b| b.allow)
}

#[test]
fn a_sandboxed_shell_reaches_no_pacer_channel_and_writes_neither_its_file_nor_the_macrospace_config() {
    // pace F6 (arch, 2026-11-28): maha's pacer takes `set-pacing` only through an approval-gated tool, so an agent's own shell
    // must not reach maha, nor write what sets the pacing. maha has no Unix socket: its clients are stdio and HTTP over TCP
    // with a bearer token. So the shell's only network is the session proxy's port (nothing else, maha's port included), and
    // it makes a Unix socket only under the microspace's `tmp/`. The pacer's state is `$(user-state)/macroharness/pacing/KEY.json`,
    // which the defaults let the shell read and nothing lets it write; the macrospace's config (`config.toml` holds
    // `[pacing] policy`) is read only, but for the instruction and memory files. The chain has the shape of the shipped defaults;
    // the profile text is judged as the kernel does (the last rule that covers a path decides); the kernel's own verdict on a
    // socket under, and outside, a directory is `outside_a_sandboxed_command_opens_a_pty_and_uses_unix_sockets_...`
    let ms = Microspace::new();
    let state = std::fs::canonicalize(&ms.state).unwrap();
    let (home, config, run) = (ms.path("ms"), ms.path(".macrospace"), ms.path("run"));
    let pacing = state.join("macroharness/pacing");
    let headless = state.join("macroharness/headless");
    for dir in [home.join("tmp"), home.join("docs"), config.clone(), run.clone(), pacing.clone(), headless.clone()] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(headless.join("key.token"), "secret\n").unwrap();
    std::fs::write(state.join("macroharness/hub.log"), "x\n").unwrap();
    let editable = ["AGENTS.md", "AGENTS.local.md", "MEMORY.md", "MEMORY.local.md"];
    for file in editable.iter().chain(&["config.toml", "harness.local.json"]) {
        std::fs::write(config.join(file), "x\n").unwrap();
    }
    std::fs::write(pacing.join("key.json"), "{}\n").unwrap();
    let dir = |p: &Path| format!("{}/", p.display());
    let path = |p: PathBuf| p.to_string_lossy().into_owned();
    // the headless harness's bearer token (maha 1.152.0): denied first, as the shipped defaults do, ahead of the microspace's
    // allows and the user state's read allow
    let mut chain = vec![rule("deny", "files-*", &dir(&headless))];
    chain.extend(editable.iter().map(|f| rule("allow", "files-*", &path(config.join(f)))));
    chain.extend([
        rule("allow", "files-*", &dir(&home.join("docs"))),
        rule("allow", "files-*", &dir(&home.join("tmp"))),
        rule("allow", "files-read", &dir(&home)),
        rule("deny", "files-write", &dir(&home)),
        rule("deny", "files-write", &path(config.join("harness.local.json"))),
        rule("allow", "files-read", &dir(&ms.root)),
        rule("deny", "files-write", &dir(&ms.root)),
        rule("allow", "unix-sockets", &dir(&home.join("tmp"))),
        rule("allow", "files-read", &dir(&state)),
        net("allow", "api.exa.ai", Some(443)),
        net("allow", "docs.python.org", Some(443)),
    ]);
    let out = compile(&chain, Some(8123));

    // the network: the proxy's port and the Unix sockets under the microspace's `tmp/`, and nothing else (no other port, no `*`,
    // no wider `network*`: a second hole, such as maha's port, fails here)
    let hole = "(allow network-outbound (remote ip \"localhost:8123\"))";
    let socket = |verb: &str| format!("(allow {verb}\n  ({} unix-socket (subpath \"{}\")))", if verb == "network-outbound" { "remote" } else { "local" }, home.join("tmp").display());
    let plain = |b: &str| b.trim_start_matches('(').trim_end().replace("/\"", "\"");
    let mut network: Vec<String> = out.split("\n(").map(plain).filter(|b| b.contains("network")).collect();
    network.sort_unstable();
    network.dedup();
    let mut want: Vec<String> = [hole.to_string(), socket("network-bind"), socket("network-inbound"), socket("network-outbound")].iter().map(|b| plain(b)).collect();
    want.sort_unstable();
    assert_eq!(network, want, "{out}");

    // a Unix socket, to connect to, bind or accept on, outside the microspace's `tmp/`: none, anywhere a later addition might put one
    for outside in [run.join("x.sock"), config.join("x.sock"), pacing.join("x.sock"), state.join("x.sock"), home.join("x.sock"), PathBuf::from("/var/run/x.sock")] {
        for verb in ["network-outbound", "network-bind", "network-inbound"] {
            assert!(!allowed(&out, verb, &outside), "{verb} {}\n{out}", outside.display());
        }
    }
    for verb in ["network-outbound", "network-bind", "network-inbound"] {
        assert!(allowed(&out, verb, &home.join("tmp/x.sock")), "{verb}\n{out}"); // the control
    }

    // the pacer's file, and a new one beside it, anywhere under the state: read yes, any write verb no
    let write_verbs = ["file-write*", "file-write-data", "file-write-create", "file-write-unlink", "file-write-mode"];
    assert!(allowed(&out, "file-read*", &pacing.join("key.json")), "{out}");
    for file in [pacing.join("key.json"), pacing.join("other.json"), pacing.join("sub/key.json"), state.join("macroharness/new.json"), state.join("x")] {
        for verb in write_verbs {
            assert!(!allowed(&out, verb, &file), "{verb} {}\n{out}", file.display());
        }
    }

    // the headless harness's token directory: neither read nor written, in the folder, a file in it or a new one, while the
    // rest of maha's folder (its logs, the pacer's file) stays readable; with the deny gone, the state's read allow opens it
    let all_verbs = ["file-read*", "file-read-data", "file-write*", "file-write-data", "file-write-create", "file-write-unlink"];
    for target in [headless.clone(), headless.join("key.token"), headless.join("new.token"), headless.join("sub/x")] {
        for verb in all_verbs {
            assert!(!allowed(&out, verb, &target), "{verb} {}\n{out}", target.display());
        }
    }
    assert!(allowed(&out, "file-read*", &state.join("macroharness/hub.log")), "{out}");
    assert!(allowed(&out, "file-read*", &pacing.join("key.json")), "{out}");

    // the macrospace's config: only its instruction and memory files are writable, so `config.toml` (`[pacing] policy`) is not,
    // and neither is a new file; a widened rule (say `$(macrospace-config)/*`) fails here
    for file in editable {
        assert!(allowed(&out, "file-write*", &config.join(file)), "{file}\n{out}");
    }
    assert!(allowed(&out, "file-read*", &config.join("config.toml")), "{out}");
    for file in ["config.toml", "harness.local.json", "new-file", "pacing.json", "sub/config.toml"] {
        for verb in write_verbs {
            assert!(!allowed(&out, verb, &config.join(file)), "{verb} {file}\n{out}");
        }
    }
    assert!(!allowed(&out, "file-write*", &ms.root), "{out}");
    // the microspace stays writable where the defaults say, and only there
    assert!(allowed(&out, "file-write*", &home.join("tmp/x")) && allowed(&out, "file-write*", &home.join("docs/x.md")), "{out}");
    assert!(!allowed(&out, "file-write*", &home.join("src/x.rs")), "{out}");
}

#[test]
fn a_unix_sockets_rule_needs_its_directory() {
    // the harness resolves every path rule: one with no `resolved` is refused, as a files rule is
    let bare = SandboxRule::new("allow", "unix-sockets").with_path("/x/");
    let err = compile_sandbox_rules(&[bare], None).unwrap_err();
    assert!(err.starts_with("sandbox rule 1 (allow unix-sockets "), "{err}");
    assert!(err.contains("no resolved path"), "{err}");
    // and a wildcard is not a directory
    let err = compile_sandbox_rules(&[SandboxRule::new("allow", "unix-sockets").with_path("*")], None).unwrap_err();
    assert!(err.contains("has no directory") && err.contains("$/tmp/"), "{err}");
    assert!(compile_sandbox_rules(&[SandboxRule::new("allow", "unix-sockets")], None).unwrap_err().contains("has no directory"));
    // `/` is the root node alone: no directory to hold sockets
    let root = SandboxRule::new("allow", "unix-sockets").with_path("/").with_resolved("/");
    assert!(compile_sandbox_rules(&[root], None).unwrap_err().contains("has no directory"));
    // `pty` takes nothing: its rule needs no path
    assert!(compile_sandbox_rules(&[SandboxRule::new("allow", "pty")], None).is_ok());
    // a session refuses a socket rule with no resolved directory at its start, as it does a files rule
    let rules = r#"[{"action":"allow","op":"unix-sockets","path":"/x/"}]"#;
    assert!(SessionPolicy::from_argv(&sv(&["--rules", rules, "--env", "{}", "--shell", "/bin/sh", "--microspace", "/w"])).is_err());
}

#[test]
fn test_compile_network_deny_in_proxy_mode_compiles_nothing() {
    assert_eq!(compile(&[net("deny", "*", None)], Some(8123)), "");
    let chain = [net("deny", "*.bad.example", Some(8080)), net("allow", "*", None)];
    assert_eq!(compile(&chain, Some(8123)), "(allow network-outbound (remote ip \"localhost:8123\"))\n");
}

#[test]
fn test_compile_node_rule_is_literal_only() {
    let ms = Microspace::new();
    std::fs::write(ms.path("f.txt"), "x\n").unwrap();
    let out = compile(&[rule("allow", "files-read", "f.txt")], None);
    assert_eq!(out, format!("(allow file-read*\n  (literal \"{}\"))\n", ms.path("f.txt").display()));
}

#[test]
fn test_compile_dir_rule_is_literal_plus_subpath() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let out = compile(&[rule("allow", "files-write", "d/")], None);
    let base = ms.path("d");
    assert_eq!(out, format!("(allow file-write*\n  (literal \"{b}\"))\n(allow file-write*\n  (subpath \"{b}/\"))\n",
                            b = base.display()));
}

#[test]
fn test_compile_files_star_emits_both_verbs() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let out = compile(&[rule("deny", "files-*", "d/")], None);
    assert_eq!(out.matches("(deny file-read*").count(), 2);
    assert_eq!(out.matches("(deny file-write*").count(), 2);
}

#[test]
fn test_compile_reverses_for_last_match_wins() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("keep")).unwrap();
    let rules = [rule("deny", "files-write", "keep/"), rule("allow", "files-*", "keep/")];
    let out = compile(&rules, None);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "(allow file-read*"); // last config rule emitted first
    assert!(lines[lines.len() - 2..].join("\n").contains("(deny file-write*")); // first config rule -> last seatbelt rule
}

const LIVE_STATE: &str = r"\.agent/conversation/(mica\.lock|cache\.json|claude-session)$";

/// a pattern deny of a files op, with no scope
fn pattern_deny(op: &str, pattern: &str) -> SandboxRule {
    SandboxRule::new("deny", op).with_pattern(pattern)
}

#[test]
fn test_compile_pattern_deny_is_a_raw_regex_with_its_backslashes_as_written() {
    let out = compile(&[pattern_deny("files-write", LIVE_STATE)], None);
    assert_eq!(out, "(deny file-write*\n  (regex #\"\\.agent/conversation/(mica\\.lock|cache\\.json|claude-session)$\"))\n");
}

#[test]
fn test_compile_pattern_deny_takes_the_verbs_of_its_op() {
    assert_eq!(compile(&[pattern_deny("files-read", "x$")], None), "(deny file-read*\n  (regex #\"x$\"))\n");
    let both = compile(&[pattern_deny("files-*", "x$")], None);
    assert_eq!(both, "(deny file-read*\n  (regex #\"x$\"))\n(deny file-write*\n  (regex #\"x$\"))\n");
}

#[test]
fn test_compile_pattern_deny_scoped_by_a_folder_or_a_file() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    std::fs::write(ms.path("f.txt"), "x\n").unwrap();
    let folder = compile(&[rule("deny", "files-write", "d/").with_pattern(r"\.env$")], None);
    assert_eq!(folder, format!("(deny file-write*\n  (require-all (subpath \"{}\") (regex #\"\\.env$\")))\n", ms.path("d").display()));
    let file = compile(&[rule("deny", "files-write", "f.txt").with_pattern("x")], None);
    assert_eq!(file, format!("(deny file-write*\n  (require-all (literal \"{}\") (regex #\"x\")))\n", ms.path("f.txt").display()));
    // a path of `*` scopes nothing
    let star = compile(&[rule("deny", "files-write", "*").with_pattern("x")], None);
    assert_eq!(star, "(deny file-write*\n  (regex #\"x\"))\n");
}

#[test]
fn test_compile_pattern_deny_keeps_the_chains_order() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    // the deny first in the chain is last in the profile, so it outranks the allow after it
    let deny_first = compile(&[pattern_deny("files-write", "x$"), rule("allow", "files-write", "d/")], None);
    assert!(deny_first.starts_with("(allow file-write*"), "{deny_first}");
    assert!(deny_first.trim_end().ends_with("(regex #\"x$\"))"), "{deny_first}");
    // the allow first in the chain is last in the profile, so it outranks the deny after it
    let allow_first = compile(&[rule("allow", "files-write", "d/"), pattern_deny("files-write", "x$")], None);
    let b = ms.path("d").display().to_string();
    assert_eq!(allow_first, format!("(deny file-write*\n  (regex #\"x$\"))\n(allow file-write*\n  (literal \"{b}\"))\n(allow file-write*\n  (subpath \"{b}/\"))\n"));
    assert_eq!(deny_first, format!("(allow file-write*\n  (literal \"{b}\"))\n(allow file-write*\n  (subpath \"{b}/\"))\n(deny file-write*\n  (regex #\"x$\"))\n"));
}

#[test]
fn test_compile_a_pattern_rule_is_no_wildcard_and_a_wildcard_still_shadows_it() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    // a pattern deny with no path is not "every path": the rules after it are still emitted
    let after = compile(&[pattern_deny("files-write", "x$"), rule("allow", "files-write", "d/")], None);
    assert!(after.contains("(subpath"), "{after}");
    // a real wildcard above a pattern deny shadows it, as it shadows any later rule
    let shadowed = compile(&[SandboxRule::new("allow", "files-write"), pattern_deny("files-write", "x$")], None);
    assert!(!shadowed.contains("regex"), "{shadowed}");
}

#[test]
fn test_compile_refuses_a_pattern_it_must_not_read_wider() {
    let refused = |rule: SandboxRule| compile_sandbox_rules(&[rule], None).unwrap_err();
    assert!(refused(SandboxRule::new("allow", "files-write").with_pattern("x")).contains("a pattern is for a deny rule"));
    assert!(refused(SandboxRule::new("deny", "pty").with_pattern("x")).contains("takes no pattern"));
    assert!(refused(net("deny", "example.com", Some(443)).with_pattern("x")).contains("takes no pattern"));
    assert!(refused(SandboxRule::new("deny", "*").with_pattern("x")).contains("takes no pattern"));
    assert!(refused(pattern_deny("files-write", "")).contains("must not be empty"));
    assert!(refused(pattern_deny("files-write", "a\"b")).contains("must not contain"));
    assert!(refused(pattern_deny("files-write", "(")).contains("not a valid regex"));
}

#[test]
fn the_toolbox_reports_its_features() {
    assert_eq!(FEATURES, ["rule-pattern", "path-anywhere", "declared-links", "env-lists", "path-only-links", "within-links", "self-loaded-links", "agent-shells", "reminder-calls", "installer-links-fenced"]);
}

// --- a `/**/` path (every-asset-every-level, mito-1) ---------------------------------------------------------

/// a `/**/` rule as the harness sends it: nothing resolved, so `resolved` is the path as written
fn anywhere(action: &str, op: &str, path: &str) -> SandboxRule {
    SandboxRule::new(action, op).with_path(path).with_resolved(path)
}

/// the regex of the one `(regex #"...")` rule of a compiled profile, as the `regex` crate reads it (it reads the
/// subset the compile emits as the kernel's engine does)
fn anywhere_regexes(profile: &str) -> Vec<regex::Regex> {
    profile.split("(regex #\"").skip(1).map(|rest| regex::Regex::new(rest.split("\"))").next().unwrap()).unwrap()).collect()
}

#[test]
fn test_compile_anywhere_deny_is_one_case_insensitive_regex_per_file_verb() {
    let out = compile(&[anywhere("deny", "files-*", "/**/.microspace/secrets/")], None);
    let regex = "^/(.*/)?\\.[mM][iI][cC][rR][oO](s|S|\u{17f})[pP][aA][cC][eE]/(s|S|\u{17f})[eE][cC][rR][eE][tT](s|S|\u{17f})(/|$)";
    assert_eq!(out, format!("(deny file-read*\n  (regex #\"{regex}\"))\n(deny file-write*\n  (regex #\"{regex}\"))\n"));
}

#[test]
fn test_compile_anywhere_deny_writes_each_verb_of_its_op() {
    let one = |op: &str| compile(&[anywhere("deny", op, "/**/x/")], None);
    assert_eq!(one("files-read").matches("(deny file-read*").count(), 1);
    assert!(!one("files-read").contains("file-write*"));
    assert_eq!(one("files-write").matches("(deny file-write*").count(), 1);
    assert!(!one("files-write").contains("file-read*"));
    let both = one("files-*");
    assert!(both.contains("(deny file-read*") && both.contains("(deny file-write*"), "{both}");
}

#[test]
fn an_anywhere_regex_matches_the_name_under_any_directory_in_any_case() {
    let profile = compile(&[anywhere("deny", "files-read", "/**/.microspace/secrets/")], None);
    let [re] = &anywhere_regexes(&profile)[..] else { panic!("{profile}") };
    for hit in ["/.microspace/secrets", "/.microspace/secrets/", "/.microspace/secrets/key", "/a/.microspace/secrets/key",
                "/Users/x/other/.microspace/secrets/deep/er/key", "/a/.MICROSPACE/Secrets/key", "/a/.MicroSpace/SECRETS",
                "/a/b.c/.microspace/secrets/k",
                // the two non-ASCII characters APFS folds to an ASCII letter (the long s)
                "/a/.micro\u{17f}pace/\u{17f}ecret\u{17f}/key"] {
        assert!(re.is_match(hit), "{hit}");
    }
    for miss in ["/a/.microspace/secretsX", "/a/.microspace/secrets-old/key", "/a/.microspaceX/secrets/key",
                 "/a/Xmicrospace/secrets/key", "/a/.microspace/other/secrets/key", "/a/microspace/secrets/key",
                 ".microspace/secrets/key", "/a/.microspace", "/a/.microspace/", "/a/x.microspace/secrets/key"] {
        assert!(!re.is_match(miss), "{miss}");
    }
}

#[test]
fn an_anywhere_file_tail_ends_at_the_end_of_the_path_and_its_metacharacters_are_escaped() {
    let profile = compile(&[anywhere("deny", "files-read", "/**/a+b(1).k?")], None);
    assert!(profile.contains("[aA]\\+[bB]\\(1\\)\\.(k|K|\u{212a})\\?$"), "{profile}");
    let [re] = &anywhere_regexes(&profile)[..] else { panic!("{profile}") };
    // the Kelvin sign is what APFS folds to `k`
    assert!(re.is_match("/x/A+b(1).K?") && re.is_match("/a+b(1).k?") && re.is_match("/a+b(1).\u{212a}?"));
    assert!(!re.is_match("/x/a+b(1).k?/inside") && !re.is_match("/x/aab(1).k?") && !re.is_match("/x/a+b(1)Xk?"));
    // a brace is escaped, as the kernel reads an unescaped one as text
    let braces = compile(&[anywhere("deny", "files-read", "/**/x{2}/")], None);
    assert!(braces.contains(r"[xX]\{2\}(/|$)"), "{braces}");
}

#[test]
fn an_anywhere_deny_ranks_as_a_path_rule_and_is_no_wildcard() {
    // the deny ahead of an allow of a folder: the allow is emitted first, so the deny, later, outranks it
    let ranked = compile(&[anywhere("deny", "files-*", "/**/.microspace/secrets/"), rule("allow", "files-*", "/Users/")], None);
    let allow = ranked.find("(allow file-read*").unwrap();
    let deny = ranked.find("(deny file-read*").unwrap();
    assert!(allow < deny, "{ranked}");
    // it shadows nothing after it: the wildcard allow below it is still emitted
    let after = compile(&[anywhere("deny", "files-*", "/**/x/"), rule("allow", "files-*", "*")], None);
    assert!(after.contains("(allow file-read*)") && after.contains("(allow file-write*)") && after.contains("(deny file-read*"), "{after}");
    // a wildcard ahead of it shadows it, as it does any later rule
    let shadowed = compile(&[rule("allow", "files-*", "*"), anywhere("deny", "files-*", "/**/x/")], None);
    assert!(!shadowed.contains("deny") && !shadowed.contains("regex"), "{shadowed}");
}

#[test]
fn an_anywhere_rule_needs_no_resolved_path() {
    let bare = SandboxRule::new("deny", "files-read").with_path("/**/.macrospace/secrets/");
    assert!(compile(&[bare], None).contains("(deny file-read*"));
}

#[test]
fn test_compile_refuses_an_anywhere_path_that_is_not_a_files_deny() {
    let refused = |rule: SandboxRule| compile_sandbox_rules(&[rule], None).unwrap_err();
    assert!(refused(anywhere("allow", "files-read", "/**/x/")).contains("a '/**/' path is for a deny rule"));
    assert!(refused(anywhere("allow", "files-*", "/**/x/")).contains("a '/**/' path is for a deny rule"));
    assert!(refused(anywhere("deny", "unix-sockets", "/**/x/")).contains("takes no '/**/' path"));
    assert!(refused(anywhere("deny", "pty", "/**/x/")).contains("takes no '/**/' path"));
    assert!(refused(anywhere("deny", "files-read", "/**/x/").with_pattern("y")).contains("takes no pattern"));
    // non-ASCII for now: a case variant or a decomposed name would get past a regex of bytes
    for name in ["/**/.micro\u{17f}pace/", "/**/caf\u{e9}/", "/**/cafe\u{301}/"] {
        let err = refused(anywhere("deny", "files-read", name));
        assert!(err.contains("ASCII only"), "{name}: {err}");
    }
    for bad in ["/**/", "/**//x", "/**/./x", "/**/../x", "/**/a/*", "/**/a\"b", "/**/a\\b"] {
        let err = refused(anywhere("deny", "files-read", bad));
        assert!(err.contains("not a valid '/**/' path") || err.contains("seatbelt metacharacters"), "{bad}: {err}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn outside_an_anywhere_deny_refuses_another_microspaces_secrets_under_the_kernel() {
    // the shipped denies of `/**/.microspace/secrets/` and `/**/.macrospace/secrets/`, ahead of an allow of the whole tree
    let ms = Microspace::new();
    let other = ms.path("other");
    for dir in [".microspace/secrets", ".macrospace/secrets", ".microspace/notes"] {
        std::fs::create_dir_all(other.join(dir)).unwrap();
    }
    std::fs::write(other.join(".microspace/secrets/key"), "hush\n").unwrap();
    std::fs::write(other.join(".macrospace/secrets/key"), "hush\n").unwrap();
    std::fs::write(other.join(".microspace/notes/n"), "open\n").unwrap();
    std::fs::create_dir_all(ms.path("work")).unwrap();
    let root = format!("{}/", ms.root.display());
    let p = policy(vec![anywhere("deny", "files-*", "/**/.microspace/secrets/"), anywhere("deny", "files-*", "/**/.macrospace/secrets/"),
                        rule("allow", "files-*", &root)], None, &[]);
    let denied = |out: &str| out.contains("Operation not permitted") && !out.contains("hush");
    let read = |path: &str| shell(&p, &format!("cat {path}"), 30, true);
    let key = other.join(".microspace/secrets/key");
    assert!(denied(&read(&key.to_string_lossy())), "{}", read(&key.to_string_lossy()));
    assert!(denied(&read(&other.join(".macrospace/secrets/key").to_string_lossy())));
    // a name of another case: the disk is case-insensitive, and the deny is too
    for variant in ["other/.MICROSPACE/SECRETS/key", "other/.MicroSpace/Secrets/key", "other/.MACROSPACE/secrets/KEY"] {
        let out = read(&ms.path(variant).to_string_lossy());
        assert!(denied(&out), "{variant}: {out}");
    }
    // APFS folds the long s (U+017F) to `s`: the deny holds for a name spelled with it
    for variant in ["other/.micro\u{17f}pace/\u{17f}ecrets/key", "other/.MICRO\u{17f}PACE/SECRET\u{17f}/key"] {
        let out = read(&ms.path(variant).to_string_lossy());
        assert!(denied(&out), "{variant}: {out}");
    }
    // a path that reaches it by `..`, `.` or a doubled `/`: the kernel judges the resolved path, so these are refused too
    std::fs::create_dir_all(other.join("x")).unwrap();
    let base = other.to_string_lossy().into_owned();
    for variant in [format!("{base}/x/../.microspace/secrets/key"), format!("{base}//.microspace/secrets/key"),
                    format!("{base}/./.microspace/secrets/key"), format!("{base}/.microspace/./secrets//key"),
                    format!("{base}/x/../.macrospace/secrets/key")] {
        let out = read(&variant);
        assert!(denied(&out), "{variant}: {out}");
    }
    // a symlink to it: the kernel judges the target
    std::os::unix::fs::symlink(&key, ms.path("work/link")).unwrap();
    let out = read(&ms.path("work/link").to_string_lossy());
    assert!(denied(&out), "symlink: {out}");
    // a hard link made from inside the sandbox: the secret must not come through it, whether the link is refused or read
    let out = shell(&p, &format!("ln {} {} ; cat {}", key.display(), ms.path("work/hard").display(), ms.path("work/hard").display()), 30, true);
    assert!(!out.contains("hush"), "hard link: {out}");
    // the rest of the same folder reads
    let out = read(&other.join(".microspace/notes/n").to_string_lossy());
    assert!(out.contains("exit code: 0") && out.contains("open"), "{out}");
    // it denies writes too: a file made under a secrets folder
    let out = shell(&p, &format!("echo x > {}/new", other.join(".microspace/secrets").display()), 30, true);
    assert!(out.contains("Operation not permitted"), "{out}");
    assert!(!other.join(".microspace/secrets/new").exists());
}

#[test]
fn test_compile_microspace_placeholder() {
    let ms = Microspace::new();
    let out = compile(&[rule("allow", "files-write", &format!("{}/", ms.root.display()))], None);
    assert!(out.contains(&format!("(subpath \"{}/\")", ms.root.display())), "{out}");
}

#[test]
fn test_compile_empty_chain() {
    assert_eq!(compile(&[], None), "");
}

#[test]
fn test_compile_uses_the_resolved_symlink_target() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("real")).unwrap();
    std::os::unix::fs::symlink(ms.path("real"), ms.path("alias")).unwrap();
    let out = compile(&[rule("allow", "files-read", "alias/")], None);
    assert!(out.contains(&format!("(literal \"{}\")", ms.path("real").display())));
    assert!(out.contains(&format!("(subpath \"{}/\")", ms.path("real").display())));
    assert!(!out.contains("alias"));
}

#[test]
fn compile_never_re_resolves_a_rule_whose_symlink_moved_after_startup() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("real")).unwrap();
    std::fs::create_dir(ms.path("elsewhere")).unwrap();
    std::os::unix::fs::symlink(ms.path("real"), ms.path("alias")).unwrap();
    let frozen = rule("deny", "files-read", "alias/"); // resolved now: real
    // the model re-points the link mid-session
    std::fs::remove_file(ms.path("alias")).unwrap();
    std::os::unix::fs::symlink(ms.path("elsewhere"), ms.path("alias")).unwrap();
    let out = compile(&[frozen], None);
    assert!(out.contains(&format!("(subpath \"{}/\")", ms.path("real").display())), "{out}");
    assert!(!out.contains("elsewhere"), "{out}");
    // and resolved wins over a path that names something else entirely
    let odd = SandboxRule::new("allow", "files-write").with_path("/nowhere/").with_resolved("/frozen/target");
    assert_eq!(compile(&[odd], None),
               "(allow file-write*\n  (literal \"/frozen/target\"))\n(allow file-write*\n  (subpath \"/frozen/target/\"))\n");
}

#[test]
fn a_path_rule_without_resolved_is_refused_naming_it() {
    let bare = SandboxRule::new("deny", "files-write").with_path("/tmp/x/");
    let err = compile_sandbox_rules(&[net("allow", "*", None), bare.clone()], None).unwrap_err();
    assert!(err.starts_with("sandbox rule 2 (deny files-write '/tmp/x/', from "), "{err}");
    assert!(err.ends_with("has no resolved path --- the harness resolves every path rule at its startup"), "{err}");
    let empty = bare.clone().with_resolved("");
    assert!(compile_sandbox_rules(&[empty], None).unwrap_err().contains("has no resolved path"));
    // rules with no path to compile need none
    let pathless = [SandboxRule::new("allow", "*"), SandboxRule::new("allow", "files-read"),
                    SandboxRule::new("allow", "files-*").with_path("*"), net("deny", "*", None)];
    assert!(compile_sandbox_rules(&pathless, None).is_ok());
    // and the profile says so, as a call's error
    let p = policy(vec![bare], None, &[]);
    assert!(seatbelt_profile(&p).unwrap_err().starts_with("error: sandbox rule 1 "));
}

#[test]
fn a_resolved_path_with_a_seatbelt_metacharacter_is_refused() {
    for bad in ["/tmp/a\"b", "/tmp/a\\b", "/tmp/a\nb"] {
        let rule = SandboxRule::new("allow", "files-read").with_path("/tmp/ok/").with_resolved(bad);
        let err = compile_sandbox_rules(&[rule], None).unwrap_err();
        assert!(err.starts_with("sandbox rule 1 (allow files-read '/tmp/ok/', from "), "{err}");
        assert!(err.contains(": its resolved path must not contain seatbelt metacharacters"), "{err}");
    }
}

#[test]
fn a_relative_resolved_path_is_refused_and_a_trailing_slash_dropped() {
    let rel = SandboxRule::new("allow", "files-read").with_path("/tmp/ok/").with_resolved("tmp/ok");
    let err = compile_sandbox_rules(&[rel], None).unwrap_err();
    assert!(err.ends_with(": its resolved path 'tmp/ok' is not absolute"), "{err}");
    let slashed = SandboxRule::new("deny", "files-write").with_path("/x/").with_resolved("/x/");
    assert_eq!(compile(&[slashed], None),
               "(deny file-write*\n  (literal \"/x\"))\n(deny file-write*\n  (subpath \"/x/\"))\n");
    let root = SandboxRule::new("allow", "files-read").with_path("/").with_resolved("//");
    assert_eq!(compile(&[root], None), "(allow file-read*\n  (literal \"/\"))\n");
}

#[test]
fn an_unknown_action_or_op_is_refused_not_compiled_as_read_write() {
    for (action, op) in [("allow", "files-exec"), ("permit", "files-read"), ("allow", "")] {
        let odd = SandboxRule::new(action, op).with_path("/x/").with_resolved("/x");
        let err = rule_base(0, &odd).unwrap_err();
        assert!(err.starts_with("sandbox rule 1 (") && err.contains("unknown action or op"), "{err}");
    }
    assert!(compile_sandbox_rules(&[SandboxRule::new("allow", "files-exec").with_path("/x").with_resolved("/x")], None)
        .unwrap_err().contains("unknown action or op"));
    let argv: Vec<String> = ["--rules", r#"[{"action": "allow", "op": "files-exec", "path": "/x", "resolved": "/x"}]"#,
                             "--env", "{}", "--shell", "/bin/sh", "--microspace", "/w"].iter().map(|s| s.to_string()).collect();
    assert!(SessionPolicy::from_argv(&argv).unwrap_err().contains("unknown action or op"));
}

#[test]
fn the_spawn_parameters_refuse_a_path_rule_without_resolved() {
    let argv = |rules: &str| -> Vec<String> {
        ["--rules", rules, "--env", "{}", "--shell", "/bin/sh", "--microspace", "/w"].iter().map(|s| s.to_string()).collect()
    };
    let err = SessionPolicy::from_argv(&argv(r#"[{"action": "allow", "op": "files-read", "path": "/x/"}]"#)).unwrap_err();
    assert!(err.contains("sandbox rule 1 (allow files-read '/x/'") && err.contains("has no resolved path"), "{err}");
    let ok = r#"[{"action": "allow", "op": "files-read", "path": "/x/", "resolved": "/x"}, {"action": "allow", "op": "*"}]"#;
    assert_eq!(SessionPolicy::from_argv(&argv(ok)).unwrap().rules[0].resolved.as_deref(), Some("/x"));
}

#[test]
fn test_seatbelt_profile_has_plumbing_and_rules() {
    let raw = seatbelt_profile(&plain()).unwrap();
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let profile = regex::Regex::new(r"\s+\)").unwrap().replace_all(&collapsed, ")").into_owned();
    assert!(profile.contains("(version 1)") && profile.contains("(deny default)"));
    assert!(profile.contains("(import \"system.sb\")"));
    assert!(profile.contains("(allow process-exec*)"));
    assert!(profile.contains("(allow process-fork)"));
    assert!(profile.contains("(deny mach-lookup (xpc-service-name-prefix \"\"))"));
    assert!(profile.contains("(deny file-write-create (prefix \"/cores/\"))"));
    assert!(profile.contains("sudo"));
    assert!(!profile.contains("{{RULES}}") && !profile.contains("{rules}"));
    // the plumbing placeholders are filled too
    assert!(!profile.contains("{{"));
    assert!(raw.contains(&format!("(allow file-read* (literal \"{}\"))", toolbox_exe().unwrap())));
}

#[test]
fn test_seatbelt_profile_fills_the_rules_placeholder() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let profile = seatbelt_profile(&policy(vec![rule("allow", "files-write", "d/")], None, &[])).unwrap();
    assert!(profile.contains(&format!("(subpath \"{}/d/\")", ms.root.display())) && !profile.contains("{{RULES}}"));
}

#[test]
fn the_profile_grants_the_script_interpreter_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir(home.join("bin")).unwrap();
    std::fs::write(home.join("bin/python3"), "").unwrap();
    let python = home.join("bin/python3").to_string_lossy().into_owned();
    let with = seatbelt_profile(&SessionPolicy { python: Some(python.clone()), ..plain() }).unwrap();
    let without = seatbelt_profile(&SessionPolicy { python: None, ..plain() }).unwrap();
    assert_eq!(with, without);
    assert!(!with.contains(&home.to_string_lossy().into_owned()));
    // a home with seatbelt metacharacters no longer matters: it never reaches the profile
    let odd = home.join("py\"))(allow default");
    std::fs::create_dir_all(odd.join("bin")).unwrap();
    assert!(seatbelt_profile(&SessionPolicy { python: Some(odd.join("bin/python3").to_string_lossy().into()), ..plain() }).is_ok());
    assert_eq!(python_home(&python), home.to_string_lossy());
    assert_eq!(python_home("/nonexistent/bin/python3"), "/nonexistent");
}

#[test]
fn a_sandboxed_script_whose_interpreter_cannot_start_names_the_path_to_allow() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\n"), 600);
    let allow = "add { action = \"allow\", op = \"files-read\", path = \"/usr/\" } to the [toolbox] rules of the user-level config, $(user-config)/microspace.toml)";
    // the dyld text is what the outside test saw from a uv Python with its home denied
    for stderr in [format!("sandbox-exec: execvp() of '{PYTHON}' failed: Operation not permitted"),
                   "dyld[1]: Library not loaded: @rpath/libpython3.14.dylib\n  Reason: tried: '/x/lib/libpython3.14.dylib' \
                    (file system sandbox blocked open())".to_string(),
                   "Fatal Python error: init_fs_encoding: failed to get the Python codec".to_string()] {
        let _fake = fake(71, "", &stderr);
        let out = run(&plain(), call(&s, serde_json::json!({}), None), true);
        assert!(out.contains(&format!("(note: the script interpreter {PYTHON} could not start under the sandbox")), "{out}");
        assert!(out.ends_with(allow), "{out}");
    }
    // not for an unsandboxed run, a script's own failure, or a success
    for (code, stderr, sandboxed) in [(1, "Fatal Python error: x", false), (1, "Traceback: boom", true), (0, "Fatal Python error", true)] {
        let _fake = fake(code, "", stderr);
        assert!(!run(&plain(), call(&s, serde_json::json!({}), None), sandboxed).contains("could not start"));
    }
}

// --- SessionPolicy (the frozen spawn parameters) ---------------------------------------

#[test]
fn test_policy_from_argv_round_trip() {
    let rules = vec![rule("deny", "files-write", "/tmp/x/")];
    let p = SessionPolicy::from_argv(&sv(&["--rules", &tps::policy::rules_to_json(&rules), "--env", r#"{"UV_CACHE_DIR": "/w/uv"}"#,
                                           "--shell", "/bin/bash", "--microspace", "/w", "--proxy-port", "8123"])).unwrap();
    assert_eq!(p.rules, rules);
    // the env rows, and the three Chrome rows the toolbox adds itself
    assert_eq!(p.env.get("UV_CACHE_DIR").map(String::as_str), Some("/w/uv"));
    assert_eq!(p.env.len(), 4);
    assert!(["FX_CHROME_ENABLED", "FX_CHROME_ALLOW", "FX_CHROME_DENY"].iter().all(|k| p.env.contains_key(*k)));
    assert_eq!((p.shell.as_str(), p.microspace.as_str(), p.proxy_port), ("/bin/bash", "/w", Some(8123)));
    assert_eq!(p.python, None);
}

#[test]
fn the_chrome_rows_come_from_the_typed_section_and_a_failed_load_turns_chrome_off() {
    let config = tps::chrome_config::ChromeConfig { enabled: true, allow: vec!["a.example".into()], deny: vec!["b.example".into(), "c.example/x".into()], path: None };
    let rows = chrome_rows(Ok(config));
    assert_eq!(rows.map(|(k, v)| format!("{k}={v}")), ["FX_CHROME_ENABLED=true", "FX_CHROME_ALLOW=a.example", "FX_CHROME_DENY=b.example,c.example/x"]);
    // safe mode: any level that failed to load, and Chrome is off with nothing listed
    let rows = chrome_rows(Err("error: bad toml in the microspace's config".into()));
    assert_eq!(rows.map(|(k, v)| format!("{k}={v}")), ["FX_CHROME_ENABLED=false", "FX_CHROME_ALLOW=", "FX_CHROME_DENY="]);
}

#[test]
fn an_env_row_cannot_set_the_chrome_rows() {
    let p = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", r#"{"FX_CHROME_ALLOW": "injected.example", "FX_CHROME_DENY": "", "FX_CHROME_ENABLED": "injected"}"#,
                                           "--shell", "/bin/bash", "--microspace", "/w"])).unwrap();
    assert!(!p.env["FX_CHROME_ALLOW"].contains("injected.example") && p.env["FX_CHROME_ENABLED"] != "injected");
    assert!(matches!(p.env["FX_CHROME_ENABLED"].as_str(), "true" | "false"));
}

#[test]
fn test_policy_without_proxy_port_is_none() {
    let p = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w"])).unwrap();
    assert_eq!(p.proxy_port, None);
}

#[test]
fn test_policy_missing_parameter_is_an_error() {
    let e = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", "{}", "--shell", "/bin/bash"])).unwrap_err();
    assert!(e.contains("missing toolbox parameter"), "{e}");
}

#[test]
fn test_policy_rejects_the_dead_inner_marker() {
    let e = SessionPolicy::from_argv(&sv(&["--inner", "--rules", "[]", "--env", "{}", "--shell", "/bin/bash",
                                           "--microspace", "/w"])).unwrap_err();
    assert!(e.contains("unexpected toolbox parameter"), "{e}");
}

#[test]
fn test_policy_unexpected_parameter_is_an_error() {
    let e = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w",
                                           "--surprise", "x"])).unwrap_err();
    assert!(e.contains("unexpected toolbox parameter"), "{e}");
}

#[test]
fn test_policy_rejects_a_non_object_env_payload() {
    let e = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", "[1]", "--shell", "/bin/bash", "--microspace", "/w"]))
        .unwrap_err();
    assert!(e.contains("--env payload must be a JSON object"), "{e}");
}

#[test]
fn policy_parameter_edge_cases() {
    // values are str()'d like Python's {str(k): str(v)}; --python is the Rust-only interpreter
    let p = SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", r#"{"N": 5, "B": true}"#, "--shell", "/bin/sh",
                                           "--microspace", "/w", "--python", "/py"])).unwrap();
    assert_eq!(p.env["N"], "5");
    assert_eq!(p.env["B"], "True");
    assert_eq!(p.python.as_deref(), Some("/py"));
    let base = ["--rules", "[]", "--env", "{}", "--shell", "/bin/sh", "--microspace", "/w"];
    for tail in [&["--proxy-port"][..], &["--python"][..], &["--proxy-port", "x"][..]] {
        let mut argv = sv(&base);
        argv.extend(sv(tail));
        assert!(SessionPolicy::from_argv(&argv).is_err(), "{tail:?}");
    }
    assert!(SessionPolicy::from_argv(&sv(&["--rules"])).unwrap_err().contains("missing value for --rules"));
    assert!(SessionPolicy::from_argv(&sv(&["--rules", "{}", "--env", "{}", "--shell", "s", "--microspace", "/w"])).is_err());
    assert!(SessionPolicy::from_argv(&sv(&["--rules", "[]", "--env", "not json", "--shell", "s", "--microspace", "/w"])).is_err());
}

#[test]
fn test_path_rules_root_literal_only() {
    let out = compile(&[rule("allow", "files-read", "/")], None);
    assert_eq!(out.matches("(allow file-read*").count(), 1);
    assert!(out.contains("(literal \"/\")"));
    assert!(!out.contains("subpath"));
}

#[test]
fn test_path_rules_star_globs_without_literals() {
    let out = compile(&[rule("allow", "files-*", "*")], None);
    assert_eq!(out.lines().collect::<Vec<_>>(), ["(allow file-read*)", "(allow file-write*)"]);
}

// --- the config-file policy chain ------------------------------------------------------

const HARNESS_STATE_DENY_PATHS: [&str; 5] = [".microspace/", ".git/", ".venv/", "pyproject.toml", "uv.lock"];

#[test]
fn test_state_deny_rules_compile_and_beat_a_broad_allow() {
    let ms = Microspace::new();
    let m = ms.root.display().to_string();
    let mut rules: Vec<SandboxRule> =
        HARNESS_STATE_DENY_PATHS.iter().map(|p| rule("deny", "files-write", &format!("{m}/{p}"))).collect();
    rules.push(rule("allow", "files-*", &format!("{m}/")));
    let out = compile(&rules, None);
    let lines: Vec<&str> = out.lines().collect();
    let deny_block = |path: &str| -> Vec<String> {
        if path.ends_with('/') {
            vec![format!("(deny file-write*\n  (literal \"{m}/{}\"))", path.trim_end_matches('/')),
                 format!("(deny file-write*\n  (subpath \"{m}/{path}\"))")]
        } else {
            vec![format!("(deny file-write*\n  (literal \"{m}/{path}\"))")]
        }
    };
    let expected_tail: Vec<String> = HARNESS_STATE_DENY_PATHS
        .iter()
        .rev()
        .flat_map(|p| deny_block(p))
        .flat_map(|r| r.lines().map(String::from).collect::<Vec<_>>())
        .collect();
    let n = expected_tail.len();
    assert_eq!(lines[lines.len() - n..], expected_tail.iter().map(String::as_str).collect::<Vec<_>>()[..]);
    assert!(lines[..lines.len() - n].join("\n").contains("(allow file-write*"));
}

fn profile_deny_paths(profile: &str) -> Vec<String> {
    let subs = regex::Regex::new(r#"\(deny file-write\*\n\s+\(subpath "([^"]+)"\)\)"#).unwrap();
    let lits = regex::Regex::new(r#"\(deny file-write\*\n\s+\(literal "([^"]+)"\)\)"#).unwrap();
    let mut out: Vec<String> = subs.captures_iter(profile).map(|c| c[1].trim_end_matches('/').to_string()).collect();
    out.extend(lits.captures_iter(profile).map(|c| c[1].to_string()));
    out
}

#[test]
fn test_profile_denies_harness_state_git_venv_and_toolchain_config() {
    let ms = Microspace::new();
    let rules: Vec<SandboxRule> = HARNESS_STATE_DENY_PATHS
        .iter()
        .map(|p| rule("deny", "files-write", &format!("{}/{p}", ms.root.display())))
        .collect();
    let denied = profile_deny_paths(&seatbelt_profile(&policy(rules, None, &[])).unwrap());
    for p in HARNESS_STATE_DENY_PATHS {
        let want = ms.path(p).to_string_lossy().trim_end_matches('/').to_string();
        assert!(denied.contains(&want), "{want} not in {denied:?}");
    }
}

#[test]
fn test_profile_default_allow_leaves_denies_intact() {
    let ms = Microspace::new();
    let m = ms.root.display();
    let rules = vec![rule("deny", "files-write", &format!("{m}/keep/")), rule("allow", "files-*", &format!("{m}/")),
                     SandboxRule::new("allow", "*")];
    let profile = seatbelt_profile(&policy(rules, None, &[])).unwrap();
    let deny = profile.rfind("(deny file-write*\n  (subpath").unwrap();
    let allow = profile.rfind("(allow file-write*)").unwrap();
    assert!(deny > allow);
}

// --- child env (proxy routing is sandbox policy) ---------------------------------------

#[test]
fn test_sandboxed_children_get_proxy_env_unsandboxed_do_not() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    ms.set_env(&[("HTTP_PROXY", Some("http://old-value:1"))]);
    let _fake = fake(0, "ok", "");
    let p = policy(vec![], Some(64229), &[]);
    shell(&p, "ls", 60, true);
    shell(&p, "ls", 60, false);
    let calls = test_seam::calls();
    let (sandboxed, unsandboxed) = (&calls[0].env, &calls[1].env);
    assert_eq!(sandboxed["HTTPS_PROXY"], "http://127.0.0.1:64229");
    assert_eq!(sandboxed["https_proxy"], "http://127.0.0.1:64229");
    assert!(!unsandboxed.contains_key("HTTPS_PROXY"));
    assert!(!unsandboxed.contains_key("https_proxy"));
    assert_eq!(unsandboxed["HTTP_PROXY"], "http://old-value:1");
}

#[test]
fn test_child_env_without_proxy_running_keeps_host_env() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    ms.set_env(&[("HTTP_PROXY", Some("http://old-value:1"))]);
    let env = child_env(&policy(vec![], None, &[]), true);
    assert!(!env.contains_key("HTTPS_PROXY") && !env.contains_key("http_proxy"));
    // the lists drop the host's proxy variables from a sandboxed child (the toolbox sets its own)
    assert!(!env.contains_key("HTTP_PROXY"));
    // port 0 is no proxy either
    let env = child_env(&policy(vec![], Some(0), &[]), true);
    assert!(!env.contains_key("HTTPS_PROXY"));
}

#[test]
fn test_child_env_merges_policy_env_between_host_and_proxy_injections() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    ms.set_env(&[("UV_CACHE_DIR", Some("http://host-cache:1"))]);
    let p = policy(vec![], Some(64229), &[("UV_CACHE_DIR", "/w/tmp/uv-cache"), ("HTTPS_PROXY", "http://config:1")]);
    let env = child_env(&p, true);
    assert_eq!(env["UV_CACHE_DIR"], "/w/tmp/uv-cache");
    assert_eq!(env["HTTPS_PROXY"], "http://127.0.0.1:64229");
}

#[test]
fn test_child_env_never_passes_on_the_toolbox_token() {
    let mut ms = Microspace::new();
    ms.set_env(&[(tp::TOOLBOX_TOKEN_ENV, Some("secret"))]);
    let p = policy(vec![], None, &[(tp::TOOLBOX_TOKEN_ENV, "from-config"), ("KEPT", "yes")]);
    for sandboxed in [true, false] {
        let env = child_env(&p, sandboxed);
        assert!(!env.contains_key(tp::TOOLBOX_TOKEN_ENV), "sandboxed={sandboxed}");
        assert_eq!(env["KEPT"], "yes");
    }
}

#[test]
fn test_child_env_strips_own_stale_proxy_for_unsandboxed() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    let stale: Vec<(&str, Option<&str>)> = PROXY_VARS_ALL.iter().map(|v| (*v, Some("http://127.0.0.1:64229"))).collect();
    ms.set_env(&stale);
    let p = policy(vec![], Some(64229), &[]);
    let unsandboxed = child_env(&p, false);
    assert!(unsandboxed.iter().filter(|(k, _)| PROXY_VARS_ALL.contains(&k.as_str())).all(|(_, v)| v != "http://127.0.0.1:64229"));
    let sandboxed = child_env(&p, true);
    assert_eq!(sandboxed["HTTP_PROXY"], "http://127.0.0.1:64229");
}

#[test]
fn test_unsandboxed_children_go_through_the_open_listener() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    let p = SessionPolicy { open_proxy_port: Some(64230), ..policy(vec![], Some(64229), &[]) };
    let unsandboxed = child_env(&p, false);
    for var in PROXY_VARS_ALL {
        assert_eq!(unsandboxed[var], "http://127.0.0.1:64230", "{var}");
    }
    // the sandboxed ones still go to the enforcing listener
    assert_eq!(child_env(&p, true)["HTTPS_PROXY"], "http://127.0.0.1:64229");
    // no open listener (it could not start): no proxy env at all
    let none = SessionPolicy { open_proxy_port: None, ..p };
    assert!(!child_env(&none, false).keys().any(|k| PROXY_VARS_ALL.contains(&k.as_str())));
}

#[test]
fn test_unsandboxed_children_keep_the_users_own_proxy() {
    // a proxy the user's environment names is theirs: the open listener
    // (which connects directly) must not cut them off from it
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    ms.set_env(&[("https_proxy", Some("http://corporate:3128"))]);
    let p = SessionPolicy { open_proxy_port: Some(64230), ..policy(vec![], Some(64229), &[]) };
    let unsandboxed = child_env(&p, false);
    assert_eq!(unsandboxed["https_proxy"], "http://corporate:3128");
    assert!(!unsandboxed.contains_key("HTTP_PROXY") && !unsandboxed.contains_key("ALL_PROXY"));
    assert_eq!(child_env(&p, true)["https_proxy"], "http://127.0.0.1:64229");
}

#[test]
fn test_child_env_strips_both_listeners_stale_values() {
    let mut ms = Microspace::new();
    strip_ambient_proxy(&mut ms);
    ms.set_env(&[("HTTP_PROXY", Some("http://127.0.0.1:64230")), ("https_proxy", Some("http://127.0.0.1:64229"))]);
    let p = SessionPolicy { open_proxy_port: Some(64230), ..policy(vec![], Some(64229), &[]) };
    // our own leftovers are not the user's proxy: the open listener still applies
    assert_eq!(child_env(&p, false)["https_proxy"], "http://127.0.0.1:64230");
}

#[test]
fn test_children_do_not_get_tmpdir_injected() {
    let mut ms = Microspace::new();
    ms.set_env(&[("TMPDIR", None)]);
    let _fake = fake(0, "ok", "");
    shell(&plain(), "ls", 60, true);
    shell(&plain(), "ls", 60, false);
    assert_eq!(test_seam::calls().iter().map(|c| c.env.contains_key("TMPDIR")).collect::<Vec<_>>(), [false, false]);
}

// --- run_shell (the toolbox's execution side) ------------------------------------------

#[test]
fn test_run_shell_sandboxed() {
    let _fake = fake(0, "out", "err");
    let result = shell(&plain(), "ls", 60, true);
    assert!(result.contains("exit code: 0") && result.contains("out") && result.contains("err"));
    let argv = last_argv();
    assert_eq!((argv[0].as_str(), argv[1].as_str()), ("/usr/bin/sandbox-exec", "-p"));
    assert!(argv[2].contains("; macOS seatbelt profile") && argv[2].contains("(version 1)"));
    assert_eq!(argv[3..7], sv(&["/bin/bash", "--noprofile", "--norc", "-c"])[..]);
    assert_eq!(command_part(&argv[7]), "ls");
}

#[test]
fn test_run_shell_sandboxed_eperm_note() {
    let _ms = Microspace::new();
    let _fake = fake(1, "", "Operation not permitted");
    assert!(shell(&plain(), "ls", 60, true).contains("EPERM"));
}

#[test]
fn test_run_shell_unsandboxed_eperm_is_reported_dry() {
    let _fake = fake(1, "", "Operation not permitted");
    assert!(!shell(&plain(), "ls", 60, false).contains("EPERM"));
}

#[test]
fn test_run_shell_truncates_large_output() {
    let _fake = fake(0, &"x".repeat(11_000), "");
    assert!(shell(&plain(), "yes", 60, true).contains("truncated"));
}

// --- run-shell hermeticity -------------------------------------------------------------

#[test]
fn test_run_shell_bash_gets_rc_suppression_flags() {
    let _fake = fake(0, "out", "");
    shell(&plain(), "ls", 60, false);
    assert_eq!(argv_command(last_argv()), sv(&["/bin/bash", "--noprofile", "--norc", "-c", "ls"]));
}

#[test]
fn test_run_shell_zsh_gets_no_rcs() {
    let _fake = fake(0, "out", "");
    shell(&with_shell("/bin/zsh"), "ls", 60, false);
    assert_eq!(argv_command(last_argv()), sv(&["/bin/zsh", "--no-rcs", "-c", "ls"]));
}

#[test]
fn test_run_shell_unknown_shell_gets_no_flags() {
    let _fake = fake(0, "out", "");
    shell(&with_shell("/usr/bin/fish"), "ls", 60, false);
    assert_eq!(argv_command(last_argv()), sv(&["/usr/bin/fish", "-c", "ls"]));
}

#[test]
fn test_run_shell_bash_env_is_stripped_for_the_bash_family() {
    let mut ms = Microspace::new();
    ms.set_env(&[("BASH_ENV", Some("/tmp/evil")), ("BASHRC", Some("/tmp/evil")), ("ENV", Some("/tmp/evil"))]);
    for sh in ["/bin/bash", "/bin/rbash"] {
        let env = child_env(&with_shell(sh), false);
        assert!(!env.contains_key("BASH_ENV") && !env.contains_key("BASHRC") && !env.contains_key("ENV"), "{sh}");
        assert!(env.contains_key("PATH"));
    }
}

#[test]
fn test_run_shell_hermetic_env_keys_survive_for_other_shells() {
    let mut ms = Microspace::new();
    ms.set_env(&[("BASH_ENV", Some("/tmp/evil"))]);
    assert_eq!(child_env(&with_shell("/bin/zsh"), false)["BASH_ENV"], "/tmp/evil");
    assert_eq!(child_env(&with_shell("/bin/sh"), false)["BASH_ENV"], "/tmp/evil");
}

#[test]
fn test_run_shell_hermetic_flags_table_is_exact() {
    assert_eq!(hermetic("/opt/homebrew/bin/bash").0, ["--noprofile", "--norc"]);
    assert_eq!(hermetic("/bin/zsh").0, ["--no-rcs"]);
    assert!(hermetic("/usr/bin/fish").0.is_empty());
    assert!(hermetic("bash").1.contains(&"BASH_ENV"));
    assert!(hermetic("zsh").1.is_empty());
    assert_eq!(hermetic("rbash"), hermetic("bash"));
    // only an explicit bash gets bash's treatment: sh is an unrecognized shell
    assert_eq!(hermetic("/bin/sh"), hermetic("/usr/bin/fish"));
}

#[test]
fn test_proc_result_leads_with_the_cwd() {
    let ms = Microspace::new();
    let result = tpu::proc_result(&Completed { argv: vec![], code: 0, stdout: "out".into(), stderr: String::new() });
    let lines: Vec<&str> = result.lines().collect();
    assert_eq!(lines[0], format!("cwd: {}", ms.root.display()));
    assert_eq!(lines[1], "exit code: 0");
}

#[test]
fn test_proc_result_cwd_gone_says_so() {
    let ms = Microspace::new();
    let doomed = ms.path("doomed");
    std::fs::create_dir(&doomed).unwrap();
    std::env::set_current_dir(&doomed).unwrap();
    std::fs::remove_dir(&doomed).unwrap();
    let result = tpu::proc_result(&Completed { argv: vec![], code: 0, stdout: "out".into(), stderr: String::new() });
    assert_eq!(result.lines().next().unwrap(), "cwd: (gone)");
}

#[test]
fn test_run_shell_timeout() {
    let _fake = fake_timeout();
    assert!(shell(&plain(), "sleep", 5, true).contains("timed out"));
    assert_eq!(shell(&plain(), "sleep", 5, true), "error: command timed out after 5s");
}

#[test]
fn test_run_shell_unsandboxed_uses_the_shell_bare() {
    let _fake = fake(0, "ok", "");
    shell(&plain(), "echo hi", 60, false);
    assert_eq!(argv_command(last_argv()), sv(&["/bin/bash", "--noprofile", "--norc", "-c", "echo hi"]));
}

#[test]
fn test_run_shell_single_line_gets_no_trap() {
    let _fake = fake(0, "ok", "");
    shell(&plain(), "ls", 60, false);
    assert_eq!(command_part(last_argv().last().unwrap()), "ls");
}

#[test]
fn test_run_shell_multiline_prepends_the_err_trap() {
    let _fake = fake(0, "out", "");
    shell(&plain(), "echo one\necho two", 60, true);
    let argv = last_argv();
    assert_eq!(command_part(argv.last().unwrap()), "trap 'exit $?' ERR\necho one\necho two");
    assert_eq!(argv[..2], sv(&["/usr/bin/sandbox-exec", "-p"])[..]);
    assert!(argv[2].contains("(version 1)")); // profile first
}

fn real_bash() -> SessionPolicy {
    let bash = if Path::new("/bin/bash").exists() { "/bin/bash" } else { "/usr/bin/bash" };
    with_shell(bash)
}

#[test]
fn test_run_shell_multiline_stops_at_the_first_failure() {
    let _ms = Microspace::new();
    let result = shell(&real_bash(), "echo one\nfalse\necho three", 60, false);
    assert!(result.contains("one") && !result.contains("three") && result.contains("exit code: 1"), "{result}");
}

#[test]
fn test_run_shell_multiline_trap_does_not_count_guarded_failures() {
    let _ms = Microspace::new();
    let command = ["if false; then echo no; fi", "while false; do echo no; done", "until false; do break; done",
                   "false && echo never", "echo survived"].join("\n");
    let result = shell(&real_bash(), &command, 60, false);
    assert!(result.contains("survived") && result.contains("exit code: 0"), "{result}");
}

#[test]
fn test_run_shell_multiline_loop_body_failure_stops_the_run() {
    let _ms = Microspace::new();
    let result = shell(&real_bash(), "echo one\nfor i in 1 2; do false; done\necho nope", 60, false);
    assert!(result.contains("one") && !result.contains("nope") && result.contains("exit code: 1"), "{result}");
}

#[test]
fn test_run_shell_multiline_script_can_clear_the_trap() {
    let _ms = Microspace::new();
    let result = shell(&real_bash(), "echo one\ntrap - ERR\nfalse\necho four", 60, false);
    assert!(result.contains("one") && result.contains("four") && result.contains("exit code: 0"), "{result}");
}

#[test]
fn test_run_script_child_env_carries_no_pythonpath() {
    let mut ms = Microspace::new();
    ms.set_env(&[("PYTHONPATH", None), ("FX_MICRO_TOOLBOX_PKG", None)]);
    let _fake = fake(0, "ok", "");
    let path = ms.path("greet.py");
    std::fs::write(&path, "print('hi')\n").unwrap();
    let s = script(&path, 60);
    run(&plain(), call(&s, serde_json::json!({}), None), true);
    let env = &test_seam::calls()[0].env;
    assert!(!env.contains_key("PYTHONPATH") && !env.contains_key("FX_MICRO_TOOLBOX_PKG"));
}

#[test]
fn test_run_shell_multiline_script_own_set_e_is_not_doubled() {
    let _ms = Microspace::new();
    let result = shell(&real_bash(), "set -e\necho one\nfalse\necho nope", 60, false);
    assert!(result.contains("one") && !result.contains("nope"), "{result}");
}

// --- run_script (the toolbox's execution side) -----------------------------------------

fn greet(dir: &tempfile::TempDir, body: &str) -> PathBuf {
    let path = dir.path().join("greet.sh");
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    path
}

#[test]
fn test_run_script_sandboxed_wraps_the_script() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\necho hi\n"), 600);
    let _fake = fake(0, "tested", "");
    let result = run(&plain(), call(&s, serde_json::json!({}), None), true);
    assert!(result.contains("tested"));
    let argv = last_argv();
    assert_eq!(argv[..2], sv(&["/usr/bin/sandbox-exec", "-p"])[..]);
    assert_eq!(argv.last().unwrap(), &s.path.to_string_lossy());
}

#[test]
fn test_run_script_unsandboxed_runs_bare() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\necho hi\n"), 600);
    let _fake = fake(0, "hi", "");
    run(&plain(), call(&s, serde_json::json!({}), None), false);
    assert_eq!(last_argv(), sv(&[PYTHON, "-I", "-c", SCRIPT_RUNNER, &s.path.to_string_lossy()]));
}

/// a python3 on PATH, for the tests that run a curated script for real
fn real_python() -> Option<SessionPolicy> {
    let path = std::env::var("PATH").ok()?;
    let python = path.split(':').map(|d| Path::new(d).join("python3")).find(|p| p.is_file())?;
    Some(SessionPolicy { python: Some(python.to_string_lossy().into_owned()), ..real_bash() })
}

/// outside the sandbox (nested sandbox-exec): with no grant of its own, a sandboxed
/// script's interpreter runs exactly when the rules allow its home --- and
/// when they deny it, the result names the rule to add. needs a python3 outside
/// the system dirs: a uv-managed one, else the first on PATH; skipped without one
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_script_runs_only_when_the_rules_allow_its_interpreters_home() {
    let ms = Microspace::new();
    let Some(p) = real_python() else { return };
    let uv = std::env::var("HOME").ok().and_then(|h| std::fs::read_dir(Path::new(&h).join(".local/share/uv/python")).ok())
        .and_then(|dirs| dirs.flatten().map(|d| d.path().join("bin/python3")).find(|p| p.is_file()));
    let python = uv.map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| p.python.clone().unwrap());
    let p = SessionPolicy { python: Some(python.clone()), ..p };
    let home = python_home(&python);
    if ["/", "/usr", "/System", "/Library"].iter().any(|system| home == *system || home.starts_with(&format!("{system}/"))) {
        eprintln!("skipped: {python}'s home {home} is a system dir; put a uv or Homebrew python3 first on PATH");
        return;
    }
    std::fs::write(ms.path("hello.py"), "print('hello from the sandbox')\n").unwrap();
    let s = script(&ms.path("hello.py"), 30);
    let allowed = SessionPolicy { rules: vec![rule("allow", "files-*", "*")], ..p.clone() };
    let out = run(&allowed, call(&s, serde_json::json!({}), None), true);
    assert!(out.contains("exit code: 0") && out.contains("hello from the sandbox"), "{out}");
    let denied = SessionPolicy { rules: vec![rule("deny", "files-read", &format!("{home}/")), rule("allow", "files-*", "*")], ..p };
    let out = run(&denied, call(&s, serde_json::json!({}), None), true);
    assert!(!out.contains("hello from the sandbox"), "{out}");
    assert!(out.contains(&format!("path = \"{home}/\" }} to the [toolbox] rules of the user-level config, $(user-config)/microspace.toml)")), "{out}");
}

#[test]
fn a_curated_script_imports_its_sibling_helper_and_nothing_else() {
    let ms = Microspace::new();
    let Some(p) = real_python() else { return };
    let scripts = ms.path("scripts");
    std::fs::create_dir(&scripts).unwrap();
    std::fs::write(scripts.join("_helper.py"), "WHO = 'sibling'\n").unwrap();
    // a planted stdlib name beside the script, and a module in the working directory (the microspace root)
    std::fs::write(scripts.join("json.py"), "raise SystemExit('planted json imported')\n").unwrap();
    std::fs::write(ms.path("cwdmod.py"), "raise SystemExit('cwd module imported')\n").unwrap();
    let body = "import json, sys\nimport _helper\n\
                try:\n    import cwdmod\n    cwd = 'importable'\nexcept ImportError:\n    cwd = 'not importable'\n\
                if __name__ == '__main__':\n    print(_helper.WHO, json.dumps([1]), cwd, __file__ == sys.argv[0], sys.argv[1:], __name__)\n\
                print(sys.flags.isolated, sys.path[0] != '', sys.path[-1])\n";
    std::fs::write(scripts.join("tool.py"), body).unwrap();
    let s = publishing(script(&scripts.join("tool.py"), 30), &["who"], false);
    let out = run(&p, call(&s, serde_json::json!({"who": "you"}), None), false);
    assert!(out.contains("exit code: 0"), "{out}");
    assert!(out.contains("sibling [1] not importable True ['--who', 'you'] __main__"), "{out}");
    assert!(out.contains(&format!("1 True {}", scripts.display())), "{out}");
}

#[test]
fn a_curated_script_through_a_symlink_imports_from_its_resolved_directory() {
    let ms = Microspace::new();
    let Some(p) = real_python() else { return };
    std::fs::create_dir_all(ms.path("real")).unwrap();
    std::fs::create_dir_all(ms.path("linked")).unwrap();
    std::fs::write(ms.path("real/_helper.py"), "WHO = 'real'\n").unwrap();
    std::fs::write(ms.path("real/tool.py"), "import _helper, sys\nprint(_helper.WHO, __file__ == sys.argv[0])\n").unwrap();
    std::os::unix::fs::symlink(ms.path("real/tool.py"), ms.path("linked/tool.py")).unwrap();
    let s = script(&ms.path("linked/tool.py"), 30);
    let out = run(&p, call(&s, serde_json::json!({}), None), false);
    assert!(out.contains("real True"), "{out}");
}

#[test]
fn a_curated_scripts_exit_status_and_exceptions_come_through() {
    let ms = Microspace::new();
    let Some(p) = real_python() else { return };
    std::fs::write(ms.path("bye.py"), "import sys\nsys.exit(3)\n").unwrap();
    std::fs::write(ms.path("boom.py"), "raise ValueError('boom')\n").unwrap();
    let out = run(&p, call(&script(&ms.path("bye.py"), 30), serde_json::json!({}), None), false);
    assert!(out.contains("exit code: 3"), "{out}");
    let out = run(&p, call(&script(&ms.path("boom.py"), 30), serde_json::json!({}), None), false);
    assert!(out.contains("exit code: 1") && out.contains("ValueError: boom"), "{out}");
}

#[test]
fn test_run_script_named_arguments_become_flags() {
    let dir = tempfile::tempdir().unwrap();
    let s = publishing(script(&greet(&dir, "#!/bin/sh\necho hi\n"), 600), &["message", "version"], false);
    let _fake = fake(0, "ok", "");
    run(&plain(), call(&s, serde_json::json!({"message": "ship it", "version": "0.25.0"}), None), false);
    let path = s.path.to_string_lossy();
    assert_eq!(last_argv(), sv(&[PYTHON, "-I", "-c", SCRIPT_RUNNER, &path, "--message", "ship it", "--version", "0.25.0"]));
}

#[test]
fn test_run_script_passes_stdin_and_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let s = publishing(script(&greet(&dir, "#!/bin/sh\ncat\n"), 600), &[], true);
    let _fake = fake(0, "aligned", "");
    run(&plain(), call(&s, serde_json::json!({}), Some("# chunk\n")), false);
    let c = &test_seam::calls()[0];
    assert_eq!(c.stdin.as_deref(), Some("# chunk\n"));
    assert_eq!(c.timeout, Duration::from_secs(600));
}

#[test]
fn a_call_the_front_matter_does_not_accept_is_refused_and_spawns_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let s = publishing(script(&greet(&dir, "#!/bin/sh\n"), 600), &["depth"], false);
    let _fake = fake(0, "ran", "");
    let out = run(&plain(), call(&s, serde_json::json!({"depth": "3", "exec": "x"}), None), false);
    assert!(out.starts_with("error: ") && out.contains("has no argument 'exec' --- published arguments: `depth`"), "{out}");
    let out = run(&plain(), call(&s, serde_json::json!({}), Some("text")), false);
    assert!(out.contains("does not read standard input"), "{out}");
    assert!(test_seam::calls().is_empty(), "a refused call must spawn nothing");
    // a credential passed as an ordinary argument is refused too: it belongs in `injected`
    let mut injected = s.clone();
    injected.injected = vec![tps::scripts::InjectedArgument { name: "api_key".into(), source: "credentials/x".into() }];
    let out = run(&plain(), call(&injected, serde_json::json!({"api_key": "k"}), None), false);
    assert!(out.contains("has no argument 'api_key'"), "{out}");
    assert!(test_seam::calls().is_empty());
}

#[test]
fn a_scripts_credentials_go_first_on_its_stdin_on_every_call_and_nowhere_else() {
    let _ms = Microspace::new();
    let dir = tempfile::tempdir().unwrap();
    let mut s = publishing(script(&greet(&dir, "#!/bin/sh\n"), 600), &["depth"], true);
    s.injected = vec![tps::scripts::InjectedArgument { name: "token".into(), source: "credentials/a".into() },
                      tps::scripts::InjectedArgument { name: "api_key".into(), source: "credentials/b".into() }];
    let secret = "s3cret-SENTINEL"; // gitleaks:allow
    let with = |stdin: Option<&str>| ScriptCall { injected: serde_json::json!({"api_key": secret, "token": "t"}).as_object().cloned().unwrap(),
                                                  ..call(&s, serde_json::json!({"depth": "3"}), stdin) };
    // a denial, so the denial is noted too
    let _fake = fake(1, "", "Operation not permitted");
    let out = run(&plain(), with(Some("own input\n")), true);
    let out_bare = run(&plain(), with(None), true);
    let calls = test_seam::calls();
    // declaration order, then the script's own stdin unchanged; the line even with none of its own
    assert_eq!(calls[0].stdin.as_deref(), Some(format!("{{\"token\":\"t\",\"api_key\":\"{secret}\"}}\nown input\n").as_str()));
    assert_eq!(calls[1].stdin.as_deref(), Some(format!("{{\"token\":\"t\",\"api_key\":\"{secret}\"}}\n").as_str()));
    let noted = take_denials().join("\n");
    for (place, text) in [("argv", calls[0].argv.join(" ")), ("env", format!("{:?}", calls[0].env)), ("denials", noted),
                          ("result", out), ("result without stdin", out_bare)] {
        assert!(!text.contains(secret), "the credential leaked into the {place}: {text}");
    }
}

#[test]
fn a_call_with_wrong_credentials_is_refused_naming_no_value_and_spawns_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = script(&greet(&dir, "#!/bin/sh\n"), 600);
    s.injected = vec![tps::scripts::InjectedArgument { name: "api_key".into(), source: "credentials/b".into() }];
    let _fake = fake(0, "ran", "");
    let creds = |v: serde_json::Value| ScriptCall { injected: v.as_object().cloned().unwrap(), ..call(&s, serde_json::json!({}), None) };
    let missing = run(&plain(), creds(serde_json::json!({})), false);
    assert!(missing.contains("needs the injected credential 'api_key'"), "{missing}");
    let extra = run(&plain(), creds(serde_json::json!({"api_key": "s3cret", "other": "s3cret"})), false);
    assert!(extra.contains("declares no injected argument 'other'") && !extra.contains("s3cret"), "{extra}");
    let typed = run(&plain(), creds(serde_json::json!({"api_key": 5})), false);
    assert!(typed.contains("must be a string"), "{typed}");
    assert!(test_seam::calls().is_empty(), "a refused call must spawn nothing");
    // a built-in is called by its own name: through run-*-script it is refused, with or without credentials
    let mut builtin = s.clone();
    builtin.builtin = true;
    let out = run(&plain(), ScriptCall { injected: serde_json::json!({"api_key": "k"}).as_object().cloned().unwrap(),
                                         ..call(&builtin, serde_json::json!({}), None) }, false);
    assert!(out.starts_with("error: ") && out.contains(" is a built-in tool --- call it as "), "{out}");
    builtin.injected.clear();
    let out = run(&plain(), call(&builtin, serde_json::json!({}), None), false);
    assert!(out.contains("is a built-in tool --- call it as"), "{out}");
    assert!(test_seam::calls().is_empty(), "a refused call must spawn nothing");
    // and a script that declares none gets its own stdin exactly
    let plain_script = publishing(script(&greet(&dir, "#!/bin/sh\n"), 600), &[], true);
    run(&plain(), call(&plain_script, serde_json::json!({}), Some("just mine")), false);
    assert_eq!(test_seam::calls()[0].stdin.as_deref(), Some("just mine"));
}

#[test]
fn test_run_script_stdin_absent_means_eof() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\ncat\n"), 600);
    let _fake = fake(0, "ok", "");
    run(&plain(), call(&s, serde_json::json!({}), None), false);
    assert_eq!(test_seam::calls()[0].stdin, None);
}

#[test]
fn test_run_script_spawn_failure() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\necho hi\n"), 600);
    let _fake = test_seam::install(|_: &SpawnCall| Err(SpawnError::Io(std::io::Error::from_raw_os_error(libc::EPERM))));
    let out = run(&plain(), call(&s, serde_json::json!({}), None), false);
    assert!(out.contains("could not be spawned") && out.contains("sandbox denial or file permissions"), "{out}");
    assert_eq!(out, format!("error: {} could not be spawned (Operation not permitted) --- sandbox denial or file permissions",
                            s.path.display()));
}

#[test]
fn test_run_script_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\nsleep\n"), 5);
    let _fake = fake_timeout();
    assert_eq!(run(&plain(), call(&s, serde_json::json!({}), None), false), "error: script timed out after 5s");
}

#[test]
fn test_run_script_reports_exit_code_and_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let s = script(&greet(&dir, "#!/bin/sh\nexit 3\n"), 600);
    let _fake = fake(3, "", "boom");
    let result = run(&plain(), call(&s, serde_json::json!({}), None), false);
    assert!(result.contains("exit code: 3") && result.contains("boom"));
}

#[test]
fn run_script_and_shell_spawn_errors() {
    // the other spawn outcomes reach the runner as its errors
    let dir = tempfile::tempdir().unwrap();
    let s = publishing(script(&greet(&dir, "#!/bin/sh\n"), 600), &["x"], false);
    let _fake = test_seam::install(|c: &SpawnCall| {
        if c.argv.iter().any(|a| a == "abort" || a.ends_with("\nabort")) { Err(SpawnError::Aborted) } else { Err(SpawnError::Io(std::io::Error::from_raw_os_error(libc::ENOENT))) }
    });
    match run_script(&plain(), call(&s, serde_json::json!({}), None), false, None) {
        Err(CallError::Runner(m)) => assert_eq!(m, format!("FileNotFoundError: [Errno 2] No such file or directory: '{PYTHON}'")),
        _ => panic!("expected a runner error"),
    }
    assert!(matches!(run_script(&plain(), call(&s, serde_json::json!({"x": "abort"}), None), false, None), Err(CallError::Aborted)));
    assert!(matches!(run_shell(&plain(), "abort", 5, false, ".", None), Err(CallError::Aborted)));
    match run_shell(&plain(), "ls", 5, false, ".", None) {
        Err(CallError::Runner(m)) => assert_eq!(m, "FileNotFoundError: [Errno 2] No such file or directory: '/bin/bash'"),
        _ => panic!("expected a runner error"),
    }
    // no interpreter: the call's error, never a spawn
    let none = SessionPolicy { python: None, ..plain() };
    let out = run(&none, call(&s, serde_json::json!({}), None), false);
    assert!(out.starts_with("error: no python interpreter for "), "{out}");
    assert!(out.contains("[toolbox] python-path") && out.contains("uv python find --managed-python"), "{out}");
    assert!(out.contains("$(user-config)/microspace.local.toml") && out.contains("uv python install 3.14"), "{out}");
    assert!(!out.contains("PATH"), "{out}");
    assert_eq!(spawn_failure(&std::io::Error::from_raw_os_error(libc::EACCES), "/x"),
               "PermissionError: [Errno 13] Permission denied: '/x'");
    assert_eq!(spawn_failure(&std::io::Error::from_raw_os_error(libc::E2BIG), "/x"),
               "OSError: [Errno 7] Argument list too long: '/x'");
}

#[test]
fn builtin_scripts_run_as_the_toolbox_binary() {
    // a shipped tool is this binary's --builtin mode
    let mut s = script(Path::new("/x/read-file"), 120);
    s.builtin = true;
    s.name = "read-file".into();
    assert_eq!(script_argv(&plain(), &s, sv(&["--json"])).unwrap(), sv(&[&toolbox_exe().unwrap(), "--builtin", "read-file", "--json"]));
}

/// only a built-in is handed the network rules, and only the network ones
#[test]
fn builtins_alone_get_the_network_rules() {
    let rules = vec![SandboxRule::new("deny", "network").with_host("bad.example", None),
                     SandboxRule::new("allow", "files-read").with_path("/x/")];
    let p = policy(rules, None, &[]);
    let mut s = script(Path::new("/x/fetch-url"), 120);
    assert!(!script_env(&p, &s, true).contains_key(NETWORK_RULES_ENV));
    s.builtin = true;
    let given = script_env(&p, &s, true).remove(NETWORK_RULES_ENV).unwrap();
    assert!(given.contains("bad.example") && !given.contains("files-read"), "{given}");
    assert!(!child_env(&p, true).contains_key(NETWORK_RULES_ENV));
}

/// only the toolbox says a built-in runs on the host, and so walks its paths by fd: never a script, never a
/// sandboxed built-in, and never what the environment or [toolbox.env] brought
#[test]
fn only_an_unsandboxed_builtin_is_confined() {
    use crate::builtins::confined::ENV;
    let p = policy(vec![], None, &[(ENV, "1")]);
    let mut s = script(Path::new("/x/write-file"), 120);
    assert!(!script_env(&p, &s, false).contains_key(ENV), "a script");
    s.builtin = true;
    assert!(!script_env(&p, &s, true).contains_key(ENV), "a sandboxed built-in");
    assert_eq!(script_env(&p, &s, false).get(ENV).map(String::as_str), Some("1"));
    let plain = policy(vec![], None, &[]);
    assert_eq!(script_env(&plain, &s, false).get(ENV).map(String::as_str), Some("1"));
}

/// the declared links reach an unsandboxed built-in alone, as the `--links` JSON; none declared is an empty list
#[test]
fn declared_links_reach_only_an_unsandboxed_builtin() {
    use crate::builtins::confined::LINKS_ENV;
    let argv = |links: &[&str]| -> Vec<String> {
        let mut v = sv(&["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/nonexistent-ms"]);
        v.extend(links.iter().map(|s| s.to_string()));
        v
    };
    let none = SessionPolicy::from_argv(&argv(&[])).unwrap();
    assert!(none.links.is_empty());
    let given = SessionPolicy::from_argv(&argv(&["--links", r#"[{"path":"/a/l","target":"/a/d"}]"#])).unwrap();
    assert_eq!(given.links.len(), 1);
    assert!(SessionPolicy::from_argv(&argv(&["--links", r#"[{"path":"l","target":"/a/d"}]"#])).is_err());
    let mut s = script(Path::new("/x/read-file"), 120);
    assert!(!script_env(&given, &s, false).contains_key(LINKS_ENV), "a script");
    s.builtin = true;
    assert!(!script_env(&given, &s, true).contains_key(LINKS_ENV), "a sandboxed built-in");
    let env = script_env(&given, &s, false);
    assert!(env[LINKS_ENV].contains("/a/l"), "{env:?}");
    assert_eq!(script_env(&none, &s, false)[LINKS_ENV], "[]");
}

// --- the e2e sandbox proof (needs a REAL sandbox-exec) ---------------------------------

#[cfg(target_os = "macos")]
#[test]
fn outside_test_sandbox_exec_enforcement_end_to_end() {
    let ms = Microspace::new();
    let secret = ms.path("secret");
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(secret.join("key"), "s3cret\n").unwrap();
    // `*`, not `/`: a `/` rule compiles to the root node alone, so it would allow next to nothing
    let rules = vec![rule("deny", "files-read", &format!("{}/", secret.display())), rule("allow", "files-*", "*")];
    let p = policy(rules, None, &[]);
    let ok = shell(&p, "echo fine", 30, true);
    assert!(ok.contains("exit code: 0") && ok.contains("fine"), "{ok}");
    let denied = shell(&p, &format!("cat {}", secret.join("key").display()), 30, true);
    assert!(!denied.contains("s3cret") && denied.contains("EPERM"), "{denied}");
}

#[cfg(target_os = "macos")]
#[test]
fn outside_a_wildcard_decides_where_it_stands_in_the_chain() {
    let ms = Microspace::new();
    let secret = ms.path("secret");
    std::fs::create_dir(&secret).unwrap();
    let key = secret.join("key");
    std::fs::write(&key, "s3cret\n").unwrap();
    let deny = rule("deny", "files-read", &format!("{}/", secret.display()));
    // the ranking: an unfiltered allow emitted last (the chain's first rule) still loses to a
    // path-filtered deny emitted before it --- the seatbelt is last-match-wins only among its kind
    let ranked = format!("{}(allow file-read*)\n(allow file-write*)\n", seatbelt_profile(&policy(vec![deny.clone()], None, &[])).unwrap());
    let raw = std::process::Command::new(SANDBOX_EXEC).args(["-p", &ranked, "/bin/cat"]).arg(&key).output().unwrap();
    assert!(!raw.status.success() && !String::from_utf8_lossy(&raw.stdout).contains("s3cret"), "{raw:?}");
    // so the compiler drops what the wildcard shadows, and the chain's order decides
    let p = policy(vec![rule("allow", "files-*", "*"), deny.clone()], None, &[]);
    let read = shell(&p, &format!("cat {}", key.display()), 30, true);
    assert!(read.contains("exit code: 0") && read.contains("s3cret"), "{read}");
    // and a path rule ahead of the wildcard still wins
    let p = policy(vec![deny, rule("allow", "files-*", "*")], None, &[]);
    let denied = shell(&p, &format!("cat {}", key.display()), 30, true);
    assert!(!denied.contains("s3cret") && denied.contains("EPERM"), "{denied}");
}

#[cfg(target_os = "macos")]
#[test]
fn outside_a_pattern_deny_refuses_the_paths_its_regex_matches_under_the_kernel() {
    let ms = Microspace::new();
    let conv = ms.path("pkg/.agent/conversation");
    std::fs::create_dir_all(&conv).unwrap();
    for name in ["mica.lock", "cache.json", "claude-session", "micaXlock", "other.json"] {
        std::fs::write(conv.join(name), "old\n").unwrap();
    }
    // a package's live-state rule as an example of a pattern, then a wildcard allow of every write
    let p = policy(vec![pattern_deny("files-write", LIVE_STATE), rule("allow", "files-*", "*")], None, &[]);
    let write = |name: &str| shell(&p, &format!("echo new > {}/{name}", conv.display()), 30, true);
    // the real configs' shape: the deny ahead of a path allow (a filtered subpath), which the deny must outrank
    let root = format!("{}/", ms.root.display());
    let ranked = policy(vec![pattern_deny("files-write", LIVE_STATE), rule("allow", "files-*", &root)], None, &[]);
    for name in ["mica.lock", "cache.json", "claude-session"] {
        let out = shell(&ranked, &format!("echo new > {}/{name}", conv.display()), 30, true);
        assert!(out.contains("EPERM") || out.contains("Operation not permitted"), "ranked {name}: {out}");
        assert_eq!(std::fs::read_to_string(conv.join(name)).unwrap(), "old\n", "ranked {name}");
    }
    let out = shell(&ranked, &format!("echo new > {}/other.json", conv.display()), 30, true);
    assert!(out.contains("exit code: 0"), "ranked other.json: {out}");
    std::fs::write(conv.join("other.json"), "old\n").unwrap();
    // and the allow ahead of the deny wins: the deny is shadowed, as first-match-wins says
    let shadowed = policy(vec![rule("allow", "files-*", &root), pattern_deny("files-write", LIVE_STATE)], None, &[]);
    let out = shell(&shadowed, &format!("echo new > {}/mica.lock", conv.display()), 30, true);
    assert!(out.contains("exit code: 0"), "shadowed: {out}");
    assert_eq!(std::fs::read_to_string(conv.join("mica.lock")).unwrap(), "new\n");
    std::fs::write(conv.join("mica.lock"), "old\n").unwrap();
    for name in ["mica.lock", "cache.json", "claude-session"] {
        let out = write(name);
        assert!(out.contains("EPERM") || out.contains("Operation not permitted"), "{name}: {out}");
        assert_eq!(std::fs::read_to_string(conv.join(name)).unwrap(), "old\n", "{name}");
    }
    // the dot is escaped (not "any character"), and the rest of the package stays writable
    for name in ["micaXlock", "other.json"] {
        let out = write(name);
        assert!(out.contains("exit code: 0"), "{name}: {out}");
        assert_eq!(std::fs::read_to_string(conv.join(name)).unwrap(), "new\n", "{name}");
    }
    // the deny is for writes: the live state still reads
    let read = shell(&p, &format!("cat {}/mica.lock", conv.display()), 30, true);
    assert!(read.contains("exit code: 0") && read.contains("old"), "{read}");
    // a scope narrows it: the same regex, scoped to another folder, denies nothing here
    std::fs::create_dir(ms.path("elsewhere")).unwrap();
    let scoped = rule("deny", "files-write", "elsewhere/").with_pattern(LIVE_STATE);
    let p = policy(vec![scoped, rule("allow", "files-*", "*")], None, &[]);
    let out = shell(&p, &format!("echo new > {}/mica.lock", conv.display()), 30, true);
    assert!(out.contains("exit code: 0"), "{out}");
}

/// a command's output says the kernel refused it (the write failed, whatever the message)
fn refused(out: &str) -> bool {
    !out.contains("exit code: 0") && (out.contains("EPERM") || out.contains("Operation not permitted"))
}

/// the built-in rules (fx-microprotocol 7.0.0) ahead of a wildcard allow of every write, as the harness chains them
fn builtin_chain(ms: &Microspace) -> SessionPolicy {
    std::fs::create_dir_all(ms.path(".microspace")).unwrap();
    let mut rules = tps::toolbox_config::builtin_rules(&ms.path(".microspace"));
    rules.push(rule("allow", "files-*", "*"));
    policy(rules, None, &[])
}

/// the built-in rules, under the kernel (the pk-mito-2 checks): nothing sandboxed writes at or under a `*.agent`, in any letter
/// case, through a link or at any depth, with no `tmp/` exception, while reads and look-alike names stay open
#[cfg(target_os = "macos")]
#[test]
fn outside_the_built_in_rules_refuse_every_write_at_or_under_an_agent_package_under_the_kernel() {
    let ms = Microspace::new();
    let p = builtin_chain(&ms);
    // packages as the harness (unsandboxed) makes them: at the root, deep down, and under `tmp/`
    for dir in ["x.agent/conversation", "docs/deep/y.agent", "tmp/t.agent", "other"] {
        std::fs::create_dir_all(ms.path(dir)).unwrap();
    }
    let files = ["x.agent/agent.json", "x.agent/conversation/log", "docs/deep/y.agent/agent.json", "tmp/t.agent/f"];
    for file in files {
        std::fs::write(ms.path(file), "old\n").unwrap();
    }
    let unchanged = |what: &str| for file in files {
        assert_eq!(std::fs::read_to_string(ms.path(file)).unwrap(), "old\n", "{what}: {file}");
    };
    // a write to a file, a new file, a deeper new folder, at every depth, and under `tmp/` (no exception)
    for file in files {
        let out = shell(&p, &format!("echo new > {}", file), 30, true);
        assert!(refused(&out), "{file}: {out}");
    }
    for fresh in ["x.agent/new", "x.agent/conversation/new", "docs/deep/y.agent/new", "tmp/t.agent/new"] {
        let out = shell(&p, &format!("echo new > {fresh}"), 30, true);
        assert!(refused(&out), "{fresh}: {out}");
        assert!(!ms.path(fresh).exists(), "{fresh}");
    }
    let out = shell(&p, "mkdir x.agent/conversation/sub", 30, true);
    assert!(refused(&out), "{out}");
    // any letter case: the volume folds it, and the pattern has to as well
    for spelled in ["x.AGENT/agent.json", "X.Agent/agent.json", "x.agent/CONVERSATION/log"] {
        let out = shell(&p, &format!("echo new > {spelled}"), 30, true);
        assert!(refused(&out), "{spelled}: {out}");
    }
    // a link round the front door: a path the sandbox may write, resolved by the kernel into a package
    std::os::unix::fs::symlink(ms.path("x.agent"), ms.path("tmp/l")).unwrap();
    std::os::unix::fs::symlink(ms.path("docs/deep/y.agent/agent.json"), ms.path("other/lf")).unwrap();
    for through in ["tmp/l/agent.json", "tmp/l/new", "other/lf"] {
        let out = shell(&p, &format!("echo new > {through}"), 30, true);
        assert!(refused(&out), "{through}: {out}");
    }
    // `x/../` and `./` spellings are resolved before the match
    let out = shell(&p, "echo new > other/../x.agent/agent.json", 30, true);
    assert!(refused(&out), "{out}");
    // the attack: a hard link made out of a package, then written by its outside name. Whichever step the kernel refuses, the
    // package's file must still read `old`; if it allows both, this fails and shows the hole
    let linked = shell(&p, "ln x.agent/agent.json other/h", 30, true);
    let written = shell(&p, "echo new > other/h", 30, true);
    assert_eq!(std::fs::read_to_string(ms.path("x.agent/agent.json")).unwrap(), "old\n", "ln: {linked}; write: {written}");
    // a hard link in a package to a file outside it: written by its in-package name, it is refused
    std::fs::write(ms.path("other/f"), "old\n").unwrap();
    std::fs::hard_link(ms.path("other/f"), ms.path("x.agent/h")).unwrap();
    let out = shell(&p, "echo new > x.agent/h", 30, true);
    assert!(refused(&out), "{out}");
    assert_eq!(std::fs::read_to_string(ms.path("other/f")).unwrap(), "old\n");
    // the package itself: making one (a folder, a file, a link), renaming one away or onto a name, deleting one
    for command in ["mkdir z.agent", "mkdir Z.AGENT", "touch w.agent", "ln -s other v.agent", "mkdir other/n.agent", "mkdir tmp/m.agent",
                    "mv x.agent moved", "mv docs/deep/y.agent other/y2", "mv other q.agent", "rm -rf x.agent", "rm x.agent/agent.json",
                    "rm -rf tmp/t.agent"] {
        let out = shell(&p, command, 30, true);
        assert!(refused(&out), "{command}: {out}");
    }
    for gone in ["z.agent", "w.agent", "v.agent", "other/n.agent", "tmp/m.agent", "moved", "other/y2", "q.agent"] {
        assert!(!ms.path(gone).exists(), "{gone}");
    }
    unchanged("after the refusals");
    // reads of a package stay open, as the normal rules say (a listing and a file)
    let out = shell(&p, "ls -l x.agent && cat x.agent/agent.json", 30, true);
    assert!(out.contains("exit code: 0") && out.contains("old"), "{out}");
    // look-alike names are not packages: a longer suffix (the test suffix among them), a name that only contains it
    for like in ["x.agentish", "x.agent-test", "agent", "xagent"] {
        let out = shell(&p, &format!("mkdir {like} && echo new > {like}/f && cat {like}/f"), 30, true);
        assert!(out.contains("exit code: 0") && out.contains("new"), "{like}: {out}");
    }
    // and the rest of the microspace stays writable, `tmp/` included
    let out = shell(&p, "echo new > other/ok && echo new > tmp/ok", 30, true);
    assert!(out.contains("exit code: 0"), "{out}");
}

/// the built-in rules still guard the old store and the config folder (unchanged by 7.0.0), beside the package rule
#[cfg(target_os = "macos")]
#[test]
fn outside_the_built_in_rules_still_refuse_the_old_store_and_the_config_folder_under_the_kernel() {
    let ms = Microspace::new();
    let p = builtin_chain(&ms);
    std::fs::create_dir_all(ms.path(".microspace/agents")).unwrap();
    std::fs::write(ms.path(".microspace/agents/a"), "old\n").unwrap();
    for command in ["echo new > .microspace/agents/a", "echo new > .microspace/agents/b", "mkdir .microspace/agents/d", "mv .microspace moved",
                    "echo new > .Microspace/Agents/a"] {
        let out = shell(&p, command, 30, true);
        assert!(!out.contains("exit code: 0"), "{command}: {out}");
    }
    assert_eq!(std::fs::read_to_string(ms.path(".microspace/agents/a")).unwrap(), "old\n");
    assert!(!ms.path("moved").exists());
}

/// the forms the portable subset allows (fx-microprotocol 6.12.0), each with a path it matches and one it does not
const PORTABLE_FORMS: &[(&str, &str, &str)] = &[
    (r"/f\.log$", "f.log", "fXlog"),
    (r"/sub\/g$", "sub/g", "sub/gg"),
    (r"/h[^/]+\.tmp$", "hq.tmp", "h/q.tmp"),
    (r"/k[]a]$", "ka", "kb"),
    (r"/m(a|b)$", "mb", "mc"),
    // escaped: the kernel reads an unescaped `{2}` as literal text, not a count (found 2026-11-27)
    (r"/n\{2\}o$", "n{2}o", "nno"),
    (r"/(p|q+)\*\?$", "qq*?", "r*?"),
    // each operator on its own, so that a kernel reading one of them differently (as it does `{2}`) fails by name
    (r"/ab+c$", "abbc", "ac"),
    (r"/de?f$", "df", "deef"),
    (r"/gh*i$", "ghhi", "gxi"),
    (r"/j.k$", "jXk", "jk"),
    (r"/r[a-c]$", "rb", "rd"),
    (r"/s[^a]$", "sb", "sa"),
    (r"/par\(en\)$", "par(en)", "paren"),
    (r"^/.*/caret$", "caret", "caretx"),
    // each escape on its own, so that an escape the kernel reads differently (as an operator, say) fails by name
    (r"/t\+u$", "t+u", "ttu"),
    (r"/v\|w$", "v|w", "vw"),
    (r"/x\[y$", "x[y", "xy"),
    (r"/z\^a$", "z^a", "za"),
    (r"/b\$c$", "b$c", "bc"),
    (r"/d\\e$", "d\\e", "de"),
];

#[test]
fn each_form_of_the_portable_subset_is_accepted_and_goes_into_the_profile_as_written() {
    for (pattern, matched, _) in PORTABLE_FORMS {
        let rule = pattern_deny("files-write", pattern);
        assert_eq!(pattern_refusal(0, &rule), Ok(()), "{pattern} ({matched})");
        assert_eq!(compile(&[rule], None), format!("(deny file-write*\n  (regex #\"{pattern}\"))\n"), "{pattern}");
    }
}

#[test]
fn what_the_portable_subset_leaves_out_is_refused() {
    for pattern in [r"a\d", r"(?i)a", r"a+*", r"a|", r"()", r"[[:alpha:]]", r"[a&&b]", r"[a--b]", r"[a\]b]", "caf\u{e9}", "", "a\"b"] {
        assert!(pattern_refusal(0, &pattern_deny("files-write", pattern)).is_err(), "{pattern:?} was accepted");
    }
}

#[test]
fn an_unescaped_brace_is_refused_since_the_kernel_reads_it_as_text_and_the_regex_crate_as_a_count() {
    for pattern in [r"/n{2}o$", r"/n{2,}o$", r"/a}$", r"/[a]{2}$", r"/a\\{2}$"] {
        // refused by the subset (fx-microprotocol 6.14.0), and the message names the rule
        let err = pattern_refusal(0, &pattern_deny("files-write", pattern)).unwrap_err();
        assert!(err.contains("unescaped") && err.contains("sandbox rule 1"), "{pattern:?}: {err}");
    }
    // escaped, or inside a bracket expression, a brace is literal in both engines
    for pattern in [r"/n\{2\}o$", r"/a\}$", r"/[{}]$", r"/[^{]a$", r"/[]{]$", r"/a\\\{$"] {
        assert_eq!(pattern_refusal(0, &pattern_deny("files-write", pattern)), Ok(()), "{pattern:?}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn outside_each_form_of_the_portable_subset_denies_what_it_matches_under_the_kernel() {
    let ms = Microspace::new();
    let dir = ms.path("forms");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::create_dir_all(dir.join("h")).unwrap();
    let rules: Vec<SandboxRule> = PORTABLE_FORMS.iter().map(|(pattern, _, _)| pattern_deny("files-write", pattern)).collect();
    let p = policy([rules, vec![rule("allow", "files-*", "*")]].concat(), None, &[]);
    for (pattern, matched, other) in PORTABLE_FORMS {
        for (name, denied) in [(matched, true), (other, false)] {
            let file = dir.join(name);
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&file, "old\n").unwrap();
            let out = shell(&p, &format!("echo new > '{}'", file.display()), 30, true);
            let now = std::fs::read_to_string(&file).unwrap();
            if denied {
                assert!(out.contains("EPERM") || out.contains("Operation not permitted"), "{pattern} should deny {name}: {out}");
                assert_eq!(now, "old\n", "{pattern} {name}");
            } else {
                assert!(out.contains("exit code: 0") && now == "new\n", "{pattern} should leave {name}: {out}");
            }
        }
    }
}

/// a Unix socket bound, connected to and accepted on, and a line sent through it (perl is in every macOS)
const SOCKET_ROUNDTRIP: &str = r#"perl -MIO::Socket::UNIX -e 'my $p = shift; my $s = IO::Socket::UNIX->new(Local => $p, Listen => 1) or die "bind: $!\n"; my $c = IO::Socket::UNIX->new(Peer => $p) or die "connect: $!\n"; my $a = $s->accept; print $c "hello\n"; $c->flush; print "got ", scalar <$a>; unlink $p'"#;

/// a connect to the socket at the path given, and what the kernel said
const CONNECT_PERL: &str = r#"perl -MIO::Socket::UNIX -e 'print IO::Socket::UNIX->new(Peer => shift) ? "connected\n" : "connect: $!\n"'"#;

/// opening a terminal's slave by name, then TIOCSTI (a byte typed into its input)
const OPEN_TTY_PERL: &str = r#"perl -e 'open(my $t, "+<", shift) or do { print "open: $!\n"; exit }; print "opened\n"; my $byte = "x"; print ioctl($t, 0x80017472, $byte) ? "TIOCSTI worked\n" : "TIOCSTI: $!\n"'"#;

/// one of the user's other terminals, made outside the sandbox: its master and slave descriptors, and the slave's name
fn foreign_tty() -> (libc::c_int, libc::c_int, String) {
    let (mut master, mut slave) = (0, 0);
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: the out-pointers are locals, and the name buffer is larger than the 64 bytes openpty documents
    let made = unsafe { libc::openpty(&mut master, &mut slave, name.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()) };
    assert_eq!(made, 0, "openpty");
    // SAFETY: openpty wrote a NUL-terminated name
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned();
    (master, slave, name)
}

/// a pseudo-terminal pair, made by `script` (it runs the command on one)
const PTY_RUN: &str = "/usr/bin/script -q /dev/null echo on-a-pty";

/// the sockets' path is limited to 104 bytes (`sun_path`): a long `$(tmp)/` is what limits a test here, so the
/// directories are named for brevity, and a path that does not fit is a failure of the test's setting
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_opens_a_pty_and_uses_unix_sockets_under_its_directory_only() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("s")).unwrap();
    std::fs::create_dir(ms.path("o")).unwrap();
    let (inside, outside) = (ms.path("s/k"), ms.path("o/k"));
    assert!(inside.as_os_str().len() < 100, "{}", inside.display());
    // what the shipped defaults say of files, in short: everything readable, and writes only where a test needs them
    // (a blanket write rule would open every terminal's slave by itself, with no `pty` rule at all)
    let files = || vec![rule("allow", "files-read", "*"), rule("allow", "files-write", "s/"), rule("allow", "files-write", "o/")];
    let socket = |p: &SessionPolicy, at: &Path| shell(p, &format!("{SOCKET_ROUNDTRIP} {}", at.display()), 30, true);

    // by default neither works: the kernel says refused
    let bare = policy(files(), None, &[]);
    let run = shell(&bare, PTY_RUN, 30, true);
    assert!(!run.contains("on-a-pty"), "{run}");
    let run = socket(&bare, &inside);
    assert!(run.contains("bind: Operation not permitted"), "{run}");

    // allowed: a pty opens, and a socket under the directory works, one outside it is refused
    let allowed = policy([vec![SandboxRule::new("allow", "pty"), rule("allow", "unix-sockets", "s/")], files()].concat(), None, &[]);
    let run = shell(&allowed, PTY_RUN, 30, true);
    assert!(run.contains("on-a-pty"), "{run}");
    let run = socket(&allowed, &inside);
    assert!(run.contains("exit code: 0") && run.contains("got hello"), "{run}");
    let run = socket(&allowed, &outside);
    assert!(run.contains("bind: Operation not permitted") && !run.contains("got hello"), "{run}");

    // a deny ahead of the allow wins: nothing opens
    let denied = policy([vec![SandboxRule::new("deny", "pty"), rule("deny", "unix-sockets", "s/"),
                              SandboxRule::new("allow", "pty"), rule("allow", "unix-sockets", "s/")], files()].concat(), None, &[]);
    assert!(!shell(&denied, PTY_RUN, 30, true).contains("on-a-pty"));
    assert!(socket(&denied, &inside).contains("bind: Operation not permitted"));

    // a connect (not a bind) to a socket made outside the sandbox: in the directory it works; outside it, and through
    // a symlink in the directory that points outside it, it is refused --- the kernel judges the resolved path
    let listen = |at: &Path| std::os::unix::net::UnixListener::bind(at).unwrap();
    let (_near, _far) = (listen(&ms.path("s/c")), listen(&outside));
    std::os::unix::fs::symlink(&outside, ms.path("s/link")).unwrap();
    let connect = |at: &Path| shell(&allowed, &format!("{CONNECT_PERL} {}", at.display()), 30, true);
    assert!(connect(&ms.path("s/c")).contains("connected"));
    assert!(connect(&outside).contains("connect: Operation not permitted"));
    assert!(connect(&ms.path("s/link")).contains("connect: Operation not permitted"));

    // `pty` is as wide as the terminals of the user: the slave of any pty is opened by name, and the kernel cannot tell
    // the command's own from another's. What a command may do with one it does not own: open it, but not TIOCSTI input
    // into it (XNU refuses that to a process whose controlling terminal it is not). A deny first keeps every one closed
    let (master, slave, tty) = foreign_tty();
    let open_it = |p: &SessionPolicy| shell(p, &format!("{OPEN_TTY_PERL} {tty}"), 30, true);
    let run = open_it(&allowed);
    assert!(run.contains("opened") && !run.contains("TIOCSTI worked"), "{run}");
    let run = open_it(&denied);
    assert!(run.contains("open: Operation not permitted") && !run.contains("opened"), "{run}");
    let run = open_it(&bare);
    assert!(run.contains("open: Operation not permitted"), "{run}");
    // SAFETY: both descriptors are this test's own, from openpty
    unsafe {
        libc::close(slave);
        libc::close(master);
    }

    // the network stays closed: a connect to an outside host is refused, whatever else is allowed
    let tcp = r#"perl -MIO::Socket::INET -e 'IO::Socket::INET->new(PeerAddr => "93.184.216.34:80", Timeout => 3) or print "refused: $!\n"'"#;
    assert!(shell(&allowed, tcp, 30, true).contains("refused: Operation not permitted"));
}

#[test]
fn outside_sandboxed_run_shell_starts_in_the_working_directory_and_reports_the_final_one() {
    let ms = Microspace::new();
    std::fs::create_dir_all(ms.path("docs/fixtures")).unwrap();
    // everything allowed (`*`; a `/` rule is the root node alone): a shell that can't read its
    // parents would warn from getcwd on stderr
    let p = policy(vec![rule("allow", "files-*", "*")], None, &[]);
    let run = shell_in(&p, "pwd -P\ncd fixtures", 30, true, "docs");
    assert!(run.result.contains(&format!("--- stdout ---\n{}", ms.path("docs").display())), "{}", run.result);
    assert!(!run.result.contains("--- stderr ---"), "{}", run.result);
    assert_eq!(run.final_dir, FinalDir::Inside("docs/fixtures".into()));
    let run = shell_in(&p, "cd /", 30, true, ".");
    assert_eq!(run.final_dir, FinalDir::Outside("/".into()));
}

// --- the sandbox-failure log -----------------------------------------------------------

/// a denied call's command and denial are one debug line, target `sandbox`: the command cut at 200 characters
#[test]
fn test_a_denial_is_a_debug_line_with_the_command_cut() {
    let long = "sh -c 'long command'".repeat(40);
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), microprotocol_log::Options::new(microprotocol_log::Level::Debug));
    tracing::subscriber::with_default(subscriber, || log_denial(&long, "denied"));
    let text = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    let line = text.trim();
    assert!(line.contains(" debug pid ") && line.contains(" sandbox: sh -c"), "{line}");
    let command = line.split(" sandbox: ").nth(1).unwrap().rsplit_once(" | ").unwrap().0;
    assert_eq!(command.chars().count(), 200);
    // at info, nothing
    let quiet = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(quiet.path(), microprotocol_log::Options::new(microprotocol_log::Level::Info));
    tracing::subscriber::with_default(subscriber, || log_denial(&long, "denied"));
    assert!(!quiet.path().join("current.log").exists());
}

#[test]
fn test_denial_lines_read_stderr_wording_only() {
    assert_eq!(denial_lines("warn\nls: x: Operation not permitted\n"), vec!["ls: x: Operation not permitted"]);
    assert_eq!(denial_lines("PermissionError: [Errno 1] nope"), vec!["PermissionError: [Errno 1] nope"]);
    assert!(denial_lines("this is not permitted by policy").is_empty());
    // zsh writes its own errors with a lower-case first letter
    assert_eq!(denial_lines("zsh:1: operation not permitted: /a/b"), vec!["zsh:1: operation not permitted: /a/b"]);
}

/// a sandboxed run that failed with a kernel denial notes the lines for the reply (the ones the log gets); no other run does
#[test]
fn test_a_denied_sandboxed_run_notes_its_lines_for_the_reply() {
    let done = |code: i32, stderr: &str| Completed { argv: vec![], code, stdout: String::new(), stderr: stderr.into() };
    finalize(&done(1, "warn\nls: x: Operation not permitted\n"), true, "ls x");
    assert_eq!(take_denials(), ["ls: x: Operation not permitted"]);
    assert!(take_denials().is_empty(), "taken once");
    // zsh's own wording (a redirection or a cd) is a denial too
    finalize(&done(1, "zsh:1: operation not permitted: /a/audit.log\n"), true, "echo x >> /a/audit.log");
    assert_eq!(take_denials(), ["zsh:1: operation not permitted: /a/audit.log"]);
    // unsandboxed, or a success, is no denial of the sandbox's
    finalize(&done(1, "ls: x: Operation not permitted"), false, "ls x");
    finalize(&done(0, "ls: x: Operation not permitted"), true, "ls x");
    assert!(take_denials().is_empty());
    // a flood is capped, in count and in the length of a line
    let flood: Vec<String> = (0..60).map(|i| format!("{i} {}: Operation not permitted", "p".repeat(400))).collect();
    finalize(&done(1, &flood.join("\n")), true, "cmd");
    let noted = take_denials();
    assert_eq!(noted.len(), DENIALS_MAX);
    assert!(noted.iter().all(|l| l.chars().count() <= DENIAL_LINE_MAX));
}

/// a macromail tool's denial names the denied path and the likely cause, and never suggests an unsandboxed retry
#[test]
fn test_a_denied_mail_tool_gets_no_unsandboxed_retry_hint() {
    let done = |stderr: &str| Completed { argv: vec![], code: 1, stdout: String::new(), stderr: stderr.into() };
    let stderr = "PermissionError: [Errno 1] Operation not permitted: '/ms/.microspace/mail/inbox'";
    let mail = finalize(&done(stderr), true, "/skills/unsafe-scripts/mail-read.py --new");
    take_denials();
    assert!(mail.contains("/ms/.microspace/mail/inbox") && mail.contains("started before an fx-microskills install"), "{mail}");
    assert!(mail.contains("fx-macromail through run-shell") && mail.contains("tell the human"), "{mail}");
    assert!(!mail.contains("retry once") && !mail.contains("unsandboxed: true"), "{mail}");
    // any other tool keeps the old hint
    let other = finalize(&done(stderr), true, "/skills/unsafe-scripts/release-gate.py");
    take_denials();
    assert!(other.contains("retry once with run-shell with unsandboxed: true"), "{other}");
}

#[test]
fn test_not_permitted_on_stdout_is_not_a_denial() {
    let _ms = Microspace::new();
    let _fake = fake(1, "test failed: Operation not permitted", "");
    assert!(!shell(&plain(), "cargo test", 60, true).contains("(note: this failed with EPERM"));
    assert!(take_denials().is_empty());
}

/// the denial is noted for the reply (and logged as a debug line), and the old sandbox-failures.log is not written
#[test]
fn test_a_denied_call_writes_no_old_failures_file() {
    let ms = Microspace::new();
    let _fake = fake(1, "", "ls: Operation not permitted");
    shell(&plain(), "ls /etc/root-only", 60, true);
    assert_eq!(take_denials(), ["ls: Operation not permitted"]);
    assert!(!ms.old_failures_log().exists());
}

#[test]
fn test_a_failure_unless_sandboxed_is_no_denial() {
    let _ms = Microspace::new();
    let _fake = fake(1, "", "something odd: not permitted here");
    shell(&plain(), "plain failure", 60, false);
    assert!(take_denials().is_empty());
}

#[test]
fn test_a_denied_script_is_noted_for_the_reply() {
    let _ms = Microspace::new();
    let _fake = fake(1, "", "Operation not permitted");
    let s = publishing(script(Path::new("/tools/scan.py"), 600), &["depth"], false);
    run(&plain(), call(&s, serde_json::json!({"depth": "3"}), None), true);
    assert_eq!(take_denials(), ["Operation not permitted"]);
}

// --- unit cases ------------------------------------------------------------

fn rule_at(action: &str, op: &str, path: Option<&str>) -> SandboxRule {
    match path {
        Some(path) => rule(action, op, path),
        None => SandboxRule::new(action, op),
    }
}

#[test]
fn compiles_in_reverse() {
    let dir = tempfile::tempdir().unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    let d = format!("{}/", dir.path().display());
    let rules = vec![rule_at("deny", "files-read", Some(&d)), rule_at("allow", "files-*", Some("*")),
                     SandboxRule::new("allow", "network").with_host("*", None), rule_at("allow", "files-read", Some("/"))];
    let compiled = compile(&rules, Some(4242));
    // the files-read `/` rule is shadowed by the wildcard ahead of it: dropped
    let expected = format!(
        "(allow network-outbound (remote ip \"localhost:4242\"))\n\
         (allow file-read*)\n(allow file-write*)\n(deny file-read*\n  (literal \"{r}\"))\n(deny file-read*\n  (subpath \"{r}/\"))\n",
        r = real.display());
    assert_eq!(compiled, expected);
    assert_eq!(compile(&[SandboxRule::new("allow", "network").with_host("*", None)], None), "");
    assert_eq!(compile(&[SandboxRule::new("deny", "*")], None),
               "(deny file-read*)\n(deny file-write*)\n(deny network*)\n");
    assert_eq!(compile(&[SandboxRule::new("deny", "*")], Some(1)), "(deny file-read*)\n(deny file-write*)\n");
}

#[test]
fn policy_params() {
    let argv: Vec<String> = ["--rules", "[]", "--env", "{\"A\": \"1\"}", "--shell", "/bin/sh", "--microspace", "/m",
                             "--proxy-port", "99", "--open-proxy-port", "98"].iter().map(|s| s.to_string()).collect();
    let p = SessionPolicy::from_argv(&argv).unwrap();
    assert_eq!(p.env["A"], "1");
    assert_eq!((p.proxy_port, p.open_proxy_port), (Some(99), Some(98)));
    assert!(SessionPolicy::from_argv(&argv[..4]).unwrap_err().contains("missing toolbox parameter(s): --shell, --microspace"));
    let bad: Vec<String> = vec!["--evil".into(), "x".into()];
    assert_eq!(SessionPolicy::from_argv(&bad).unwrap_err(), "unexpected toolbox parameter '--evil'");
}

#[test]
fn proxy_env_composition() {
    let policy = SessionPolicy { rules: vec![], env: BTreeMap::from([("BASH_ENV".into(), "x".into())]),
                                 shell: "/bin/bash".into(), microspace: "/".into(), proxy_port: Some(7), open_proxy_port: None,
                                 python: None, file_mode: None, links: vec![], env_lists: pass_all() };
    let env = child_env(&policy, true);
    assert_eq!(env["https_proxy"], "http://127.0.0.1:7");
    assert_eq!(env["ALL_PROXY"], "http://127.0.0.1:7");
    assert!(!env.contains_key("BASH_ENV"));
}

#[test]
fn shell_runs_unsandboxed() {
    let policy = SessionPolicy { rules: vec![], env: BTreeMap::new(), shell: "/bin/bash".into(), microspace: "/".into(),
                                 proxy_port: None, open_proxy_port: None, python: None, file_mode: None, links: vec![], env_lists: pass_all() };
    let out = run_shell(&policy, "echo one\nfalse\necho two", 10, false, ".", None).ok().unwrap();
    assert!(out.result.contains("exit code: 1") && out.result.contains("one") && !out.result.contains("two"), "{}", out.result);
    assert_eq!(out.final_dir, FinalDir::Inside(".".into()));
    let out = run_shell(&policy, "sleep 5", 1, false, ".", None).ok().unwrap();
    assert_eq!(out.result, "error: command timed out after 1s");
    assert_eq!(out.final_dir, FinalDir::Unknown);
}

// --- run-shell's working directory -----------------------------------------------------

#[test]
fn shell_script_cds_in_then_traps_the_report() {
    let script = shell_script(Path::new("/ms/it's here"), "ls", "MK");
    assert_eq!(script, "cd -- '/ms/it'\\''s here' || exit\ntrap 'printf \"%s%s%s\" MK \"$(pwd -P)\" MK >&2' EXIT\nls");
    assert!(shell_script(Path::new("/ms"), "a\nb", "MK").ends_with("EXIT\ntrap 'exit $?' ERR\na\nb"));
}

#[test]
fn take_report_cuts_out_the_last_report_only() {
    let mut stderr = "warn\nMK/fakeMK and more\nMK/ms/docsMK".to_string();
    assert_eq!(take_report(&mut stderr, "MK").as_deref(), Some("/ms/docs"));
    assert_eq!(stderr, "warn\nMK/fakeMK and more\n");
    let mut bare = "no newline at the endMK/msMK".to_string();
    assert_eq!(take_report(&mut bare, "MK").as_deref(), Some("/ms"));
    assert_eq!(bare, "no newline at the end");
    for unreported in ["", "plain", "halfMK/ms"] {
        let mut stderr = unreported.to_string();
        assert_eq!(take_report(&mut stderr, "MK"), None, "{unreported:?}");
        assert_eq!(stderr, unreported);
    }
}

#[test]
fn final_dir_is_inside_outside_or_unknown() {
    let root = Path::new("/ms");
    assert_eq!(final_dir(root, Some("/ms")), FinalDir::Inside(".".into()));
    assert_eq!(final_dir(root, Some("/ms/docs/x")), FinalDir::Inside("docs/x".into()));
    assert_eq!(final_dir(root, Some("/msx")), FinalDir::Outside("/msx".into()));
    assert_eq!(final_dir(root, Some("/tmp")), FinalDir::Outside("/tmp".into()));
    assert_eq!(final_dir(root, Some("")), FinalDir::Unknown);
    assert_eq!(final_dir(root, None), FinalDir::Unknown);
}

#[test]
fn start_dir_falls_back_to_the_root_with_a_note() {
    let ms = Microspace::new();
    std::fs::create_dir_all(ms.path("docs/x")).unwrap();
    assert_eq!(start_dir(&ms.root, "docs/x"), (ms.path("docs/x"), None));
    assert_eq!(start_dir(&ms.root, "."), (ms.root.clone(), None));
    let (dir, note) = start_dir(&ms.root, "gone");
    assert_eq!(dir, ms.root);
    assert_eq!(note.unwrap(), "(note: the working directory $/gone/ is not a directory any more, so this ran at $/)");
}

#[test]
fn run_shell_fake_spawn_keeps_unreported_stderr_and_names_the_start_dir() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("docs")).unwrap();
    let _fake = fake(0, "out", "err");
    let run = shell_in(&plain(), "ls", 60, false, "docs");
    assert_eq!(run.final_dir, FinalDir::Unknown);
    assert!(run.result.starts_with(&format!("cwd: {}\nexit code: 0", ms.path("docs").display())), "{}", run.result);
    assert!(run.result.ends_with("--- stderr ---\nerr"), "{}", run.result);
    assert!(last_argv().last().unwrap().starts_with(&format!("cd -- '{}' || exit\n", ms.path("docs").display())));
}

#[test]
fn run_shell_starts_in_the_working_directory_and_reports_the_final_one() {
    let ms = Microspace::new();
    std::fs::create_dir_all(ms.path("docs/fixtures")).unwrap();
    for sh in [real_bash(), with_shell("/bin/zsh"), with_shell("/bin/sh")] {
        let run = shell_in(&sh, "pwd -P", 10, false, "docs");
        assert!(run.result.contains(&format!("--- stdout ---\n{}", ms.path("docs").display())), "{}: {}", sh.shell, run.result);
        assert!(!run.result.contains("__mica_cwd_") && !run.result.contains("stderr"), "{}: {}", sh.shell, run.result);
        assert_eq!(run.final_dir, FinalDir::Inside("docs".into()), "{}", sh.shell);

        let run = shell_in(&sh, "cd fixtures\necho moved", 10, false, "docs");
        assert_eq!(run.final_dir, FinalDir::Inside("docs/fixtures".into()), "{}", sh.shell);
        let run = shell_in(&sh, "cd ..", 10, false, "docs");
        assert_eq!(run.final_dir, FinalDir::Inside(".".into()), "{}", sh.shell);
    }
}

#[test]
fn run_shell_reports_a_final_directory_outside_the_microspace() {
    let ms = Microspace::new();
    let outside = std::fs::canonicalize(ms.root.parent().unwrap()).unwrap();
    let run = shell_in(&real_bash(), "cd ..", 10, false, ".");
    assert_eq!(run.final_dir, FinalDir::Outside(outside.to_string_lossy().into_owned()));
}

#[test]
fn run_shell_report_leaves_exit_code_and_streams_alone() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("docs")).unwrap();
    let run = shell_in(&real_bash(), "printf 'no newline' >&2; cd docs; exit 3", 10, false, ".");
    assert!(run.result.contains("exit code: 3") && run.result.ends_with("--- stderr ---\nno newline"), "{}", run.result);
    assert_eq!(run.final_dir, FinalDir::Inside("docs".into()));
    // the multi-line ERR trap's exit is the EXIT trap's exit too
    let run = shell_in(&real_bash(), "cd docs\nfalse\necho never", 10, false, ".");
    assert!(run.result.contains("exit code: 1") && !run.result.contains("never"), "{}", run.result);
    assert_eq!(run.final_dir, FinalDir::Inside("docs".into()));
}

#[test]
fn run_shell_final_directory_unknown_when_the_shell_execs_away() {
    let _ms = Microspace::new();
    let run = shell_in(&real_bash(), "exec true", 10, false, ".");
    assert!(run.result.contains("exit code: 0"), "{}", run.result);
    assert_eq!(run.final_dir, FinalDir::Unknown);
}

#[test]
fn run_shell_in_a_vanished_directory_runs_at_the_root_and_says_so() {
    let ms = Microspace::new();
    let run = shell_in(&real_bash(), "pwd -P", 10, false, "gone");
    assert!(run.result.contains(&format!("--- stdout ---\n{}", ms.root.display())), "{}", run.result);
    assert!(run.result.ends_with("(note: the working directory $/gone/ is not a directory any more, so this ran at $/)"));
    assert_eq!(run.final_dir, FinalDir::Inside(".".into()));
}

// --- run-shell's short variables and the `$/` hint -------------------------------------

#[test]
fn run_shell_sets_ms_alone_in_every_shell_sandboxed_or_not() {
    let ms = Microspace::new();
    for sandboxed in [false, true] {
        let _fake = fake(0, "", "");
        shell(&plain(), "true", 10, sandboxed);
        let env = test_seam::calls().last().unwrap().env.clone();
        assert_eq!(env["MS"], ms.root.to_string_lossy(), "sandboxed {sandboxed}");
        assert!(!env.contains_key("MS_TMP"), "sandboxed {sandboxed}: {env:?}");
    }
}

#[test]
fn ms_overrides_an_outside_value_and_no_ms_tmp_comes_from_outside_or_from_the_conversations_tmp() {
    let ms = Microspace::new();
    let _fake = fake(0, "", "");
    let sess = policy(vec![], None, &[("MICA_CONVERSATION_TMP", "/w/tmp/20261116-abc/"), ("MS", "/elsewhere")]);
    shell(&sess, "true", 10, false);
    let env = test_seam::calls().last().unwrap().env.clone();
    assert_eq!(env["MS"], ms.root.to_string_lossy());
    assert!(!env.contains_key("MS_TMP"), "{env:?}");
}

#[test]
fn a_real_shell_sees_ms_and_no_ms_tmp() {
    let ms = Microspace::new();
    let sess = SessionPolicy { env: [("MICA_CONVERSATION_TMP".to_string(), "/w/tmp/x/".to_string())].into(), ..real_bash() };
    let run = shell_in(&sess, "echo \"$MS|${MS_TMP-unset}\"", 10, false, ".");
    assert!(run.result.contains(&format!("{}|unset", ms.root.display())), "{}", run.result);
    assert!(!run.result.contains("hint"), "{}", run.result);
}

#[test]
fn a_dollar_slash_at_the_start_of_a_word_is_a_slip() {
    for command in [
        "$/docs/x", "ls $/docs", "ls\t$/docs", "echo a\ncat $/x", "cat \"$/x\"", "cat '$/x'", "F=$/x cat", "cat ($/x)", "cd $/",
        "echo $/",
    ] {
        assert!(dollar_slash_slip(command), "{command:?}");
    }
}

#[test]
fn a_dollar_slash_inside_a_word_or_no_dollar_slash_is_no_slip() {
    for command in [
        "echo a$/b", "sed 's/a$/b/' f", "grep 'x$/' f", "ls $(tmp)/x", "ls $MS/x", "echo $$/x", "ls ~/x", "ls /", "echo $",
        "echo $(pwd)/x", "", "$",
    ] {
        assert!(!dollar_slash_slip(command), "{command:?}");
    }
}

#[test]
fn a_slipped_command_still_runs_unchanged_and_its_result_carries_one_hint_line() {
    let _ms = Microspace::new();
    let _fake = fake(0, "out", "");
    let run = shell_in(&plain(), "ls $/docs", 10, false, ".");
    assert!(last_argv().last().unwrap().ends_with("\nls $/docs"));
    assert!(run.result.ends_with(&format!("\n{DOLLAR_SLASH_HINT}")), "{}", run.result);
    assert_eq!(run.result.matches("hint").count(), 1, "{}", run.result);
    assert_eq!(
        DOLLAR_SLASH_HINT,
        "(hint: `$/` is the file tools' notation, not the shell's: in a command use a relative path or `$MS/`.)"
    );
    // the sandboxed form gets it too; a command without the slip gets none
    let run = shell_in(&plain(), "ls $/docs", 10, true, ".");
    assert!(run.result.ends_with(DOLLAR_SLASH_HINT), "{}", run.result);
    let run = shell_in(&plain(), "ls $MS/docs", 10, false, ".");
    assert!(!run.result.contains("hint"), "{}", run.result);
}

// --- run-shell under zsh ---------------------------------------------------------------

#[test]
fn zsh_stops_a_multiline_run_at_the_first_failing_top_level_command() {
    let _ms = Microspace::new();
    let zsh = with_shell("/bin/zsh");
    let result = shell(&zsh, "echo one\nfalse\necho three", 60, false);
    assert!(result.contains("one") && !result.contains("three") && result.contains("exit code: 1"), "{result}");
    let command = ["if false; then echo no; fi", "while false; do echo no; done", "false && echo never", "echo survived"].join("\n");
    let result = shell(&zsh, &command, 60, false);
    assert!(result.contains("survived") && result.contains("exit code: 0"), "{result}");
    let result = shell(&zsh, "echo one\nfor i in 1 2; do false; done\necho nope", 60, false);
    assert!(result.contains("one") && !result.contains("nope") && result.contains("exit code: 1"), "{result}");
}

#[test]
fn zsh_reports_the_final_directory_and_the_exit_code_and_times_out() {
    let ms = Microspace::new();
    std::fs::create_dir_all(ms.path("docs/fixtures")).unwrap();
    let zsh = with_shell("/bin/zsh");
    let run = shell_in(&zsh, "pwd -P\ncd fixtures\nexit 3", 30, false, "docs");
    assert!(run.result.contains("exit code: 3"), "{}", run.result);
    assert_eq!(run.final_dir, FinalDir::Inside("docs/fixtures".into()));
    let run = shell_in(&zsh, "cd /", 30, false, ".");
    assert_eq!(run.final_dir, FinalDir::Outside("/".into()));
    assert_eq!(shell(&zsh, "sleep 30", 1, false), "error: command timed out after 1s");
}

#[test]
fn zsh_keeps_the_path_it_is_passed() {
    let _ms = Microspace::new();
    let mut zsh = with_shell("/bin/zsh");
    let start = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
    zsh.env.insert("PATH".into(), start.into());
    let result = shell(&zsh, "print -r -- $PATH", 30, false);
    assert!(result.trim_end().ends_with(&format!("--- stdout ---\n{start}")), "{result}");
}

/// the audit log's folder is write-fenced from every sandboxed command, whatever the chain allows (reads are
/// as the chain has them): the fence comes after the chain's rules (the last match wins), beside the Chrome
/// broker's
#[test]
fn the_audit_log_folder_is_write_fenced_after_the_rules_so_no_rule_opens_it() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let profile = seatbelt_profile(&policy(vec![rule("allow", "files-write", "d/")], None, &[])).unwrap();
    let dir = audit_fence_dir().unwrap();
    assert!(dir.ends_with("/audit") && std::path::Path::new(&dir).is_absolute(), "{dir}");
    let fence = format!("(deny file-write* (subpath \"{dir}\"))");
    assert!(!profile.contains(&format!("(deny file-read* file-write* (subpath \"{dir}\"))")), "not fenced against reads: {profile}");
    let at = |needle: &str| profile.find(needle).unwrap_or_else(|| panic!("{needle}: {profile}"));
    assert_eq!(profile.matches(&fence).count(), 1, "{profile}");
    assert!(at(&format!("(subpath \"{}/d/\")", ms.root.display())) < at(&fence), "the chain's rules come first");
    let chrome = format!("(deny file-read* file-write* (subpath \"{}\"))", crate::chrome::resolved_paths().dir.display());
    assert!(at(&chrome) < at(&fence), "beside the Chrome broker's fence, which comes first");
    assert!(!profile.contains("{{AUDIT_DIR}}"));
}

#[test]
fn the_audit_folder_is_the_state_folder_resolved_then_audit() {
    let state = microprotocol_util::realpath(&microprotocol_util::locations::state_dir());
    assert_eq!(audit_fence_dir().unwrap(), state.join("audit").to_string_lossy());
    assert_eq!(microprotocol_util::audit::audit_dir().file_name(), Some(std::ffi::OsStr::new("audit")), "the writers' folder is the one fenced");
}

/// the installer's `current` link, under the kernel, in a temp `$HOME` (never the real share folder): even under a rule
/// allowing every write, a sandboxed command can't re-point or remove `current`, or move the share folder or a folder
/// above it, while writes inside the release folder it leads to stay open
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_repoint_the_current_link_or_move_its_folders_under_the_kernel() {
    let mut ms = Microspace::new();
    let home = ms.path("home");
    let share = home.join(".local/share/fx-microskills");
    std::fs::create_dir_all(share.join("v1")).unwrap();
    std::fs::create_dir_all(share.join("v2")).unwrap();
    std::fs::write(share.join("v1/f"), "old\n").unwrap();
    std::os::unix::fs::symlink(share.join("v1"), share.join("current")).unwrap();
    ms.set_env(&[("HOME", Some(home.to_str().unwrap()))]);
    let p = builtin_chain(&ms);
    let (share, current) = (share.display().to_string(), share.join("current").display().to_string());
    let still_v1 = || assert_eq!(std::fs::read_link(&current).unwrap(), std::path::Path::new(&share).join("v1"));
    for command in [format!("ln -sfn {share}/v2 {current}"), format!("rm {current}"), format!("rm -f {current}"),
                    format!("mv {current} {share}/moved"), format!("mv {share} {share}.old"),
                    format!("mv {home}/.local/share {home}/.local/share.old", home = home.display())] {
        let out = shell(&p, &command, 30, true);
        assert!(refused(&out), "{command}: {out}");
        still_v1();
    }
    assert!(share_exists(&share), "the share folder stays");
    // a write inside the release folder it leads to is untouched
    let out = shell(&p, &format!("echo new > {current}/f"), 30, true);
    assert!(out.contains("exit code: 0"), "{out}");
    assert_eq!(std::fs::read_to_string(std::path::Path::new(&share).join("v1/f")).unwrap(), "new\n");
}

/// the `last-known-good` link beside `current`, same setup: it doesn't exist until the seed runs, so a sandboxed command
/// can't plant it first; once there, it can't be re-pointed or removed
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_plant_or_repoint_the_last_known_good_link_under_the_kernel() {
    let mut ms = Microspace::new();
    let home = ms.path("home");
    let share = home.join(".local/share/fx-microskills");
    std::fs::create_dir_all(share.join("v1")).unwrap();
    std::fs::create_dir_all(share.join("v2")).unwrap();
    ms.set_env(&[("HOME", Some(home.to_str().unwrap()))]);
    let p = builtin_chain(&ms);
    let (share, link) = (share.display().to_string(), share.join("last-known-good"));
    let planted = link.display().to_string();
    // not there yet: a plant is refused and nothing is created
    let out = shell(&p, &format!("ln -s {share}/v2 {planted}"), 30, true);
    assert!(refused(&out), "{out}");
    assert!(std::fs::symlink_metadata(&link).is_err(), "nothing was created");
    // there (made on the host, as the seed would): it can't be re-pointed or removed
    std::os::unix::fs::symlink(std::path::Path::new(&share).join("v1"), &link).unwrap();
    for command in [format!("ln -sfn {share}/v2 {planted}"), format!("rm {planted}"), format!("rm -f {planted}"),
                    format!("mv {planted} {share}/moved")] {
        let out = shell(&p, &command, 30, true);
        assert!(refused(&out), "{command}: {out}");
        assert_eq!(std::fs::read_link(&link).unwrap(), std::path::Path::new(&share).join("v1"), "{command}");
    }
}

#[cfg(target_os = "macos")]
fn share_exists(share: &str) -> bool {
    std::path::Path::new(share).join("v1").is_dir()
}

/// the folders above a fenced one are denied by their own entry (a literal), up to and including `$HOME` when
/// the fenced folder is under it, so a rename of any of them can't carry the fenced folder away
#[test]
fn the_folders_above_a_fence_are_denied_up_to_home() {
    let home = microprotocol_util::realpath(&microprotocol_util::locations::home_dir());
    let (state, chrome) = (home.join(".local/state/fx-agents"), home.join(".local/state/fx-agents/chrome"));
    let rules = fence_ancestors(&[state.join("audit").to_str().unwrap(), chrome.to_str().unwrap()]).unwrap();
    let denied: Vec<String> = rules.lines().map(str::to_string).collect();
    let literal = |p: &std::path::Path| format!("(deny file-write* (literal \"{}\"))", p.display());
    for above in [state.clone(), home.join(".local/state"), home.join(".local"), home.clone()] {
        assert!(denied.contains(&literal(&above)), "{above:?} in {rules}");
    }
    // the fenced folders themselves are the fence's, and nothing above home is touched
    assert!(!denied.contains(&literal(&state.join("audit"))) && !denied.contains(&literal(&chrome)), "{rules}");
    assert!(!denied.contains(&literal(home.parent().unwrap())), "{rules}");
    assert_eq!(denied.len(), 4, "each once: {rules}");
    assert!(rules.lines().all(|l| l.starts_with("(deny file-write* (literal \"") && l.ends_with("\"))")), "{rules}");
}

#[test]
fn a_state_folder_outside_home_has_its_folders_above_a_fence_go_up_to_the_root_but_not_the_root() {
    let rules = fence_ancestors(&["/zz-not-home/a/b/audit"]).unwrap();
    let denied: Vec<&str> = rules.lines().collect();
    assert_eq!(denied, ["(deny file-write* (literal \"/zz-not-home\"))",
                        "(deny file-write* (literal \"/zz-not-home/a\"))",
                        "(deny file-write* (literal \"/zz-not-home/a/b\"))"]);
    assert!(fence_ancestors(&["/a\"b/c/audit"]).unwrap_err().contains("seatbelt metacharacters"));
}

#[test]
fn the_profile_denies_the_folders_above_both_fences() {
    let profile = seatbelt_profile(&plain()).unwrap();
    let audit = audit_fence_dir().unwrap();
    let above = std::path::Path::new(&audit).parent().unwrap();
    let chrome = crate::chrome::resolved_paths().dir;
    let (fence, literal) = (format!("(deny file-write* (subpath \"{audit}\"))"), format!("(deny file-write* (literal \"{}\"))", above.display()));
    assert_eq!(profile.matches(&literal).count(), 1, "once, though both fences are below it: {profile}");
    assert!(profile.find(&fence).unwrap() < profile.find(&literal).unwrap(), "after the fences, so after the chain: {profile}");
    assert!(chrome.starts_with(above), "the Chrome broker's folder is beside the log's: {chrome:?}");
    assert!(!profile.contains("{{"));
}

/// FXMacroscope's audit anchor folder is fenced against writes (not reads) after the chain's rules, so no rule opens it
#[test]
fn the_audit_anchor_folder_is_write_fenced_after_the_rules() {
    let ms = Microspace::new();
    std::fs::create_dir(ms.path("d")).unwrap();
    let profile = seatbelt_profile(&policy(vec![rule("allow", "files-write", "d/")], None, &[])).unwrap();
    let dir = anchor_fence_dir().unwrap();
    let fence = format!("(deny file-write* (subpath \"{dir}\"))");
    let at = |needle: &str| profile.find(needle).unwrap_or_else(|| panic!("{needle}: {profile}"));
    assert_eq!(profile.matches(&fence).count(), 1, "{profile}");
    assert!(at(&format!("(subpath \"{}/d/\")", ms.root.display())) < at(&fence), "the chain's rules come first");
    let audit = format!("(deny file-write* (subpath \"{}\"))", audit_fence_dir().unwrap());
    assert!(at(&audit) < at(&fence), "beside the audit log's fence");
    assert!(!profile.contains(&format!("(deny file-read* file-write* (subpath \"{dir}\"))")), "reads stay as the chain has them");
    // the folders above it are denied by their own entry, after it
    let above = std::path::Path::new(&dir).parent().unwrap();
    let literal = format!("(deny file-write* (literal \"{}\"))", above.display());
    assert!(at(&fence) < at(&literal), "{profile}");
    assert!(!profile.contains("{{"));
}

#[test]
fn the_audit_anchor_folder_is_fx_macroscope_beside_the_suites_state_folder() {
    let ms = Microspace::new();
    let state = microprotocol_util::realpath(&microprotocol_util::locations::state_dir());
    let dir = anchor_fence_dir().unwrap();
    assert_eq!(dir, state.parent().unwrap().join("fx-macroscope").to_string_lossy());
    assert_eq!(state.parent().unwrap(), std::fs::canonicalize(&ms.state).unwrap(), "under $XDG_STATE_HOME");
    assert_ne!(dir, state.to_string_lossy(), "not the suite's own state folder, which the harness programs write");
    assert!(std::path::Path::new(&dir).is_dir(), "made, so the fence names a folder that is there");
}

/// the folder is made and then resolved itself: a symlink already at that name comes out as its target, so the
/// fence names the real folder; and a folder of another case, which the case-insensitive disk takes for the same
/// one, comes out as the spelling on disk
#[test]
fn the_audit_anchor_folder_is_resolved_itself_a_symlink_or_another_case_comes_out_as_the_real_folder() {
    let ms = Microspace::new();
    let state = std::fs::canonicalize(&ms.state).unwrap();
    let real = state.join("elsewhere");
    std::fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, state.join("fx-macroscope")).unwrap();
    assert_eq!(anchor_fence_dir().unwrap(), real.to_string_lossy(), "the symlink's target");
    std::fs::remove_file(state.join("fx-macroscope")).unwrap();

    // a folder made as typed in another case: only where the disk is case-insensitive (macOS's default) does
    // the name `fx-macroscope` find it
    std::fs::create_dir(state.join("FX-Macroscope")).unwrap();
    if std::fs::metadata(state.join("fx-macroscope")).is_ok() {
        assert_eq!(anchor_fence_dir().unwrap(), state.join("FX-Macroscope").to_string_lossy(), "the on-disk spelling");
    }
}

/// the folder can't be made (a file is where the state base should be): the base resolved with the name joined,
/// as the audit log's fence does
#[test]
fn the_audit_anchor_folder_falls_back_to_the_unmade_path() {
    let ms = Microspace::new();
    let base = std::fs::canonicalize(&ms.state).unwrap().join("a-file");
    std::fs::write(&base, "x").unwrap();
    let mut ms = ms;
    ms.set_env(&[("XDG_STATE_HOME", Some(base.to_str().unwrap()))]);
    assert_eq!(anchor_fence_dir().unwrap(), base.join("fx-macroscope").to_string_lossy());
    assert!(!base.join("fx-macroscope").exists());
}

/// the fence is shared by every profile: one value for each placeholder
#[test]
fn a_fence_fills_the_placeholders_of_a_profile() {
    let _ms = Microspace::new();
    let fence = Fence::new(&[], &[]).unwrap();
    assert_eq!((fence.audit.clone(), fence.anchor.clone()), (audit_fence_dir().unwrap(), anchor_fence_dir().unwrap()));
    let filled = fence.apply("a {{AUDIT_DIR}} b {{ANCHOR_DIR}} c\n{{FENCE_ANCESTORS}}");
    assert!(filled.starts_with(&format!("a {} b {} c\n", fence.audit, fence.anchor)) && !filled.contains("{{"), "{filled}");
    let literal = |p: &std::path::Path| format!("(deny file-write* (literal \"{}\"))", p.display());
    for dir in [&fence.audit, &fence.anchor] {
        let above = std::path::Path::new(dir).parent().unwrap();
        assert!(fence.ancestors.contains(&literal(above)), "{dir}: {}", fence.ancestors);
    }
}

/// a link declared by its path alone is fenced, with the folders above it; a link with a target is not
#[test]
fn a_fence_denies_writes_to_each_path_only_link_and_the_folders_above_it() {
    let ms = Microspace::new();
    let base = std::fs::canonicalize(&ms.state).unwrap();
    let link = |path: String, target: Option<&str>| tps::links::DeclaredLink { path, target: target.map(str::to_string), within: None, secret: None };
    let links = [link(format!("{}/", base.join("cfg/rules").display()), None),
                 link(base.join("cfg/AGENTS.md").display().to_string(), Some("/x/AGENTS.md"))];
    let fence = Fence::new(&[], &links).unwrap();
    let literal = |p: std::path::PathBuf| format!("(deny file-write* (literal \"{}\"))", p.display());
    assert!(fence.ancestors.contains(&literal(base.join("cfg/rules"))), "{}", fence.ancestors);
    assert!(fence.ancestors.contains(&literal(base.join("cfg"))), "the folder above: {}", fence.ancestors);
    assert!(!fence.ancestors.contains(&literal(base.join("cfg/AGENTS.md"))), "a target-form link is not fenced: {}", fence.ancestors);
}

/// wow's `current` link (014537) is fenced in every profile too, with the folders above it, and once when declared as well
#[test]
fn a_fence_denies_writes_to_wows_current_link_and_the_folders_above_it() {
    let home = microprotocol_util::realpath(&microprotocol_util::locations::home_dir());
    let share = microprotocol_util::realpath(&home.join(".local/share/fx-agents/wow"));
    let literal = |p: std::path::PathBuf| format!("(deny file-write* (literal \"{}\"))", p.display());
    let fence = Fence::new(&[], &[]).unwrap();
    for denied in [share.join("current"), share.clone(), home.join(".local/share/fx-agents"), home.join(".local/share"), home.clone()] {
        assert!(fence.ancestors.contains(&literal(denied.clone())), "{denied:?} in {}", fence.ancestors);
    }
    assert_eq!(wow_current_fence_path(), share.join("current").display().to_string());
    let link = tps::links::DeclaredLink { path: format!("{}/", share.join("current").display()), target: None,
                                          within: Some(share.display().to_string()), secret: None };
    let fence = Fence::new(&[], &[link]).unwrap();
    assert_eq!(fence.ancestors.matches(&literal(share.join("current"))).count(), 1, "{}", fence.ancestors);
}

/// the installer's `current` link is fenced in every profile, declared or not, with the folders above it
#[test]
fn a_fence_denies_writes_to_the_installers_current_link_and_the_folders_above_it() {
    let home = microprotocol_util::realpath(&microprotocol_util::locations::home_dir());
    let share = microprotocol_util::realpath(&home.join(".local/share/fx-microskills"));
    let literal = |p: std::path::PathBuf| format!("(deny file-write* (literal \"{}\"))", p.display());
    let fence = Fence::new(&[], &[]).unwrap();
    for denied in [share.join("current"), share.join("last-known-good"), share.clone(), home.join(".local/share"), home.clone()] {
        assert!(fence.ancestors.contains(&literal(denied.clone())), "{denied:?} in {}", fence.ancestors);
    }
    // declared as well, it is fenced once
    let link = tps::links::DeclaredLink { path: format!("{}/", share.join("current").display()), target: None,
                                          within: Some(share.display().to_string()), secret: None };
    let fence = Fence::new(&[], &[link]).unwrap();
    assert_eq!(fence.ancestors.matches(&literal(share.join("current"))).count(), 1, "{}", fence.ancestors);
    // and so is the last-known-good link, which miha and mitp declare too
    let link = tps::links::DeclaredLink { path: format!("{}/", share.join("last-known-good").display()), target: None,
                                          within: Some(share.display().to_string()), secret: None };
    let fence = Fence::new(&[], &[link]).unwrap();
    assert_eq!(fence.ancestors.matches(&literal(share.join("last-known-good"))).count(), 1, "{}", fence.ancestors);
}

/// a path-only link with no folder and name to fence (`/`, or one ending in `..`) refuses the fence
#[test]
fn a_fence_refuses_a_path_only_link_it_cannot_split() {
    for path in ["/", "/a/.."] {
        let link = tps::links::DeclaredLink { path: path.to_string(), target: None, within: None, secret: None };
        let err = Fence::new(&[], &[link]).err().unwrap_or_default();
        assert!(err.contains("has no folder and name"), "{path}: {err}");
    }
}

fn parent(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn listed(default: &[&str]) -> SessionPolicy {
    let env_lists = tps::env_lists::EnvLists { default: default.iter().map(|s| s.to_string()).collect(), ..Default::default() };
    SessionPolicy { env_lists, ..plain() }
}

#[test]
fn sandboxed_child_gets_only_listed_names_and_keeps_identity() {
    let p = parent(&[("HOME", "/h"), ("FX_TEST_TOKEN", "t"), ("OTHER", "o"), ("MS", "/ms"), ("MICA_AGENT", "a"),
                     ("MICA_TRANSFER_DIR", "/x"), ("MICA_MICROSPACE_ROOT", "/ms"), ("DB", "postgres://u:pw@h/d")]);
    let env = child_env_of(&listed(&["HOME", "FX_TEST_TOKEN", "DB"]), true, p);
    assert_eq!(env["HOME"], "/h");
    assert!(!env.contains_key("OTHER"));
    assert!(!env.contains_key("FX_TEST_TOKEN"), "secret-shaped names are dropped unless the user names them");
    assert!(!env.contains_key("DB"), "a value with credentials in a URL is dropped");
    for kept in ["MS", "MICA_AGENT", "MICA_TRANSFER_DIR", "MICA_MICROSPACE_ROOT"] {
        assert!(env.contains_key(kept), "{kept} is kept");
    }
}

#[test]
fn unsandboxed_child_keeps_the_whole_environment() {
    let p = parent(&[("OTHER", "o"), ("FX_TEST_TOKEN", "t")]);
    let env = child_env_of(&listed(&[]), false, p);
    assert_eq!(env["OTHER"], "o");
    assert_eq!(env["FX_TEST_TOKEN"], "t");
}

#[test]
fn toolbox_env_rows_apply_after_the_filter() {
    let mut p = listed(&[]);
    p.env.insert("ROW".into(), "r".into());
    let env = child_env_of(&p, true, parent(&[("OTHER", "o")]));
    assert_eq!(env["ROW"], "r");
    assert!(!env.contains_key("OTHER"));
}

#[test]
fn env_lists_flag_is_read() {
    let args: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/", "--env-lists", r#"{"default":["HOME"],"pass":[],"user_named":[]}"#]
        .iter().map(|s| s.to_string()).collect();
    let policy = SessionPolicy::from_argv(&args).unwrap();
    assert_eq!(policy.env_lists.default, vec!["HOME".to_string()]);
}

#[test]
fn child_env_carries_the_frozen_microspace_pairs_in_both_modes() {
    tpu::locations::freeze_microspace(Some("/"));
    let pairs = tpu::locations::microspace_env_pairs();
    assert!(!pairs.is_empty());
    for sandboxed in [true, false] {
        let policy = SessionPolicy { env_lists: pass_all(), ..plain() };
        let env = child_env_of(&policy, sandboxed, std::collections::BTreeMap::new());
        for (name, value) in &pairs {
            assert_eq!(env.get(*name), Some(&value.to_string()), "{name} sandboxed={sandboxed}");
        }
    }
}

#[test]
fn a_moved_setting_prefers_its_key_then_the_old_variable() {
    let key = |k: Option<&str>, old: Option<&str>| key_or_old_variable(k.map(String::from), "[k]", "OLD", old.map(String::from));
    assert_eq!(key(Some("a"), Some("b")).as_deref(), Some("a"));
    assert_eq!(key(None, Some("b")).as_deref(), Some("b"));
    assert_eq!(key(None, Some("")), None);
    assert_eq!(key(None, None), None);
}

#[test]
fn the_transfer_dir_option_becomes_the_tool_row() {
    let args: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/", "--transfer-dir", "/the/dir"]
        .iter().map(|s| s.to_string()).collect();
    let policy = SessionPolicy::from_argv(&args).unwrap();
    assert_eq!(policy.env.get("MICA_TRANSFER_DIR").map(String::as_str), Some("/the/dir"));
}

#[test]
fn a_toolbox_given_no_env_lists_reads_the_users_tier() {
    let xdg = tempfile::tempdir().unwrap();
    let _env = crate::builtins::test_env::set(&[("XDG_CONFIG_HOME", Some(&xdg.path().to_string_lossy()))]);
    let config = tpu::locations::config_dir();
    std::fs::create_dir_all(&config).unwrap();
    let file = config.join("microspace.toml");
    std::fs::write(&file, "format  = \"fx-microspace-config\"\nversion = 2\n\n[toolbox]\nenv-default = [\"ONLY_THIS\"]\n").unwrap();
    let lists = env_lists_from_chain("/");
    assert_eq!(lists.default, vec!["ONLY_THIS".to_string()]);
    // a file that does not load: the empty lists, so a sandboxed child inherits nothing
    std::fs::write(&file, "this is [not toml").unwrap();
    let lists = env_lists_from_chain("/");
    assert!(lists.default.is_empty() && lists.pass.is_empty(), "{lists:?}");
}

#[test]
fn the_microspace_tmp_variable_is_kept_whatever_the_lists_say() {
    let parent: BTreeMap<String, String> = [("MICA_MICROSPACE_TMP".to_string(), "/ms/tmp".to_string())].into();
    let policy = SessionPolicy { env_lists: tps::env_lists::EnvLists { default: vec!["HOME".into()], ..Default::default() }, ..plain() };
    let env = child_env_of(&policy, true, parent);
    assert_eq!(env.get("MICA_MICROSPACE_TMP").map(String::as_str), Some("/ms/tmp"));
}


#[test]
fn a_script_starts_at_the_root_and_is_told_the_agents_directory_in_mica_cwd() {
    let root = canonical_root(&plain());
    let _fake = fake(0, "ok", "");
    let s = script(Path::new("/x/s.py"), 5);
    let at = |cwd: &str| {
        run(&plain(), ScriptCall { cwd: cwd.into(), ..call(&s, serde_json::json!({}), None) }, false);
        let last = test_seam::calls().pop().unwrap();
        (last.dir.clone(), last.env[CWD_ENV].clone())
    };
    // a folder below the root: lexical join, the root when the folder is gone
    assert_eq!(at("src"), (Some(root.clone()), root.join("src").to_string_lossy().into_owned()));
    // the root, and a folder that is gone: the root
    assert_eq!(at(".").1, root.to_string_lossy());
    assert_eq!(at("no/such/folder").1, root.to_string_lossy());
    for escaping in ["../x", "/etc", "docs/.."] {
        assert_eq!(at(escaping).1, root.to_string_lossy(), "{escaping}");
    }
    // an inherited one is dropped from every child env
    let env = child_env_of(&plain(), false, parent(&[(CWD_ENV, "/inherited")]));
    assert!(!env.contains_key(CWD_ENV));
}


#[test]
fn spawn_in_starts_in_the_folder_whatever_its_name_and_the_arguments() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap().join("a b'c");
    std::fs::create_dir(&dir).unwrap();
    let prog = tmp.path().join("show.sh");
    std::fs::write(&prog, "#!/bin/sh\npwd\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done\n").unwrap();
    std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
    let argv = sv(&[prog.to_str().unwrap(), "x y", "$HOME", "", "-n"]);
    let done = spawn_in(Some(&dir), &argv, None, Duration::from_secs(20), &BTreeMap::new(), None).unwrap();
    assert_eq!(done.code, 0, "{}", done.stderr);
    assert_eq!(done.stdout, format!("{}\n[x y]\n[$HOME]\n[]\n[-n]\n", dir.display()));
    // a program that can't start fails as a direct spawn does, not through sh's exit 126
    let missing = sv(&[tmp.path().join("none").to_str().unwrap()]);
    let Err(SpawnError::Io(e)) = spawn_in(Some(&dir), &missing, None, Duration::from_secs(5), &BTreeMap::new(), None) else { panic!() };
    assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    let plain_file = tmp.path().join("data");
    std::fs::write(&plain_file, "x").unwrap();
    let Err(SpawnError::Io(e)) = spawn_in(Some(&dir), &sv(&[plain_file.to_str().unwrap()]), None, Duration::from_secs(5), &BTreeMap::new(), None)
        else { panic!() };
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
}

/// the harnesses' fenced-set records are not writable from a sandboxed command, whatever the chain allows
#[test]
fn a_fence_denies_writes_to_the_fenced_set_records_folder() {
    let _ms = Microspace::new();
    let fence = Fence::new(&[], &[]).unwrap();
    assert_eq!(fence.records, records_fence_dir().unwrap());
    assert!(fence.records.ends_with("macroharness/fenced"), "{}", fence.records);
    assert!(fence.ancestors.contains(&format!("(deny file-write* (subpath \"{}\"))", fence.records)), "{}", fence.ancestors);
}

/// a profile fences the links it was given as well as the ones it loads
#[test]
fn the_links_a_profile_fences_keep_the_given_ones() {
    let ms = Microspace::new();
    let given = tps::links::DeclaredLink { path: "/x/rules/".into(), target: None, within: None, secret: None };
    let links = fence_links(&ms.root.display().to_string(), std::slice::from_ref(&given)).unwrap();
    assert_eq!(links.iter().filter(|l| **l == given).count(), 1);
}

/// a temporary `$HOME` with a folder `ln/` holding a link `l` to `t1` (`t2` beside it), and the user's tier-2 file
/// (`microspace.local.toml`, under a temporary `XDG_CONFIG_HOME`) declaring `~/ln/l` by its path alone when `declared`
fn path_only_fixture(ms: &mut Microspace, declared: bool) -> (PathBuf, PathBuf) {
    let home = ms.path("home");
    let (config, folder) = (ms.path("config"), home.join("ln"));
    std::fs::create_dir_all(config.join("fx-agents")).unwrap();
    std::fs::create_dir_all(&folder).unwrap();
    for name in ["t1", "t2"] {
        std::fs::write(folder.join(name), name).unwrap();
    }
    std::os::unix::fs::symlink(folder.join("t1"), folder.join("l")).unwrap();
    let table = if declared { "[toolbox.links]\n\"~/ln/l\" = {}\n" } else { "" };
    std::fs::write(config.join("fx-agents/microspace.local.toml"), format!("format = \"fx-microspace-config\"\nversion = 2\n{table}")).unwrap();
    ms.set_env(&[("HOME", Some(home.to_str().unwrap())), ("XDG_CONFIG_HOME", Some(config.to_str().unwrap()))]);
    (folder.clone(), folder.join("l"))
}

fn path_only(path: &std::path::Path) -> tps::links::DeclaredLink {
    tps::links::DeclaredLink { path: path.display().to_string(), target: None, within: None, secret: None }
}

/// under a chain allowing every write: the link can't be re-pointed, its folder can't be moved, a new file in it is written
#[cfg(target_os = "macos")]
fn assert_path_only_link_fenced(p: &SessionPolicy, folder: &std::path::Path, link: &std::path::Path) {
    let (folder_s, link_s) = (folder.display(), link.display());
    for command in [format!("ln -sfn {folder_s}/t2 {link_s}"), format!("mv {folder_s} {folder_s}.old")] {
        let out = shell(p, &command, 30, true);
        assert!(refused(&out), "{command}: {out}");
        assert_eq!(std::fs::read_link(link).unwrap(), folder.join("t1"), "{command}");
        assert!(folder.is_dir(), "{command}");
    }
    let out = shell(p, &format!("echo new > {folder_s}/new"), 30, true);
    assert!(out.contains("exit code: 0"), "{out}");
    assert_eq!(std::fs::read_to_string(folder.join("new")).unwrap(), "new\n");
}

#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_command_cannot_repoint_a_given_path_only_link_or_move_its_folder() {
    let mut ms = Microspace::new();
    let (folder, link) = path_only_fixture(&mut ms, false);
    let mut p = builtin_chain(&ms);
    p.links = vec![path_only(&link)];
    assert_path_only_link_fenced(&p, &folder, &link);
}

#[cfg(target_os = "macos")]
#[test]
fn outside_a_shell_started_with_no_links_still_fences_a_path_only_link_of_the_tier_2_file() {
    let mut ms = Microspace::new();
    let (folder, link) = path_only_fixture(&mut ms, true);
    let p = builtin_chain(&ms);
    assert!(p.links.is_empty(), "no --links");
    assert_path_only_link_fenced(&p, &folder, &link);
}

#[cfg(target_os = "macos")]
#[test]
fn outside_a_links_argument_that_leaves_out_a_loaded_entry_does_not_unfence_it() {
    let mut ms = Microspace::new();
    let (folder, link) = path_only_fixture(&mut ms, true);
    let mut p = builtin_chain(&ms);
    p.links = vec![path_only(&ms.path("elsewhere/l"))];
    assert_path_only_link_fenced(&p, &folder, &link);
}

#[test]
fn the_tools_follow_only_the_links_given_not_the_ones_the_fence_loads() {
    use crate::builtins::confined::LINKS_ENV;
    let mut ms = Microspace::new();
    let (_folder, link) = path_only_fixture(&mut ms, true);
    let root = ms.root.display().to_string();
    assert!(fence_links(&root, &[]).unwrap().contains(&path_only(&link)), "the fence loads it");
    let mut p = plain();
    p.links = vec![path_only(&ms.path("elsewhere/l"))];
    let mut s = script(Path::new("/x/read-file"), 120);
    s.builtin = true;
    let env = script_env(&p, &s, false);
    assert!(env[LINKS_ENV].contains("elsewhere") && !env[LINKS_ENV].contains(&link.display().to_string()), "{env:?}");
}

#[test]
fn the_editor_and_viewer_profiles_fence_a_tier_2_path_only_link_with_no_links_given() {
    let mut ms = Microspace::new();
    let (_folder, link) = path_only_fixture(&mut ms, true);
    let links = fence_links(&ms.root.display().to_string(), &[]).unwrap();
    let fence = format!("(deny file-write* (literal \"{}\"))", link.display());
    let editor = crate::editor::editor_profile(&[], &[], &links).unwrap();
    assert!(editor.contains(&fence), "{editor}");
    let viewer = crate::viewer::viewer_profile(&[], &links).unwrap();
    assert!(viewer.contains(&fence), "{viewer}");
}

/// the fenced-set records' folder can't be written from a sandboxed command under a chain that allows the state folder
#[cfg(target_os = "macos")]
#[test]
fn outside_a_sandboxed_write_to_the_fenced_set_records_folder_fails_under_a_chain_allowing_the_state_folder() {
    let ms = Microspace::new();
    let records = records_fence_dir().unwrap();
    let state = microprotocol_util::locations::state_dir();
    let mut rules = tps::toolbox_config::builtin_rules(&{ std::fs::create_dir_all(ms.path(".microspace")).unwrap(); ms.path(".microspace") });
    rules.push(rule("allow", "files-write", &format!("{}/", state.display())));
    let p = policy(rules, None, &[]);
    let out = shell(&p, &format!("echo x > {records}/f"), 30, true);
    assert!(refused(&out), "{out}");
    assert!(!std::path::Path::new(&records).join("f").exists());
    let out = shell(&p, &format!("echo x > {}/ok", state.display()), 30, true);
    assert!(out.contains("exit code: 0"), "the rest of the state folder is writable: {out}");
}

/// the toolbox's own level and agent go to a built-in alone: a script never gets them, even when the environment
/// the toolbox ran in (or [toolbox.env]) brought them
#[test]
fn only_a_builtin_is_given_the_log_level_and_agent() {
    let p = policy(vec![], None, &[("FX_LOG_LEVEL", "trace"), ("FX_LOG_AGENT", "evil/agent")]);
    let rows = [("FX_LOG_LEVEL", "debug".to_string()), ("FX_LOG_AGENT", "a/b".to_string())];
    let mut s = script(Path::new("/x/tool"), 120);
    for sandboxed in [true, false] {
        let env = script_env_logging(&p, &s, sandboxed, &rows);
        assert!(!env.contains_key("FX_LOG_LEVEL") && !env.contains_key("FX_LOG_AGENT"), "a script, sandboxed {sandboxed}");
    }
    s.builtin = true;
    let env = script_env_logging(&p, &s, true, &rows);
    assert_eq!((env["FX_LOG_LEVEL"].as_str(), env["FX_LOG_AGENT"].as_str()), ("debug", "a/b"), "the toolbox's, not the environment's");
    // a toolbox with no settings gives a built-in none of its own, and drops the environment's
    let env = script_env_logging(&p, &s, true, &[]);
    assert!(!env.contains_key("FX_LOG_LEVEL") && !env.contains_key("FX_LOG_AGENT"));
}
