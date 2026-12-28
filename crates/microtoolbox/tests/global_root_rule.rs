//! A global config rule naming the session's root (`$/`): it expands, as the
//! harness parses the global rules, to the frozen microspace root --- a real
//! microspace's, or an anonymous session's plain folder --- and the kernel
//! then grants reads there and nothing more. The chain mirrors the global
//! config's shape: a secrets deny, the `$/` read allow, a deny over the tree
//! holding the root (the `/Users/` deny), then read-everything-else.
//! In a folder with no `.microspace/`, `$(microspace-config)/` is its anonymous state dir
//! (fx-microprotocol 1.73.0's `find_microspace_dotdir`), in rules and in the
//! `MICA_MICROSPACE_DOTDIR` tools see.
//! macOS only: the kernel's `sandbox-exec` judges every access.

use std::path::Path;
use std::process::{Command, Stdio};
use std::io::Write;

use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// the global rules, as the harness parses them: `$/` expanded against the
/// frozen root, each path resolved once (`resolve_rules`)
fn global_chain(root: &Path, above: &Path) -> Vec<microprotocol_sandbox::policy::SandboxRule> {
    microprotocol_util::freeze_microspace(Some(&root.to_string_lossy()));
    let raw = json!([
        {"action": "deny",  "op": "files-*",    "path": "$/secret/"},
        {"action": "allow", "op": "files-read", "path": "$/"},
        {"action": "deny",  "op": "files-*",    "path": format!("{}/", above.display())},
        {"action": "allow", "op": "files-read", "path": "*"},
    ]);
    let rules = microprotocol_sandbox::policy::parse_sandbox_rules(Some(&raw), "global", None).unwrap();
    rules.into_iter().map(|rule| match rule.path.clone().filter(|p| p != "*") {
        Some(path) => {
            let (_, resolved) = microprotocol_sandbox::policy::resolve_rule_path(&path);
            rule.with_resolved(&resolved)
        }
        None => rule,
    }).collect()
}

/// one sandboxed run-shell under the chain, its result text
fn run_shell(root: &Path, chain: &[microprotocol_sandbox::policy::SandboxRule], command: &str) -> String {
    let mut child = Command::new(EXE)
        .args(["--rules", &microprotocol_sandbox::policy::rules_to_json(chain), "--env", "{}", "--shell", "/bin/sh",
               "--microspace", &root.to_string_lossy()])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    let request = json!({"protocol": 1, "tool": "run-shell", "args": {"command": command}});
    child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    reply["result"].as_str().unwrap_or_else(|| panic!("{reply} {}", String::from_utf8_lossy(&out.stderr))).to_string()
}

/// the root and its surroundings: a file inside, a secret inside, a file beside it
fn layout(anonymous: bool) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let above = dir.path().canonicalize().unwrap();
    let root = above.join("folder");
    std::fs::create_dir_all(root.join("secret")).unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    if !anonymous {
        std::fs::create_dir_all(root.join(".microspace")).unwrap();
    }
    std::fs::write(root.join("sub/inside.txt"), "INSIDE").unwrap();
    std::fs::write(root.join("secret/key.txt"), "KEY").unwrap();
    std::fs::write(above.join("beside.txt"), "BESIDE").unwrap();
    (dir, above, root)
}

fn check(anonymous: bool) {
    let (_dir, above, root) = layout(anonymous);
    let chain = global_chain(&root, &above);
    // `$/` became the root itself, a directory rule
    assert_eq!(chain[1].path.as_deref(), Some(format!("{}/", root.display()).as_str()), "{chain:?}");
    let command = format!(
        "cat sub/inside.txt || echo NO-INSIDE\n\
         cat {beside} || echo NO-BESIDE\n\
         cat secret/key.txt || echo NO-SECRET\n\
         (echo x > new.txt) 2>/dev/null || echo NO-WRITE",
        beside = above.join("beside.txt").display());
    let result = run_shell(&root, &chain, &command);
    assert!(result.contains("INSIDE") && !result.contains("NO-INSIDE"), "reads anything under the root: {result}");
    assert!(result.contains("NO-BESIDE") && !result.contains("\nBESIDE"), "nothing beside it: {result}");
    assert!(result.contains("NO-SECRET") && !result.contains("KEY"), "an earlier deny still wins: {result}");
    assert!(result.contains("NO-WRITE"), "read only: {result}");
    assert!(!root.join("new.txt").exists());
}

/// a folder with no `.microspace/`: `$(microspace-config)/` is its anonymous state dir, in a
/// rule and in the `MICA_MICROSPACE_DOTDIR` a sandboxed tool sees; a real
/// microspace's is its `.microspace/`
fn check_dotdir(anonymous: bool, state: &Path) {
    let (_dir, above, root) = layout(anonymous);
    let root_text = root.to_string_lossy().into_owned();
    let expected = if anonymous { microprotocol_util::anonymous_state_dir(&root_text) } else { root.join(".microspace") };
    assert_eq!(expected.starts_with(state), anonymous, "{}", expected.display());
    let mut chain = global_chain(&root, &above);
    let raw = json!([{"action": "allow", "op": "files-read", "path": "$(microspace-config)/rules/"}]);
    let dotdir_rule = microprotocol_sandbox::policy::parse_sandbox_rules(Some(&raw), "global", None).unwrap().remove(0);
    // the retired short form is refused, never read under another meaning
    let retired = json!([{"action": "allow", "op": "files-read", "path": "$$/rules/"}]);
    assert!(microprotocol_sandbox::policy::parse_sandbox_rules(Some(&retired), "global", None).is_err());
    assert_eq!(dotdir_rule.path, Some(format!("{}/rules/", expected.display())), "{dotdir_rule:?}");
    let (_, resolved) = microprotocol_sandbox::policy::resolve_rule_path(dotdir_rule.path.as_deref().unwrap());
    chain.insert(0, dotdir_rule.with_resolved(&resolved));
    let result = run_shell(&root, &chain, "echo \"dotdir=[$MICA_MICROSPACE_DOTDIR]\"");
    assert!(result.contains(&format!("dotdir=[{}]", expected.display())), "{result}");
}

#[test]
fn a_global_root_rule_grants_reads_in_a_real_microspace_and_an_anonymous_folder() {
    if !cfg!(target_os = "macos") {
        return;
    }
    // the anonymous state dirs go under a temp XDG_STATE_HOME, which the toolbox inherits
    let state = tempfile::tempdir().unwrap();
    let state_home = state.path().canonicalize().unwrap();
    std::env::set_var("XDG_STATE_HOME", &state_home);
    // one test, every root in turn: the frozen root is process-wide
    check(false);
    check(true);
    check_dotdir(false, &state_home);
    check_dotdir(true, &state_home);
}
