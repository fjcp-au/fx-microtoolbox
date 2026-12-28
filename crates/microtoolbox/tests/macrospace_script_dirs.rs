//! The macrospace's script folders (`$(macrospace-config)/{safe,unsafe,reported}-scripts/`, a tier
//! the toolbox loads through fx-microprotocol 7.3.0's `script_dirs`) are not writable from the
//! sandbox: the shipped `deny files-write $(macrospace)/` already covers them, so no new rule is
//! needed. The test shows it before the tier loads: a sandboxed run-shell writes in the microspace
//! and in no script folder of the macrospace above it.
//! macOS only: the kernel's `sandbox-exec` judges every access.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const EXE: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

/// the rules, in the shipped order: the microspace is writable, the macrospace above it is not
fn chain(macrospace: &Path, root: &Path) -> Vec<microprotocol_sandbox::policy::SandboxRule> {
    microprotocol_util::freeze_microspace(Some(&root.to_string_lossy()));
    let raw = json!([
        {"action": "allow", "op": "files-write", "path": format!("{}/", root.display())},
        {"action": "deny",  "op": "files-write", "path": format!("{}/", macrospace.display())},
        {"action": "allow", "op": "files-read",  "path": "*"},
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

#[test]
fn outside_a_sandboxed_run_cannot_write_in_the_macrospaces_script_folders() {
    if !cfg!(target_os = "macos") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let macrospace = dir.path().canonicalize().unwrap();
    let root = macrospace.join("ms");
    std::fs::create_dir_all(root.join(".microspace")).unwrap();
    for tier in ["safe-scripts", "unsafe-scripts", "reported-scripts"] {
        std::fs::create_dir_all(macrospace.join(".macrospace").join(tier)).unwrap();
    }
    let mut command = String::from("(echo x > ok.txt) 2>/dev/null && echo WROTE-MICROSPACE\n");
    for tier in ["safe-scripts", "unsafe-scripts", "reported-scripts"] {
        command.push_str(&format!("(echo x > {m}/.macrospace/{tier}/new.py) 2>/dev/null || echo NO-WRITE-{tier}\n", m = macrospace.display()));
    }
    let result = run_shell(&root, &chain(&macrospace, &root), &command);
    assert!(result.contains("WROTE-MICROSPACE"), "{result}");
    for tier in ["safe-scripts", "unsafe-scripts", "reported-scripts"] {
        assert!(result.contains(&format!("NO-WRITE-{tier}")), "{tier}: {result}");
        assert!(!macrospace.join(".macrospace").join(tier).join("new.py").exists(), "{tier}");
    }
}
