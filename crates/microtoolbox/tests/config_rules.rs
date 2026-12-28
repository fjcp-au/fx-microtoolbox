//! The config rules where the seatbelt compiler is needed: a microspace deny
//! wins over a global allow, through the toolbox's `--profile` diagnostic (the
//! compiler is private to the toolbox binary).

use std::process::Command;

use microprotocol_sandbox::policy::SandboxRule;

const TOOLBOX: &str = env!("CARGO_BIN_EXE_fx-microtoolbox");

#[test]
fn test_microspace_rule_deny_wins_over_global_allow() {
    let dir = tempfile::tempdir().unwrap();
    let ms = dir.path().canonicalize().unwrap().display().to_string();
    // the chain: [global allow, microspace deny]
    // as the harness sends them: each path rule's `resolved` filled at its startup
    let mut deny = SandboxRule::new("deny", "files-write").with_path(&format!("{ms}/secrets/"))
        .with_resolved(&format!("{ms}/secrets"));
    deny.source = "microspace".into();
    let chain = vec![SandboxRule::new("allow", "files-write").with_path(&format!("{ms}/")).with_resolved(&ms), deny];
    let out = Command::new(TOOLBOX)
        .args(["--profile", "--rules", &microprotocol_sandbox::policy::rules_to_json(&chain), "--env", "{}", "--shell", "/bin/sh",
               "--microspace", &ms])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let profile = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = profile.lines().collect();
    let deny_at = lines.iter().position(|l| l.contains("(deny file-write*")).expect("a deny line");
    let allow_at = lines.iter().position(|l| l.contains("(allow file-write*")).expect("an allow line");
    // seatbelt is last-match-wins and the chain compiles reversed: the order
    // the profile shows is the chain's, back to front
    assert!(deny_at < allow_at, "{profile}");
    // and the reversed chain puts the other order the other way round
    let reversed: Vec<SandboxRule> = chain.into_iter().rev().collect();
    let out = Command::new(TOOLBOX)
        .args(["--profile", "--rules", &microprotocol_sandbox::policy::rules_to_json(&reversed), "--env", "{}", "--shell", "/bin/sh",
               "--microspace", &ms])
        .output()
        .unwrap();
    let profile = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = profile.lines().collect();
    // each rule's path sits on the line after its verb
    let at = |needle: String| lines.iter().position(|l| l.contains(&needle)).unwrap_or_else(|| panic!("{needle}: {profile}"));
    let deny_at = at(format!("(subpath \"{ms}/secrets/\")"));
    let allow_at = at(format!("(subpath \"{ms}/\")"));
    assert!(lines[deny_at - 1].starts_with("(deny file-write*") && lines[allow_at - 1].starts_with("(allow file-write*"));
    assert!(deny_at > allow_at, "{profile}"); // the microspace deny, first in this chain, compiles last and wins
}
