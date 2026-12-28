//! The declared-process mode's command line and the command it builds; what only the kernel can show is the
//! integration run by hand.

use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn good() -> Vec<String> {
    strings(&["/ms/.microspace/safe-scripts/_w.py", "--microspace", "/ms", "--python", "/usr/bin/python3", "--rules", "[]", "--env", "{}",
              "--env-lists", "{}", "--", "one", "--two", "3"])
}

#[test]
fn the_command_line_is_read() {
    let args = parse_args(&good()).unwrap();

    assert_eq!(args.script, "/ms/.microspace/safe-scripts/_w.py");
    assert_eq!(args.microspace, "/ms");
    assert_eq!(args.python, "/usr/bin/python3");
    assert_eq!(args.policy, strings(&["--rules", "[]", "--env", "{}", "--env-lists", "{}"]));
    assert_eq!(args.script_args, strings(&["one", "--two", "3"]));
    assert!(!args.profile);
}

#[test]
fn the_scripts_arguments_may_look_like_ours() {
    let mut argv = good();
    argv.extend(strings(&["--profile", "--rules"]));

    let args = parse_args(&argv).unwrap();

    assert_eq!(args.script_args, strings(&["one", "--two", "3", "--profile", "--rules"]));
    assert!(!args.profile);
}

#[test]
fn profile_asks_for_the_profile() {
    let mut argv = good();
    argv.truncate(11);
    argv.push("--profile".into());

    assert!(parse_args(&argv).unwrap().profile);
}

#[test]
fn links_are_passed_to_the_policy() {
    let mut argv = good();
    argv.truncate(11);
    argv.extend(strings(&["--links", "[]"]));

    assert_eq!(parse_args(&argv).unwrap().policy.len(), 8);
}

#[test]
fn no_rules_is_refused_not_replaced_by_a_shells_chain() {
    let argv = strings(&["/s.py", "--microspace", "/ms", "--python", "/usr/bin/python3", "--env", "{}"]);

    assert!(parse_args(&argv).unwrap_err().contains("--rules"));
}

#[test]
fn a_missing_or_wrong_part_is_refused() {
    let with = |change: &dyn Fn(&mut Vec<String>)| {
        let mut argv = good();
        change(&mut argv);
        parse_args(&argv)
    };

    assert!(parse_args(&[]).is_err());
    assert!(parse_args(&strings(&["--microspace", "/ms"])).is_err());
    assert!(with(&|a| a[0] = "s.py".into()).is_err());
    assert!(with(&|a| a[2] = "ms".into()).is_err());
    assert!(with(&|a| a[4] = "python3".into()).is_err());
    assert!(with(&|a| a.truncate(2)).is_err());
    assert!(with(&|a| { a.truncate(7); a.push("--rules".into()); }).is_err());
    assert!(with(&|a| a.insert(1, "--proxy-port".into())).is_err());
    assert!(parse_args(&strings(&["/s.py", "--microspace", "/ms", "--python", "/usr/bin/python3", "--env", "{}"])).is_err());
    assert!(parse_args(&strings(&["/s.py", "--microspace", "/ms", "--python", "/usr/bin/python3", "--rules", "[]", "--env"])).is_err());
}

#[test]
fn the_command_runs_python_isolated_under_sandbox_exec() {
    let args = parse_args(&good()).unwrap();

    let argv = command(&args, "(version 1)");

    assert_eq!(argv, strings(&[SANDBOX_EXEC, "-p", "(version 1)", "/usr/bin/python3", "-I", "/ms/.microspace/safe-scripts/_w.py", "one", "--two", "3"]));
}

#[test]
fn the_process_name_reaches_the_child() {
    let policy = SessionPolicy {
        rules: Vec::new(), env: Default::default(), shell: "/bin/bash".into(), microspace: "/ms".into(), proxy_port: None,
        open_proxy_port: None, python: None, file_mode: None, links: Vec::new(), env_lists: Default::default(),
    };

    assert_eq!(environment(&policy, Some("candidate-worker".into())).get(PROCESS_ENV).map(String::as_str), Some("candidate-worker"));
    assert!(!environment(&policy, None).contains_key(PROCESS_ENV));
}

#[test]
fn the_policy_has_no_network_and_the_given_python() {
    let policy = policy(&parse_args(&good()).unwrap()).unwrap();

    assert_eq!((policy.proxy_port, policy.open_proxy_port), (None, None));
    assert_eq!(policy.python.as_deref(), Some("/usr/bin/python3"));
}

#[test]
fn rules_that_will_not_parse_are_refused() {
    let mut argv = good();
    argv[6] = "not json".into();

    assert!(policy(&parse_args(&argv).unwrap()).is_err());
}

#[test]
fn the_profile_holds_the_given_rule() {
    let mut argv = good();
    argv[6] = microprotocol_sandbox::policy::rules_to_json(&[
        microprotocol_sandbox::policy::SandboxRule::new("allow", "files-*").with_path("/zz-declared-rule/").with_resolved("/zz-declared-rule"),
    ]);
    tpu::freeze_microspace(Some("/ms"));

    let profile = seatbelt_profile(&policy(&parse_args(&argv).unwrap()).unwrap()).unwrap();

    assert!(profile.contains("/zz-declared-rule"), "{profile}");
}

#[test]
fn the_environment_drops_what_the_env_lists_do_not_pass_and_keeps_the_given_rows() {
    let mut argv = good();
    argv[8] = r#"{"DECLARED_TEST_ROW": "given"}"#.into();
    std::env::set_var("DECLARED_TEST_STRAY", "dropped");
    tpu::freeze_microspace(Some("/ms"));
    let policy = policy(&parse_args(&argv).unwrap()).unwrap();

    let env = environment(&policy, None);

    assert!(!env.contains_key("DECLARED_TEST_STRAY"));
    assert_eq!(env.get("DECLARED_TEST_ROW").map(String::as_str), Some("given"));
}
