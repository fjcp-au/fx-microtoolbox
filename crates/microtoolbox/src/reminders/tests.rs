//! the store, the tools and the command, over a fake package in a temporary folder and a fixed zone

use super::*;
use microprotocol::scheduled_prompt::Zone;
use serde_json::json;

/// +11:00, always
struct FixedZone;

impl Zone for FixedZone {
    fn offset_at(&self, _epoch: i64) -> i64 {
        11 * 3600
    }
}

/// 2026-12-03T20:00:00+11:00
const NOW: i64 = 1_796_288_400;

fn package() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("engineer-agent");
    fs::create_dir(&package).unwrap();
    fs::write(package.join("agent.json"), r#"{"format":"fx-agent","version":1,"stamp":"2026-12-03-225134+0800","name":"engineer"}"#).unwrap();
    (dir, package)
}

fn args(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn set_ok(package: &Path, v: Value, now: i64) -> String {
    let text = set(package, &args(v), now, &FixedZone);
    assert!(text.starts_with("reminder "), "{text}");
    text.split_whitespace().nth(1).unwrap().to_string()
}

#[test]
fn a_set_reminder_is_stored_with_its_next_due() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "check the build", "every": "2h"}), NOW);
    let all = read_all(&package);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].id, id);
    assert_eq!(all[0].label, "check the build");
    assert_eq!(all[0].created, "2026-12-03T20:00:00+11:00");
    assert_eq!(all[0].next_due, "2026-12-03T22:00:00+11:00");
    assert_eq!(all[0].last_ran, None);
    let text = fs::read_to_string(package.join(FILE)).unwrap();
    assert!(text.contains("\"version\": 1") && !text.contains("grace"), "{text}");
}

#[test]
fn a_calendar_and_an_at_reminder_get_their_times() {
    let (_dir, package) = package();
    set_ok(&package, json!({"prompt": "p", "calendar": "daily 09:00", "label": "morning"}), NOW);
    set_ok(&package, json!({"prompt": "q", "at": "2026-12-04T08:00:00+11:00"}), NOW);
    let all = read_all(&package);
    assert_eq!((all[0].label.as_str(), all[0].next_due.as_str()), ("morning", "2026-12-04T09:00:00+11:00"));
    assert_eq!(all[1].next_due, "2026-12-04T08:00:00+11:00");
}

#[test]
fn the_checks_refuse_with_their_names() {
    let (_dir, package) = package();
    let refused = |v: Value| set(&package, &args(v), NOW, &FixedZone);
    assert!(refused(json!({"prompt": "p", "at": "2026-12-03T10:00:00+11:00"})).starts_with("error: past"));
    assert!(refused(json!({"prompt": "p"})).starts_with("error: bad-schedule"));
    assert!(refused(json!({"prompt": "p", "every": "2h", "at": "2026-12-04T08:00:00+11:00"})).starts_with("error: bad-schedule"));
    assert!(refused(json!({"prompt": "p", "every": "90s"})).starts_with("error: bad-schedule"));
    assert!(refused(json!({"prompt": "a\nb", "every": "2h"})).starts_with("error: bad-schedule"));
    assert!(refused(json!({"every": "2h"})).starts_with("error: bad-schedule"));
    assert!(read_all(&package).is_empty());
}

#[test]
fn an_agent_holds_at_most_the_limit() {
    let (_dir, package) = package();
    for i in 0..MAX_SCHEDULES_PER_AGENT {
        set_ok(&package, json!({"prompt": format!("p{i}"), "every": "2h"}), NOW);
    }
    assert_eq!(read_all(&package).len(), MAX_SCHEDULES_PER_AGENT);
    assert!(set(&package, &args(json!({"prompt": "x", "every": "2h"})), NOW, &FixedZone).starts_with("error: too-many"));
}

#[test]
fn two_in_one_second_get_different_ids() {
    let (_dir, package) = package();
    let a = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let b = set_ok(&package, json!({"prompt": "b", "every": "2h"}), NOW);
    assert_ne!(a, b);
}

#[test]
fn cancel_removes_one_and_lists_the_rest_and_with_no_id_only_lists() {
    let (_dir, package) = package();
    let a = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let b = set_ok(&package, json!({"prompt": "b", "every": "3h"}), NOW);
    let listed = cancel(&package, None).unwrap();
    assert!(listed.contains(&a) && listed.contains(&b));
    assert_eq!(read_all(&package).len(), 2);
    let left = cancel(&package, Some(a.as_str())).unwrap();
    assert!(!left.contains(&a) || left.starts_with("cancelled"), "{left}");
    assert_eq!(read_all(&package).iter().map(|r| r.id.clone()).collect::<Vec<_>>(), std::slice::from_ref(&b));
    assert!(cancel(&package, Some("nope")).unwrap_err().starts_with("error: no-reminder"));
    cancel(&package, Some(b.as_str())).unwrap();
    assert!(!package.join(FILE).exists());
    assert_eq!(cancel(&package, None).unwrap(), "no reminders");
}

#[test]
fn ran_moves_a_recurring_one_to_the_next_time_after_now_once() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    // the Mac slept for a day: it runs once, and the next due is after the time it ran
    let later = NOW + 26 * 3600 + 600;
    ran(&package, &id, later, &FixedZone).unwrap();
    let all = read_all(&package);
    assert_eq!(all.len(), 1);
    let r = &all[0];
    assert_eq!(r.last_ran.as_deref(), Some(format_in(later, &FixedZone).as_str()));
    assert_eq!(r.next_due, format_in(NOW + 28 * 3600, &FixedZone));
}

#[test]
fn ran_removes_a_one_off_and_ignores_a_gone_id() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "at": "2026-12-04T08:00:00+11:00"}), NOW);
    assert!(ran(&package, "gone", NOW, &FixedZone).unwrap().contains("nothing to do"));
    assert_eq!(read_all(&package).len(), 1);
    ran(&package, &id, NOW + 12 * 3600, &FixedZone).unwrap();
    assert!(read_all(&package).is_empty());
}

#[test]
fn skip_moves_the_next_due_on_without_a_last_ran_and_removes_a_one_off() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let later = NOW + 26 * 3600 + 600;
    skip(&package, &id, later, &FixedZone).unwrap();
    let all = read_all(&package);
    assert_eq!(all[0].last_ran, None);
    assert_eq!(all[0].next_due, format_in(NOW + 28 * 3600, &FixedZone));
    let one = set_ok(&package, json!({"prompt": "b", "at": "2026-12-04T08:00:00+11:00"}), NOW);
    assert!(skip(&package, "gone", NOW, &FixedZone).unwrap().contains("nothing to do"));
    skip(&package, &one, NOW + 12 * 3600, &FixedZone).unwrap();
    assert_eq!(read_all(&package).len(), 1);
}

#[test]
fn off_keeps_the_next_due_and_on_gives_the_next_slot_after_now() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let due = read_all(&package)[0].next_due.clone();
    enable(&package, &id, false, NOW + 3600, &FixedZone).unwrap();
    let off = &read_all(&package)[0];
    assert!(!off.enabled && off.next_due == due);
    assert!(fs::read_to_string(package.join(FILE)).unwrap().contains("\"enabled\": false"));
    assert!(cancel(&package, None).unwrap().ends_with("(off)"));
    let later = NOW + 26 * 3600 + 600;
    enable(&package, &id, true, later, &FixedZone).unwrap();
    let on = &read_all(&package)[0];
    assert!(on.enabled);
    assert_eq!(on.next_due, format_in(NOW + 28 * 3600, &FixedZone));
    assert!(!fs::read_to_string(package.join(FILE)).unwrap().contains("enabled"));
    assert!(enable(&package, "gone", true, NOW, &FixedZone).unwrap().contains("nothing to do"));
}

#[test]
fn a_one_off_whose_time_passed_cannot_be_switched_on() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "at": "2026-12-04T08:00:00+11:00"}), NOW);
    enable(&package, &id, false, NOW, &FixedZone).unwrap();
    let err = enable(&package, &id, true, NOW + 13 * 3600, &FixedZone).unwrap_err();
    assert!(err.starts_with("error: passed:"), "{err}");
    assert!(!read_all(&package)[0].enabled);
    enable(&package, &id, true, NOW + 3600, &FixedZone).unwrap();
    assert!(read_all(&package)[0].enabled);
}

#[test]
fn an_old_file_with_no_enabled_reads_as_on() {
    let (_dir, package) = package();
    fs::write(
        package.join(FILE),
        r#"{"version":1,"reminders":[{"id":"rm-1","prompt":"a","label":"a","schedule":{"every":"2h"},"created":"2026-12-03T20:00:00+11:00","next_due":"2026-12-03T22:00:00+11:00"}]}"#,
    )
    .unwrap();
    assert!(read_all(&package)[0].enabled);
}

#[test]
fn the_command_reads_skip_and_the_enable_switch() {
    let (_dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let argv = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let p = package.to_str().unwrap();
    assert_eq!(main(&argv(&["enable", "--package", p, "--id", &id])), 2);
    assert_eq!(main(&argv(&["enable", "--package", p, "--id", &id, "--on", "--off"])), 2);
    assert_eq!(main(&argv(&["ran", "--package", p, "--id", &id, "--on"])), 2);
    assert_eq!(main(&argv(&["enable", "--package", p, "--id", &id, "--off"])), 0);
    assert!(!read_all(&package)[0].enabled);
    assert_eq!(main(&argv(&["enable", "--on", "--package", p, "--id", &id])), 0);
    assert!(read_all(&package)[0].enabled);
    assert_eq!(main(&argv(&["skip", "--package", p, "--id", &id])), 0);
}

#[test]
fn an_unreadable_file_is_moved_aside() {
    let (_dir, package) = package();
    fs::write(package.join(FILE), "{not json").unwrap();
    let text = set(&package, &args(json!({"prompt": "a", "every": "2h"})), NOW, &FixedZone);
    assert!(text.starts_with("reminder ") && text.contains("unreadable"), "{text}");
    assert_eq!(fs::read_to_string(package.join(BAD)).unwrap(), "{not json");
    assert_eq!(read_all(&package).len(), 1);
}

#[test]
fn only_an_agent_package_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("plain");
    fs::create_dir(&folder).unwrap();
    assert!(set(&folder, &args(json!({"prompt": "a", "every": "2h"})), NOW, &FixedZone).starts_with("error:"));
    assert!(ran(&folder, "x", NOW, &FixedZone).is_err());
    assert!(!folder.join(FILE).exists() && !folder.join(LOCK).exists());
}

#[test]
fn import_adds_new_ids_drops_grace_and_skips_the_rest() {
    let (dir, package) = package();
    let old = json!({"version": 1, "prompts": [
        {"id": "sp-1", "stamp": "s", "name": "n", "prompt": "a", "label": "", "schedule": {"every": "2h", "grace": "30m"},
         "created": "2026-12-03T20:00:00+11:00", "next_due": "2026-12-03T22:00:00+11:00"},
        {"id": "sp-2", "prompt": "bad", "schedule": {"every": "30s"}},
        {"id": "sp-1", "prompt": "dup", "schedule": {"every": "2h"}}]});
    let file = dir.path().join("old.json");
    fs::write(&file, old.to_string()).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 1, skipped 2");
    let all = read_all(&package);
    assert_eq!((all[0].id.as_str(), all[0].label.as_str(), all[0].schedule.grace.clone()), ("sp-1", "a", None));
    assert_eq!(import(&package, &file).unwrap(), "imported 0, skipped 3");
}

#[test]
fn a_long_label_is_cut_at_a_word() {
    let label = label_for("", &"word ".repeat(30));
    assert!(label.chars().count() <= LABEL_MAX && label.ends_with("word"));
}

#[test]
fn the_package_is_found_from_the_home_and_the_stamp() {
    let (dir, package) = package();
    let other = dir.path().join("other-agent");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("agent.json"), r#"{"stamp":"2026-11-30-221939+0800"}"#).unwrap();
    let home = dir.path().to_str().unwrap();
    let agent = "2026-12-03-225134+0800-engineer";
    assert_eq!(find_package(Some(home), Some(agent), None).unwrap(), package);
    // a moved package is found in its new home; the spawn-time path is not used when the home answers
    assert!(find_package(Some(home), Some("2026-01-01-000000+0000-x"), Some("/stale/p.agent")).unwrap_err().contains("no package"));
    assert_eq!(find_package(None, None, Some("/spawned/p.agent")).unwrap(), PathBuf::from("/spawned/p.agent"));
    assert!(find_package(None, None, None).is_err());
}

#[test]
fn a_package_in_the_agents_folder_is_found_and_two_matches_are_an_error() {
    let (dir, _package) = package();
    let agents = dir.path().join("agents");
    fs::create_dir(&agents).unwrap();
    let inner = agents.join("new-agent");
    fs::create_dir(&inner).unwrap();
    fs::write(inner.join("agent.json"), r#"{"stamp":"2026-12-21-215022+1100"}"#).unwrap();
    let home = dir.path().to_str().unwrap();
    let agent = "2026-12-21-215022+1100-bli-engineer";
    assert_eq!(find_package(Some(home), Some(agent), None).unwrap(), inner);
    // the same stamp in the home as well is the "more than one" error
    let twin = dir.path().join("twin-agent");
    fs::create_dir(&twin).unwrap();
    fs::write(twin.join("agent.json"), r#"{"stamp":"2026-12-21-215022+1100"}"#).unwrap();
    assert!(find_package(Some(home), Some(agent), None).unwrap_err().contains("more than one"));
}

#[test]
fn the_command_reads_its_flags() {
    let (dir, package) = package();
    let id = set_ok(&package, json!({"prompt": "a", "every": "2h"}), NOW);
    let argv = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let p = package.to_str().unwrap();
    assert_eq!(main(&argv(&[])), 2);
    assert_eq!(main(&argv(&["ran", "--package", p])), 2);
    assert_eq!(main(&argv(&["ran", "--package", p, "--id", &id])), 0);
    assert!(read_all(&package)[0].last_ran.is_some());
    assert_eq!(main(&argv(&["cancel", "--package", p, "--id", "nope"])), 1);
    assert_eq!(main(&argv(&["cancel", "--package", p, "--id", &id])), 0);
    assert_eq!(main(&argv(&["ran", "--package", dir.path().to_str().unwrap(), "--id", "x"])), 1);
}

#[test]
fn a_moved_aside_file_is_noted_in_every_command_and_in_the_audit_log() {
    let (dir, package) = package();
    let audit = dir.path().join("audit");
    let _at = crate::report::tests::audit_at(&audit);
    fs::write(package.join(FILE), "{not json").unwrap();
    let listed = cancel(&package, None).unwrap();
    assert!(listed.contains("unreadable") && listed.contains(BAD), "{listed}");
    let entries = crate::report::tests::audit_entries_in(&audit);
    assert!(entries.iter().any(|e| e["kind"] == "reminder" && e["event"] == "unreadable"), "{entries:?}");
    fs::write(package.join(FILE), "{not json").unwrap();
    assert!(ran(&package, "x", NOW, &FixedZone).unwrap().contains("unreadable"));
    fs::write(package.join(FILE), "{not json").unwrap();
    let old = dir.path().join("old.json");
    fs::write(&old, "[]").unwrap();
    assert!(import(&package, &old).unwrap().contains("unreadable"));
}

#[test]
fn a_file_of_another_version_is_left_alone_and_refused() {
    let (_dir, package) = package();
    let newer = r#"{"version": 2, "reminders": []}"#;
    fs::write(package.join(FILE), newer).unwrap();
    let text = set(&package, &args(json!({"prompt": "a", "every": "2h"})), NOW, &FixedZone);
    assert!(text.starts_with("error:") && text.contains("version 2"), "{text}");
    assert!(cancel(&package, None).unwrap_err().contains("version 2"));
    assert!(ran(&package, "x", NOW, &FixedZone).unwrap_err().contains("version 2"));
    assert_eq!(fs::read_to_string(package.join(FILE)).unwrap(), newer);
    assert!(!package.join(BAD).exists());
}

#[test]
fn several_threads_setting_at_once_keep_every_reminder_and_leave_no_temporary_file() {
    let (_dir, package) = package();
    let threads: Vec<_> = (0..8)
        .map(|n| {
            let package = package.clone();
            std::thread::spawn(move || set(&package, &args(json!({"prompt": format!("p{n}"), "every": "2h"})), NOW, &FixedZone))
        })
        .collect();
    for thread in threads {
        let text = thread.join().unwrap();
        assert!(text.starts_with("reminder "), "{text}");
    }
    let mut prompts: Vec<_> = read_all(&package).into_iter().map(|r| r.prompt).collect();
    prompts.sort();
    assert_eq!(prompts, (0..8).map(|n| format!("p{n}")).collect::<Vec<_>>());
    assert!(!package.join(TMP).exists());
}

#[test]
fn import_gives_an_entry_with_no_or_an_unreadable_next_due_one_from_its_schedule() {
    let (dir, package) = package();
    let old = json!([
        {"id": "sp-1", "prompt": "a", "schedule": {"every": "2h"}, "created": "2026-12-03T20:00:00+11:00", "next_due": ""},
        {"id": "sp-2", "prompt": "b", "schedule": {"every": "2h"}, "created": "2026-12-03T20:00:00+11:00", "next_due": "soon"}]);
    let file = dir.path().join("old.json");
    fs::write(&file, old.to_string()).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 2, skipped 0");
    for r in read_all(&package) {
        assert!(parse_time(&r.next_due).is_some(), "{r:?}");
    }
}

#[test]
fn a_reminder_may_repeat_every_minute() {
    let (_dir, package) = package();
    set_ok(&package, json!({"prompt": "p", "every": "1m"}), NOW);
    set_ok(&package, json!({"prompt": "p", "every": "5m"}), NOW);
}

#[test]
fn a_first_firing_less_than_a_minute_ahead_is_refused_not_moved() {
    let (_dir, package) = package();
    let refused = |v: Value, now: i64| set(&package, &args(v), now, &FixedZone);
    // at: 30 s ahead is refused, 60 s ahead is taken
    let at = |secs: i64| json!({"prompt": "p", "at": format_in(NOW + secs, &FixedZone)});
    let text = refused(at(30), NOW);
    assert!(text.starts_with("error: too-soon") && text.contains("a minute"), "{text}");
    set_ok(&package, at(60), NOW);
    // calendar: the next 20:01 is 30 s ahead from NOW + 30 (refused), 60 s ahead from NOW (taken)
    let daily = json!({"prompt": "p", "calendar": "daily 20:01"});
    assert!(refused(daily.clone(), NOW + 30).starts_with("error: too-soon"));
    set_ok(&package, daily, NOW);
    assert_eq!(read_all(&package).len(), 2);
}

// ---- call reminders ----------------------------------------------------------------------------

fn known(name: &str) -> bool {
    name == "check-mail"
}

fn set_call(package: &Path, v: Value) -> String {
    set_with(package, &args(v), NOW, &FixedZone, &known)
}

#[test]
fn a_call_reminder_with_no_prompt_is_stored_with_its_call_and_timeout() {
    let (_dir, package) = package();
    let text = set_call(&package, json!({"call": {"tool": "run-shell", "args": {"command": "true"}}, "every": "2m", "timeout": 30}));
    assert!(text.starts_with("reminder "), "{text}");
    let all = read_all(&package);
    assert_eq!(all[0].prompt, "");
    assert_eq!(all[0].label, "run-shell: true");
    assert_eq!(all[0].timeout, Some(30));
    assert_eq!(all[0].last_exit, None);
    let call = all[0].call.as_ref().unwrap();
    assert_eq!(call.tool, "run-shell");
    assert_eq!(call.args["command"], "true");
}

#[test]
fn a_curated_script_by_name_and_a_prompt_that_heads_the_wake_turn_are_kept() {
    let (_dir, package) = package();
    let text = set_call(&package, json!({"call": {"tool": "check-mail", "args": {"folder": "inbox"}}, "prompt": "tell the human of any failure", "every": "2m"}));
    assert!(text.starts_with("reminder "), "{text}");
    let r = &read_all(&package)[0];
    assert_eq!((r.prompt.as_str(), r.label.as_str(), r.timeout), ("tell the human of any failure", "tell the human of any failure", None));
    assert_eq!(r.call.as_ref().unwrap().tool, "check-mail");
}

#[test]
fn a_bad_call_is_refused_and_nothing_is_stored() {
    let (_dir, package) = package();
    let refused = |v: Value| set_call(&package, v);
    let sh = |extra: Value| {
        let mut a = json!({"command": "true"});
        a.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        json!({"tool": "run-shell", "args": a})
    };
    for bad in [
        json!({"call": "run-shell", "every": "2m"}),
        json!({"call": {"args": {}}, "every": "2m"}),
        json!({"call": {"tool": "nope", "args": {}}, "every": "2m"}),
        json!({"call": {"tool": "run-shell", "args": {}}, "every": "2m"}),
        json!({"call": {"tool": "run-shell", "args": "true"}, "every": "2m"}),
        json!({"call": {"tool": "run-shell", "args": {"command": "true"}, "extra": 1}, "every": "2m"}),
        json!({"call": sh(json!({"timeout": 5})), "every": "2m"}),
        json!({"call": sh(json!({"shell": "x"})), "every": "2m"}),
        json!({"call": sh(json!({"name": "x"})), "every": "2m"}),
        json!({"call": sh(json!({"resume": true})), "every": "2m"}),
        json!({"call": sh(json!({})), "every": "2m", "timeout": 0}),
        json!({"call": sh(json!({})), "every": "2m", "timeout": 601}),
        json!({"call": sh(json!({})), "every": "2m", "timeout": "5"}),
        json!({"prompt": "p", "every": "2m", "timeout": 5}),
    ] {
        let text = refused(bad.clone());
        assert!(text.starts_with("error: bad-call"), "{bad}: {text}");
    }
    // the longest timeout is taken
    assert!(refused(json!({"call": sh(json!({})), "every": "2m", "timeout": 600})).starts_with("reminder "));
    assert_eq!(read_all(&package).len(), 1);
    // no prompt and no call is as before
    assert!(refused(json!({"every": "2m"})).starts_with("error: bad-schedule"));
}

#[test]
fn an_unsandboxed_that_is_not_true_is_stored_as_false() {
    let (_dir, package) = package();
    for (i, value) in [json!("true"), json!(1), json!(null), json!(false), json!(true)].into_iter().enumerate() {
        let call = json!({"tool": "run-shell", "args": {"command": "true", "unsandboxed": value}});
        assert!(set_call(&package, json!({"call": call, "every": "2m"})).starts_with("reminder "));
        let stored = read_all(&package)[i].call.clone().unwrap().args["unsandboxed"].clone();
        assert_eq!(stored, json!(i == 4), "{value}");
    }
}

#[test]
fn a_call_reminder_survives_ran_and_a_plain_reminder_has_no_call_fields() {
    let (_dir, package) = package();
    set_call(&package, json!({"call": {"tool": "run-shell", "args": {"command": "true"}}, "every": "2m", "timeout": 9}));
    let plain = set_ok(&package, json!({"prompt": "p", "every": "2h"}), NOW);
    let id = read_all(&package)[0].id.clone();
    ran(&package, &id, NOW + 120, &FixedZone).unwrap();
    let all = read_all(&package);
    assert_eq!((all[0].timeout, all[0].call.is_some()), (Some(9), true));
    let text = fs::read_to_string(package.join(FILE)).unwrap();
    let plain_at = text.find(&plain).unwrap();
    assert!(!text[plain_at..].contains("\"call\"") && !text[plain_at..].contains("timeout") && !text[plain_at..].contains("last_exit"), "{text}");
}

#[test]
fn exit_records_the_last_exit_and_ignores_a_gone_id() {
    let (_dir, package) = package();
    set_call(&package, json!({"call": {"tool": "run-shell", "args": {"command": "true"}}, "every": "2m"}));
    let id = read_all(&package)[0].id.clone();
    assert_eq!(exit(&package, &id, 3).unwrap(), format!("exit 3 of {id}"));
    exit(&package, &id, -1).unwrap();
    let r = &read_all(&package)[0];
    assert_eq!((r.last_exit, r.last_ran.clone()), (Some(-1), None));
    assert!(exit(&package, "gone", 0).unwrap().contains("nothing to do"));
    assert_eq!(read_all(&package).len(), 1);
}

#[test]
fn a_listing_names_the_call() {
    let (_dir, package) = package();
    set_call(&package, json!({"call": {"tool": "check-mail", "args": {}}, "label": "mail", "every": "2m"}));
    assert!(cancel(&package, None).unwrap().contains("[calls check-mail]"));
}

#[test]
fn import_skips_an_entry_that_holds_a_call() {
    let (dir, package) = package();
    let file = dir.path().join("old.json");
    let entry = json!({"id": "x", "prompt": "p", "schedule": {"every": "2h"}, "created": "2026-12-03T20:00:00+11:00",
        "next_due": "2026-12-03T22:00:00+11:00", "call": {"tool": "run-shell", "args": {"command": "true"}}});
    fs::write(&file, json!([entry]).to_string()).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 0, skipped 1");
}

#[test]
fn the_tools_take_the_package_from_the_agent_s_identity_and_say_when_there_is_none() {
    let (_dir, package) = package();
    // the test's own process: whatever the harness set is replaced
    std::env::set_var("MICA_HOME", "");
    std::env::set_var("MICA_AGENT", "");
    std::env::set_var("MICA_MICROAGENT_CONFIG", "");
    let none = run_tool("reminder-cancel", &args(json!({})));
    assert!(none.starts_with("error: this agent has no package"), "{none}");
    std::env::set_var("MICA_MICROAGENT_CONFIG", &package);
    let set = run_tool("reminder-set", &args(json!({"prompt": "check the build", "every": "2h"})));
    assert!(set.starts_with("reminder "), "{set}");
    let id = set.split_whitespace().nth(1).unwrap().to_string();
    assert!(run_tool("reminder-cancel", &args(json!({}))).contains(&id));
    assert_eq!(run_tool("reminder-cancel", &args(json!({"id": 7}))), "error: id must be text");
    run_tool("reminder-cancel", &args(json!({"id": id})));
    assert!(read_all(&package).is_empty());
}

#[test]
fn import_skips_an_entry_that_is_not_a_reminder() {
    let (dir, package) = package();
    let file = dir.path().join("old.json");
    fs::write(&file, r#"[{"not": "a reminder"}, 7]"#).unwrap();
    assert_eq!(import(&package, &file).unwrap(), "imported 0, skipped 2");
}
