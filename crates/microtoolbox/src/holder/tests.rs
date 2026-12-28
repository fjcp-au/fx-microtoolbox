use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_sandboxed_shell_takes_the_policy_flags() {
    let policy = args(&["--microspace", "/ms", "--rules", "R", "--links", "L", "--proxy-port", "7", "--open-proxy-port", "8", "--other", "x"]);
    let argv = shell_argv(&policy, "/ms", "/ms/a", true);
    assert_eq!(argv[..5], args(&["--shell", "--microspace", "/ms", "--cwd", "/ms/a"])[..]);
    assert_eq!(
        argv[5..],
        args(&["--rules", "R", "--links", "L", "--proxy-port", "7", "--open-proxy-port", "8"])[..]
    );
}

#[test]
fn an_unsandboxed_shell_takes_no_rules_or_proxy() {
    let policy = args(&["--rules", "R", "--links", "L", "--proxy-port", "7", "--open-proxy-port", "8"]);
    let argv = shell_argv(&policy, "/ms", "/ms", false);
    assert!(argv.contains(&"--unsandboxed".to_string()));
    assert!(!argv.contains(&"--rules".to_string()));
    assert!(!argv.contains(&"--links".to_string()));
    assert!(!argv.contains(&"--proxy-port".to_string()));
    assert!(argv.windows(2).any(|w| w == ["--open-proxy-port", "8"]));
}

#[test]
fn a_flag_without_a_value_is_dropped() {
    let argv = shell_argv(&args(&["--rules"]), "/ms", "/ms", true);
    assert!(!argv.contains(&"--rules".to_string()));
}

#[test]
fn a_directory_inside_the_microspace_is_relative() {
    let (inside, outside) = place("/nonexistent-root/ms", "/nonexistent-root/ms/sub");
    assert!(inside.is_some());
    assert_eq!(outside, None);
}

#[test]
fn a_flag_value_is_never_read_as_a_flag() {
    let argv = shell_argv(&args(&["--rules", "--links", "--links", "L"]), "/ms", "/ms", true);
    assert_eq!(argv[5..], args(&["--rules", "--links", "--links", "L"])[..]);
}

#[test]
fn a_directory_outside_the_microspace_is_absolute() {
    let (inside, outside) = place("/nonexistent-root/ms", "/nonexistent-elsewhere");
    assert_eq!(inside, None);
    assert_eq!(outside.as_deref(), Some("/nonexistent-elsewhere"));
}

fn job(name: Option<&str>, sandboxed: bool) -> Job {
    Job {
        call: "c".into(),
        command: "true".into(),
        cwd: ".".into(),
        name: name.map(str::to_owned),
        sandboxed,
        timeout: Duration::from_secs(1),
        filter: None,
        head: None,
        tail: None,
        resume: false,
        whole: false,
    }
}

fn queue(name: &str, label: Option<&str>, busy: bool) -> Queue {
    let mut queue = Queue::new(name, label, "w");
    if busy {
        queue.commands.push(Queued::new("x", "sleep 9", Origin::Agent, "c"));
    }
    queue
}

fn routed(shells: &[Queue], job: &Job) -> Result<(String, Option<String>), Refusal> {
    let refs: Vec<&Queue> = shells.iter().collect();
    route(&refs, job).map_err(|r| r.reason)
}

#[test]
fn with_no_name_the_first_shell_is_taken_when_free_or_absent() {
    assert_eq!(routed(&[], &job(None, true)), Ok(("1".into(), None)));
    assert_eq!(routed(&[queue("1", None, false)], &job(None, true)), Ok(("1".into(), None)));
}

#[test]
fn with_shell_1_busy_the_next_free_one_or_a_new_one_is_taken() {
    let shells = [queue("1", None, true), queue("2", None, false)];
    assert_eq!(routed(&shells, &job(None, true)), Ok(("2".into(), None)));
    let shells = [queue("1", None, true)];
    assert_eq!(routed(&shells, &job(None, true)), Ok(("2".into(), None)));
}

#[test]
fn with_every_sandboxed_shell_busy_the_call_is_refused_busy() {
    let shells: Vec<Queue> = ["1", "2", "3", "4"].iter().map(|n| queue(n, None, true)).collect();
    assert_eq!(routed(&shells, &job(None, true)), Err(Refusal::Busy));
}

#[test]
fn a_label_reuses_its_shell_or_opens_a_new_one_with_it() {
    let shells = [queue("1", None, true), queue("2", Some("build"), true)];
    assert_eq!(routed(&shells, &job(Some("build"), true)), Ok(("2".into(), None)));
    assert_eq!(routed(&shells, &job(Some("tests"), true)), Ok(("3".into(), Some("tests".into()))));
}

#[test]
fn an_id_is_used_as_it_is() {
    assert_eq!(routed(&[], &job(Some("3"), true)), Ok(("3".into(), None)));
}

#[test]
fn a_bad_label_is_refused() {
    assert_eq!(routed(&[], &job(Some("Not A Label"), true)), Err(Refusal::BadLabel));
}

#[test]
fn a_sandboxed_call_never_reaches_the_host_shell() {
    assert_eq!(routed(&[], &job(Some("!"), true)), Err(Refusal::SandboxedHost));
}

#[test]
fn an_unsandboxed_call_runs_in_the_host_shell_and_takes_no_name() {
    assert_eq!(routed(&[], &job(None, false)), Ok(("!".into(), None)));
    assert_eq!(routed(&[], &job(Some("!"), false)), Ok(("!".into(), None)));
    assert_eq!(routed(&[], &job(Some("build"), false)), Err(Refusal::BadLabel));
}

#[test]
fn a_call_with_no_name_never_lands_in_a_labelled_shell() {
    let shells = [queue("1", Some("build"), false), queue("2", Some("tests"), false)];
    assert_eq!(routed(&shells, &job(None, true)), Ok(("3".into(), None)));
}

// --- shell-wait, shell-interrupt, busy, identity -----------------------------------------------------------

use crate::queue::State;

/// an open shell with no process behind it (its lines go nowhere), holding `commands`
fn held(name: &str, label: Option<&str>, commands: Vec<Queued>) -> (String, Held) {
    let (tx, _rx) = channel::<String>();
    let mut queue = Queue::new(name, label, "w");
    queue.commands = commands;
    (name.to_owned(), Held { queue, pid: 0, tx, last_info: None })
}

fn running(id: &str) -> Queued {
    let mut command = Queued::new(id, "make", Origin::Agent, "exec-1");
    command.state = State::Running(Instant::now());
    command
}

fn done(id: &str) -> Event {
    Event::Done { id: id.into(), status: 0, cwd: "/m".into() }
}

#[test]
fn a_start_for_a_known_command_makes_a_command_frame() {
    let (_, held) = held("1", None, vec![Queued::new("a", "make", Origin::Agent, "exec-1")]);
    let up = frames(&held.queue, "1", &Event::Started { id: "a".into() });
    assert!(matches!(&up[..], [LinkUp::Command { shell, id, command, .. }] if shell == "1" && id == "a" && command == "make"), "{up:?}");
    assert!(frames(&held.queue, "1", &Event::Started { id: "zz".into() }).is_empty());
}

#[test]
fn an_end_makes_a_done_frame_only_for_a_command_that_ran() {
    let (_, held) = held("1", None, vec![running("a"), Queued::new("b", "ls", Origin::Agent, "exec-2")]);
    let up = frames(&held.queue, "1", &done("a"));
    assert!(matches!(&up[..], [LinkUp::Done { id, status: 0, .. }] if id == "a"), "{up:?}");
    // queued (or cancelled), and not known: no `command` went up, so no `done` does
    assert!(frames(&held.queue, "1", &done("b")).is_empty());
    assert!(frames(&held.queue, "1", &done("zz")).is_empty());
}

#[test]
fn an_exit_makes_a_closed_frame_and_output_goes_up_as_it_came() {
    let (_, held) = held("1", None, vec![]);
    assert_eq!(frames(&held.queue, "1", &Event::Exited { status: 3 }), [LinkUp::Closed { shell: "1".into(), status: Some(3) }]);
    let up = frames(&held.queue, "1", &Event::Output { id: "a".into(), data: "aGk=".into() });
    assert_eq!(up, [LinkUp::Output { shell: "1".into(), data: "aGk=".into() }]);
}

#[test]
fn an_info_frame_goes_up_only_when_the_summary_changed() {
    let (_, mut held) = held("1", None, vec![]);
    assert!(matches!(held.info_change(), Some(LinkUp::Info { .. })));
    assert!(held.info_change().is_none());
    // a command running, a wait collecting one: each changes the summary
    held.queue.commands.push(running("a"));
    assert!(held.info_change().is_some());
    assert!(held.info_change().is_none());
    held.queue.commands.clear();
    held.queue.commands.push(ended("b"));
    assert!(held.info_change().is_some());
    held.queue.commands.clear();
    assert!(held.info_change().is_some());
    assert!(held.info_change().is_none());
}

/// a command the agent's call left behind, for `shell-wait` to collect
fn left(id: &str) -> Queued {
    let mut command = Queued::new(id, "make", Origin::Agent, "exec-1");
    command.uncollected = true;
    command
}

fn ended(id: &str) -> Queued {
    let mut command = left(id);
    command.state = State::Done { status: 0, cwd: "/m".into() };
    command
}

fn waited(shells: &mut BTreeMap<String, Held>, given: &str) -> Told {
    wait_on(shells, "/m", "exec-9", given, Duration::from_secs(5), Instant::now())
}

#[test]
fn a_wait_on_a_shell_that_is_not_open_is_refused() {
    let mut shells = BTreeMap::new();
    let told = waited(&mut shells, "build");
    assert!(told.results[0].contains("no-shell"), "{:?}", told.results);
}

#[test]
fn a_wait_on_a_shell_with_nothing_left_is_refused_idle() {
    let own = Queued::new("x", "make", Origin::Agent, "exec-2");
    let mut shells = BTreeMap::from([held("1", None, vec![]), held("2", Some("build"), vec![own])]);
    for given in ["1", "build", "2"] {
        let told = waited(&mut shells, given);
        assert!(told.results[0].contains("idle"), "{given}: {:?}", told.results);
    }
}

#[test]
fn a_wait_on_a_running_command_waits_for_it() {
    let mut shells = BTreeMap::from([held("2", Some("build"), vec![left("a")])]);
    let told = waited(&mut shells, "build");
    assert!(told.results.is_empty());
    let waiting = shells["2"].queue.commands[0].waiting.clone().expect("the call waits");
    assert_eq!(waiting.0, "exec-9");
    // a second wait is refused busy: another call already waits on it
    assert!(waited(&mut shells, "2").results[0].contains("busy"));
}

#[test]
fn an_abandoned_wait_leaves_the_command_for_shell_wait() {
    let mut command = Queued::new("a", "make", Origin::Agent, "exec-1");
    command.waiting = Some(("exec-1".into(), Instant::now() + Duration::from_secs(60)));
    let mut shells = BTreeMap::from([held("1", Some("build"), vec![command])]);
    assert!(!abandon_in(&mut shells, "exec-7"));
    assert!(abandon_in(&mut shells, "exec-1"));
    assert!(shells["1"].queue.commands[0].uncollected);
    // shell-wait now collects it: it waits on the running command
    assert!(waited(&mut shells, "build").results.is_empty());
    assert!(shells["1"].queue.commands[0].waiting.is_some());
}

#[test]
fn only_the_agents_running_command_is_interrupted() {
    let running = |origin| {
        let mut command = Queued::new("a", "make", origin, "");
        command.state = State::Running(Instant::now());
        command
    };
    let shell = |commands| held("1", None, commands).1.queue;
    assert!(agent_runs(&shell(vec![running(Origin::Agent)])));
    assert!(!agent_runs(&shell(vec![running(Origin::Human)])));
    assert!(!agent_runs(&shell(vec![left("b")])));
    assert!(!agent_runs(&shell(vec![])));
}

#[test]
fn a_shell_comes_back_in_its_saved_directory_or_the_root() {
    let root = env!("CARGO_MANIFEST_DIR");
    assert!(Path::new(&reopen_dir(root, "src")).ends_with("src"));
    assert_eq!(reopen_dir(root, "/"), "/");
    assert_eq!(reopen_dir(root, "no-such-directory-here"), root);
    assert_eq!(reopen_dir(root, "/no/such/directory/here"), root);
}

#[test]
fn a_wait_on_an_ended_command_answers_at_once_and_collects_it() {
    let mut shells = BTreeMap::from([held("1", Some("build"), vec![ended("a"), left("b")])]);
    let told = waited(&mut shells, "1");
    let line: Value = serde_json::from_str(&told.results[0]).unwrap();
    assert_eq!(line["type"], "shell-result");
    assert_eq!(line["call"], "exec-9");
    assert_eq!(line["shell"], "1");
    assert_eq!(line["label"], "build");
    assert_eq!(line["id"], "a");
    // the ended one is gone; the other is still there
    assert_eq!(shells["1"].queue.commands.len(), 1);
    assert_eq!(shells["1"].queue.commands[0].id, "b");
}

#[test]
fn a_shell_is_named_by_its_id_or_its_label() {
    let shells = BTreeMap::from([held("1", None, vec![]), held("3", Some("build"), vec![])]);
    assert_eq!(resolve(&shells, "1").as_deref(), Some("1"));
    assert_eq!(resolve(&shells, "build").as_deref(), Some("3"));
    assert_eq!(resolve(&shells, "2"), None);
    assert_eq!(resolve(&shells, "tests"), None);
}

#[test]
fn a_label_that_is_taken_gets_a_number() {
    let queues = [queue("1", Some("build"), false), queue("2", Some("build-2"), false)];
    let refs: Vec<&Queue> = queues.iter().collect();
    assert_eq!(free_label(&refs, "tests").as_deref(), Some("tests"));
    assert_eq!(free_label(&refs, "build").as_deref(), Some("build-3"));
    assert_eq!(free_label(&refs, "Not A Label"), None);
    assert_eq!(free_label(&[], "build").as_deref(), Some("build"));
}

#[test]
fn a_holder_with_no_shell_is_not_busy_and_keeps_the_identity() {
    let holder = Holder::new(vec![], "/m".into(), Arc::new(|_| {}));
    assert!(holder.busy().is_empty());
    holder.set_identity("agent-a", "/h", "/t", "/p/a.agent");
    holder.set_identity("", "/h2", "", "/p/b.agent");
    let env = holder.identity();
    assert_eq!(env.get("MICA_AGENT").map(String::as_str), Some("agent-a"));
    assert_eq!(env.get("MICA_CONVERSATION").map(String::as_str), Some("agent-a"));
    assert_eq!(env.get("MICA_HOME").map(String::as_str), Some("/h2"));
    assert_eq!(env.get("MICA_AGENT_TMP").map(String::as_str), Some("/t"));
    // a rename moves the package: the later one wins
    assert_eq!(env.get("MICA_MICROAGENT_CONFIG").map(String::as_str), Some("/p/b.agent"));
}

#[test]
fn a_wait_or_an_interrupt_with_no_shell_answers_through_the_sink() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let holder = Holder::new(vec![], "/m".into(), Arc::new(move |line| sink.lock().unwrap().push(line)));
    holder.wait("exec-4", "build", Duration::from_secs(1));
    holder.interrupt("exec-5", "1", Duration::from_secs(1));
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("exec-4") && lines[0].contains("no-shell"), "{lines:?}");
    assert!(lines[1].contains("exec-5") && lines[1].contains("no-shell"), "{lines:?}");
}

// the link down, on shells with no process behind them: the lines for a process are read from `rx`

use crate::link::tests::{frames as written, Shared};
use std::sync::mpsc::Receiver;

fn down_holder() -> (Arc<Holder>, Shared) {
    let holder = Holder::new(Vec::new(), "/m".into(), Arc::new(|_| {}));
    let out = Shared::default();
    holder.set_link(Link::to_writer(out.clone()));
    (holder, out)
}

/// a ready shell with `commands`, in `holder`
fn open_fake(holder: &Holder, name: &str, commands: Vec<Queued>) -> Receiver<String> {
    let (tx, rx) = channel::<String>();
    let (name, mut shell) = held(name, None, commands);
    shell.queue.ready = true;
    shell.tx = tx;
    holder.lock().insert(name, shell);
    rx
}

fn sent(rx: &Receiver<String>) -> Vec<Input> {
    rx.try_iter().map(|line| serde_json::from_str(&line).unwrap()).collect()
}

fn line(shell: &str, id: &str, origin: Origin) -> LinkDown {
    LinkDown::Line { shell: shell.into(), id: id.into(), command: "ls".into(), origin, stdin: Stdin::Terminal, cwd: "/elsewhere".into() }
}

#[test]
fn a_human_line_is_queued_as_theirs_and_runs_where_the_shell_is() {
    let (holder, _out) = down_holder();
    let rx = open_fake(&holder, "2", vec![]);
    holder.on_down(line("2", "u1", Origin::Human));
    let lines = sent(&rx);
    assert!(
        matches!(&lines[..], [Input::Run { id, command, origin: Origin::Human, stdin: Stdin::Terminal, cwd, .. }] if id == "u1" && command == "ls" && cwd.is_empty()),
        "{lines:?}"
    );
    let shells = holder.lock();
    assert_eq!(shells["2"].queue.commands.len(), 1);
    assert_eq!(shells["2"].queue.commands[0].origin, Origin::Human);
}

#[test]
fn a_line_for_no_shell_an_agent_origin_or_a_known_id_is_dropped() {
    let (holder, _out) = down_holder();
    let rx = open_fake(&holder, "2", vec![]);
    holder.on_down(line("3", "u1", Origin::Human));
    holder.on_down(line("2", "u2", Origin::Agent));
    holder.on_down(line("2", "u3", Origin::HumanShared));
    holder.on_down(line("2", "u3", Origin::HumanShared));
    assert_eq!(sent(&rx).len(), 1);
    assert_eq!(holder.lock()["2"].queue.commands.len(), 1);
}

#[test]
fn a_stop_is_a_ctrl_c_only_for_the_running_command() {
    let (holder, _out) = down_holder();
    let rx = open_fake(&holder, "1", vec![running("a")]);
    holder.on_down(LinkDown::Stop { shell: "1".into(), id: "b".into() });
    assert!(sent(&rx).is_empty());
    holder.on_down(LinkDown::Stop { shell: "1".into(), id: "a".into() });
    assert_eq!(sent(&rx), [Input::Interrupt {}]);
}

#[test]
fn keys_and_sizes_go_down_to_the_process_and_a_size_needs_both_numbers() {
    let (holder, _out) = down_holder();
    let rx = open_fake(&holder, "1", vec![]);
    holder.on_down(LinkDown::Input { shell: "1".into(), data: "aGk=".into() });
    holder.on_down(LinkDown::Resize { shell: "1".into(), rows: 24, cols: 80 });
    holder.on_down(LinkDown::TakeControl { shell: "1".into(), rows: Some(30), cols: Some(100) });
    holder.on_down(LinkDown::TakeControl { shell: "1".into(), rows: Some(30), cols: None });
    holder.on_down(LinkDown::Resize { shell: "4".into(), rows: 1, cols: 1 });
    assert_eq!(sent(&rx), [Input::Input { data: "aGk=".into() }, Input::Resize { rows: 24, cols: 80 }, Input::Resize { rows: 30, cols: 100 }]);
}

#[test]
fn shell_1_is_never_closed() {
    let (holder, _out) = down_holder();
    open_fake(&holder, "1", vec![]);
    // pid 0 would be this process's own group: a close that got through would stop the test run
    holder.on_down(LinkDown::Close { shell: "1".into() });
    assert!(holder.lock().contains_key("1"));
}

#[test]
fn an_open_over_the_limit_or_of_a_second_host_shell_is_refused_with_its_req() {
    let (holder, out) = down_holder();
    for n in 1..=wire::MAX_SANDBOXED {
        open_fake(&holder, &n.to_string(), vec![]);
    }
    open_fake(&holder, "!", vec![]);
    holder.on_down(LinkDown::Open { req: "r1".into(), sandboxed: true, rows: None, cols: None });
    holder.on_down(LinkDown::Open { req: "r2".into(), sandboxed: false, rows: None, cols: None });
    let up = written(&out, 3);
    assert!(matches!(&up[1], LinkUp::OpenRefused { sandboxed: true, reason: Refusal::Busy, req, .. } if req == "r1"), "{up:?}");
    assert!(matches!(&up[2], LinkUp::OpenRefused { sandboxed: false, reason: Refusal::Busy, req, .. } if req == "r2"), "{up:?}");
}

#[test]
fn a_resumed_shell_is_logged_with_its_label_command_and_folder() {
    let line = resume_line("watch", "cd \"$MS\" && uv run x", "/ms/docs");
    assert_eq!(line, "resuming shell watch in /ms/docs: cd \"$MS\" && uv run x");
}

// a `resume` command that ends is over, whoever waits for it: the hook is told its shell's label

/// lines or labels, gathered as they come
type Gathered = Arc<Mutex<Vec<String>>>;

/// a holder with an open fake shell labelled `watch` holding `commands`; the labels the hook is told go in the list
fn watching(commands: Vec<Queued>) -> (Arc<Holder>, Gathered, Gathered) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&lines);
    let holder = Holder::new(vec![], "/m".into(), Arc::new(move |line| sink.lock().unwrap().push(line)));
    let ended = Arc::new(Mutex::new(Vec::new()));
    let told = Arc::clone(&ended);
    holder.set_on_end(Arc::new(move |label| told.lock().unwrap().push(label.to_owned())));
    let (tx, _rx) = channel::<String>();
    let (name, mut shell) = held("1", Some("watch"), commands);
    shell.queue.ready = true;
    shell.tx = tx;
    holder.lock().insert(name, shell);
    (holder, lines, ended)
}

fn resuming(id: &str, call: &str) -> Queued {
    let mut command = Queued::new(id, "uv run x", Origin::Agent, call);
    command.resume = Some("/m".into());
    command
}

#[test]
fn a_resume_command_that_ends_with_no_call_waiting_is_reported_ended() {
    // timed out (or reopened): it is left for `shell-wait`, and ends alone
    let mut command = resuming("a", "exec-1");
    command.state = State::Running(Instant::now());
    command.uncollected = true;
    let (holder, lines, ended) = watching(vec![command]);
    holder.on_event("1", done("a"));
    assert_eq!(*ended.lock().unwrap(), ["watch"]);
    assert!(lines.lock().unwrap().is_empty(), "no call waits, so no answer");
}

#[test]
fn a_resume_command_stopped_by_an_interrupt_is_reported_ended() {
    let mut command = resuming("a", "exec-1");
    command.state = State::Running(Instant::now());
    command.uncollected = true;
    let (holder, lines, ended) = watching(vec![command]);
    holder.interrupt("exec-2", "watch", Duration::from_secs(5));
    assert!(ended.lock().unwrap().is_empty(), "the ^C was only sent");
    holder.on_event("1", Event::Done { id: "a".into(), status: 130, cwd: "/m".into() });
    assert_eq!(*ended.lock().unwrap(), ["watch"]);
    assert_eq!(lines.lock().unwrap().len(), 1, "the waiting interrupt is answered");
}

#[test]
fn a_queued_resume_command_that_never_ran_is_reported_ended_when_it_is_cancelled() {
    let (holder, _lines, ended) = watching(vec![resuming("a", "exec-1")]);
    holder.on_event("1", Event::Done { id: "a".into(), status: 130, cwd: "/m".into() });
    assert_eq!(*ended.lock().unwrap(), ["watch"]);
}

#[test]
fn a_command_without_resume_and_one_still_running_are_not_reported() {
    let mut plain = Queued::new("a", "make", Origin::Agent, "exec-1");
    plain.state = State::Running(Instant::now());
    let mut kept = resuming("b", "exec-2");
    kept.state = State::Running(Instant::now());
    let (holder, _lines, ended) = watching(vec![plain, kept]);
    holder.on_event("1", Event::Output { id: "b".into(), data: "aGk=".into() });
    holder.on_event("1", done("a"));
    assert!(ended.lock().unwrap().is_empty());
}

#[test]
fn a_clean_stop_reports_nothing_so_every_record_is_kept() {
    let mut command = resuming("a", "exec-1");
    command.state = State::Running(Instant::now());
    let (holder, _lines, ended) = watching(vec![command]);
    let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    holder.lock().get_mut("1").unwrap().pid = i32::try_from(child.id()).unwrap();
    let stopped = holder.stop_all();
    assert_eq!(stopped.len(), 1);
    // the late end of the killed command finds no shell
    holder.on_event("1", Event::Done { id: "a".into(), status: 129, cwd: "/m".into() });
    holder.on_event("1", Event::Exited { status: 129 });
    let _ = child.wait();
    assert!(ended.lock().unwrap().is_empty());
}

#[test]
fn a_record_stays_while_a_newer_resume_command_is_queued_on_the_same_shell() {
    let mut first = resuming("a", "exec-1");
    first.state = State::Running(Instant::now());
    // kept after the first, under the same label
    let (holder, _lines, ended) = watching(vec![first, resuming("b", "exec-2")]);
    holder.on_event("1", done("a"));
    assert!(ended.lock().unwrap().is_empty(), "the newer command's record must stay");
    holder.on_event("1", done("b"));
    assert_eq!(*ended.lock().unwrap(), ["watch"]);
}

// a shell process behind the holder: a fake one (`FAKE_SHELL`), so the holder's own spawning, reading and stopping
// run inside the sandbox. Every wait is on a frame or a sink line, each with a deadline

/// a fake `fx-microtoolbox --shell`: it speaks the process's frames and runs nothing. A command starting `exit` ends
/// the shell (status 3), one starting `hang` runs until a ^C (status 130), any other prints `hi` and ends 0; a key or
/// a size is answered with output, so a test can see it arrived
pub(crate) const FAKE_SHELL: &str = r#"#!/bin/sh
cwd=$PWD
while [ $# -gt 0 ]; do
  if [ "$1" = --cwd ]; then cwd=$2; fi
  shift
done
say() { printf '%s\n' "$1"; }
say "{\"type\":\"shell-ready\",\"cwd\":\"$cwd\"}"
running=
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/^{"type":"[a-z-]*","id":"\([^"]*\)".*/\1/p')
  case $line in
    *'"type":"shell-run"'*)
      say "{\"type\":\"shell-started\",\"id\":\"$id\"}"
      case $line in
        *'"command":"exit'*) say '{"type":"shell-exited","status":3}'; exit 3 ;;
        *'"command":"hang'*) running=$id ;;
        *) say "{\"type\":\"shell-output\",\"id\":\"$id\",\"data\":\"aGkK\"}"
           say "{\"type\":\"shell-done\",\"id\":\"$id\",\"status\":0,\"cwd\":\"$cwd\"}" ;;
      esac ;;
    *'"type":"shell-interrupt"'*)
      if [ -n "$running" ]; then
        say "{\"type\":\"shell-done\",\"id\":\"$running\",\"status\":130,\"cwd\":\"$cwd\"}"
        running=
      fi ;;
    *'"type":"shell-input"'*|*'"type":"shell-resize"'*)
      say '{"type":"shell-output","data":"a2V5"}' ;;
  esac
done
say '{"type":"shell-exited","status":0}'
"#;

/// how long a test waits for a frame or a line before it fails
const DEADLINE: Duration = Duration::from_secs(20);

/// the link's frames, each sent on as it is written (serve.rs's in-process tests use it too)
pub(crate) struct FrameWriter {
    partial: Vec<u8>,
    tx: Sender<LinkUp>,
}

impl FrameWriter {
    pub(crate) fn new(tx: Sender<LinkUp>) -> FrameWriter {
        FrameWriter { partial: Vec::new(), tx }
    }
}

impl Write for FrameWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.partial.extend_from_slice(bytes);
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let _ = self.tx.send(serde_json::from_slice(&line).expect("a link frame is JSON"));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// a holder whose shells run the fake shell, in a microspace of its own: the sink's lines and the link's frames
/// come out of the two receivers
struct Faked {
    holder: Arc<Holder>,
    lines: Receiver<Value>,
    frames: Receiver<LinkUp>,
    root: tempfile::TempDir,
}

impl Faked {
    fn new() -> Faked {
        Faked::with_exe(None)
    }

    /// `exe`: the program a shell runs; none: the fake shell
    fn with_exe(exe: Option<std::io::Result<std::path::PathBuf>>) -> Faked {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let fake = root.path().join("fake-shell");
        std::fs::write(&fake, FAKE_SHELL).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (line_tx, lines) = channel::<Value>();
        let line_tx = Mutex::new(line_tx);
        let sink: Sink = Arc::new(move |line: String| {
            let _ = line_tx.lock().unwrap().send(serde_json::from_str(&line).expect("a sink line is JSON"));
        });
        let microspace = root.path().canonicalize().unwrap().to_string_lossy().into_owned();
        let holder = Holder::with_exe(exe.unwrap_or(Ok(fake)), vec!["--rules".into(), "r.json".into()], microspace, sink);
        let (frame_tx, frames) = channel::<LinkUp>();
        holder.set_link(Link::to_writer(FrameWriter::new(frame_tx)));
        Faked { holder, lines, frames, root }
    }

    /// the next line for MICA, which must answer `call`
    fn line_for(&self, call: &str) -> Value {
        let line = self.lines.recv_timeout(DEADLINE).unwrap_or_else(|e| panic!("no line for {call}: {e}"));
        assert_eq!(line["call"], call, "{line}");
        line
    }

    /// the frames up to and with the first that `last` matches
    fn frames_until(&self, last: impl Fn(&LinkUp) -> bool) -> Vec<LinkUp> {
        frames_until(&self.frames, last)
    }

    fn run(&self, call: &str, command: &str, name: Option<&str>) -> Result<Started, Refused> {
        let job = Job { call: call.into(), command: command.into(), timeout: DEADLINE, ..job(name, true) };
        self.holder.run(job, |_| {})
    }
}

impl Drop for Faked {
    fn drop(&mut self) {
        self.holder.stop_all();
    }
}

/// the frames from `frames` up to and with the first that `last` matches, leaving out the `Reset` a link
/// sends when it is set
pub(crate) fn frames_until(frames: &Receiver<LinkUp>, last: impl Fn(&LinkUp) -> bool) -> Vec<LinkUp> {
    let mut seen = Vec::new();
    loop {
        let frame = frames.recv_timeout(DEADLINE).unwrap_or_else(|e| panic!("{e}: the frames so far: {seen:?}"));
        if matches!(frame, LinkUp::Reset) {
            continue;
        }
        let found = last(&frame);
        seen.push(frame);
        if found {
            return seen;
        }
    }
}

fn closed(shell: &str) -> impl Fn(&LinkUp) -> bool + '_ {
    move |frame| matches!(frame, LinkUp::Closed { shell: s, .. } if s == shell)
}

#[test]
fn a_run_opens_shell_1_and_its_result_comes_through_the_sink_and_the_link() {
    let faked = Faked::new();
    faked.holder.set_identity("agent-a", "/h", "/t", "/p/a.agent");
    let started = faked.run("exec-1", "echo hi", None).unwrap();
    assert_eq!((started.shell.as_str(), started.label), ("1", None));
    let line = faked.line_for("exec-1");
    assert_eq!(line["type"], "shell-result", "{line}");
    assert_eq!(line["status"], 0, "{line}");
    assert!(line["output"].as_str().unwrap().contains("hi"), "{line}");
    let frames = faked.frames_until(|frame| matches!(frame, LinkUp::Done { .. }));
    assert!(matches!(&frames[0], LinkUp::Opened { shell, sandboxed: true, .. } if shell == "1"), "{frames:?}");
    assert!(frames.iter().any(|f| matches!(f, LinkUp::Command { command, call, .. } if command == "echo hi" && call == "exec-1")), "{frames:?}");
    assert!(frames.iter().any(|f| matches!(f, LinkUp::Output { .. })), "{frames:?}");
    assert_eq!(faked.holder.names(), ["1"]);
    assert!(faked.holder.is_open("1"));
    assert!(faked.holder.busy().is_empty());
}

#[test]
fn a_shell_that_exits_refuses_its_waiting_call_and_leaves_the_holder() {
    let faked = Faked::new();
    faked.run("exec-1", "exit", Some("gone")).unwrap();
    let line = faked.line_for("exec-1");
    assert_eq!(line["type"], "shell-refused", "{line}");
    faked.frames_until(closed("1"));
    // the refusal goes out after the shell left the map, under the same event
    assert!(!faked.holder.is_open("1"));
    assert!(faked.holder.names().is_empty());
}

#[test]
fn an_abandoned_command_runs_on_and_an_interrupt_stops_and_collects_it() {
    let faked = Faked::new();
    faked.run("exec-1", "hang", Some("build")).unwrap();
    faked.frames_until(|frame| matches!(frame, LinkUp::Command { .. }));
    assert!(faked.holder.abandon("exec-1"));
    assert!(!faked.holder.abandon("exec-1"), "nothing waits any more");
    let busy = faked.holder.busy();
    assert!(matches!(&busy[..], [BusyShell { shell, label: Some(label), command, resume: false }] if shell == "1" && label == "build" && command == "hang"), "{busy:?}");
    faked.holder.interrupt("exec-2", "build", DEADLINE);
    let line = faked.line_for("exec-2");
    assert_eq!(line["type"], "shell-result", "{line}");
    assert_eq!(line["status"], 130, "{line}");
}

#[test]
fn a_run_in_a_busy_shell_queues_behind_it_and_a_wait_collects_the_first() {
    let faked = Faked::new();
    faked.run("exec-1", "hang", None).unwrap();
    faked.frames_until(|frame| matches!(frame, LinkUp::Command { .. }));
    // shell 1 is busy: a call with no name opens shell 2
    let second = faked.run("exec-2", "echo two", None).unwrap();
    assert_eq!(second.shell, "2");
    assert_eq!(faked.line_for("exec-2")["status"], 0);
    assert!(faked.holder.abandon("exec-1"));
    faked.holder.wait("exec-3", "1", Duration::from_millis(1));
    // the tick answers the wait when its timeout has come
    let line = faked.line_for("exec-3");
    assert_eq!(line["type"], "shell-result", "{line}");
    assert!(line.get("status").is_none(), "still running: {line}");
}

#[test]
fn a_shell_that_cannot_start_refuses_the_run_and_the_reopen_says_why() {
    let faked = Faked::with_exe(Some(Err(std::io::Error::other("no such toolbox"))));
    let refused = faked.run("exec-1", "echo hi", None).unwrap_err();
    assert_eq!(refused.reason, Refusal::Failed);
    assert!(refused.detail.contains("no such toolbox"), "{refused:?}");
    let missing = Faked::with_exe(Some(Ok("/nonexistent/fx-microtoolbox".into())));
    assert!(missing.run("exec-2", "echo hi", None).unwrap_err().detail.contains("cannot start shell 1"));
    let (resumed, notes) = faked.holder.reopen(&[ResumeShell { label: "watch".into(), cwd: ".".into(), command: "w".into() }]);
    assert!(resumed.is_empty());
    assert!(matches!(&notes[..], [note] if note.contains("watch wasn't brought back") && note.contains("no such toolbox")), "{notes:?}");
}

#[test]
fn reopen_brings_each_shell_back_with_its_label_and_leaves_its_command_for_shell_wait() {
    let faked = Faked::new();
    std::fs::create_dir(faked.root.path().join("docs")).unwrap();
    let remembered = [
        ResumeShell { label: "watch".into(), cwd: "docs".into(), command: "echo again".into() },
        ResumeShell { label: "Not A Label".into(), cwd: ".".into(), command: "x".into() },
    ];
    let (resumed, notes) = faked.holder.reopen(&remembered);
    assert!(matches!(&resumed[..], [ResumedShell { label, command }] if label == "watch" && command == "echo again"), "{resumed:?}");
    assert!(matches!(&notes[..], [note] if note.contains("no label for it is free")), "{notes:?}");
    let frames = faked.frames_until(|frame| matches!(frame, LinkUp::Done { .. }));
    assert!(matches!(&frames[0], LinkUp::Opened { shell, label: Some(label), cwd, .. } if shell == "1" && label == "watch" && cwd.ends_with("/docs")), "{frames:?}");
    faked.holder.wait("exec-1", "watch", DEADLINE);
    let line = faked.line_for("exec-1");
    assert_eq!((&line["shell"], &line["label"], &line["status"]), (&Value::from("1"), &Value::from("watch"), &Value::from(0)), "{line}");
    assert!(line["cwd"].as_str().is_some_and(|cwd| cwd.ends_with("docs")), "{line}");
}

#[test]
fn reopen_with_every_sandboxed_shell_open_brings_nothing_back() {
    let faked = Faked::new();
    for n in 1..=wire::MAX_SANDBOXED {
        open_fake(&faked.holder, &n.to_string(), vec![]);
    }
    let (resumed, notes) = faked.holder.reopen(&[ResumeShell { label: "watch".into(), cwd: ".".into(), command: "w".into() }]);
    assert!(resumed.is_empty());
    assert!(matches!(&notes[..], [note] if note.contains("shells 1 to")), "{notes:?}");
    // the fakes have no process: stopping them must not signal this test's own group
    faked.holder.lock().clear();
}

#[test]
fn the_link_opens_sized_shells_runs_the_humans_line_takes_keys_and_closes_all_but_shell_1() {
    let faked = Faked::new();
    faked.holder.on_down(LinkDown::Open { req: "r1".into(), sandboxed: true, rows: Some(30), cols: Some(100) });
    let frames = faked.frames_until(|frame| matches!(frame, LinkUp::Output { .. }));
    assert!(matches!(&frames[0], LinkUp::Opened { shell, req, .. } if shell == "1" && req == "r1"), "{frames:?}");
    faked.holder.on_down(LinkDown::Open { req: "r2".into(), sandboxed: false, rows: None, cols: None });
    faked.frames_until(|frame| matches!(frame, LinkUp::Opened { shell, req, sandboxed: false, .. } if shell == "!" && req == "r2"));
    faked.holder.on_down(LinkDown::Line { shell: "1".into(), id: "u1".into(), command: "ls".into(), origin: Origin::Human, stdin: Stdin::Terminal, cwd: String::new() });
    faked.frames_until(|frame| matches!(frame, LinkUp::Done { id, status: 0, .. } if id == "u1"));
    faked.holder.on_down(LinkDown::Input { shell: "!".into(), data: "aGk=".into() });
    faked.frames_until(|frame| matches!(frame, LinkUp::Output { shell, .. } if shell == "!"));
    faked.holder.on_down(LinkDown::Close { shell: "!".into() });
    faked.holder.on_down(LinkDown::Close { shell: "1".into() });
    faked.frames_until(closed("!"));
    assert_eq!(faked.holder.names(), ["1"]);
}

#[test]
fn a_link_open_that_cannot_start_is_refused_with_its_req() {
    let faked = Faked::with_exe(Some(Err(std::io::Error::other("no such toolbox"))));
    faked.holder.on_down(LinkDown::Open { req: "r1".into(), sandboxed: true, rows: None, cols: None });
    let frames = faked.frames_until(|frame| matches!(frame, LinkUp::OpenRefused { .. }));
    assert!(matches!(&frames[..], [LinkUp::OpenRefused { reason: Refusal::Failed, req, detail, .. }] if req == "r1" && detail.contains("no such toolbox")), "{frames:?}");
}

#[test]
fn stop_all_stops_every_shell_refuses_each_waiting_call_and_names_the_running_commands() {
    let faked = Faked::new();
    faked.run("exec-1", "hang", Some("build")).unwrap();
    faked.run("exec-2", "echo done", Some("quick")).unwrap();
    assert_eq!(faked.line_for("exec-2")["status"], 0);
    faked.frames_until(|frame| matches!(frame, LinkUp::Command { call, .. } if call == "exec-1"));
    let stopped = faked.holder.stop_all();
    assert!(matches!(&stopped[..], [StoppedShell { label, command }] if label == "build" && command == "hang"), "{stopped:?}");
    let line = faked.line_for("exec-1");
    assert_eq!(line["type"], "shell-refused", "{line}");
    assert!(faked.holder.names().is_empty());
}
