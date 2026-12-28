//! A shell's queue, alone: the marks, the filter and the answers' shapes
//! (the filter's tests are fx-macroharness's, ported)

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};

use super::*;

fn nowhere(cwd: &str) -> (Option<String>, Option<String>) {
    (None, Some(cwd.to_owned()))
}

#[test]
fn a_results_output_has_no_marks_and_no_colour_but_keeps_stderr() {
    use microprotocol::shell::{mark_bytes, Kind};
    let mut output = Vec::new();
    output.extend(mark_bytes(Kind::Command {
        origin: Some(Origin::Agent),
    }));
    output.extend(b"\x1b[1;97mls\x1b[m\r\n");
    output.extend(mark_bytes(Kind::Stdout));
    output.extend(b"out\r\n");
    output.extend(mark_bytes(Kind::Stderr));
    output.extend(b"\x1b[31mls: nope\x1b[m\r\n");
    let mut command = Command::new("c1", "ls", Origin::Agent, "t1");
    command.output = output;
    let (text, dropped) = text_of(&mut command, false);
    assert_eq!(text, "ls\nout\nls: nope\n");
    assert_eq!(dropped, 0);
}

#[test]
fn a_shell_result_leaves_out_its_absent_fields_but_keeps_a_status_of_0() {
    let line = result_line(json!({
        "type": "shell-result", "call": "t1", "shell": "1", "label": null, "id": "c1",
        "state": RunState::Done, "output": "", "dropped": 0, "status": 0, "cwd": null,
    }));
    let line: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        line,
        json!({"type": "shell-result", "call": "t1", "shell": "1", "id": "c1",
               "state": "done", "output": "", "status": 0})
    );
    // and it is the request MICA reads
    let request: Request = serde_json::from_value(line).unwrap();
    assert!(matches!(request, Request::ShellResult { status: Some(0), .. }));
}

#[test]
fn an_interrupt_before_the_first_prompt_is_held_not_sent() {
    let mut queue = Queue::new("1", None, "w1");
    assert_eq!(queue.interrupt(), None);
    assert_eq!(queue.held, [interrupt_line()]);
}

// --- the filter

/// a filtered agent command whose shell wrote `output`
fn filtered(output: Vec<u8>, filter: Option<&str>) -> Command {
    let mut command = Command::new("c1", "cargo test", Origin::Agent, "t1");
    command.output = output;
    command.filter = filter.map(str::to_owned);
    command
}

/// lines as the shell writes them: `\r\n` ends, the sent mark before it
fn written(lines: &[(&str, bool)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (text, sent) in lines {
        bytes.extend(format!("\x1b[32m{text}\x1b[m").as_bytes());
        if *sent {
            bytes.extend(wire::SENT_MARK);
        }
        bytes.extend(b"\r\n");
    }
    bytes
}

#[test]
fn a_filtered_result_has_the_sent_lines_and_the_count_of_the_rest() {
    let output = written(&[("noise", false), ("test result: ok", true), ("more", false)]);
    let mut command = filtered(output, Some("^test result"));
    let (text, dropped) = text_of(&mut command, false);
    assert_eq!(
        text,
        "test result: ok\n2 lines not sent (filter: ^test result)\n"
    );
    assert_eq!(dropped, 0);
    assert!(command.output.is_empty(), "taken");

    // one line left over says `line`; none left over says nothing
    let mut command = filtered(written(&[("a", false), ("b", true)]), Some("b"));
    assert_eq!(
        text_of(&mut command, false).0,
        "b\n1 line not sent (filter: b)\n"
    );
    let mut command = filtered(written(&[("b", true)]), Some("b"));
    assert_eq!(text_of(&mut command, false).0, "b\n");
    let mut command = filtered(Vec::new(), Some("b"));
    assert_eq!(text_of(&mut command, false).0, "");
}

#[test]
fn a_failed_filtered_run_adds_its_last_20_lines_matching_or_not() {
    let lines: Vec<(String, bool)> = (1..=30).map(|n| (format!("l{n}"), n == 3)).collect();
    let lines: Vec<(&str, bool)> = lines.iter().map(|(t, s)| (t.as_str(), *s)).collect();
    let mut command = filtered(written(&lines), Some("l3$"));
    let (text, _) = text_of(&mut command, true);
    let mut want = String::from("l3\n29 lines not sent (filter: l3$)\nlast 20 lines:\n");
    for n in 11..=30 {
        want.push_str(&format!("l{n}\n"));
    }
    assert_eq!(text, want);
    // shorter than the tail: all of them
    let mut command = filtered(written(&[("x", false)]), Some("y"));
    let (text, _) = text_of(&mut command, true);
    assert_eq!(text, "1 line not sent (filter: y)\nlast 1 lines:\nx\n");
}

#[test]
fn a_filtered_line_is_judged_by_its_end_and_a_partial_one_waits_unsent() {
    // a rewritten line, and a line cut off by the timeout (its mark not yet written)
    let mut bytes = Vec::new();
    bytes.extend(b"10%\r50%\r100%");
    bytes.extend(wire::SENT_MARK);
    bytes.extend(b"\r\nhalf a li");
    let mut command = filtered(bytes, Some("100%"));
    let (text, _) = text_of(&mut command, false);
    assert_eq!(text, "100%\n1 line not sent (filter: 100%)\n");
}

#[test]
fn an_unfiltered_command_is_unchanged_marks_or_not() {
    let mut command = filtered(written(&[("a", true), ("b", false)]), None);
    assert_eq!(text_of(&mut command, true), ("a\nb\n".to_string(), 0));
}

// --- head and tail

/// `n` lines `l1`..`ln`, marked sent where `sent` says
fn numbered(n: usize, sent: impl Fn(usize) -> bool) -> Vec<u8> {
    let lines: Vec<(String, bool)> = (1..=n).map(|i| (format!("l{i}"), sent(i))).collect();
    let lines: Vec<(&str, bool)> = lines.iter().map(|(t, s)| (t.as_str(), *s)).collect();
    written(&lines)
}

fn limited(output: Vec<u8>, filter: Option<&str>, head: Option<u64>, tail: Option<u64>) -> Command {
    let mut command = filtered(output, filter);
    command.head = head;
    command.tail = tail;
    command
}

#[test]
fn head_alone_gives_the_marked_first_lines_and_a_note_for_the_rest() {
    // no filter: the shell marks only the first 2
    let mut command = limited(numbered(5, |i| i <= 2), None, Some(2), None);
    assert_eq!(
        text_of(&mut command, false).0,
        "l1\nl2\n… 3 lines not sent …\n"
    );
    // a filter: the count names it
    let mut command = limited(numbered(5, |i| i == 2), Some("l2"), Some(2), None);
    assert_eq!(
        text_of(&mut command, false).0,
        "l2\n4 lines not sent (filter: l2)\n"
    );
    // short output: no note
    let mut command = limited(numbered(2, |_| true), None, Some(5), None);
    assert_eq!(text_of(&mut command, false).0, "l1\nl2\n");
}

#[test]
fn tail_alone_and_both_pick_from_the_marked_lines() {
    let mut command = limited(numbered(6, |_| true), None, None, Some(2));
    assert_eq!(
        text_of(&mut command, false).0,
        "… 4 lines not sent …\nl5\nl6\n"
    );
    let mut command = limited(numbered(6, |_| true), None, Some(1), Some(2));
    assert_eq!(
        text_of(&mut command, false).0,
        "l1\n… 3 lines not sent …\nl5\nl6\n"
    );
    // overlapping parts: each line once, no note
    let mut command = limited(numbered(3, |_| true), None, Some(2), Some(2));
    assert_eq!(text_of(&mut command, false).0, "l1\nl2\nl3\n");
}

#[test]
fn head_and_tail_apply_to_the_lines_matching_the_filter() {
    // l2, l4, l6, l8 match; the others are counted
    let mut command = limited(numbered(8, |i| i % 2 == 0), Some("x"), Some(1), Some(1));
    assert_eq!(
        text_of(&mut command, false).0,
        "l2\n… 2 lines not sent …\nl8\n4 lines not sent (filter: x)\n"
    );
}

#[test]
fn a_failure_adds_its_last_lines_after_the_limited_text() {
    let mut command = limited(numbered(3, |_| true), None, None, Some(1));
    assert_eq!(
        text_of(&mut command, true).0,
        "… 2 lines not sent …\nl3\nlast 3 lines:\nl1\nl2\nl3\n"
    );
    let mut command = limited(numbered(4, |i| i == 1), None, Some(1), None);
    assert_eq!(
        text_of(&mut command, true).0,
        "l1\n… 3 lines not sent …\nlast 4 lines:\nl1\nl2\nl3\nl4\n"
    );
}

// --- the queue

fn queue() -> Queue {
    let mut queue = Queue::new("1", None, "w1");
    queue.ready = true;
    queue
}

fn waiting_on(id: &str, call: &str, now: Instant, secs: u64) -> Command {
    let mut command = Command::new(id, "sleep 9", Origin::Agent, call);
    command.waiting = Some((call.into(), now + Duration::from_secs(secs)));
    command
}

fn parsed(line: &str) -> Value {
    serde_json::from_str(line).unwrap()
}

fn done(id: &str, status: i64) -> Event {
    Event::Done {
        id: id.into(),
        status,
        cwd: "/tmp".into(),
    }
}

#[test]
fn a_command_runs_on_its_marks_and_its_waiting_call_is_answered_when_it_ends() {
    let now = Instant::now();
    let mut queue = queue();
    queue.commands.push(waiting_on("c1", "t1", now, 30));
    assert!(queue.busy() && !queue.free());

    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    assert!(queue.commands[0].running());
    let data = STANDARD.encode(b"hello\r\n");
    queue.event(Event::Output { id: "c1".into(), data }, now, &nowhere);
    let (told, _) = queue.event(done("c1", 0), now, &nowhere);
    assert_eq!(told.results.len(), 1);
    assert_eq!(
        parsed(&told.results[0]),
        json!({"type": "shell-result", "call": "t1", "shell": "1", "id": "c1",
               "state": "done", "output": "hello\n", "status": 0, "cwd_outside": "/tmp"})
    );
    assert!(queue.free(), "answered, so gone");
}

#[test]
fn a_humans_command_leaves_the_queue_when_it_ends_and_keeps_no_output() {
    let now = Instant::now();
    let mut queue = queue();
    queue.commands.push(Command::new("u1", "tail -f x", Origin::Human, ""));
    queue.event(Event::Started { id: "u1".into() }, now, &nowhere);
    let data = STANDARD.encode(b"line\r\n");
    queue.event(Event::Output { id: "u1".into(), data }, now, &nowhere);
    assert!(queue.commands[0].output.is_empty());
    queue.event(done("u1", 0), now, &nowhere);
    assert!(queue.commands.is_empty());
    assert!(queue.free());
    assert!(queue.info().command.is_none());
}

#[test]
fn an_interrupt_by_call_is_answered_right_after_the_waiting_call() {
    let now = Instant::now();
    let mut queue = queue();
    let mut command = waiting_on("c1", "t1", now, 30);
    command.then = Some("t2".into());
    queue.commands.push(command);
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    let (told, _) = queue.event(done("c1", 130), now, &nowhere);
    let calls: Vec<String> = told
        .results
        .iter()
        .map(|line| parsed(line)["call"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(calls, ["t1", "t2"]);
}

#[test]
fn a_shell_that_ends_refuses_each_waiting_call_and_its_interrupt_failed() {
    let now = Instant::now();
    let mut queue = queue();
    let mut command = waiting_on("c1", "t1", now, 30);
    command.then = Some("t2".into());
    queue.commands.push(command);
    // one nothing waits on (a human's, or already answered) says nothing
    queue.commands.push(Command::new("c2", "ls", Origin::Agent, ""));
    let told = queue.gone("shell 1 ended");
    assert_eq!(told.results.len(), 2);
    for (line, call) in told.results.iter().zip(["t1", "t2"]) {
        assert_eq!(parsed(line), json!({"type": "shell-refused", "call": call, "reason": "failed", "detail": "shell 1 ended"}));
        assert!(matches!(serde_json::from_str::<Request>(line), Ok(Request::ShellRefused { reason: Refusal::Failed, .. })));
    }
    assert!(queue.free(), "the commands go with the shell");
}

#[test]
fn a_timeout_answers_running_and_leaves_the_rest_for_shell_wait() {
    let now = Instant::now();
    let mut queue = queue();
    queue.commands.push(waiting_on("c1", "t1", now, 5));
    queue.commands.push(waiting_on("c2", "t2", now, 9));
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    assert_eq!(queue.next_deadline(), Some(now + Duration::from_secs(5)));

    assert!(queue.due(now + Duration::from_secs(4)).results.is_empty());
    let told = queue.due(now + Duration::from_secs(6));
    assert_eq!(told.results.len(), 1);
    let line = parsed(&told.results[0]);
    assert_eq!(line["call"], "t1");
    assert_eq!(line["state"], "running");
    assert!(queue.commands[0].uncollected && queue.commands[0].waiting.is_none());
    assert_eq!(queue.next_deadline(), Some(now + Duration::from_secs(9)));

    // the queued one answers `queued`
    let told = queue.due(now + Duration::from_secs(10));
    assert_eq!(parsed(&told.results[0])["state"], "queued");
}

#[test]
fn the_summary_shows_the_running_command_then_the_queued_then_the_ended() {
    let now = Instant::now();
    let mut queue = queue();
    let mut ended = Command::new("c0", "ls", Origin::Agent, "t0");
    ended.state = State::Done {
        status: 1,
        cwd: "/tmp".into(),
    };
    ended.ended = Some(SystemTime::now());
    queue.commands.push(ended);
    queue
        .commands
        .push(Command::new("c1", "make\nmore", Origin::Agent, "t1"));
    queue
        .commands
        .push(Command::new("c2", "make", Origin::Agent, "t2"));

    let info = queue.info();
    let shown = info.command.as_ref().unwrap();
    assert_eq!(shown.id, "c1");
    assert_eq!(shown.state, CommandState::Queued);
    assert_eq!(shown.text, "make", "the first line");
    assert_eq!((info.queued, info.uncollected), (None, Some(1)));

    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    let info = queue.info();
    assert_eq!(info.command.as_ref().unwrap().state, CommandState::Running);
    assert_eq!((info.queued, info.uncollected), (Some(1), Some(1)));
    assert!(info.busy && info.sandboxed);
    assert_eq!(info.status, Some(WorkerStatus::Running));

    // answered `running` and nothing waits: it is in the background
    queue.commands[1].uncollected = true;
    assert_eq!(
        queue.info().command.unwrap().state,
        CommandState::Background
    );
}

#[test]
fn an_ended_commands_state_follows_its_status() {
    let mut command = Command::new("c1", "x", Origin::Agent, "t1");
    for (status, state) in [
        (0, CommandState::Finished),
        (130, CommandState::Stopped),
        (2, CommandState::Failed),
    ] {
        command.state = State::Done {
            status,
            cwd: "/".into(),
        };
        assert_eq!(command.info().state, state);
        assert_eq!(command.info().status, Some(status));
    }
}

#[test]
fn lines_wait_until_the_shell_is_ready_and_an_interrupt_marks_the_command_stopping() {
    let now = Instant::now();
    let mut queue = Queue::new("!", Some("build"), "w2");
    assert!(!queue.sandboxed());
    assert_eq!(queue.status(), WorkerStatus::Starting);
    let mut out = Vec::new();
    queue.send("one".into(), &mut out);
    assert!(out.is_empty());
    let (_, up) = queue.event(Event::Ready { cwd: "/tmp".into() }, now, &nowhere);
    assert_eq!(up, ["one"]);
    assert_eq!(queue.status(), WorkerStatus::Idle);

    queue
        .commands
        .push(Command::new("c1", "sleep 9", Origin::Agent, "t1"));
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    let line = queue.interrupt().expect("ready, so sent now");
    assert_eq!(line, interrupt_line());
    assert_eq!(queue.status(), WorkerStatus::Stopping);
    assert_eq!(queue.info().label.as_deref(), Some("build"));
}

#[test]
fn an_exit_is_a_note_and_a_mark_for_no_command_changes_nothing() {
    let now = Instant::now();
    let mut queue = queue();
    let (told, _) = queue.event(done("zz", 0), now, &nowhere);
    assert_eq!(told, Told::default());
    let (told, _) = queue.event(Event::Exited { status: 3 }, now, &nowhere);
    assert_eq!(told.notes, ["shell 1 ended (status 3)"]);
}

#[test]
fn an_exit_event_refuses_a_waiting_call_and_its_interrupt_failed_and_notes_the_end() {
    let now = Instant::now();
    let mut queue = queue();
    let mut command = waiting_on("c1", "t1", now, 30);
    command.then = Some("t2".into());
    queue.commands.push(command);
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    let (told, _) = queue.event(Event::Exited { status: 9 }, now, &nowhere);
    assert_eq!(told.results.len(), 2);
    for (line, call) in told.results.iter().zip(["t1", "t2"]) {
        assert_eq!(
            parsed(line),
            json!({"type": "shell-refused", "call": call, "reason": "failed", "detail": "shell 1 ended (status 9)"})
        );
    }
    assert_eq!(told.notes, ["shell 1 ended (status 9)"]);
    assert!(queue.free());
}

#[test]
fn output_over_the_cap_is_cut_unless_the_command_asked_for_it_whole() {
    let big = vec![b'x'; wire::RESULT_CAP_BYTES + 1000];
    let mut command = Command::new("c1", "cat big", Origin::Agent, "t1");
    command.output = big.clone();
    let (text, dropped) = text_of(&mut command, false);
    assert!(text.len() < big.len());
    assert!(dropped > 0);
    let mut command = Command::new("c1", "cat big", Origin::Agent, "t1");
    command.whole = true;
    command.output = big.clone();
    let (text, dropped) = text_of(&mut command, false);
    assert_eq!(text.len(), big.len());
    assert_eq!(dropped, 0);
}

// --- sleeping

fn running_queue() -> (Queue, Instant) {
    let now = Instant::now();
    let mut queue = queue();
    queue.commands.push(Command::new("c1", "fx-sleep 300", Origin::Agent, "t1"));
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    (queue, now)
}

fn sleep(queue: &mut Queue, now: Instant, seconds: Option<u64>) {
    queue.event(Event::Sleep { id: "c1".into(), seconds }, now, &nowhere);
}

#[test]
fn a_sleep_with_a_length_makes_the_shell_sleeping_with_its_wake_time_until_a_second_past_it() {
    let (mut queue, now) = running_queue();
    assert_eq!(queue.status(), WorkerStatus::Running);
    sleep(&mut queue, now, Some(300));
    assert_eq!(queue.status(), WorkerStatus::Sleeping);
    let info = queue.info();
    assert_eq!(info.status, Some(WorkerStatus::Sleeping));
    assert!(info.command.unwrap().wakes.is_some());
    assert!(info.busy, "a sleeping shell is still busy");
    let at = SystemTime::now();
    assert_eq!(queue.status_at(at + Duration::from_secs(299)), WorkerStatus::Sleeping, "before the wake time");
    assert_eq!(queue.status_at(at + Duration::from_secs(303)), WorkerStatus::Running, "past the wake time and the grace");
    assert_eq!(queue.info_at(at + Duration::from_secs(303)).command.unwrap().wakes, None);
}

#[test]
fn a_sleep_with_no_length_sleeps_until_something_wakes_it_and_shows_no_wake_time() {
    let (mut queue, now) = running_queue();
    sleep(&mut queue, now, None);
    assert_eq!(queue.status_at(SystemTime::now() + Duration::from_secs(86_400)), WorkerStatus::Sleeping);
    assert_eq!(queue.info().command.unwrap().wakes, None);
}

#[test]
fn a_wake_ends_the_sleep_and_a_stray_wake_changes_nothing() {
    let (mut queue, now) = running_queue();
    queue.event(Event::Wake { id: "c1".into() }, now, &nowhere);
    assert_eq!(queue.status(), WorkerStatus::Running, "a stray wake");
    queue.event(Event::Wake { id: "nobody".into() }, now, &nowhere);
    sleep(&mut queue, now, Some(300));
    queue.event(Event::Wake { id: "c1".into() }, now, &nowhere);
    assert_eq!(queue.status(), WorkerStatus::Running);
    assert_eq!(queue.info().command.unwrap().wakes, None);
}

#[test]
fn the_commands_own_output_ends_the_sleep_but_a_mark_under_no_id_does_not() {
    let (mut queue, now) = running_queue();
    sleep(&mut queue, now, Some(300));
    let data = STANDARD.encode(b"\x1b]7717;sleep=300\x07");
    queue.event(Event::Output { id: String::new(), data }, now, &nowhere);
    assert_eq!(queue.status(), WorkerStatus::Sleeping);
    let data = STANDARD.encode(b"hello\r\n");
    queue.event(Event::Output { id: "c1".into(), data }, now, &nowhere);
    assert_eq!(queue.status(), WorkerStatus::Running);
}

#[test]
fn a_sleep_for_a_command_not_running_is_ignored_and_the_end_clears_it() {
    let now = Instant::now();
    let mut queue = queue();
    queue.commands.push(Command::new("c1", "x", Origin::Agent, "t1"));
    sleep(&mut queue, now, Some(300));
    assert_eq!(queue.status(), WorkerStatus::Running, "queued, not running: busy, not sleeping");
    queue.event(Event::Started { id: "c1".into() }, now, &nowhere);
    sleep(&mut queue, now, Some(300));
    queue.event(done("c1", 0), now, &nowhere);
    assert_eq!(queue.status(), WorkerStatus::Idle, "ended: no sleep left");
}

#[test]
fn a_ctrl_c_makes_it_stopping_not_sleeping() {
    let (mut queue, now) = running_queue();
    sleep(&mut queue, now, Some(300));
    queue.interrupt();
    assert_eq!(queue.status(), WorkerStatus::Stopping);
    assert_eq!(queue.info().command.unwrap().wakes, None);
}

#[test]
fn a_resume_command_that_reaches_done_tells_its_shells_label_waiting_or_not() {
    let mut queue = Queue::new("1", Some("watch"), "w1");
    queue.ready = true;
    let mut left = Command::new("a", "x", Origin::Agent, "exec-1");
    left.resume = Some("/m".into());
    left.uncollected = true;
    let mut waited = waiting_on("b", "exec-2", Instant::now(), 9);
    waited.resume = Some("/m".into());
    let plain = waiting_on("c", "exec-3", Instant::now(), 9);
    queue.commands = vec![left];
    let place: Place = &|_| (None, None);
    let (told, _) = queue.event(done("a", 0), Instant::now(), place);
    assert_eq!((told.ended, told.results.len()), (vec!["watch".to_string()], 0));
    queue.commands.extend([waited, plain]);
    let (told, _) = queue.event(done("b", 130), Instant::now(), place);
    assert_eq!((told.ended, told.results.len()), (vec!["watch".to_string()], 1));
    let (told, _) = queue.event(done("c", 0), Instant::now(), place);
    assert!(told.ended.is_empty());
}

#[test]
fn a_long_result_keeps_its_head_and_tail_and_notes_the_middle() {
    let lines: Vec<String> = (0..1000).map(|n| format!("line {n:04}")).collect();
    let text = lines.join("\n") + "\n";
    assert!(text.chars().count() > RESULT_CAP_CHARS);
    let mut command = Command::new("c1", "seq", Origin::Agent, "t1");
    command.output = written_plain(&text);
    let (out, dropped) = text_of(&mut command, false);
    assert_eq!(dropped, 0);
    assert!(out.chars().count() < RESULT_CAP_CHARS + 300, "{}", out.len());
    assert!(out.starts_with("line 0000\n"), "head kept");
    assert!(out.ends_with("line 0999\n"), "tail kept");
    assert!(out.contains("[... 4000 characters (400 lines) left out; rerun with filter, head or tail"), "{out}");
    assert!(out.contains("]\nline 0550\n"), "tail starts at a line start");
    // cut at line ends: every kept line is whole
    for line in out.lines().filter(|l| l.starts_with("line ")) {
        assert_eq!(line.len(), 9, "{line}");
    }
}

#[test]
fn a_filtered_result_is_cut_too() {
    let lines: Vec<String> = (0..1000).map(|n| format!("line {n:04}")).collect();
    let refs: Vec<(&str, bool)> = lines.iter().map(|l| (l.as_str(), true)).collect();
    let mut command = filtered(written(&refs), Some("line"));
    let (out, _) = text_of(&mut command, false);
    assert!(out.contains("left out; rerun with filter, head or tail"), "{out}");
    assert!(out.chars().count() < RESULT_CAP_CHARS + 300);
}

#[test]
fn a_short_or_whole_result_is_not_cut() {
    let text = "x\n".repeat(2000);
    let mut command = Command::new("c1", "yes", Origin::Agent, "t1");
    command.output = written_plain(&text);
    command.whole = true;
    assert_eq!(text_of(&mut command, false).0, text);
    let short = "y\n".repeat(100);
    let mut command = Command::new("c1", "yes", Origin::Agent, "t1");
    command.output = written_plain(&short);
    assert_eq!(text_of(&mut command, false).0, short);
}

#[test]
fn one_huge_line_is_cut_on_a_character_boundary() {
    let text = "é".repeat(20_000);
    let out = trim_middle(&text);
    assert!(out.starts_with(&"é".repeat(1500)));
    assert!(out.contains("left out"));
    assert!(out.chars().count() < RESULT_CAP_CHARS + 300);
}

/// plain stdout bytes as a shell writes them
fn written_plain(text: &str) -> Vec<u8> {
    use microprotocol::shell::{mark_bytes, Kind};
    let mut bytes = mark_bytes(Kind::Stdout);
    bytes.extend(text.as_bytes());
    bytes
}

#[test]
fn a_trimmed_result_logs_one_result_trimmed_event_and_a_short_one_none() {
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), microprotocol_log::Options::new(microprotocol_log::Level::Info).agent("mito/engineer"));
    tracing::subscriber::with_default(subscriber, || {
        let mut short = Command::new("c1", "ls", Origin::Agent, "t1");
        short.output = b"a\n".to_vec();
        text_of(&mut short, false);
        let mut long = Command::new("c2", "cat big", Origin::Agent, "t2");
        long.output = "line of text\n".repeat(1000).into_bytes();
        let (text, _) = text_of(&mut long, false);
        assert!(text.len() < 13_000);
    });
    let log = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    assert_eq!(log.matches("result-trimmed").count(), 1, "{log}");
    assert!(log.contains("command=c2") && log.contains("bytes_before=13000"), "{log}");
}

#[test]
fn a_result_just_over_the_cap_is_logged_though_the_note_makes_it_no_shorter() {
    let dir = tempfile::tempdir().unwrap();
    let subscriber = microprotocol_log::subscriber(dir.path(), microprotocol_log::Options::new(microprotocol_log::Level::Info).agent("mito/engineer"));
    tracing::subscriber::with_default(subscriber, || {
        let mut command = Command::new("c3", "cat mid", Origin::Agent, "t3");
        command.output = "line of text\n".repeat(469).into_bytes();
        text_of(&mut command, false);
    });
    let log = std::fs::read_to_string(dir.path().join("current.log")).unwrap();
    assert_eq!(log.matches("result-trimmed").count(), 1, "{log}");
}
