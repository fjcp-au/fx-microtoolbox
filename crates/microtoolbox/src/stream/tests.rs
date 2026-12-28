use std::sync::{Arc, Mutex};

use super::*;
use OutputStream::{Stderr, Stdout};

fn chunk(stream: OutputStream, bytes: &[u8]) -> OutputChunk {
    OutputChunk { stream, bytes: bytes.to_vec() }
}

fn frame(stream: OutputStream, text: &str, dropped: u64) -> Frame {
    Frame { stream, text: text.into(), dropped }
}

#[test]
fn runs_of_one_stream_merge_and_keep_their_order() {
    let mut c = Coalescer::default();
    c.push(chunk(Stdout, b"a"));
    c.push(chunk(Stdout, b"b"));
    c.push(chunk(Stderr, b"E"));
    c.push(chunk(Stdout, b"c"));
    assert_eq!(c.waiting(), 4);
    assert_eq!(c.take(false), vec![frame(Stdout, "ab", 0), frame(Stderr, "E", 0), frame(Stdout, "c", 0)]);
    assert_eq!(c.waiting(), 0);
    assert_eq!(c.take(false), vec![]);
}

#[test]
fn a_frame_never_ends_inside_a_character() {
    let mut c = Coalescer::default();
    let snow = "é❄".as_bytes(); // 2 + 3 bytes
    c.push(chunk(Stdout, &snow[..3])); // é and the first byte of ❄
    assert_eq!(c.waiting(), 2);
    assert_eq!(c.take(false), vec![frame(Stdout, "é", 0)]);
    // the other stream's characters are its own
    c.push(chunk(Stderr, &snow[..1]));
    c.push(chunk(Stdout, &snow[3..]));
    assert_eq!(c.take(false), vec![frame(Stdout, "❄", 0)]);
    c.push(chunk(Stderr, &snow[1..2]));
    assert_eq!(c.take(false), vec![frame(Stderr, "é", 0)]);
    // at the end an unfinished character goes too, lossily
    c.push(chunk(Stdout, &snow[2..4]));
    assert_eq!(c.take(false), vec![]);
    assert_eq!(c.take(true), vec![frame(Stdout, "\u{fffd}", 0)]);
    // bytes that are not UTF-8 at all never wait
    c.push(chunk(Stdout, b"x\xffy"));
    assert_eq!(c.take(false), vec![frame(Stdout, "x\u{fffd}y", 0)]);
}

#[test]
fn a_long_run_is_cut_into_frames_between_characters() {
    assert_eq!(split_text("abcdef", 4), vec!["abcd", "ef"]);
    assert_eq!(split_text("abcd", 4), vec!["abcd"]);
    assert_eq!(split_text("", 4), Vec::<&str>::new());
    assert_eq!(split_text("a❄b", 2), vec!["a", "❄", "b"]);
    assert_eq!(split_text("é❄", 3), vec!["é", "❄"]);
    let mut c = Coalescer::default();
    c.push(chunk(Stdout, "x".repeat(FLUSH_BYTES * 2 + 1).as_bytes()));
    let frames = c.take(false);
    assert_eq!(frames.iter().map(|f| f.text.len()).collect::<Vec<_>>(), vec![FLUSH_BYTES, FLUSH_BYTES, 1]);
}

#[test]
fn dropped_bytes_ride_on_the_next_frame_of_their_stream() {
    let mut c = Coalescer::default();
    c.count_dropped(&frame(Stderr, "lost", 0));
    c.push(chunk(Stdout, b"o"));
    c.push(chunk(Stderr, b"e"));
    assert_eq!(c.take(false), vec![frame(Stdout, "o", 0), frame(Stderr, "e", 4)]);
    c.push(chunk(Stderr, b"f"));
    assert_eq!(c.take(false), vec![frame(Stderr, "f", 0)], "counted once");
}

#[test]
fn run_shells_report_is_cut_out_of_the_live_output() {
    let m = "__m__";
    let mut f = MarkerFilter::new(m);
    assert_eq!(f.push(b"warn\n__m__/a/b__m__"), b"warn\n");
    assert_eq!(f.finish(), b"");
    // split across chunks, anywhere
    let report = b"err\n__m__/some/dir__m__";
    for cut in 0..report.len() {
        let mut f = MarkerFilter::new(m);
        let mut out = f.push(&report[..cut]);
        out.extend(f.push(&report[cut..]));
        out.extend(f.finish());
        assert_eq!(out, b"err\n", "cut at {cut}");
    }
    // what only looks like a marker's start is passed on, once it can't be one
    let mut f = MarkerFilter::new(m);
    assert_eq!(f.push(b"a__"), b"a");
    assert_eq!(f.push(b"x"), b"__x");
    // an unfinished report at the end is passed on: it was output after all
    let mut f = MarkerFilter::new(m);
    assert_eq!(f.push(b"__m__/half"), b"");
    assert_eq!(f.finish(), b"__m__/half");
    // too long to be a report: passed on
    let mut f = MarkerFilter::new(m);
    let long = format!("__m__{}", "x".repeat(MARKER_HOLD));
    assert_eq!(f.push(long.as_bytes()), long.as_bytes());
}

#[test]
fn the_filter_passes_stdout_and_ends_with_its_sink() {
    let (sink, chunks) = mpsc::channel();
    let filtered = without_report(sink, "__m__");
    filtered.send(chunk(Stdout, b"__m__out")).unwrap();
    filtered.send(chunk(Stderr, b"e__m__/d")).unwrap();
    filtered.send(chunk(Stderr, b"ir__m__")).unwrap();
    filtered.send(chunk(Stderr, b"__m")).unwrap();
    drop(filtered);
    let got: Vec<OutputChunk> = chunks.iter().collect();
    assert_eq!(got, vec![chunk(Stdout, b"__m__out"), chunk(Stderr, b"e"), chunk(Stderr, b"__m")]);
}

#[test]
fn frames_are_json_lines() {
    assert_eq!(frame(Stdout, "hi\n", 0).to_json(), json!({"type": "output", "stream": "stdout", "text": "hi\n"}));
    assert_eq!(frame(Stderr, "x", 7).to_json(), json!({"type": "output", "stream": "stderr", "text": "x", "dropped": 7}));
}

/// a Write that keeps what it got, shared with the test
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn frames(&self) -> Vec<Value> {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap().lines()
            .map(|l| serde_json::from_str(l).unwrap()).collect()
    }
}

#[test]
fn the_first_output_goes_at_once_and_a_burst_is_coalesced() {
    let out = Shared::default();
    let streamer = Streamer::start(Box::new(out.clone()));
    let sink = streamer.sink().unwrap();
    sink.send(chunk(Stdout, b"first\n")).unwrap();
    // wait for the frame by polling, not by a fixed sleep: a slow runner may sleep past the
    // interval, and the burst below would then straddle a flush
    let deadline = Instant::now() + Duration::from_secs(5);
    while out.frames().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(out.frames(), vec![json!({"type": "output", "stream": "stdout", "text": "first\n"})],
               "the first chunk is not held back for the interval");
    // a burst within the interval is one frame
    for n in 0..20 {
        sink.send(chunk(Stdout, format!("{n},").as_bytes())).unwrap();
    }
    std::thread::sleep(FLUSH_EVERY * 3);
    let frames = out.frames();
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert_eq!(frames[1]["text"], (0..20).map(|n| format!("{n},")).collect::<String>());
    // 8 KiB waiting goes without waiting for the interval
    sink.send(chunk(Stdout, b"a")).unwrap();
    sink.send(chunk(Stderr, "z".repeat(FLUSH_BYTES).as_bytes())).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(out.frames().len(), 4);
    // the end: what is waiting goes before finish returns, and nothing after it
    sink.send(chunk(Stdout, b"last")).unwrap();
    drop(sink);
    streamer.finish();
    let frames = out.frames();
    assert_eq!(frames.last().unwrap()["text"], "last");
    let count = frames.len();
    std::thread::sleep(FLUSH_EVERY * 2);
    assert_eq!(out.frames().len(), count);
}

#[test]
fn finish_stops_the_frames_even_while_a_sender_lives_on() {
    let out = Shared::default();
    let streamer = Streamer::start(Box::new(out.clone()));
    let straggler = streamer.sink().unwrap();
    let started = Instant::now();
    streamer.finish();
    assert!(started.elapsed() >= GRACE, "it waited for the straggler, a little");
    let _ = straggler.send(chunk(Stdout, b"too late"));
    std::thread::sleep(FLUSH_EVERY * 2);
    assert_eq!(out.frames(), Vec::<Value>::new());
}

#[test]
fn a_full_queue_drops_frames_and_counts_them() {
    let out = Shared::default();
    let streamer = Streamer::start(Box::new(out.clone()));
    let sink = streamer.sink().unwrap();
    // the writer is stuck behind the lock; alternating streams make one frame
    // per chunk, more than the queue holds
    let held = streamer.out.lock().unwrap();
    let total = QUEUE * 2;
    for n in 0..total {
        sink.send(chunk(if n % 2 == 0 { Stdout } else { Stderr }, b"x")).unwrap();
    }
    std::thread::sleep(FLUSH_EVERY * 3);
    drop(held);
    std::thread::sleep(FLUSH_EVERY);
    // one more of each stream carries the count
    sink.send(chunk(Stdout, b"o")).unwrap();
    sink.send(chunk(Stderr, b"e")).unwrap();
    drop(sink);
    streamer.finish();
    let frames = out.frames();
    let dropped: u64 = frames.iter().filter_map(|f| f["dropped"].as_u64()).sum();
    let written: usize = frames.iter().map(|f| f["text"].as_str().unwrap().len()).sum();
    assert!(dropped > 0, "{frames:?}");
    assert_eq!(written as u64 + dropped, total as u64 + 2, "every byte is written or counted");
}
