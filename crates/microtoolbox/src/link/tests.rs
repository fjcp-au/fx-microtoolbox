use std::io::{BufRead, BufReader};
use std::os::fd::IntoRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;

/// a writer whose bytes the test can read
#[derive(Clone, Default)]
pub struct Shared(pub Arc<Mutex<Vec<u8>>>);

impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// the frames written so far, once there are at least `count` of them (or two seconds have gone)
pub fn frames(out: &Shared, count: usize) -> Vec<LinkUp> {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<LinkUp> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        if lines.len() >= count || Instant::now() > until {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn listen_hands_on_each_good_frame_and_skips_garbage_and_unknown_ones() {
    let link = Link::to_writer(Shared::default());
    let text = "not json\n{\"type\":\"a-frame-from-the-future\"}\n{\"type\":\"shell-close\",\"shell\":\"2\"}\n";
    link.set_reader(Box::new(std::io::Cursor::new(text.as_bytes().to_vec())));
    let (tx, rx) = std::sync::mpsc::channel();
    link.listen(move |down| {
        let _ = tx.send(down);
    });
    let got: Vec<LinkDown> = rx.iter().collect();
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(matches!(&got[0], LinkDown::Close { shell } if shell == "2"));
}

#[test]
fn the_reset_frame_is_the_first_and_frames_follow_in_order() {
    let out = Shared::default();
    let link = Link::to_writer(out.clone());
    link.send(&LinkUp::Closed { shell: "2".into(), status: Some(0) });
    link.send(&LinkUp::Output { shell: "1".into(), data: "aGk=".into() });
    assert_eq!(
        frames(&out, 3),
        [LinkUp::Reset, LinkUp::Closed { shell: "2".into(), status: Some(0) }, LinkUp::Output { shell: "1".into(), data: "aGk=".into() }]
    );
}

#[test]
fn a_link_whose_peer_has_gone_drops_frames_and_never_panics() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let link = Link::to_writer(Broken);
    for _ in 0..10 {
        link.send(&LinkUp::Reset);
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_closed_descriptor_is_no_link() {
    assert!(Link::from_fd(987_654).is_none());
}

#[test]
fn a_socket_fd_is_a_link_that_no_child_inherits() {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let fd = ours.into_raw_fd();
    let link = Link::from_fd(fd).expect("an open fd");
    // SAFETY: reading the flags of an fd this test owns
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    link.send(&LinkUp::Closed { shell: "1".into(), status: None });
    let mut lines = BufReader::new(theirs).lines();
    assert_eq!(serde_json::from_str::<LinkUp>(&lines.next().unwrap().unwrap()).unwrap(), LinkUp::Reset);
    assert_eq!(serde_json::from_str::<LinkUp>(&lines.next().unwrap().unwrap()).unwrap(), LinkUp::Closed { shell: "1".into(), status: None });
}

#[test]
fn stderr_and_a_pipe_are_no_link() {
    for fd in 0..3 {
        assert!(Link::from_fd(fd).is_none());
    }
    let mut ends = [0i32; 2];
    // SAFETY: pipe fills the two numbers it is given
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    assert!(Link::from_fd(ends[1]).is_none());
    // SAFETY: closing the two fds this test made
    unsafe {
        libc::close(ends[0]);
        libc::close(ends[1]);
    }
}

/// a writer that holds every write until the test lets it go
#[derive(Clone)]
struct Gated(Shared, Arc<Mutex<bool>>);

impl Write for Gated {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        while !*self.1.lock().unwrap() {
            std::thread::sleep(Duration::from_millis(2));
        }
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_stalled_link_drops_output_over_the_cap_never_state_and_says_how_much() {
    let out = Shared::default();
    let open = Arc::new(Mutex::new(false));
    let link = Link::to_writer_capped(Gated(out.clone(), open.clone()), 400);
    let big = base64::engine::general_purpose::STANDARD.encode([b'a'; 120]);
    let output = |data: &str| LinkUp::Output { shell: "1".into(), data: data.into() };
    let closed = |shell: &str| LinkUp::Closed { shell: shell.into(), status: None };
    link.send(&closed("2"));
    link.send(&output(&big));
    // over the cap: dropped, and counted
    link.send(&output(&big));
    link.send(&output(&big));
    // a state frame is never dropped
    link.send(&closed("3"));
    *open.lock().unwrap() = true;
    assert_eq!(frames(&out, 4), [LinkUp::Reset, closed("2"), output(&big), closed("3")]);
    // the next output that fits comes after the note
    link.send(&output("aGk="));
    let note = base64::engine::general_purpose::STANDARD.encode("[240 bytes of output dropped]");
    assert_eq!(frames(&out, 6)[4..], [output(&note), output("aGk=")]);
}

#[test]
fn the_note_comes_before_a_closed_when_no_output_follows() {
    let out = Shared::default();
    let open = Arc::new(Mutex::new(false));
    let link = Link::to_writer_capped(Gated(out.clone(), open.clone()), 100);
    let big = base64::engine::general_purpose::STANDARD.encode([b'a'; 120]);
    link.send(&LinkUp::Output { shell: "1".into(), data: big });
    link.send(&LinkUp::Closed { shell: "1".into(), status: Some(0) });
    *open.lock().unwrap() = true;
    let note = base64::engine::general_purpose::STANDARD.encode("[120 bytes of output dropped]");
    assert_eq!(
        frames(&out, 3),
        [LinkUp::Reset, LinkUp::Output { shell: "1".into(), data: note }, LinkUp::Closed { shell: "1".into(), status: Some(0) }]
    );
}

#[test]
fn the_dropped_count_is_the_bytes_the_frame_held() {
    assert_eq!(decoded_len("aGk="), 2);
    assert_eq!(decoded_len("aGkh"), 3);
    assert_eq!(decoded_len(""), 0);
}
