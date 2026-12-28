//! `fx-sleep`: sleeps, and says so to the shell it runs in
//!
//! - **How it is run:** a link named `fx-sleep` beside `fx-microtoolbox`; the binary acts as this
//!   program when `argv[0]`'s file name is `fx-sleep` (`main.rs`)
//! - **The argument:** seconds, decimals allowed (`1.5`), or a number with `s`, `m` or `h` (`5m`, `1h`)
//! - **The marks:** written to `/dev/tty`: the sleep mark with the length, the sleep, the wake mark
//!   (fx-microprotocol's docs/shells.md, "The sleep mark"); with no terminal it just sleeps
//! - **Signals:** left at their defaults, so a ^C ends it with no wake mark

use std::io::Write;
use std::time::Duration;

use microprotocol::shell::{sleep_mark_bytes, SLEEP_MAX_SECS, WAKE_MARK};

/// the name the binary is linked as
pub const NAME: &str = "fx-sleep";

/// whether the program was started as `fx-sleep` (by `argv[0]`'s file name)
pub fn wanted(arg0: Option<&str>) -> bool {
    arg0.and_then(|a| std::path::Path::new(a).file_name()).is_some_and(|n| n == NAME)
}

/// a length: seconds with decimals, or a number then `s`, `m` or `h`; None for anything else
/// (not a number, negative, not finite, or longer than a mark can say)
pub fn parse_length(text: &str) -> Option<f64> {
    let text = text.trim();
    let (number, unit) = match text.chars().last()? {
        's' => (&text[..text.len() - 1], 1.0),
        'm' => (&text[..text.len() - 1], 60.0),
        'h' => (&text[..text.len() - 1], 3600.0),
        _ => (text, 1.0),
    };
    let seconds = number.parse::<f64>().ok()? * unit;
    (seconds.is_finite() && (0.0..=SLEEP_MAX_SECS as f64).contains(&seconds)).then_some(seconds)
}

/// run as `fx-sleep LENGTH`: the exit code
pub fn main(args: &[String]) -> i32 {
    let [length] = args else {
        eprintln!("usage: {NAME} SECONDS | {NAME} 5m | {NAME} 1h");
        return 2;
    };
    let Some(seconds) = parse_length(length) else {
        eprintln!("{NAME}: not a length: {length} (seconds, or a number then s, m or h)");
        return 2;
    };
    let mut tty = std::fs::OpenOptions::new().write(true).open("/dev/tty").ok();
    mark(&mut tty, &sleep_mark_bytes(Some(seconds)));
    std::thread::sleep(Duration::from_secs_f64(seconds));
    mark(&mut tty, WAKE_MARK);
    0
}

/// a mark to the terminal, if there is one
fn mark(tty: &mut Option<std::fs::File>, bytes: &[u8]) {
    if let Some(file) = tty {
        let _ = file.write_all(bytes).and_then(|()| file.flush());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_seconds_with_decimals_or_a_number_with_a_unit() {
        assert_eq!(parse_length("5"), Some(5.0));
        assert_eq!(parse_length("1.5"), Some(1.5));
        assert_eq!(parse_length("90s"), Some(90.0));
        assert_eq!(parse_length("5m"), Some(300.0));
        assert_eq!(parse_length("1h"), Some(3600.0));
        assert_eq!(parse_length("0.5m"), Some(30.0));
        assert_eq!(parse_length("0"), Some(0.0));
    }

    #[test]
    fn a_bad_length_is_none() {
        for bad in ["", "m", "-1", "abc", "5x", "inf", "NaN", "1d", "99999999999"] {
            assert_eq!(parse_length(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_the_link_name_wants_it() {
        assert!(wanted(Some("/home/u/.cargo/bin/fx-sleep")));
        assert!(wanted(Some("fx-sleep")));
        assert!(!wanted(Some("/home/u/.cargo/bin/fx-microtoolbox")));
        assert!(!wanted(Some("fx-sleep-not")));
        assert!(!wanted(None));
    }

    #[test]
    fn it_needs_exactly_one_argument_and_a_good_one() {
        assert_eq!(main(&[]), 2);
        assert_eq!(main(&["1".into(), "2".into()]), 2);
        assert_eq!(main(&["x".into()]), 2);
        assert_eq!(main(&["0".into()]), 0);
    }
}
