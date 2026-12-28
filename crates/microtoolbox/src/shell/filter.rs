//! the run-shell filter, in the shell process: each output line of a filtered
//! command is judged once, as it ends, and a line that matched gets the sent
//! mark just before its newline. Nothing is held back: the bytes go down as
//! they come, with the mark added.

use microprotocol::shell::{plain_text, SENT_MARK};
use regex::Regex;

/// the most of an unfinished line kept for judging
pub const LINE_CAP: usize = 64 * 1024;

/// an unfinished line cut to what judging needs: the text after its last
/// rewrite (`\r`, a lone trailing one is the start of a `\r\n`), and no more
/// than [`LINE_CAP`] bytes of that, the tail
fn bound(line: &mut Vec<u8>) {
    let inner = line.len().saturating_sub(1);
    if let Some(at) = line[..inner].iter().rposition(|b| *b == b'\r') {
        line.drain(..=at);
    }
    if line.len() > LINE_CAP {
        line.drain(..line.len() - LINE_CAP);
    }
}

/// a filtered command's judge: its regex and, per stream, the line so far
pub struct Judge {
    re: Regex,
    /// matching lines still to be marked; none: every one is
    left: Option<u64>,
    out: Vec<u8>,
    err: Vec<u8>,
}

impl Judge {
    /// a judge of `pattern` (none: every line matches); with `head` and no
    /// `tail`, only the first `head` matching lines are marked, since the
    /// model gets no more. With `tail` every match is marked, as which are
    /// last is known only at the end. 0 is no limit
    pub fn new(pattern: Option<&str>, head: Option<u64>, tail: Option<u64>) -> Result<Judge, regex::Error> {
        let left = head.filter(|n| *n > 0).filter(|_| tail.unwrap_or(0) == 0);
        Ok(Judge { re: Regex::new(pattern.unwrap_or(""))?, left, out: Vec::new(), err: Vec::new() })
    }

    /// whether the run has `head` and no `tail`: the model gets the first N marked lines, so a line after them is cut
    pub fn head_only(&self) -> bool {
        self.left.is_some()
    }

    /// a line marked sent that the filter did not judge (the hint): it spends one of `head`'s lines
    pub fn spend(&mut self) {
        if let Some(left) = self.left.as_mut() {
            *left = left.saturating_sub(1);
        }
    }

    /// whether the line is to be marked sent: it matches and the head limit, if any, is not spent
    fn mark(&mut self, line: &[u8]) -> bool {
        if self.left == Some(0) || !self.matches(line) {
            return false;
        }
        if let Some(left) = self.left.as_mut() {
            *left -= 1;
        }
        true
    }

    /// whether a line (its bytes, no newline) matches: escapes stripped, a
    /// `\r` rewrite judged by its last text
    fn matches(&self, line: &[u8]) -> bool {
        let text = plain_text(line);
        let last = text.rsplit('\r').next().unwrap_or("");
        self.re.is_match(last)
    }

    /// `bytes` of one stream, with the sent mark before the `\n` of each line that matched
    pub fn judge(&mut self, stderr: bool, bytes: &[u8]) -> Vec<u8> {
        let mut line = std::mem::take(if stderr { &mut self.err } else { &mut self.out });
        let mut out = Vec::with_capacity(bytes.len());
        let mut from = 0;
        for (at, byte) in bytes.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            line.extend_from_slice(&bytes[from..at]);
            // the `\r` of a `\r\n` is no rewrite
            let body = line.strip_suffix(b"\r").unwrap_or(&line);
            out.extend_from_slice(&bytes[from..at]);
            if self.mark(body) {
                out.extend_from_slice(SENT_MARK);
            }
            out.push(b'\n');
            line.clear();
            from = at + 1;
        }
        line.extend_from_slice(&bytes[from..]);
        out.extend_from_slice(&bytes[from..]);
        bound(&mut line);
        *(if stderr { &mut self.err } else { &mut self.out }) = line;
        out
    }

    /// the command ended: the lines with no newline, judged; the sent mark
    /// for each that matched (the cursor is still on its row)
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        for line in [std::mem::take(&mut self.out), std::mem::take(&mut self.err)] {
            if !line.is_empty() && self.mark(&line) {
                out.extend_from_slice(SENT_MARK);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_progress_bar_keeps_only_its_last_drawing() {
        let mut judge = Judge::new(Some("^done$"), None, None).unwrap();
        for n in 0..10_000 {
            judge.judge(false, format!("step {n}\r").as_bytes());
        }
        assert!(judge.out.len() <= "step 9999\r".len(), "{}", judge.out.len());
        // the last drawing is still judged, whole, when the line ends
        let out = judge.judge(false, b"done\r\n");
        assert_eq!(out, [b"done\r".as_slice(), SENT_MARK, b"\n"].concat());
        // a `\r` and its `\n` cut between reads is no rewrite
        judge.judge(false, b"done\r");
        assert!(judge.judge(false, b"\n").starts_with(SENT_MARK));
    }

    #[test]
    fn a_line_with_no_newline_is_cut_to_its_tail() {
        let mut judge = Judge::new(Some("end$"), None, None).unwrap();
        let chunk = vec![b'x'; 10_000];
        for _ in 0..20 {
            judge.judge(true, &chunk);
        }
        assert_eq!(judge.err.len(), LINE_CAP);
        // the kept tail is what is judged
        judge.judge(true, b"end");
        assert_eq!(judge.finish(), SENT_MARK);
    }
}
