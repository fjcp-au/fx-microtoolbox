//! takes the colour out of what a terminal writes: the colour parameters of
//! every SGR sequence (`ESC [ ... m`) go, the rest of the sequence stays, and
//! every other sequence passes through untouched

/// an unfinished sequence is held back up to this many bytes
const CARRY_LIMIT: usize = 256;

#[derive(Default)]
pub struct Decolour {
    carry: Vec<u8>,
}

impl Decolour {
    /// `data` without its colour; a sequence cut between two reads waits for the rest
    pub fn strip(&mut self, data: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(data);
        let mut out = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            if buf[i] != 0x1b {
                out.push(buf[i]);
                i += 1;
                continue;
            }
            match buf.get(i + 1) {
                None => return self.hold(out, &buf[i..]),
                Some(b'[') => {}
                Some(_) => {
                    out.push(0x1b);
                    i += 1;
                    continue;
                }
            }
            // a CSI: parameters, intermediates, then a final byte
            let mut j = i + 2;
            while j < buf.len() && (0x20..=0x3f).contains(&buf[j]) {
                j += 1;
            }
            match buf.get(j) {
                None => return self.hold(out, &buf[i..]),
                Some(&last) if (0x40..=0x7e).contains(&last) => {
                    let params = &buf[i + 2..j];
                    if last == b'm' && params.iter().all(|b| b.is_ascii_digit() || *b == b';' || *b == b':') {
                        if let Some(rewritten) = without_colour(params) {
                            if !rewritten.is_empty() {
                                out.extend_from_slice(b"\x1b[");
                                out.extend_from_slice(&rewritten.join(&b';'));
                                out.push(b'm');
                            }
                        } else {
                            out.extend_from_slice(&buf[i..=j]);
                        }
                    } else {
                        out.extend_from_slice(&buf[i..=j]);
                    }
                    i = j + 1;
                }
                // not a CSI after all: the ESC passes
                Some(_) => {
                    out.push(0x1b);
                    i += 1;
                }
            }
        }
        out
    }

    fn hold(&mut self, mut out: Vec<u8>, rest: &[u8]) -> Vec<u8> {
        if rest.len() > CARRY_LIMIT {
            out.extend_from_slice(rest);
        } else {
            self.carry = rest.to_vec();
        }
        out
    }
}

/// the parameters without the colour ones; None when nothing is a colour
/// (the sequence stays as it is), Some(no parameters) when only colour was there
fn without_colour(params: &[u8]) -> Option<Vec<&[u8]>> {
    if params.is_empty() {
        return None;
    }
    let tokens: Vec<&[u8]> = params.split(|b| *b == b';').collect();
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut changed = false;
    let mut k = 0;
    while k < tokens.len() {
        let token = tokens[k];
        let first = token.split(|b| *b == b':').next().unwrap_or(&[]);
        let n: Option<u32> = std::str::from_utf8(first).ok().and_then(|s| s.parse().ok());
        match n {
            Some(38 | 48 | 58) => {
                changed = true;
                // the colon form carries its arguments; the semicolon form's follow
                if !token.contains(&b':') {
                    k += match tokens.get(k + 1).copied() {
                        Some(b"5") => 2,
                        Some(b"2") => 4,
                        _ => 0,
                    };
                }
            }
            Some(30..=37 | 39 | 40..=47 | 49 | 59 | 90..=97 | 100..=107) if !token.contains(&b':') => changed = true,
            _ => kept.push(token),
        }
        k += 1;
    }
    changed.then_some(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(text: &str) -> String {
        String::from_utf8(Decolour::default().strip(text.as_bytes())).unwrap()
    }

    #[test]
    fn the_colours_of_every_kind_go() {
        assert_eq!(strip("\x1b[31mred\x1b[0m"), "red\x1b[0m");
        assert_eq!(strip("\x1b[42mx"), "x");
        assert_eq!(strip("\x1b[91mx\x1b[107my\x1b[39m\x1b[49m\x1b[59m"), "xy");
        assert_eq!(strip("\x1b[38;5;196mx"), "x");
        assert_eq!(strip("\x1b[48;2;1;2;3mx"), "x");
        assert_eq!(strip("\x1b[58;5;1mx"), "x");
        assert_eq!(strip("\x1b[38:5:196mx\x1b[38:2::1:2:3mx\x1b[48:2:0:1:2:3my"), "xxy");
    }

    #[test]
    fn the_rest_of_a_sequence_stays() {
        assert_eq!(strip("\x1b[1;31mx"), "\x1b[1mx");
        assert_eq!(strip("\x1b[31;1mx"), "\x1b[1mx");
        assert_eq!(strip("\x1b[1;38;5;9;4mx"), "\x1b[1;4mx");
        assert_eq!(strip("\x1b[38;2;1;2;3;7mx"), "\x1b[7mx");
        assert_eq!(strip("\x1b[1;2;3;4;7;22;0mx"), "\x1b[1;2;3;4;7;22;0mx");
        assert_eq!(strip("\x1b[mx\x1b[0mx"), "\x1b[mx\x1b[0mx");
        assert_eq!(strip("\x1b[4:3;31mx"), "\x1b[4:3mx");
        assert_eq!(strip("\x1b[;31mx"), "\x1b[mx");
    }

    #[test]
    fn every_other_sequence_passes() {
        let others = "\x1b[2J\x1b[H\x1b[10;5H\x1b[?1049h\x1b[?25l\x1b[3A\x1b[K\x1b]7717;kind=stdout\x07\x1b]7;file:///x\x1b\\\x1b(B\x1b=";
        assert_eq!(strip(others), others);
        assert_eq!(strip("\x1b[?31m"), "\x1b[?31m");
        assert_eq!(strip("\x1b[31;4 q"), "\x1b[31;4 q");
        assert_eq!(strip("\x1b[1;31\x01"), "\x1b[1;31\x01");
    }

    #[test]
    fn a_sequence_cut_between_reads_is_still_stripped() {
        for cut in 1..="\x1b[1;38;5;196mx".len() {
            let text = "a\x1b[1;38;5;196mx";
            let mut strip = Decolour::default();
            let mut got = strip.strip(&text.as_bytes()[..cut]);
            got.extend(strip.strip(&text.as_bytes()[cut..]));
            assert_eq!(String::from_utf8(got).unwrap(), "a\x1b[1mx", "cut at {cut}");
        }
    }

    #[test]
    fn a_runaway_sequence_is_let_through() {
        let mut strip = Decolour::default();
        let long = format!("\x1b[{}", "1;".repeat(300));
        assert_eq!(strip.strip(long.as_bytes()), long.as_bytes());
        assert_eq!(strip.strip(b"x"), b"x");
    }
}
