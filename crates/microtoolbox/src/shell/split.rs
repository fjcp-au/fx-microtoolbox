//! Splitting a run's command into its top-level commands, to show each as the
//! shell starts it. Conservative: a construct this doesn't understand, or text
//! that doesn't end cleanly, comes back whole, as one command, and the shell
//! then runs it as it always did.

/// the top-level commands of `text`, in order (never empty): a compound
/// command (`if`, `for`, a function, a `{ }` group), a heredoc, a quoted
/// string or a line ending in `\`, `&&`, `||` or `|` is not split inside
pub fn split_commands(text: &str) -> Vec<String> {
    match split(text) {
        Some(chunks) if chunks.len() > 1 => chunks,
        _ => vec![text.to_string()],
    }
}

#[derive(Default)]
struct State {
    depth: i32,
    cases: i32,
    parens: i32,
    /// the next word is a command's first
    cmd_pos: bool,
    /// the next word is a redirection's target
    skip_word: bool,
    /// `function` came: its `{` is still to come
    fn_pending: bool,
    /// the last token was `&&`, `||` or `|`: the command goes on
    last_op: bool,
    /// the command being read holds more than comments
    has_code: bool,
    in_word: bool,
    plain: bool,
    word: String,
}

impl State {
    fn new() -> Self {
        State { cmd_pos: true, plain: true, ..State::default() }
    }

    fn mark_word(&mut self, plain: bool) {
        self.in_word = true;
        self.plain &= plain;
    }

    /// a word is done: keywords change the nesting; false when it can't be right
    fn end_word(&mut self) -> bool {
        if !self.in_word {
            return true;
        }
        self.in_word = false;
        let word = std::mem::take(&mut self.word);
        let plain = std::mem::replace(&mut self.plain, true);
        self.has_code = true;
        self.last_op = false;
        if std::mem::take(&mut self.skip_word) {
            return true;
        }
        if !plain {
            self.cmd_pos = false;
            return true;
        }
        if self.fn_pending && word == "{" {
            self.fn_pending = false;
            self.depth += 1;
            self.cmd_pos = true;
            return true;
        }
        if !self.cmd_pos {
            return true;
        }
        match word.as_str() {
            "if" | "while" | "until" | "{" => self.depth += 1,
            "for" | "select" => {
                self.depth += 1;
                self.cmd_pos = false;
            }
            "case" => {
                self.cases += 1;
                self.cmd_pos = false;
            }
            "fi" | "done" | "}" => {
                self.depth -= 1;
                self.cmd_pos = false;
            }
            "esac" => {
                self.cases -= 1;
                self.cmd_pos = false;
            }
            "then" | "else" | "elif" | "do" | "!" | "time" => {}
            "function" => {
                self.cmd_pos = false;
                self.fn_pending = true;
            }
            w => {
                if !is_assignment(w) {
                    self.cmd_pos = false;
                }
            }
        }
        self.depth >= 0 && self.cases >= 0
    }

    /// an operator that starts a new command (`;`, `&`, `|`, `(`, ...)
    fn operator(&mut self, last_op: bool) -> bool {
        let ok = self.end_word();
        self.has_code = true;
        self.cmd_pos = true;
        self.last_op = last_op;
        ok
    }

    fn can_split(&self) -> bool {
        self.depth == 0 && self.cases == 0 && self.parens == 0 && !self.last_op && !self.fn_pending && self.has_code
    }
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

fn is_delimiter(c: char) -> bool {
    c.is_whitespace() || ";&|()<>".contains(c)
}

/// the end of the quote opened at `i` (one of `'` or `"`), if it closes
fn quote_end(c: &[char], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < c.len() {
        match (c[i], c[j]) {
            ('\'', '\'') | ('"', '"') => return Some(j),
            ('"', '\\') => j += 1,
            ('"', '`') => return None,
            ('"', '$') if c.get(j + 1) == Some(&'(') => return None,
            _ => {}
        }
        j += 1;
    }
    None
}

/// a heredoc's delimiter word, from `i`: its text, and where it ends
fn heredoc_word(c: &[char], mut i: usize) -> Option<(String, usize)> {
    while c.get(i).is_some_and(|ch| *ch == ' ' || *ch == '\t') {
        i += 1;
    }
    let quote = c.get(i).copied().filter(|ch| *ch == '\'' || *ch == '"');
    let end = match quote {
        Some(_) => quote_end(c, i)?,
        None => i + c[i..].iter().take_while(|ch| !is_delimiter(**ch)).count(),
    };
    let from = i + usize::from(quote.is_some());
    let word: String = c[from..end].iter().collect();
    match word.is_empty() {
        true => None,
        false => Some((word, end + usize::from(quote.is_some()))),
    }
}

/// the end of the `${ ... }` opened at `i` (at its `$`)
fn brace_end(c: &[char], i: usize) -> Option<usize> {
    let mut depth = 0;
    for (j, ch) in c.iter().enumerate().skip(i + 1) {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            '\'' | '"' | '`' => return None,
            _ => {}
        }
    }
    None
}

/// past the heredocs' bodies, from the line start `i`: where the last delimiter's line ends
fn heredoc_bodies(c: &[char], mut i: usize, pending: &[(String, bool)]) -> Option<usize> {
    for (delim, strip) in pending {
        loop {
            if i > c.len() {
                return None;
            }
            let end = c[i..].iter().position(|ch| *ch == '\n').map_or(c.len(), |p| i + p);
            let line: String = c[i..end].iter().collect();
            let line = if *strip { line.trim_start_matches('\t') } else { line.as_str() };
            let found = line == delim;
            i = end + 1;
            if found {
                break;
            }
        }
        i -= 1;
    }
    Some(i)
}

fn chunk(c: &[char], from: usize, to: usize) -> String {
    c[from..to].iter().collect::<String>().trim_matches('\n').to_string()
}

fn split(text: &str) -> Option<Vec<String>> {
    let c: Vec<char> = text.chars().collect();
    let n = c.len();
    let mut st = State::new();
    let mut chunks = Vec::new();
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i < n {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        match ch {
            '\\' => {
                if next != Some('\n') {
                    st.mark_word(false);
                }
                i += 2;
            }
            '\'' | '"' => {
                st.mark_word(false);
                i = quote_end(&c, i)? + 1;
            }
            '`' => return None,
            '$' => match next {
                Some('\'') => return None,
                Some('(') => {
                    st.mark_word(false);
                    if !st.end_word() {
                        return None;
                    }
                    st.parens += i32::from(st.cases == 0);
                    st.cmd_pos = true;
                    i += 2;
                }
                Some('{') => {
                    st.mark_word(false);
                    i = brace_end(&c, i)? + 1;
                }
                _ => {
                    st.mark_word(false);
                    i += 1;
                }
            },
            '#' if !st.in_word => {
                while i < n && c[i] != '\n' {
                    i += 1;
                }
            }
            '\n' => {
                if !st.end_word() {
                    return None;
                }
                if !heredocs.is_empty() {
                    i = heredoc_bodies(&c, i + 1, &heredocs)?;
                    heredocs.clear();
                    continue;
                }
                if st.can_split() {
                    chunks.push(chunk(&c, start, i));
                    start = i + 1;
                    st.has_code = false;
                }
                st.cmd_pos = true;
                st.skip_word = false;
                i += 1;
            }
            ' ' | '\t' => {
                if !st.end_word() {
                    return None;
                }
                i += 1;
            }
            ';' => {
                if !st.operator(false) {
                    return None;
                }
                i += 1;
            }
            '&' if next == Some('>') => {
                if !st.end_word() {
                    return None;
                }
                st.skip_word = true;
                i += 2 + usize::from(c.get(i + 2) == Some(&'>'));
            }
            '&' => {
                let double = next == Some('&');
                if !st.operator(double) {
                    return None;
                }
                i += 1 + usize::from(double);
            }
            '|' => {
                if !st.operator(true) {
                    return None;
                }
                i += 1 + usize::from(matches!(next, Some('|' | '&')));
            }
            '(' | ')' => {
                if !st.operator(false) {
                    return None;
                }
                if st.cases == 0 {
                    st.parens += if ch == '(' { 1 } else { -1 };
                    if st.parens < 0 {
                        return None;
                    }
                }
                i += 1;
            }
            '<' | '>' => {
                if !st.end_word() {
                    return None;
                }
                st.has_code = true;
                if ch == '<' && next == Some('<') && c.get(i + 2) != Some(&'<') {
                    let strip = c.get(i + 2) == Some(&'-');
                    let (word, end) = heredoc_word(&c, i + 2 + usize::from(strip))?;
                    heredocs.push((word, strip));
                    i = end;
                    continue;
                }
                i += 1;
                while c.get(i).is_some_and(|x| "<>&|".contains(*x)) {
                    i += 1;
                }
                st.skip_word = c.get(i) != Some(&'(');
            }
            _ => {
                st.mark_word(true);
                st.word.push(ch);
                i += 1;
            }
        }
    }
    if !st.end_word() || !heredocs.is_empty() {
        return None;
    }
    let open = st.depth != 0 || st.cases != 0 || st.parens != 0 || st.fn_pending || st.last_op;
    if open || i > n {
        return None;
    }
    if st.has_code {
        chunks.push(chunk(&c, start, n));
    }
    (!chunks.is_empty()).then_some(chunks)
}

#[cfg(test)]
mod tests {
    use super::split_commands;

    fn parts(text: &str) -> Vec<String> {
        split_commands(text)
    }

    #[test]
    fn lines_are_commands() {
        assert_eq!(parts("echo a\necho b\n\n# note\necho c"), ["echo a", "echo b", "# note\necho c"]);
        assert_eq!(parts("echo a\n"), ["echo a\n"]);
        assert_eq!(parts("ls"), ["ls"]);
        assert_eq!(parts(""), [""]);
        assert_eq!(parts("# only\n# comments"), ["# only\n# comments"]);
    }

    #[test]
    fn compound_commands_stay_whole() {
        assert_eq!(parts("echo a\nif true; then\n  echo b\nfi\necho c"), ["echo a", "if true; then\n  echo b\nfi", "echo c"]);
        assert_eq!(parts("for i in 1 2\ndo\n  echo $i\ndone\necho z"), ["for i in 1 2\ndo\n  echo $i\ndone", "echo z"]);
        assert_eq!(parts("while read x; do\n echo \"$x\"\ndone < f\nls"), ["while read x; do\n echo \"$x\"\ndone < f", "ls"]);
        assert_eq!(parts("f() {\n  echo hi\n}\nf"), ["f() {\n  echo hi\n}", "f"]);
        assert_eq!(parts("function g {\n  echo hi\n}\ng"), ["function g {\n  echo hi\n}", "g"]);
        assert_eq!(parts("{ echo a; echo b; }\nls"), ["{ echo a; echo b; }", "ls"]);
        assert_eq!(parts("(cd /tmp\nls)\npwd"), ["(cd /tmp\nls)", "pwd"]);
        assert_eq!(parts("case $x in\n a) echo a;;\n *) echo b;;\nesac\nls"), ["case $x in\n a) echo a;;\n *) echo b;;\nesac", "ls"]);
        assert_eq!(parts("if a; then b\nelif c; then d\nelse e\nfi\nls"), ["if a; then b\nelif c; then d\nelse e\nfi", "ls"]);
    }

    #[test]
    fn keywords_as_arguments_do_not_nest() {
        assert_eq!(parts("echo if\necho done\nls"), ["echo if", "echo done", "ls"]);
        assert_eq!(parts("FOO=1 ls\nA=b if true; then :; fi\nls"), ["FOO=1 ls", "A=b if true; then :; fi", "ls"]);
    }

    #[test]
    fn continued_lines_and_quotes_stay_whole() {
        assert_eq!(parts("echo a \\\n  b\nls"), ["echo a \\\n  b", "ls"]);
        assert_eq!(parts("echo 'a\nb'\nls"), ["echo 'a\nb'", "ls"]);
        assert_eq!(parts("echo \"a\nb\"\nls"), ["echo \"a\nb\"", "ls"]);
        assert_eq!(parts("echo a &&\n  echo b\nls"), ["echo a &&\n  echo b", "ls"]);
        assert_eq!(parts("ls |\n  wc\nls"), ["ls |\n  wc", "ls"]);
        assert_eq!(parts("echo ${#x} $# $(echo a)\nls"), ["echo ${#x} $# $(echo a)", "ls"]);
        assert_eq!(parts("echo $(echo a\necho b)\nls"), ["echo $(echo a\necho b)", "ls"]);
        assert_eq!(parts("echo a >&2\necho b 2>&1 &\nls &> f\nls >| g"), ["echo a >&2", "echo b 2>&1 &", "ls &> f", "ls >| g"]);
        assert_eq!(parts("echo a >> f;\n:"), ["echo a >> f;", ":"]);
    }

    #[test]
    fn heredocs_stay_whole() {
        assert_eq!(parts("cat <<EOF\none\ntwo\nEOF\nls"), ["cat <<EOF\none\ntwo\nEOF", "ls"]);
        assert_eq!(parts("cat <<-'X'\n\tone\n\tX\nls"), ["cat <<-'X'\n\tone\n\tX", "ls"]);
        assert_eq!(parts("cat <<A; cat <<B\na\nA\nb\nB\nls"), ["cat <<A; cat <<B\na\nA\nb\nB", "ls"]);
        assert_eq!(parts("cat <<< hi\nls"), ["cat <<< hi", "ls"]);
    }

    #[test]
    fn what_is_not_understood_stays_one_command() {
        for text in [
            "echo a\necho `ls`",
            "echo $'a\\'b'\nls",
            "echo 'open\nls",
            "echo \"open\nls",
            "echo \"$(ls)\"\nls",
            "echo \"`ls`\"\nls",
            "if true; then\nls",
            "fi\nls",
            "echo a\nls)\npwd",
            "echo a\n(ls\npwd",
            "cat <<EOF\nnever ends\nls",
            "cat <<\nls",
            "echo ${x\nls",
            "echo a &&",
            "function f\nls",
            "esac\nls",
            "echo ${x:-'a'}\nls",
        ] {
            assert_eq!(parts(text), [text], "{text:?}");
        }
    }
}
