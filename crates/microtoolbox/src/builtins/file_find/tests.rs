//! file-list and file-search in process: the walk, its caps, .gitignore,
//! the microspace's edge and a refused read (a folder or file its mode
//! refuses stands in for the sandbox's EPERM, the same error to the walk;
//! the kernel's own refusal is tests/file_mode.rs's)

use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::builtins::test_env;

fn space() -> (tempfile::TempDir, PathBuf, test_env::Vars) {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap().join("space");
    for (path, text) in [
        ("README.md", "# Space\nSee docs/guide.md\n"),
        ("docs/guide.md", "# Guide\nThe TODO list\nnothing here\n"),
        ("docs/deep/notes.md", "todo: more\n"),
        ("docs/deep/run.log", "TODO in a log\n"),
        ("src/main.rs", "fn main() {} // TODO\n"),
        ("tmp/build/out.txt", "TODO built\n"),
        (".git/HEAD", "ref: TODO\n"),
        (".gitignore", "/tmp/\n*.log\n"),
    ] {
        std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        std::fs::write(root.join(path), text).unwrap();
    }
    let mut vars = test_env::set(&[(microprotocol_util::MICROSPACE_ENV_VAR, Some(&root.to_string_lossy()))]);
    vars.chdir(&root);
    (dir, root, vars)
}

fn query(pattern: &str) -> Query {
    Query { pattern: pattern.into(), glob: String::new(), regex: false, ignore_case: false }
}

fn lines(reply: &str) -> Vec<&str> {
    reply.lines().skip(1).collect()
}

#[test]
fn a_listing_names_a_folders_entries_folders_with_a_slash() {
    let (_dir, root, _vars) = space();
    let reply = list("", 1, 500, false).unwrap();
    assert_eq!(reply.lines().next().unwrap(), "$/: 4 entries (depth 1)");
    // .git/ and the ignored tmp/ left out, and said so
    assert_eq!(lines(&reply)[..4], [".gitignore", "README.md", "docs/", "src/"]);
    assert!(reply.ends_with("(left out: 2 ignored by .gitignore, or .git/ --- ignored: true includes them)"), "{reply}");
    // deeper, from a folder, its .gitignore'd log left out
    let reply = list(&root.join("docs").to_string_lossy(), 3, 500, false).unwrap();
    assert_eq!(lines(&reply)[..3], ["deep/", "deep/notes.md", "guide.md"]);
    assert!(reply.starts_with("$/docs/: 3 entries (depth 3)"), "{reply}");
    // everything, asked for
    let reply = list("docs", 2, 500, true).unwrap();
    assert_eq!(lines(&reply), ["deep/", "deep/notes.md", "deep/run.log", "guide.md"]);
    // a folder named is listed even when ignored itself
    let reply = list("tmp", 2, 500, false).unwrap();
    assert_eq!(lines(&reply), ["build/", "build/out.txt"]);
    // a link is named, never followed
    std::os::unix::fs::symlink("../src", root.join("docs/src-link")).unwrap();
    let reply = list("docs", 3, 500, false).unwrap();
    assert!(reply.contains("\nsrc-link -> ../src"), "{reply}");
    assert!(!reply.contains("main.rs"), "{reply}");
}

#[test]
fn a_listing_is_capped_and_refuses_what_isnt_a_folder_inside() {
    let (_dir, root, _vars) = space();
    let reply = list("", 5, 3, false).unwrap();
    assert_eq!(lines(&reply)[..3], [".gitignore", "README.md", "docs/"]);
    assert!(reply.contains("\n... cut at 3 entries --- name a folder further down"), "{reply}");
    assert!(list("README.md", 1, 10, false).unwrap_err().contains("is a file, not a folder"));
    assert!(list("nowhere", 1, 10, false).unwrap_err().starts_with("error: file not found"));
    assert!(list("..", 1, 10, false).unwrap_err().contains("is outside the microspace"));
    assert!(list("/tmp", 1, 10, false).unwrap_err().contains("is outside the microspace"));
    // a link leading out is outside, too
    std::os::unix::fs::symlink(root.parent().unwrap(), root.join("up")).unwrap();
    assert!(list("up", 1, 10, false).unwrap_err().contains("is outside the microspace"));
    // the arguments' checks
    let tool = list_tool();
    let reply = (tool.run)(&crate::builtins::bind(&tool, &json!({"depth": "deep"}).as_object().unwrap().clone()).unwrap()).unwrap();
    assert_eq!(reply.result, "error: depth must be an integer");
    let reply = (tool.run)(&crate::builtins::bind(&tool, &json!({"depth": 99}).as_object().unwrap().clone()).unwrap()).unwrap();
    assert!(reply.result.starts_with("$/: 9 entries (depth 10)"), "{}", reply.result);
}

#[test]
fn a_search_finds_lines_with_their_path_and_number() {
    let (_dir, _root, _vars) = space();
    let reply = search("", &query("TODO"), 100, false).unwrap();
    assert_eq!(reply.lines().next().unwrap(), "2 matches for the string 'TODO' in $/ (5 files searched)");
    assert_eq!(lines(&reply)[..2], ["$/docs/guide.md:2: The TODO list", "$/src/main.rs:1: fn main() {} // TODO"]);
    // ignored by case, as a regex, under a glob
    let mut q = query("todo");
    q.ignore_case = true;
    assert_eq!(lines(&search("docs", &q, 100, false).unwrap())[..2], ["$/docs/deep/notes.md:1: todo: more", "$/docs/guide.md:2: The TODO list"]);
    let mut q = query(r"^#\s+\w+$");
    q.regex = true;
    assert_eq!(lines(&search("", &q, 100, false).unwrap())[..2], ["$/README.md:1: # Space", "$/docs/guide.md:1: # Guide"]);
    let mut q = query("TODO");
    q.glob = "*.rs".into();
    assert_eq!(lines(&search("", &q, 100, false).unwrap())[..1], ["$/src/main.rs:1: fn main() {} // TODO"]);
    q.glob = "docs/**/*.md".into();
    assert_eq!(lines(&search("", &q, 100, false).unwrap())[..1], ["$/docs/guide.md:2: The TODO list"]);
    // a dot in a fixed string is a dot
    assert!(search("", &query("guide.md"), 100, false).unwrap().contains("$/README.md:2: See docs/guide.md"));
    assert!(search("", &query("guide_md"), 100, false).unwrap().starts_with("no match for the string 'guide_md'"));
    // one file alone
    let reply = search("docs/guide.md", &query("Guide"), 100, false).unwrap();
    assert!(reply.starts_with("1 match for the string 'Guide' in $/docs/guide.md (1 file searched)"), "{reply}");
    // everything, asked for
    let reply = search("", &query("TODO"), 100, true).unwrap();
    for file in ["$/.git/HEAD:1", "$/docs/deep/run.log:1", "$/tmp/build/out.txt:1"] {
        assert!(reply.contains(file), "{file}: {reply}");
    }
}

#[test]
fn a_search_is_capped_and_long_lines_are_a_window_on_their_match() {
    let (_dir, root, _vars) = space();
    std::fs::write(root.join("many.txt"), "hit\n".repeat(10)).unwrap();
    let reply = search("many.txt", &query("hit"), 3, false).unwrap();
    assert_eq!(lines(&reply)[..3], ["$/many.txt:1: hit", "$/many.txt:2: hit", "$/many.txt:3: hit"]);
    assert!(reply.contains("\n... cut at 3 matches"), "{reply}");
    let long = format!("{}needle{}\n", "a".repeat(500), "b".repeat(500));
    std::fs::write(root.join("long.txt"), &long).unwrap();
    let reply = search("long.txt", &query("needle"), 10, false).unwrap();
    let text = lines(&reply)[0].strip_prefix("$/long.txt:1: ").unwrap();
    assert!(text.starts_with('…') && text.ends_with('…') && text.contains("needle"), "{text}");
    assert_eq!(text.chars().count(), SEARCH_LINE_CHARS + 2);
    // binary files aren't searched
    std::fs::write(root.join("blob.bin"), b"needle\0").unwrap();
    assert!(!search("", &query("needle"), 10, false).unwrap().contains("blob.bin"));
    // the pattern's checks
    assert_eq!(search("", &query(""), 10, false).unwrap_err(), "error: no pattern given");
    let mut q = query("(");
    q.regex = true;
    assert!(search("", &q, 10, false).unwrap_err().starts_with("error: the pattern isn't a regex"));
    assert!(search("..", &query("x"), 10, false).unwrap_err().contains("is outside the microspace"));
}

/// sets a directory's mode (0o000) and puts 0o755 back when dropped, even on a panic, so a failing
/// test never leaves a directory the tmp sweep cannot delete
struct Unreadable(std::path::PathBuf);

impl Unreadable {
    fn new(path: std::path::PathBuf) -> Unreadable {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        Unreadable(path)
    }
}

impl Drop for Unreadable {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// a panic while a directory is unreadable leaves it deletable again
#[test]
fn the_unreadable_guard_restores_on_panic() {
    let (_dir, root, _vars) = space();
    let secret = root.join("secret");
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(secret.join("key.txt"), "x").unwrap();
    let p = secret.clone();
    assert!(std::panic::catch_unwind(move || {
        let _lock = Unreadable::new(p);
        panic!("a failing assertion");
    }).is_err());
    std::fs::remove_dir_all(&secret).unwrap();
}

#[test]
fn what_cant_be_read_is_named_not_missing() {
    let (_dir, root, _vars) = space();
    std::fs::create_dir(root.join("secret")).unwrap();
    std::fs::write(root.join("secret/key.txt"), "TODO secret").unwrap();
    std::fs::write(root.join("docs/locked.md"), "TODO locked").unwrap();
    let lock = Unreadable::new(root.join("secret"));
    std::fs::set_permissions(root.join("docs/locked.md"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let listed = list("", 2, 100, false);
    let searched = search("", &query("TODO"), 100, false);
    drop(lock);
    let listed = listed.unwrap();
    assert!(listed.contains("\nsecret/\n") && listed.contains("(not read: the sandbox rules deny $/secret/)"), "{listed}");
    let searched = searched.unwrap();
    assert!(!searched.contains("TODO secret") && !searched.contains("TODO locked"), "{searched}");
    assert!(searched.contains("(not read: the sandbox rules deny $/secret/, $/docs/locked.md)"), "{searched}");
}

#[test]
fn globs_and_gitignore_lines_become_regexes() {
    let re = |glob: &str| Regex::new(&format!("^{}$", glob_body(glob, true))).unwrap();
    assert!(re("*.md").is_match("a.md") && !re("*.md").is_match("d/a.md"));
    assert!(re("**/*.md").is_match("a.md") && re("**/*.md").is_match("d/e/a.md"));
    assert!(re("docs/**").is_match("docs/a/b"));
    assert!(re("?.rs").is_match("a.rs") && !re("?.rs").is_match("ab.rs"));
    assert!(re("[ab].txt").is_match("b.txt") && !re("[!ab].txt").is_match("b.txt"));
    assert!(re("*.{md,txt}").is_match("x.txt") && !re("*.{md,txt}").is_match("x.rs"));
    assert!(re("a+b(c).md").is_match("a+b(c).md"));
    let stack = [Ignores { base: String::new(), rules: ignore_rules("# note\n\ntarget/\n*.log\n!keep.log\n/only-here\ndocs/*.tmp\n") },
                 Ignores { base: "sub".into(), rules: ignore_rules("local.txt\n") }];
    for (path, folder, ignored) in [
        ("target", true, true), ("x/target", true, true), ("target", false, false),
        ("a.log", false, true), ("x/keep.log", false, false),
        ("only-here", false, true), ("x/only-here", false, false),
        ("docs/a.tmp", false, true), ("other/docs/a.tmp", false, false),
        ("sub/local.txt", false, true), ("local.txt", false, false),
        (".git", true, true), ("x/.git", true, true),
    ] {
        assert_eq!(is_ignored(&stack, path, folder), ignored, "{path}");
    }
}

#[test]
fn without_a_microspace_nothing_is_read() {
    let _vars = test_env::set(&[]);
    assert_eq!(list("", 1, 10, false).unwrap_err(), "error: no microspace: the file tools work within one");
}

#[test]
fn the_tools_take_their_arguments_as_the_wire_gives_them() {
    let (_dir, _root, _vars) = space();
    let args = |v: Value| v.as_object().unwrap().clone();
    let listed = (list_tool().run)(&args(json!({"path": "docs", "depth": 1, "limit": 10, "ignored": false}))).unwrap().result;
    assert!(listed.contains("guide.md"), "{listed}");
    let found = (search_tool().run)(&args(json!({"pattern": "TODO", "path": "src", "glob": "*.rs", "regex": false,
                                                 "ignore_case": true, "limit": 5, "ignored": false}))).unwrap().result;
    assert!(found.contains("main.rs:1:"), "{found}");
    // a bad number is the call's result, not a crash
    let bad = (list_tool().run)(&args(json!({"path": "", "depth": "x", "limit": 10, "ignored": false}))).unwrap().result;
    assert!(bad.starts_with("error:"), "{bad}");
    let bad = (search_tool().run)(&args(json!({"pattern": "a", "path": "", "glob": "", "regex": false, "ignore_case": false, "limit": "x", "ignored": false}))).unwrap().result;
    assert!(bad.starts_with("error:"), "{bad}");
}
