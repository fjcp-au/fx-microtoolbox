use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;

fn space() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap().join("space");
    std::fs::create_dir_all(&root).unwrap();
    (dir, root)
}

fn touch(root: &Path, paths: &[&str]) {
    for path in paths {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, "x").unwrap();
    }
}

fn index(root: &Path) -> Index {
    Index::build(root, &root.join("docs/doc.md"))
}

fn file(path: &str) -> Answer {
    Answer::File(path.into())
}

fn ambiguous(paths: &[&str]) -> Answer {
    Answer::Ambiguous(paths.iter().map(|p| p.to_string()).collect())
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").current_dir(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_unique_ending_resolves_and_a_longer_one_picks_between_two() {
    let (_dir, root) = space();
    touch(&root, &["x/y/z/AAA.md", "x/y/w/AAA.md", "x/only/BBB.md", "docs/doc.md"]);
    let index = index(&root);
    assert_eq!(index.resolve("BBB.md"), file("x/only/BBB.md"));
    assert_eq!(index.resolve("z/AAA.md"), file("x/y/z/AAA.md"));
    assert_eq!(index.resolve("w/AAA.md"), file("x/y/w/AAA.md"));
    assert_eq!(index.resolve("AAA.md"), ambiguous(&["x/y/w/AAA.md", "x/y/z/AAA.md"]));
    assert_eq!(index.resolve("y/z/AAA.md"), file("x/y/z/AAA.md"));
    assert_eq!(index.resolve("NOPE.md"), Answer::Missing);
}

#[test]
fn endings_are_whole_segments_and_the_extension_is_optional() {
    let (_dir, root) = space();
    touch(&root, &["x/y/xz/AAA.md", "plain", "pic.png"]);
    let index = index(&root);
    assert_eq!(index.resolve("z/AAA.md"), Answer::Missing);
    assert_eq!(index.resolve("xz/AAA"), file("x/y/xz/AAA.md"));
    assert_eq!(index.resolve("AAA"), file("x/y/xz/AAA.md"));
    assert_eq!(index.resolve(" AAA.md "), file("x/y/xz/AAA.md"));
    assert_eq!(index.resolve("plain"), file("plain"));
    assert_eq!(index.resolve("pic.png"), file("pic.png"));
    assert_eq!(index.resolve("ic.png"), Answer::Missing);
    // case matters
    assert_eq!(index.resolve("aaa.md"), Answer::Missing);
}

#[test]
fn empty_dot_and_dotdot_segments_match_nothing() {
    let (_dir, root) = space();
    touch(&root, &["x/AAA.md"]);
    let index = index(&root);
    for target in ["", "/AAA.md", "x//AAA.md", "./AAA.md", "../AAA.md", "x/../AAA.md", "$/", "$/../AAA.md"] {
        assert_eq!(index.resolve(target), Answer::Missing, "{target}");
    }
}

#[test]
fn a_root_anchored_path_is_checked_on_the_disk_and_reaches_ignored_files() {
    let (_dir, root) = space();
    touch(&root, &["a/AAA.md", "b/AAA.md", "hidden/.dot.md", "tmp/note.md"]);
    std::fs::write(root.join(".gitignore"), "tmp/\n").unwrap();
    let index = index(&root);
    assert_eq!(index.resolve("$/a/AAA.md"), file("a/AAA.md"));
    assert_eq!(index.resolve("$/a/AAA"), file("a/AAA.md"));
    assert_eq!(index.resolve("$/AAA.md"), Answer::Missing);
    assert_eq!(index.resolve("$/tmp/note.md"), file("tmp/note.md"));
    assert_eq!(index.resolve("$/hidden/.dot.md"), file("hidden/.dot.md"));
    assert_eq!(index.resolve("tmp/note.md"), Answer::Missing);
}

#[test]
fn a_root_anchored_path_is_case_sensitive_and_follows_no_symlink() {
    let (_dir, root) = space();
    touch(&root, &["a/AAA.md", "real/R.md"]);
    std::os::unix::fs::symlink(root.join("a/AAA.md"), root.join("a/link.md")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
    let index = index(&root);
    assert_eq!(index.resolve("$/a/AAA.md"), file("a/AAA.md"));
    assert_eq!(index.resolve("$/a/aaa.md"), Answer::Missing);
    assert_eq!(index.resolve("$/A/AAA.md"), Answer::Missing);
    assert_eq!(index.resolve("$/a/link.md"), Answer::Missing);
    assert_eq!(index.resolve("$/alias/R.md"), Answer::Missing);
    assert_eq!(index.resolve("$/real/R.md"), file("real/R.md"));
}

#[test]
fn a_folder_matches_by_its_index_file_only_when_no_file_does() {
    let (_dir, root) = space();
    touch(&root, &["guide/index.md", "ref/_index.md", "both/index.md", "both/_index.md", "a/topic/index.md", "topic.md"]);
    let index = index(&root);
    assert_eq!(index.resolve("guide"), file("guide/index.md"));
    assert_eq!(index.resolve("ref"), file("ref/_index.md"));
    assert_eq!(index.resolve("both"), file("both/index.md"));
    // a file beats a folder
    assert_eq!(index.resolve("topic"), file("topic.md"));
    assert_eq!(index.resolve("a/topic"), file("a/topic/index.md"));
}

#[test]
fn ignored_dot_and_generated_folders_are_skipped() {
    let (_dir, root) = space();
    touch(&root, &["notes/AAA.md", "tmp/AAA.md", ".hid/BBB.md", "__cache__/CCC.md", "node_modules/DDD.md", "ex/EEE.md"]);
    std::fs::write(root.join(".gitignore"), "tmp/\n").unwrap();
    git(&root, &["init", "-q"]);
    std::fs::write(root.join(".git/info/exclude"), "ex/\n").unwrap();
    let index = index(&root);
    assert_eq!(index.resolve("AAA.md"), file("notes/AAA.md"));
    for target in ["BBB.md", "CCC.md", "DDD.md", "EEE.md"] {
        assert_eq!(index.resolve(target), Answer::Missing, "{target}");
    }
}

#[test]
fn a_folder_without_git_still_honours_its_gitignore() {
    let (_dir, root) = space();
    touch(&root, &["a/AAA.md", "skip/AAA.md"]);
    std::fs::write(root.join(".gitignore"), "skip/\n").unwrap();
    assert_eq!(index(&root).resolve("AAA.md"), file("a/AAA.md"));
}

#[test]
fn a_document_in_a_worktree_resolves_within_it() {
    let (_dir, root) = space();
    git(&root, &["init", "-q"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    git(&root, &["config", "user.name", "t"]);
    touch(&root, &["docs/doc.md", "docs/AAA.md"]);
    std::fs::write(root.join(".gitignore"), "worktrees/\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "one"]);
    git(&root, &["worktree", "add", "-q", "worktrees/w1"]);
    touch(&root.join("worktrees/w1"), &["docs/BBB.md", "docs/ignored.md"]);
    // the outer checkout's own ignore file lists a file that exists in the worktree: the worktree's walk must not read it
    std::fs::write(root.join(".git/info/exclude"), "docs/ignored.md\n").unwrap();
    std::fs::write(root.join(".gitignore"), "worktrees/\nBBB.md\n").unwrap();
    // the main checkout's document sees its own copy only, not the worktree's
    let main = Index::build(&root, &root.join("docs/doc.md"));
    assert_eq!(main.resolve("AAA.md"), file("docs/AAA.md"));
    assert_eq!(main.resolve("BBB.md"), Answer::Missing);
    // a worktree's document finds its own copy, by a path from the microspace root, and honours info/exclude
    let tree = Index::build(&root, &root.join("worktrees/w1/docs/doc.md"));
    assert_eq!(tree.resolve("AAA.md"), file("worktrees/w1/docs/AAA.md"));
    assert_eq!(tree.resolve("ignored.md"), Answer::Missing);
    // the outer .gitignore's `BBB.md` (no slash, so at any depth) would hide this file if the walk read it: it doesn't
    assert_eq!(tree.resolve("BBB.md"), file("worktrees/w1/docs/BBB.md"));
    assert_eq!(tree.resolve("$/docs/AAA.md"), file("worktrees/w1/docs/AAA.md"));
}
