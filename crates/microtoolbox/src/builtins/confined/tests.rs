use super::*;
use crate::builtins::{edit_file::edit_file, helpers as tk, read_binary::read_binary, read_file::read_file, write_file::write_file};
use serde_json::{json, Value};
use std::os::unix::fs::symlink;

/// a real (canonical) temp dir: `/var` is itself a link on macOS
fn tmp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().canonicalize().unwrap();
    (dir, real)
}

fn s(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn write(path: &Path, content: &str) -> String {
    write_file(&s(path), content, "", false).unwrap()
}

fn read(path: &Path) -> String {
    read_file(&s(path), &json!(1), &json!(500))
}

fn edit(path: &Path, old: &str, new: &str, sha: &str) -> String {
    edit_file(&s(path), &json!(old), &json!(new), sha, &Value::Null).unwrap()
}

#[test]
fn off_by_default_a_link_is_followed() {
    let (_dir, real) = tmp();
    std::fs::create_dir(real.join("d")).unwrap();
    symlink(real.join("d"), real.join("l")).unwrap();
    forced(false, || {
        assert_eq!(tk::link_refusal(&s(&real.join("l/f"))), None);
        assert!(write(&real.join("l/f"), "x").contains("(created)"));
    });
    assert_eq!(std::fs::read_to_string(real.join("d/f")).unwrap(), "x");
}

#[test]
fn a_plain_path_passes() {
    let (_dir, real) = tmp();
    forced(true, || {
        let f = real.join("f.txt");
        assert!(write(&f, "a\nb\n").contains("(created)"), "create");
        assert!(read(&f).contains("b"), "read");
        let out = edit(&f, "b", "c", &tk::short_sha(b"a\nb\n"));
        assert!(out.starts_with("wrote") || out.starts_with("edited"), "{out}");
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "a\nc\n");
        assert!(read_binary(&s(&f), true).result.contains("f.txt"));
        // `..` is the physical parent
        std::fs::create_dir(real.join("d")).unwrap();
        assert!(write(&real.join("d/../g.txt"), "g").contains("(created)"));
        assert_eq!(std::fs::read_to_string(real.join("g.txt")).unwrap(), "g");
    });
}

#[test]
fn a_link_in_a_parent_is_refused_with_the_real_path_and_the_retry_passes() {
    let (_dir, real) = tmp();
    std::fs::create_dir(real.join("real")).unwrap();
    symlink(real.join("real"), real.join("via")).unwrap();
    forced(true, || {
        let given = real.join("via/f.txt");
        let refused = write(&given, "x");
        assert!(refused.starts_with("error:") && refused.contains("goes through a symlink"), "{refused}");
        assert!(refused.contains(&s(&real.join("via"))), "names the link: {refused}");
        assert!(refused.contains(&format!("the real path is {}", real.join("real/f.txt").display())), "{refused}");
        assert!(!real.join("real/f.txt").exists(), "nothing written through the link");
        // read, edit and read-binary refuse alike
        std::fs::write(real.join("real/f.txt"), "x\n").unwrap();
        assert!(read(&given).contains("goes through a symlink"));
        assert!(edit(&given, "x", "y", "").contains("goes through a symlink"));
        assert!(read_binary(&s(&given), false).result.contains("goes through a symlink"));
        assert_eq!(std::fs::read_to_string(real.join("real/f.txt")).unwrap(), "x\n");
        // the path the error named passes
        assert!(read(&real.join("real/f.txt")).contains("x"));
        assert!(write(&real.join("real/g.txt"), "g").contains("(created)"));
    });
}

#[test]
fn a_link_at_the_leaf_is_refused() {
    let (_dir, real) = tmp();
    std::fs::write(real.join("target.txt"), "t\n").unwrap();
    symlink(real.join("target.txt"), real.join("leaf")).unwrap();
    forced(true, || {
        let leaf = real.join("leaf");
        for out in [write(&leaf, "x"), read(&leaf), edit(&leaf, "t", "u", ""), read_binary(&s(&leaf), false).result] {
            assert!(out.contains("goes through a symlink") && out.contains(&s(&real.join("target.txt"))), "{out}");
        }
        assert_eq!(std::fs::read_to_string(real.join("target.txt")).unwrap(), "t\n");
        assert!(read(&real.join("target.txt")).contains("t"));
    });
}

#[test]
fn a_link_whose_target_is_inside_the_root_is_refused_too() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("a/b")).unwrap();
    symlink("b", real.join("a/inner")).unwrap();
    forced(true, || {
        let out = write(&real.join("a/inner/f"), "x");
        assert!(out.contains("goes through a symlink") && out.contains(&s(&real.join("a/b/f"))), "{out}");
        assert!(!real.join("a/b/f").exists());
    });
}

#[test]
fn a_dangling_link_is_refused_not_created_through() {
    let (_dir, real) = tmp();
    symlink(real.join("nowhere.txt"), real.join("dangling")).unwrap();
    forced(true, || {
        assert!(write(&real.join("dangling"), "x").contains("goes through a symlink"));
        assert!(!real.join("nowhere.txt").exists());
    });
}

#[test]
fn a_link_swapped_in_after_the_check_is_refused_at_the_write() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("sub")).unwrap();
    std::fs::create_dir_all(real.join("elsewhere")).unwrap();
    forced(true, || {
        let (sub, elsewhere) = (real.join("sub"), real.join("elsewhere"));
        // the early check passes: `sub` is a directory; then it becomes a link
        after_the_check(move || {
            std::fs::rename(&sub, sub.with_extension("old")).unwrap();
            symlink(&elsewhere, &sub).unwrap();
        });
        let out = write(&real.join("sub/f.txt"), "x");
        assert!(out.starts_with("error:") && out.contains("symlink"), "{out}");
        assert!(!real.join("elsewhere/f.txt").exists(), "written through the swapped link");
        assert!(!real.join("sub.old/f.txt").exists());
    });
}

#[test]
fn a_link_swapped_in_after_the_check_is_refused_at_the_read() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("sub")).unwrap();
    std::fs::create_dir_all(real.join("elsewhere")).unwrap();
    std::fs::write(real.join("sub/f.txt"), "inside\n").unwrap();
    std::fs::write(real.join("elsewhere/f.txt"), "SECRET\n").unwrap();
    forced(true, || {
        let (sub, elsewhere) = (real.join("sub"), real.join("elsewhere"));
        after_the_check(move || {
            std::fs::rename(&sub, sub.with_extension("old")).unwrap();
            symlink(&elsewhere, &sub).unwrap();
        });
        let out = read(&real.join("sub/f.txt"));
        assert!(!out.contains("SECRET") && !out.contains("inside"), "{out}");
    });
}

#[test]
fn a_leaf_swapped_for_a_link_after_the_check_is_replaced_not_written_through() {
    let (_dir, real) = tmp();
    std::fs::write(real.join("f.txt"), "old\n").unwrap();
    std::fs::write(real.join("victim.txt"), "victim\n").unwrap();
    forced(true, || {
        let (f, victim) = (real.join("f.txt"), real.join("victim.txt"));
        after_the_check(move || {
            std::fs::remove_file(&f).unwrap();
            symlink(&victim, &f).unwrap();
        });
        // whatever the tool answers, the file the link points at is untouched
        let _ = write_file(&s(&real.join("f.txt")), "new\n", &tk::short_sha(b"old\n"), false);
        assert_eq!(std::fs::read_to_string(real.join("victim.txt")).unwrap(), "victim\n");
    });
}

#[test]
fn the_primitives_name_the_link() {
    let (_dir, real) = tmp();
    std::fs::create_dir(real.join("d")).unwrap();
    symlink(real.join("d"), real.join("l")).unwrap();
    let named = |p: &Path| first_link(p).map(|r| (r.link, r.target));
    assert_eq!(named(&real.join("l/x")), Some((real.join("l"), real.join("d"))));
    assert_eq!(named(&real.join("d/x")), None);
    assert_eq!(named(&real.join("l")), Some((real.join("l"), real.join("d"))));
    let e = open_read(&real.join("l/x")).unwrap_err();
    assert_eq!(nofollow::link_refused(&e).map(|r| r.path.clone()), Some(real.join("l")));
    assert_eq!(open_read(&real.join("d/missing")).unwrap_err().kind(), io::ErrorKind::NotFound);
}

#[test]
fn a_declared_link_is_followed_by_path_and_target_only() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("d")).unwrap();
    std::fs::create_dir_all(real.join("e")).unwrap();
    std::fs::write(real.join("d/f.txt"), "in d\n").unwrap();
    std::fs::write(real.join("e/f.txt"), "in e\n").unwrap();
    symlink(real.join("d"), real.join("l")).unwrap();
    forced(true, || {
        let given = real.join("l/f.txt");
        // declared: read, edit and write go through it, and land at the target
        declaring(&[(&real.join("l"), &real.join("d"))], || {
            assert_eq!(tk::link_refusal(&s(&given)), None);
            assert!(read(&given).contains("in d"));
            assert!(write(&real.join("l/g.txt"), "g").contains("(created)"));
        });
        assert_eq!(std::fs::read_to_string(real.join("d/g.txt")).unwrap(), "g");
        // re-pointed after the declaration: refused, and nothing is written at the new target
        std::fs::remove_file(real.join("l")).unwrap();
        symlink(real.join("e"), real.join("l")).unwrap();
        declaring(&[(&real.join("l"), &real.join("d"))], || {
            let out = read(&given);
            assert!(out.contains("goes through a symlink") && out.contains(&s(&real.join("e"))), "{out}");
            assert!(write(&real.join("l/h.txt"), "h").contains("goes through a symlink"));
        });
        assert!(!real.join("e/h.txt").exists());
        // no declaration: refused
        assert!(read(&given).contains("goes through a symlink"));
    });
}

#[test]
fn a_path_only_link_is_followed_whatever_its_target() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("d")).unwrap();
    std::fs::create_dir_all(real.join("e")).unwrap();
    std::fs::write(real.join("d/f.txt"), "in d\n").unwrap();
    std::fs::write(real.join("e/f.txt"), "in e\n").unwrap();
    symlink(real.join("d"), real.join("l")).unwrap();
    forced(true, || {
        declaring_path_only(&[&real.join("l")], || assert!(read(&real.join("l/f.txt")).contains("in d")));
        // re-pointed: still followed, as the path alone is declared
        std::fs::remove_file(real.join("l")).unwrap();
        symlink(real.join("e"), real.join("l")).unwrap();
        declaring_path_only(&[&real.join("l")], || assert!(read(&real.join("l/f.txt")).contains("in e")));
        // another link is not declared
        symlink(real.join("d"), real.join("m")).unwrap();
        declaring_path_only(&[&real.join("l")], || assert!(read(&real.join("m/f.txt")).contains("goes through a symlink")));
    });
}

#[test]
fn a_within_link_is_followed_to_a_direct_child_of_its_folder_only() {
    let (_dir, real) = tmp();
    let share = real.join("share");
    std::fs::create_dir_all(share.join("v1/sub")).unwrap();
    std::fs::create_dir_all(real.join("other")).unwrap();
    std::fs::write(share.join("v1/f.txt"), "in v1\n").unwrap();
    std::fs::write(share.join("v1/sub/g.txt"), "in sub\n").unwrap();
    std::fs::write(real.join("other/f.txt"), "in other\n").unwrap();
    let links = || vec![microprotocol_sandbox::links::DeclaredLink {
        path: format!("{}/", share.join("current").display()), target: None,
        within: Some(share.display().to_string()), secret: None }];
    forced(true, || {
        symlink(share.join("v1"), share.join("current")).unwrap();
        declaring_links(links(), || assert!(read(&share.join("current/f.txt")).contains("in v1")));
        // to a deeper folder, or one elsewhere: refused, though a path-only entry would follow it
        for target in [share.join("v1/sub"), real.join("other")] {
            std::fs::remove_file(share.join("current")).unwrap();
            symlink(&target, share.join("current")).unwrap();
            let file = if target.ends_with("sub") { "g.txt" } else { "f.txt" };
            declaring_links(links(), || assert!(read(&share.join("current").join(file)).contains("goes through a symlink")));
        }
    });
}

#[test]
fn a_link_inside_a_declared_folder_is_judged_again() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("d")).unwrap();
    std::fs::write(real.join("secret.txt"), "s\n").unwrap();
    symlink(real.join("d"), real.join("l")).unwrap();
    symlink(real.join("secret.txt"), real.join("d/inner")).unwrap();
    forced(true, || {
        declaring(&[(&real.join("l"), &real.join("d"))], || {
            let out = read(&real.join("l/inner"));
            assert!(out.contains("goes through a symlink") && !out.contains("s\n"), "{out}");
        });
    });
}

#[test]
fn no_links_in_the_environment_declares_none() {
    // an old harness sends no `--links`: the variable is absent, and nothing is declared
    assert!(declared().is_empty());
}

/// the `.mica-tmp` files in a folder
fn stages(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else { return vec![] };
    entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".mica-tmp")).collect()
}

#[test]
fn the_stage_is_in_the_held_directory_never_in_tmpdir() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let (_dir, real) = tmp();
    let tmpdir = std::env::temp_dir();
    let planted = tmpdir.join(".f.txt.planted.mica-tmp");
    std::fs::write(&planted, "AGENT\n").unwrap();
    let seen: Rc<RefCell<(Vec<String>, Vec<String>)>> = Rc::default();
    forced(true, || {
        let (real_in, tmp_in, seen_in, planted_in) = (real.clone(), tmpdir.clone(), seen.clone(), planted.clone());
        after_the_stage(move || {
            // what an agent does to TMPDIR in the window: it has no effect on the write
            let _ = std::fs::remove_file(&planted_in);
            let _ = symlink("/etc/hosts", &planted_in);
            *seen_in.borrow_mut() = (stages(&real_in), stages(&tmp_in).into_iter().filter(|n| !n.contains("planted")).collect());
        });
        assert!(write(&real.join("f.txt"), "approved\n").contains("(created)"));
    });
    let (in_held, in_tmpdir) = seen.borrow().clone();
    assert_eq!(in_held.len(), 1, "one stage beside the target while it was written: {in_held:?}");
    assert!(in_held[0].starts_with(".f.txt."), "{in_held:?}");
    assert!(in_tmpdir.is_empty(), "a stage in TMPDIR: {in_tmpdir:?}");
    assert_eq!(std::fs::read_to_string(real.join("f.txt")).unwrap(), "approved\n");
    assert!(stages(&real).is_empty(), "the stage is renamed away");
    let _ = std::fs::remove_file(&planted);
}

#[test]
fn an_existing_mode_is_kept_and_a_new_file_gets_the_default() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, real) = tmp();
    std::fs::write(real.join("s.sh"), "x").unwrap();
    std::fs::set_permissions(real.join("s.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    write_atomic(&real.join("s.sh"), b"y", 0o640).unwrap();
    write_atomic(&real.join("n.txt"), b"n", 0o640).unwrap();
    let mode = |n: &str| std::fs::metadata(real.join(n)).unwrap().permissions().mode() & 0o7777;
    assert_eq!((mode("s.sh"), mode("n.txt")), (0o755, 0o640));
    assert_eq!(std::fs::read_to_string(real.join("s.sh")).unwrap(), "y");
}

#[test]
fn a_failed_write_leaves_no_stage_and_a_link_at_the_name_is_refused() {
    let (_dir, real) = tmp();
    std::fs::create_dir_all(real.join("dir/inside")).unwrap();
    assert!(write_atomic(&real.join("dir"), b"x", 0o644).is_err());
    assert!(stages(&real).is_empty());
    std::fs::write(real.join("victim.txt"), "victim\n").unwrap();
    symlink(real.join("victim.txt"), real.join("f.txt")).unwrap();
    let e = write_atomic(&real.join("f.txt"), b"x", 0o644).unwrap_err();
    assert!(nofollow::link_refused(&e).is_some(), "{e}");
    assert_eq!(std::fs::read_to_string(real.join("victim.txt")).unwrap(), "victim\n");
    assert!(stages(&real).is_empty());
}

/// macOS's own links (root's, in a folder only root can write) are followed, and the real path passes too
#[cfg(target_os = "macos")]
#[test]
fn macos_own_links_are_followed() {
    forced(true, || {
        for (given, real) in [("/tmp/x", "/private/tmp/x"), ("/etc/hosts", "/private/etc/hosts"), ("/var/x", "/private/var/x")] {
            assert!(tk::link_refusal(given).is_none(), "{given} refused");
            assert_eq!(tk::link_refusal(real), None, "{real}");
        }
        assert!(!read(Path::new("/etc/hosts")).contains("goes through a symlink"));
    });
}
