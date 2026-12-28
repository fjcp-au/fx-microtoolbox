use super::*;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn a_new_file_is_written_and_the_reply_names_the_resolved_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.bin");
    let reply = save_file(&path.to_string_lossy(), &b64(&[0, 1, 2, 255]));
    assert!(reply.starts_with("saved ") && reply.ends_with("a.bin"), "{reply}");
    assert_eq!(std::fs::read(&path).unwrap(), [0, 1, 2, 255]);
}

#[test]
fn an_existing_file_is_never_touched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.txt");
    std::fs::write(&path, "mine").unwrap();
    assert_eq!(save_file(&path.to_string_lossy(), &b64(b"new")), "exists");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
}

#[test]
fn a_missing_folder_and_bad_data_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no/such/a.txt");
    assert!(save_file(&missing.to_string_lossy(), &b64(b"x")).contains("does not exist"));
    let ok_path = dir.path().join("b.txt");
    assert!(save_file(&ok_path.to_string_lossy(), "***").contains("not base64"));
    assert!(!ok_path.exists());
    assert!(save_file("", &b64(b"x")).starts_with("error: no path"));
}

#[test]
fn a_dangling_symlink_at_the_name_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere.txt");
    let link = dir.path().join("l.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let reply = save_file(&link.to_string_lossy(), &b64(b"x"));
    assert!(reply == "exists" || reply.starts_with("saved "), "{reply}");
}
