use super::*;

/// the writer of the tests: the `save-file` code itself, in-process, on a temporary folder
fn disk(path: &str, bytes: &[u8]) -> Put {
    parse_reply(&crate::builtins::save_file::save_file(path, &base64::engine::general_purpose::STANDARD.encode(bytes)))
}

fn folder() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = format!("{}/", std::fs::canonicalize(dir.path()).unwrap().display());
    (dir, path)
}

fn records(n: usize) -> Value {
    Value::Array((0..n).map(|i| json!({"id": i, "name": format!("row {i}"), "pad": "x".repeat(80)})).collect())
}

#[test]
fn a_big_json_result_is_saved_whole_as_csv_with_a_preview() {
    let (_keep, dir) = folder();
    let parts = Parts { body: Body::Json(records(2000)), blobs: vec![], links: vec![] };
    let saved = save("query", &Target::File(format!("{dir}errors.csv")), "101500", parts, &mut disk).unwrap();
    assert_eq!(saved.path, format!("{dir}errors.csv"));
    assert_eq!(saved.lines, 2001);
    let written = std::fs::read_to_string(&saved.path).unwrap();
    assert!(written.starts_with("id,name,pad\n0,row 0,xxxx"));
    assert_eq!(written.lines().count(), 2001);
    assert!(saved.note.starts_with(&format!("saved to {dir}errors.csv: ")));
    assert!(saved.note.contains("2,001 lines (CSV from JSON: 2,000 rows, 3 columns)"), "{}", saved.note);
    let shown = saved.note.split("first ").nth(1).unwrap();
    assert!(shown.starts_with("20 lines:\nid,name,pad") || shown.contains(" lines:\nid,name,pad"), "{shown}");
    assert!(saved.note.len() < 2048 + 300);
}

#[test]
fn the_same_result_is_pretty_json_in_a_folder_and_the_second_save_gets_a_suffix() {
    let (_keep, dir) = folder();
    let make = || Parts { body: Body::Json(records(3)), blobs: vec![], links: vec![] };
    let first = save("query", &Target::Folder(dir.clone()), "101500", make(), &mut disk).unwrap();
    let second = save("query", &Target::Folder(dir.clone()), "101500", make(), &mut disk).unwrap();
    assert_eq!(first.path, format!("{dir}query-101500.json"));
    assert_eq!(second.path, format!("{dir}query-101500-2.json"));
    assert!(std::fs::read_to_string(&first.path).unwrap().starts_with("[\n  {\n    \"id\": 0"));
}

#[test]
fn a_named_file_that_exists_is_refused_and_left_alone() {
    let (_keep, dir) = folder();
    let path = format!("{dir}a.txt");
    std::fs::write(&path, "mine").unwrap();
    let err = save("t", &Target::File(path.clone()), "1", from_text("new"), &mut disk).err().unwrap();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine");
}

#[test]
fn a_refusal_by_the_writer_is_the_save_s_error_and_the_text_follows_it() {
    let mut deny = |_: &str, _: &[u8]| Put::Refused("the sandbox refused the path".into());
    let err = save("t", &Target::File("/nope/a.txt".into()), "1", from_text("hello"), &mut deny).err().unwrap();
    assert_eq!(err, "the sandbox refused the path");
    let shown = refusal(&err, &"y".repeat(FALLBACK_CAP + 10));
    assert!(shown.starts_with("not saved: the sandbox refused the path\nyyy"));
    assert_eq!(shown.chars().filter(|c| *c == 'y').count(), FALLBACK_CAP);
}

#[test]
fn a_file_over_the_cap_is_refused_with_nothing_written() {
    let (_keep, dir) = folder();
    let big = Parts { body: Body::Text("a".repeat(MAX_BYTES + 1)), blobs: vec![], links: vec![] };
    let err = save("t", &Target::Folder(dir.clone()), "1", big, &mut disk).err().unwrap();
    assert!(err.contains("over the 100 MiB cap"), "{err}");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn csv_cells_are_quoted_nested_values_are_json_and_columns_keep_first_seen_order() {
    let value = json!({"rows": [{"a": "x,y", "b": {"k": [1, 2]}}, {"c": "say \"hi\"", "a": null}]});
    let (csv, rows, cols) = to_csv(records_of(&value).unwrap());
    assert_eq!((rows, cols), (2, 3));
    assert_eq!(csv, "a,b,c\n\"x,y\",\"{\"\"k\"\":[1,2]}\",\n,,\"say \"\"hi\"\"\"\n");
    // more than one key, or not records: no conversion
    assert!(records_of(&json!({"rows": [{"a": 1}], "more": 1})).is_none());
    assert!(records_of(&json!([1, 2])).is_none());
}

#[test]
fn a_csv_path_given_json_that_is_not_records_is_saved_as_json_and_says_why() {
    let (_keep, dir) = folder();
    let parts = Parts { body: Body::Json(json!({"a": 1})), blobs: vec![], links: vec![] };
    let saved = save("t", &Target::File(format!("{dir}out.csv")), "1", parts, &mut disk).unwrap();
    assert_eq!(saved.path, format!("{dir}out.json"));
    assert!(saved.note.contains("saved as JSON: a .csv needs a list of records"), "{}", saved.note);
}

#[test]
fn plain_text_is_written_as_it_came_and_a_json_text_is_parsed() {
    let (_keep, dir) = folder();
    let text = save("t", &Target::File(format!("{dir}a.csv")), "1", from_text("one\ntwo"), &mut disk).unwrap();
    assert_eq!(std::fs::read_to_string(&text.path).unwrap(), "one\ntwo");
    assert!(text.note.contains("2 lines"));
    let one = save("t", &Target::File(format!("{dir}b.txt")), "1", from_text("only"), &mut disk).unwrap();
    assert!(one.note.contains("1 line\n") || one.note.contains("1 line"), "{}", one.note);
    assert!(!one.note.contains("1 lines"));
    assert!(matches!(from_text("[1,2]").body, Body::Json(_)));
    assert!(matches!(from_text("12").body, Body::Text(_)));
}

#[test]
fn an_mcp_result_with_text_and_images_saves_the_first_part_and_files_beside_it() {
    let (_keep, dir) = folder();
    let png = base64::engine::general_purpose::STANDARD.encode([137u8, 80, 78, 71]);
    let result = json!({"content": [
        {"type": "text", "text": "first"},
        {"type": "text", "text": "second"},
        {"type": "image", "data": png, "mimeType": "image/png"},
        {"type": "resource_link", "uri": "https://example.com/r"},
    ]});
    let saved = save("shot", &Target::Folder(dir.clone()), "090000", from_mcp(&result), &mut disk).unwrap();
    assert_eq!(std::fs::read_to_string(&saved.path).unwrap(), "first\n\nsecond");
    assert_eq!(saved.files, vec![format!("{dir}shot-090000-2.png")]);
    assert_eq!(std::fs::read(&saved.files[0]).unwrap(), [137, 80, 78, 71]);
    assert!(saved.note.contains("also saved: ") && saved.note.contains("https://example.com/r"), "{}", saved.note);
}

#[test]
fn structured_content_wins_and_an_image_only_result_is_the_main_file() {
    let structured = json!({"content": [{"type": "text", "text": "ignored"}], "structuredContent": [{"a": 1}]});
    assert!(matches!(from_mcp(&structured).body, Body::Json(Value::Array(_))));
    let (_keep, dir) = folder();
    let only = json!({"content": [{"type": "image", "data": "iVBORw==", "mimeType": "image/png"}]});
    let saved = save("shot", &Target::Folder(dir.clone()), "1", from_mcp(&only), &mut disk).unwrap();
    assert_eq!(saved.path, format!("{dir}shot-1.png"));
    assert!(saved.note.contains("(binary)"));
    let empty = save("shot", &Target::Folder(dir), "1", from_mcp(&json!({"content": []})), &mut disk);
    assert!(empty.is_err());
}

#[test]
fn numbers_get_thousands_separators_and_a_long_line_is_cut_for_the_preview() {
    assert_eq!(num(1_284_551), "1,284,551");
    assert_eq!(num(12), "12");
    assert_eq!(plural(1, "line"), "1 line");
    let (shown, lines) = preview("é".repeat(3000).as_bytes()).unwrap();
    assert_eq!((shown.len() <= PREVIEW_BYTES, lines), (true, 1));
}

#[test]
fn a_preview_cuts_a_long_first_line_on_a_character_and_stops_before_a_long_later_one() {
    let (shown, lines) = preview(format!("a{}", "é".repeat(3000)).as_bytes()).unwrap();
    assert_eq!((shown.len(), lines), (PREVIEW_BYTES - 1, 1));
    let (shown, lines) = preview(format!("short\n{}", "x".repeat(3000)).as_bytes()).unwrap();
    assert_eq!((shown.as_str(), lines), ("short", 1));
}

#[test]
fn every_known_type_gets_its_extension_and_an_unknown_one_its_subtype() {
    for (mime, ext) in [("image/jpeg", "jpg"), ("image/jpg", "jpg"), ("image/gif", "gif"), ("image/webp", "webp"), ("image/svg+xml", "svg"),
                        ("audio/mpeg", "mp3"), ("audio/wav", "wav"), ("audio/x-wav", "wav"), ("audio/ogg", "ogg"), ("application/pdf", "pdf"),
                        ("Image/PNG; charset=x", "png"), ("application/vnd.ms-excel", "vndmsexc"), ("", "bin"), ("text/+++", "bin")] {
        assert_eq!(ext_for_mime(mime), ext, "{mime}");
    }
}

#[test]
fn a_resource_gives_its_text_or_its_blob_and_an_unknown_part_is_skipped() {
    let pdf = base64::engine::general_purpose::STANDARD.encode(b"%PDF");
    let result = json!({"content": [
        {"type": "resource", "resource": {"uri": "file:///a.txt", "text": "from a resource"}},
        {"type": "resource", "resource": {"uri": "file:///b.pdf", "blob": pdf, "mimeType": "application/pdf"}},
        {"type": "resource", "resource": {"uri": "file:///c"}},
        {"type": "video", "data": "x"},
    ]});
    let parts = from_mcp(&result);
    assert!(matches!(&parts.body, Body::Text(t) if t == "from a resource"));
    assert_eq!(parts.blobs.len(), 1);
    assert_eq!((parts.blobs[0].ext.as_str(), parts.blobs[0].bytes.as_slice()), ("pdf", b"%PDF".as_slice()));
}

#[test]
fn a_file_beside_the_main_one_that_cannot_be_written_is_noted_and_a_refused_folder_save_fails() {
    let (_keep, dir) = folder();
    let png = base64::engine::general_purpose::STANDARD.encode([137u8, 80, 78, 71]);
    let result = json!({"content": [
        {"type": "text", "text": "body"},
        {"type": "image", "data": png, "mimeType": "image/png"},
        {"type": "image", "data": png, "mimeType": "image/png"},
    ]});
    let mut put = |name: &str, bytes: &[u8]| {
        if name.ends_with("-2.png") {
            Put::Exists
        } else if name.ends_with("-3.png") {
            Put::Refused("no room".into())
        } else {
            disk(name, bytes)
        }
    };
    // a name with no extension: the files beside it take the whole name as their stem
    let saved = save("shot", &Target::File(format!("{dir}out")), "1", from_mcp(&result), &mut put).unwrap();
    assert_eq!(saved.path, format!("{dir}out"));
    assert!(saved.files.is_empty());
    assert!(saved.note.contains(&format!("\nnot saved, a file is there: {dir}out-2.png")), "{}", saved.note);
    assert!(saved.note.contains(&format!("\nnot saved: {dir}out-3.png: no room")), "{}", saved.note);
    let refused = save("shot", &Target::Folder(dir), "1", from_text("hi"), &mut |_: &str, _: &[u8]| Put::Refused("full".into()));
    assert_eq!(refused.err().unwrap(), "full");
}

#[test]
fn a_folder_form_path_expands_and_a_relative_one_is_refused() {
    let argv: Vec<String> = ["--rules", "[]", "--env", "{}", "--shell", "/bin/bash", "--microspace", "/w"].iter().map(|s| s.to_string()).collect();
    let policy = SessionPolicy::from_argv(&argv).unwrap();
    for relative in ["out/", "out/a.csv", "a.csv"] {
        let Err(why) = target_for(&policy, relative) else { panic!("{relative} was taken") };
        assert!(why.contains("is relative") && why.contains("give an absolute path"), "{why}");
    }
    let Ok(Target::Folder(dir)) = target_for(&policy, "$/out/") else { panic!("not a folder") };
    assert!(dir.starts_with('/') && dir.ends_with("/out/"), "{dir}");
    let Ok(Target::File(file)) = target_for(&policy, "$/out/a.csv") else { panic!("not a file") };
    assert!(file.ends_with("/out/a.csv"));
}
