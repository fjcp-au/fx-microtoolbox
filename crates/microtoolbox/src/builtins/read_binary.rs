//! read-binary: a binary file (image, pdf) returned as an attachment the AI
//! can see. The copy lands in the transfer directory under a machine-made
//! name, and only that name crosses the wire, in the structured `attachments`
//! field --- never the text.

use std::path::PathBuf;

use microprotocol_util::pyfmt::{oserror, repr_str, truthy};
use microprotocol_util::ATTACHMENT_MAX_BYTES;
use serde_json::{json, Map, Value};

use super::helpers as tk;
use super::{path_arg, Outcome, Param, Tool};

pub fn tool() -> Tool {
    Tool {
        name: "read-binary",
        function: "read_binary",
        params: vec![Param { name: "path", default: None }, Param { name: "meta_only", default: Some(json!(false)) }],
        run,
    }
}

fn run(args: &Map<String, Value>) -> Result<Outcome, String> {
    let path = path_arg(args, "path")?;
    Ok(read_binary(&path, truthy(&args["meta_only"])))
}

/// media types reported in the header line (meta_only works for any of them)
fn media_type(suffix: &str) -> &'static str {
    match suffix {
        ".png" => "image/png",
        ".jpg" | ".jpeg" => "image/jpeg",
        ".gif" => "image/gif",
        ".webp" => "image/webp",
        ".svg" => "image/svg+xml",
        ".bmp" => "image/bmp",
        ".pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// the subset the model APIs accept as attachments: an attachment is re-sent
/// every turn, so an unsupported one would make every later request fail
const ATTACHABLE: [&str; 5] = ["image/png", "image/jpeg", "image/gif", "image/webp", "application/pdf"];

/// the transfer directory, by the harness's own rule: the `MICA_TRANSFER_DIR`
/// row of [toolbox.env] when the config sets one, else the pinned dotdir's
/// `transfer/` (the harness always pins `MICA_MICROSPACE_DOTDIR`). None when
/// neither is set: not run by a harness
pub(crate) fn transfer_dir() -> Option<PathBuf> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    match (env("MICA_TRANSFER_DIR"), super::microspace_dotdir_value()) {
        (Some(explicit), _) => Some(microprotocol_util::realpath(&PathBuf::from(explicit))),
        (None, Some(dotdir)) => Some(microprotocol_util::realpath(&PathBuf::from(dotdir).join("transfer"))),
        (None, None) => None,
    }
}

pub fn read_binary(path: &str, meta_only: bool) -> Outcome {
    if path.is_empty() {
        return "error: no path given".to_string().into();
    }
    if let Some(refused) = tk::link_refusal(path) {
        return refused.into();
    }
    let resolved = tk::resolve(path);
    if resolved.is_dir() {
        return format!("error: {} is a directory, not a file", repr_str(path)).into();
    }
    let (_, file_sha, size) = match tk::read_capped(&resolved) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return tk::not_found_msg(path).into(),
        Err(e) if tk::is_permission(&e) => return tk::denied_by_sandbox(path).into(),
        Err(e) => return format!("error: could not read {}: {}", repr_str(path), oserror(&e, Some(&resolved.to_string_lossy()))).into(),
    };
    let suffix = tk::suffix(&resolved).to_lowercase();
    let media = media_type(&suffix);
    let header = format!("{} --- {media}, {size} bytes, sha={file_sha}", resolved.display());
    if meta_only {
        return header.into();
    }
    if !ATTACHABLE.contains(&media) {
        return format!("error: {header} --- not attachable: the model APIs accept PNG, JPEG, GIF, WebP and PDF only; \
                        convert it first (e.g. an SVG rendered to PNG), or read it as text with read-file").into();
    }
    if size > ATTACHMENT_MAX_BYTES {
        return format!("error: {header} --- too large to attach (cap {ATTACHMENT_MAX_BYTES} bytes); downsample it first \
                        (e.g. image-tools convert --width 1024)").into();
    }
    let ext = if suffix.is_empty() { ".bin".to_string() } else { suffix };
    let name = format!("{}{ext}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let Some(transfer) = transfer_dir() else {
        return "error: no transfer directory --- MICA_TRANSFER_DIR or MICA_MICROSPACE_DOTDIR must be set (the harness sets \
                them)".to_string().into();
    };
    // each failure names the path it failed on
    let copied = (|| -> Result<(), (std::io::Error, PathBuf)> {
        std::fs::create_dir_all(&transfer).map_err(|e| (e, transfer.clone()))?;
        let raw = tk::read_bytes(&resolved).map_err(|e| (e, resolved.clone()))?; // the WHOLE file
        let target = transfer.join(&name);
        std::fs::write(&target, raw).map_err(|e| (e, target))
    })();
    match copied {
        Ok(()) => Outcome {
            result: format!("{header}\nattached as {name} (the bytes as copied, at every request)"),
            attachments: vec![name],
        },
        Err((e, _)) if tk::is_permission(&e) => "error: the transfer directory is not writable under the sandbox rules --- add \
            a files-write allow for $/.microspace/transfer/ to the toolbox rules".to_string().into(),
        Err((e, at)) => format!("error: could not write the transfer copy: {}", oserror(&e, Some(&at.to_string_lossy()))).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attaches_into_transfer_dir() {
        let dir = tempfile::tempdir().unwrap();
        let png = dir.path().join("pic.PNG");
        std::fs::write(&png, b"\x89PNG data").unwrap();
        let transfer = dir.path().join("transfer").to_string_lossy().into_owned();
        let _env = super::super::test_env::set(&[("MICA_TRANSFER_DIR", Some(&transfer))]);
        let meta = read_binary(&png.to_string_lossy(), true);
        assert!(meta.result.contains(" --- image/png, 9 bytes, sha="));
        let out = read_binary(&png.to_string_lossy(), false);
        assert_eq!(out.attachments.len(), 1);
        assert!(out.attachments[0].ends_with(".png") && out.attachments[0].len() == 16);
        assert!(dir.path().join("transfer").join(&out.attachments[0]).is_file());
        let svg = dir.path().join("x.svg");
        std::fs::write(&svg, "<svg/>").unwrap();
        assert!(read_binary(&svg.to_string_lossy(), false).result.contains("not attachable"));
    }

    use std::path::Path;

    /// a 1x1 red PNG (70 bytes)
    pub const PNG: &[u8] = b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\
        \x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0d\x49\x44\x41\x54\x78\xda\x63\xfc\xcf\xc0\x50\x0f\x00\x04\x85\x01\x80\x84\xa9\x8c\x21\x00\
        \x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";

    /// a tmp root (canonical), the png file in it, and the transfer dir pinned
    /// by MICA_TRANSFER_DIR (the env restored on drop)
    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        png: String,
        transfer: PathBuf,
        _env: super::super::test_env::Vars,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let png = root.join("red.png");
        std::fs::write(&png, PNG).unwrap();
        let transfer = root.join("transfer");
        let env = super::super::test_env::set(&[("MICA_TRANSFER_DIR", Some(&transfer.to_string_lossy()))]);
        Fixture { _dir: dir, root, png: png.to_string_lossy().into_owned(), transfer, _env: env }
    }

    fn rb(path: &Path) -> Outcome {
        read_binary(&path.to_string_lossy(), false)
    }

    #[test]
    fn script_copies_into_transfer_and_returns_a_name() {
        let fx = fixture();
        let out = read_binary(&fx.png, false);
        assert!(out.result.starts_with(&format!("{} --- image/png, 70 bytes, sha=", fx.png)), "{}", out.result);
        assert!(!out.result.contains("```")); // the name travels in the attachments array
        assert_eq!(out.attachments.len(), 1);
        let name = &out.attachments[0];
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) && name.ends_with(".png"), "{name}");
        assert_eq!(std::fs::read(fx.transfer.join(name)).unwrap(), PNG); // the copy, not a reference
    }

    #[test]
    fn script_names_are_unique_and_machine_made() {
        let fx = fixture();
        let (first, second) = (read_binary(&fx.png, false), read_binary(&fx.png, false));
        assert_ne!(first.attachments[0], second.attachments[0]);
    }

    #[test]
    fn script_meta_only_skips_the_copy() {
        let fx = fixture();
        let out = read_binary(&fx.png, true);
        assert!(out.result.contains("sha=") && out.attachments.is_empty());
        assert!(!fx.transfer.exists());
    }

    #[test]
    fn script_media_type_by_suffix() {
        let fx = fixture();
        let svg = fx.root.join("d.svg");
        std::fs::write(&svg, b"<svg/>").unwrap();
        assert!(read_binary(&svg.to_string_lossy(), true).result.contains("image/svg+xml"));
        let bin = fx.root.join("d.bin");
        std::fs::write(&bin, b"\0\x01").unwrap();
        assert!(read_binary(&bin.to_string_lossy(), true).result.contains("application/octet-stream"));
        for (suffix, media) in [(".jpg", "image/jpeg"), (".jpeg", "image/jpeg"), (".gif", "image/gif"), (".webp", "image/webp"),
                                (".bmp", "image/bmp"), (".pdf", "application/pdf"), ("", "application/octet-stream")] {
            let f = fx.root.join(format!("m{suffix}"));
            std::fs::write(&f, b"x").unwrap();
            assert!(read_binary(&f.to_string_lossy(), true).result.contains(&format!(" --- {media}, ")), "{suffix}");
        }
    }

    /// parametrized over .svg, .bmp, .bin: refused up front, never copied
    #[test]
    fn script_refuses_what_the_model_apis_cannot_take() {
        let fx = fixture();
        for suffix in [".svg", ".bmp", ".bin"] {
            let f = fx.root.join(format!("d{suffix}"));
            std::fs::write(&f, b"<svg/>").unwrap();
            let out = rb(&f);
            assert!(out.attachments.is_empty() && out.result.contains("not attachable") && out.result.contains("convert it first"),
                    "{suffix}: {}", out.result);
            assert!(!fx.transfer.exists());
        }
    }

    /// a file one byte over the cap
    #[test]
    fn script_oversize_refuses_with_a_hint() {
        let fx = fixture();
        let big = fx.root.join("big.png");
        std::fs::write(&big, vec![b'x'; ATTACHMENT_MAX_BYTES as usize + 1]).unwrap();
        let out = rb(&big);
        assert!(out.result.starts_with("error:") && out.result.contains("downsample"), "{}", out.result);
        assert!(!fx.transfer.exists());
    }

    /// regression: the copy is the WHOLE file, not read_capped's display head
    #[test]
    fn script_copies_the_whole_file_past_the_display_cap() {
        let fx = fixture();
        let big = fx.root.join("big.png");
        let payload = [PNG, &vec![0u8; tk::READ_FILE_MAX_BYTES as usize + 1000]].concat();
        std::fs::write(&big, &payload).unwrap();
        let out = rb(&big);
        assert_eq!(out.attachments.len(), 1, "{}", out.result);
        assert_eq!(std::fs::read(fx.transfer.join(&out.attachments[0])).unwrap(), payload);
    }

    /// anthropic caps an image at 5 MiB of base64: the raw cap encodes under it
    /// (the harness's lift reads the same shared constant)
    #[test]
    fn attach_cap_fits_the_base64_image_limit() {
        let encoded_len = ATTACHMENT_MAX_BYTES.div_ceil(3) * 4;
        assert!(encoded_len <= 5 * 1024 * 1024);
    }

    #[test]
    fn script_errors_are_data() {
        let fx = fixture();
        assert!(read_binary("", false).result.starts_with("error: no path given"));
        assert!(rb(&fx.root).result.starts_with(&format!("error: '{}' is a directory", fx.root.display())));
        let missing = rb(&fx.root.join("nope.png")).result;
        assert!(missing.starts_with("error: file not found") && missing.contains("nope.png"), "{missing}");
    }

    #[test]
    fn script_transfer_failure_degrades() {
        let fx = fixture();
        let blocker = fx.root.join("blocker"); // a FILE where the transfer dir must be made
        std::fs::write(&blocker, b"").unwrap();
        std::env::set_var("MICA_TRANSFER_DIR", &blocker);
        let out = read_binary(&fx.png, false);
        assert!(out.result.starts_with("error:") && out.result.contains("transfer") && out.attachments.is_empty(), "{}", out.result);
        // the mkdir's OSError, with the path named
        assert_eq!(out.result, format!("error: could not write the transfer copy: [Errno 17] File exists: '{}'", blocker.display()));
    }

    /// the directory exists but the copy cannot be created (procfs and sysfs
    /// refuse new files)
    #[test]
    #[cfg(target_os = "linux")]
    fn script_transfer_copy_failures() {
        let fx = fixture();
        std::env::set_var("MICA_TRANSFER_DIR", "/proc/self");
        let out = read_binary(&fx.png, false);
        assert!(out.result.starts_with("error: could not write the transfer copy: [Errno 2] No such file or directory: '/proc/"),
                "{}", out.result);
        assert!(out.attachments.is_empty());
        std::env::set_var("MICA_TRANSFER_DIR", "/sys");
        let out = read_binary(&fx.png, false);
        assert_eq!(out.result, "error: the transfer directory is not writable under the sandbox rules --- add a files-write \
                                allow for $/.microspace/transfer/ to the toolbox rules");
    }

    #[test]
    fn read_binary_missing_and_os_error() {
        let fx = fixture();
        assert!(rb(&fx.root.join("nope.png")).result.contains("file not found"));
        #[cfg(target_os = "linux")] // /proc/self/mem: a file whose read fails with EIO
        {
            let out = read_binary("/proc/self/mem", false).result;
            assert_eq!(out, "error: could not read '/proc/self/mem': [Errno 5] Input/output error");
        }
    }

    /// the transfer directory is the harness's: its MICA_TRANSFER_DIR row, else
    /// the pinned dotdir's transfer/; with neither, nothing is copied
    #[test]
    fn transfer_dir_follows_the_harness() {
        let mut env = super::super::test_env::set(&[("MICA_MICROSPACE_DOTDIR", Some("/pinned/dotdir"))]);
        assert_eq!(transfer_dir(), Some(PathBuf::from("/pinned/dotdir/transfer")));
        std::env::set_var("MICA_TRANSFER_DIR", "/the/row");
        assert_eq!(transfer_dir(), Some(PathBuf::from("/the/row")));
        std::env::remove_var("MICA_TRANSFER_DIR");
        std::env::remove_var("MICA_MICROSPACE_DOTDIR");
        assert_eq!(transfer_dir(), None);
        let dir = tempfile::tempdir().unwrap();
        let png = dir.path().join("p.png");
        std::fs::write(&png, PNG).unwrap();
        env.chdir(dir.path());
        let out = read_binary(&png.to_string_lossy(), false);
        assert!(out.result.starts_with("error: no transfer directory --- MICA_TRANSFER_DIR or MICA_MICROSPACE_DOTDIR"), "{}", out.result);
        assert!(out.attachments.is_empty() && !dir.path().join(".microspace").exists());
    }

    /// read_binary_json_door's in-process half: the tool entry returns the attachment
    #[test]
    fn read_binary_through_the_tool_entry() {
        let fx = fixture();
        let bound = super::super::bind(&tool(), json!({"path": fx.png}).as_object().unwrap()).unwrap();
        let out = (tool().run)(&bound).ok().unwrap();
        assert!(out.attachments[0].ends_with(".png"));
    }
}

