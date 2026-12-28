//! Wiki links for a viewer: which file a `[[target]]` names, by the unique
//! ending of its path. The rule's home is docs/technical-design.md, "Wiki
//! links"; the wire is `viewer-link-request` and `viewer-link`
//! (docs/viewer-protocol.md in fx-microprotocol).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ignore::WalkBuilder;

/// what a target names
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// the one match, relative to the microspace root
    File(String),
    /// two or more matches, sorted, relative to the microspace root
    Ambiguous(Vec<String>),
    Missing,
}

/// the files under a document's work tree
pub struct Index {
    /// the work tree's root, relative to the microspace root ("" for the microspace root itself)
    prefix: String,
    /// the work tree's root on disk
    root: PathBuf,
    /// each file's path from the work tree's root, by its last segment, and by it less `.md`
    by_name: HashMap<String, Vec<String>>,
    /// the `index.md` and `_index.md` files, by the folder they are in
    folders: Vec<String>,
}

/// the document's work tree: the nearest folder at or above its own that holds `.git`
/// (a folder, or a worktree's file), no higher than the microspace root; else the microspace root
pub fn work_tree(microspace: &Path, document: &Path) -> PathBuf {
    let mut folder = document.parent();
    while let Some(dir) = folder {
        if !dir.starts_with(microspace) {
            break;
        }
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        if dir == microspace {
            break;
        }
        folder = dir.parent();
    }
    microspace.to_path_buf()
}

/// whether a folder is one the walk never enters, besides what git ignores
fn skipped(name: &str) -> bool {
    name.starts_with("__") || name == "node_modules"
}

impl Index {
    /// walk the work tree of `document` (under the microspace root `microspace`)
    pub fn build(microspace: &Path, document: &Path) -> Index {
        let start = Instant::now();
        let root = work_tree(microspace, document);
        let prefix = root.strip_prefix(microspace).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let walk = WalkBuilder::new(&root)
            .hidden(true)
            .parents(false)
            .git_ignore(true)
            .git_exclude(true)
            .git_global(false)
            .ignore(false)
            .require_git(false)
            .follow_links(false)
            .filter_entry(|entry| {
                let dir = entry.file_type().is_some_and(|t| t.is_dir());
                !(dir && entry.depth() > 0 && skipped(&entry.file_name().to_string_lossy()))
            })
            .build();
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        let mut folders = Vec::new();
        let mut count = 0;
        for entry in walk.flatten() {
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&root) else { continue };
            let rel = rel.to_string_lossy().into_owned();
            let name = entry.file_name().to_string_lossy().into_owned();
            count += 1;
            if name == "index.md" || name == "_index.md" {
                folders.push(rel.clone());
            }
            if let Some(stripped) = name.strip_suffix(".md") {
                by_name.entry(stripped.to_string()).or_default().push(rel.clone());
            }
            by_name.entry(name).or_default().push(rel);
        }
        tracing::debug!(target: "viewer", "wiki index: {count} files in {} ms", start.elapsed().as_millis());
        Index { prefix, root, by_name, folders }
    }

    fn from_root(&self, rel: &str) -> String {
        if self.prefix.is_empty() { rel.to_string() } else { format!("{}/{rel}", self.prefix) }
    }

    /// which file `target` names
    pub fn resolve(&self, target: &str) -> Answer {
        let target = target.trim();
        if let Some(rest) = target.strip_prefix("$/") {
            return self.anchored(rest);
        }
        let Some(segments) = segments(target) else { return Answer::Missing };
        let Some(last) = segments.last() else { return Answer::Missing };
        let mut found: Vec<String> = self
            .by_name
            .get(*last)
            .into_iter()
            .flatten()
            .filter(|rel| ends_with(rel, &segments, true))
            .cloned()
            .collect();
        if found.is_empty() {
            // a folder, only when no file matches
            found = self
                .folders
                .iter()
                .filter(|rel| rel.rsplit_once('/').map(|(dir, _)| dir).is_some_and(|dir| ends_with(dir, &segments, false)))
                .cloned()
                .collect();
            // `index.md` before `_index.md`, folder by folder
            let plain: Vec<String> = found.iter().filter(|r| r.ends_with("/index.md")).cloned().collect();
            let kept: Vec<String> = found
                .iter()
                .filter(|r| r.ends_with("/_index.md") && !plain.contains(&r.replace("/_index.md", "/index.md")))
                .cloned()
                .collect();
            found = plain.into_iter().chain(kept).collect();
        }
        found.sort();
        found.dedup();
        let mut found: Vec<String> = found.iter().map(|rel| self.from_root(rel)).collect();
        match found.len() {
            0 => Answer::Missing,
            1 => Answer::File(found.remove(0)),
            _ => Answer::Ambiguous(found),
        }
    }

    /// `$/path`: from the work tree's root, as written or with `.md` added, checked on the disk
    fn anchored(&self, rest: &str) -> Answer {
        let Some(segments) = segments(rest) else { return Answer::Missing };
        if segments.is_empty() {
            return Answer::Missing;
        }
        let joined = segments.join("/");
        for candidate in [joined.clone(), format!("{joined}.md")] {
            if real_file(&self.root, &candidate) {
                return Answer::File(self.from_root(&candidate));
            }
        }
        Answer::Missing
    }
}

/// whether `rel` is a regular file under `root`, matching every segment's case exactly
/// (the disk may ignore case) and following no symlink, as the walk does
fn real_file(root: &Path, rel: &str) -> bool {
    let segments: Vec<&str> = rel.split('/').collect();
    let mut folder = root.to_path_buf();
    for (i, segment) in segments.iter().enumerate() {
        let Ok(entries) = std::fs::read_dir(&folder) else { return false };
        let Some(entry) = entries.flatten().find(|e| e.file_name() == *segment) else { return false };
        let Ok(kind) = entry.file_type() else { return false };
        if i + 1 == segments.len() {
            return kind.is_file();
        }
        if !kind.is_dir() {
            return false;
        }
        folder = entry.path();
    }
    false
}

/// a target's segments; None when one is empty, `.` or `..` (nothing matches)
fn segments(target: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = target.split('/').collect();
    parts.iter().all(|s| !s.is_empty() && *s != "." && *s != "..").then_some(parts)
}

/// whether `path`'s last segments are `target`'s, whole segments only; for a file,
/// its last segment may also be the target's with `.md` added
fn ends_with(path: &str, target: &[&str], file: bool) -> bool {
    let have: Vec<&str> = path.split('/').collect();
    if have.len() < target.len() {
        return false;
    }
    let tail = &have[have.len() - target.len()..];
    let (last_have, last_want) = (tail[tail.len() - 1], target[target.len() - 1]);
    let last_ok = last_have == last_want || (file && last_have.strip_suffix(".md") == Some(last_want));
    last_ok && tail[..tail.len() - 1] == target[..target.len() - 1]
}

#[cfg(test)]
mod tests;
