//! What the model sees of a page and how it names what to act on: the accessibility snapshot
//! (one line per meaningful node, a ref on each interactive one), the diff of two snapshots, and
//! the key presses it may send.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use super::policy::redact_tokens;

/// roles an agent can act on: each gets a ref
const INTERACTIVE: &[&str] = &[
    "link", "button", "textbox", "searchbox", "combobox", "checkbox", "radio", "menuitem", "menuitemcheckbox", "menuitemradio", "tab",
    "switch", "slider", "spinbutton", "option", "treeitem", "DisclosureTriangle", "listbox", "PopUpButton", "textarea", "TextField",
];

/// roles that say nothing themselves: the node is skipped and its children shown in its place
const STRUCTURAL: &[&str] = &["none", "generic", "paragraph", "group", "LabelText", "presentation", "Section", "div", "ignored", "LineBreak"];

/// roles dropped with everything under them
const DROPPED: &[&str] = &["InlineTextBox", "ListMarker"];

/// the roles whose value the page may keep secret
const FIELDS: &[&str] = &["textbox", "searchbox", "combobox", "textarea", "TextField", "spinbutton"];

const MAX_DEPTH: usize = 60;

pub fn is_interactive(role: &str) -> bool {
    INTERACTIVE.contains(&role)
}

/// whether an element's attributes (the flat name, value list of `DOM.describeNode`) mark it as one whose
/// value must never be read or typed into: a password, a one-time code, a card number or code, a hidden field
pub fn secret_attributes(attrs: &[Value]) -> bool {
    let mut pairs = attrs.chunks(2).filter_map(|c| Some((c.first()?.as_str()?.to_lowercase(), c.get(1)?.as_str()?.to_lowercase())));
    pairs.any(|(k, v)| {
        (k == "type" && matches!(v.as_str(), "password" | "hidden"))
            || (k == "autocomplete"
                && (v.contains("one-time-code")
                    || v.split_whitespace().any(|t| matches!(t, "current-password" | "new-password" | "cc-number" | "cc-csc"))))
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct RefEntry {
    pub backend: i64,
    pub role: String,
    pub name: String,
}

/// the refs of one tab: a number stays with its element (its backend node) from snapshot to snapshot,
/// and one that is not in the latest snapshot is gone
#[derive(Debug, Default)]
pub struct RefTable {
    next: u32,
    by_backend: HashMap<i64, u32>,
    entries: HashMap<u32, RefEntry>,
}

impl RefTable {
    fn begin(&mut self) {
        self.entries.clear();
    }

    fn assign(&mut self, backend: i64, role: &str, name: &str) -> u32 {
        let n = *self.by_backend.entry(backend).or_insert_with(|| {
            self.next += 1;
            self.next
        });
        self.entries.insert(n, RefEntry { backend, role: role.to_string(), name: name.to_string() });
        n
    }

    pub fn get(&self, n: u32) -> Option<&RefEntry> {
        self.entries.get(&n)
    }
}

/// `e12`, `12` and `[e12]` all name ref 12
pub fn parse_ref(text: &str) -> Option<u32> {
    text.trim().trim_matches(|c| c == '[' || c == ']').trim_start_matches(['e', 'E']).parse().ok()
}

fn text_of(v: &Value) -> String {
    match &v["value"] {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn prop<'a>(node: &'a Value, name: &str) -> Option<&'a Value> {
    node["properties"].as_array()?.iter().find(|p| p["name"] == name).map(|p| &p["value"]["value"])
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn quote(text: &str) -> String {
    format!("\"{}\"", one_line(text).replace('"', "'"))
}

struct Walk<'a> {
    nodes: HashMap<&'a str, &'a Value>,
    secret: &'a dyn Fn(i64) -> bool,
    table: &'a mut RefTable,
    out: Vec<String>,
}

impl Walk<'_> {
    fn visit(&mut self, id: &str, depth: usize, indent: usize) {
        let Some(&node) = self.nodes.get(id) else { return };
        let role = text_of(&node["role"]);
        let ignored = node["ignored"].as_bool().unwrap_or(false);
        let children: Vec<&str> = node["childIds"].as_array().map(|c| c.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        if depth > MAX_DEPTH || DROPPED.contains(&role.as_str()) {
            return;
        }
        if ignored || STRUCTURAL.contains(&role.as_str()) {
            self.children(&children, depth, indent);
            return;
        }
        let name = one_line(&text_of(&node["name"]));
        if role == "StaticText" {
            // adjacent text nodes are one line (done by `children`); a lone one reaches here from the root only
            if !name.is_empty() {
                self.out.push(format!("{}{name}", "  ".repeat(indent)));
            }
            return;
        }
        let pad = "  ".repeat(indent);
        if role == "RootWebArea" || role == "WebArea" {
            self.out.push(format!("{pad}page {}", quote(&name)));
            self.children(&children, depth + 1, indent + 1);
            return;
        }
        if is_interactive(&role) {
            let backend = node["backendDOMNodeId"].as_i64();
            let mut line = match backend {
                Some(b) => format!("{pad}[e{}] {role}", self.table.assign(b, &role, &name)),
                None => format!("{pad}{role}"),
            };
            if !name.is_empty() {
                line += &format!(" {}", quote(&name));
            }
            let secret = backend.is_some_and(|b| FIELDS.contains(&role.as_str()) && (self.secret)(b));
            let value = one_line(&text_of(&node["value"]));
            if secret {
                line += " value=[blanked: a secret field]";
            } else if !value.is_empty() && value != name {
                line += &format!(" value={}", quote(&value));
            }
            for flag in ["checked", "pressed", "expanded", "selected", "disabled", "required", "invalid", "focused"] {
                match prop(node, flag).map(|v| (v.as_bool(), v.as_str().map(str::to_string))) {
                    Some((Some(true), _)) => line += &format!(" {flag}"),
                    Some((_, Some(s))) if s == "mixed" || s == "true" => line += &format!(" {flag}={s}"),
                    _ => {}
                }
            }
            if let Some(url) = prop(node, "url").and_then(Value::as_str) {
                line += &format!(" -> {url}");
            }
            self.out.push(line);
            // never into a secret field: its children can hold its value as text
            if name.is_empty() && !secret {
                self.children(&children, depth + 1, indent + 1);
            }
            return;
        }
        // headings, landmarks, lists, tables, images: a line when named or when the role says something
        let level = prop(node, "level").and_then(Value::as_i64);
        let silent = name.is_empty() && !matches!(role.as_str(), "list" | "table" | "main" | "navigation" | "banner" | "contentinfo" | "form" | "dialog");
        if silent {
            self.children(&children, depth, indent);
            return;
        }
        let mut line = format!("{pad}{role}");
        if let Some(l) = level {
            line += &format!(" level={l}");
        }
        if !name.is_empty() {
            line += &format!(" {}", quote(&name));
        }
        self.out.push(line);
        // a named node whose children are only its own text (a heading) is not shown twice
        let only_text = !name.is_empty()
            && children.iter().all(|c| self.nodes.get(c).is_some_and(|n| matches!(text_of(&n["role"]).as_str(), "StaticText" | "InlineTextBox")));
        if !only_text {
            self.children(&children, depth + 1, indent + 1);
        }
    }

    /// the children in order, adjacent static text joined into one line
    fn children(&mut self, ids: &[&str], depth: usize, indent: usize) {
        let mut text = String::new();
        let flush = |text: &mut String, out: &mut Vec<String>| {
            let t = one_line(text);
            if !t.is_empty() {
                out.push(format!("{}{t}", "  ".repeat(indent)));
            }
            text.clear();
        };
        for id in ids {
            match self.nodes.get(id) {
                Some(n) if text_of(&n["role"]) == "StaticText" && !n["ignored"].as_bool().unwrap_or(false) => text.push_str(&text_of(&n["name"])),
                Some(n) if text_of(&n["role"]) == "InlineTextBox" => {}
                _ => {
                    flush(&mut text, &mut self.out);
                    self.visit(id, depth, indent);
                }
            }
        }
        flush(&mut text, &mut self.out);
    }
}

/// the snapshot lines of `Accessibility.getFullAXTree`'s nodes, and the refs filled in `table`;
/// `secret(backend id)` says whether a field's value must be blanked. Token-shaped strings are blanked too.
pub fn snapshot(nodes: &[Value], secret: &dyn Fn(i64) -> bool, table: &mut RefTable) -> Vec<String> {
    table.begin();
    let Some(root) = nodes.first().and_then(|n| n["nodeId"].as_str()) else { return Vec::new() };
    let map: HashMap<&str, &Value> = nodes.iter().filter_map(|n| Some((n["nodeId"].as_str()?, n))).collect();
    let mut walk = Walk { nodes: map, secret, table, out: Vec::new() };
    walk.visit(root, 0, 0);
    walk.out.iter().map(|l| redact_tokens(l)).collect()
}

/// the lines the secret check needs describing: the backend ids of the field nodes
pub fn field_backends(nodes: &[Value]) -> Vec<i64> {
    nodes.iter()
        .filter(|n| FIELDS.contains(&text_of(&n["role"]).as_str()) && !n["ignored"].as_bool().unwrap_or(false))
        .filter_map(|n| n["backendDOMNodeId"].as_i64())
        .collect()
}

/// what changed from `old` to `new`, as `+` and `-` lines (at most `max` of them); empty when nothing did
pub fn diff(old: &[String], new: &[String], max: usize) -> String {
    use similar::{ChangeTag, TextDiff};
    let (a, b): (Vec<&str>, Vec<&str>) = (old.iter().map(String::as_str).collect(), new.iter().map(String::as_str).collect());
    let mut out = Vec::new();
    let mut more = 0;
    for change in TextDiff::from_slices(&a, &b).iter_all_changes() {
        let sign = match change.tag() {
            ChangeTag::Equal => continue,
            ChangeTag::Insert => '+',
            ChangeTag::Delete => '-',
        };
        if out.len() >= max {
            more += 1;
        } else {
            out.push(format!("{sign} {}", change.value().trim_end()));
        }
    }
    if more > 0 {
        out.push(format!("... and {more} more changed lines"));
    }
    out.join("\n")
}

/// a key press, as the `Input.dispatchKeyEvent` parameters: down, then up
pub fn key_events(spec: &str) -> Result<Vec<Value>, String> {
    let parts: Vec<&str> = if spec.trim() == "+" { vec!["+"] } else { spec.trim().split('+').collect() };
    let (key, mods) = parts.split_last().ok_or("error: no key given")?;
    let mut modifiers = 0;
    for m in mods {
        modifiers |= match m.to_lowercase().as_str() {
            "shift" => 8,
            "control" | "ctrl" | "alt" | "option" | "meta" | "cmd" | "command" => {
                return Err(format!("error: {m} combinations are not allowed (they reach the clipboard and the browser's own commands); \
                                    only Shift may be combined with a key"));
            }
            other => return Err(format!("error: {other:?} is not a modifier; only Shift may be combined with a key")),
        };
    }
    let (name, code, vk, text): (String, String, i64, Option<String>) = match key.to_lowercase().as_str() {
        "enter" | "return" => ("Enter".into(), "Enter".into(), 13, Some("\r".into())),
        "tab" => ("Tab".into(), "Tab".into(), 9, None),
        "escape" | "esc" => ("Escape".into(), "Escape".into(), 27, None),
        "backspace" => ("Backspace".into(), "Backspace".into(), 8, None),
        "delete" => ("Delete".into(), "Delete".into(), 46, None),
        "space" | " " => (" ".into(), "Space".into(), 32, Some(" ".into())),
        "arrowup" | "up" => ("ArrowUp".into(), "ArrowUp".into(), 38, None),
        "arrowdown" | "down" => ("ArrowDown".into(), "ArrowDown".into(), 40, None),
        "arrowleft" | "left" => ("ArrowLeft".into(), "ArrowLeft".into(), 37, None),
        "arrowright" | "right" => ("ArrowRight".into(), "ArrowRight".into(), 39, None),
        "home" => ("Home".into(), "Home".into(), 36, None),
        "end" => ("End".into(), "End".into(), 35, None),
        "pageup" => ("PageUp".into(), "PageUp".into(), 33, None),
        "pagedown" => ("PageDown".into(), "PageDown".into(), 34, None),
        _ if key.chars().count() == 1 => {
            let c = key.chars().next().unwrap_or(' ');
            let upper = c.to_ascii_uppercase();
            let code = if c.is_ascii_alphabetic() { format!("Key{upper}") } else if c.is_ascii_digit() { format!("Digit{c}") } else { String::new() };
            (c.to_string(), code, if c.is_ascii_alphanumeric() { upper as i64 } else { 0 }, Some(c.to_string()))
        }
        other => return Err(format!("error: unknown key {other:?}: use Enter, Tab, Escape, Backspace, Delete, Space, an arrow key, Home, End, PageUp, \
                                     PageDown, or one character")),
    };
    let base = json!({"key": name, "code": code, "windowsVirtualKeyCode": vk, "modifiers": modifiers});
    let mut down = base.clone();
    down["type"] = json!(if text.is_some() { "keyDown" } else { "rawKeyDown" });
    if let Some(t) = text {
        down["text"] = json!(t);
    }
    let mut up = base;
    up["type"] = json!("keyUp");
    Ok(vec![down, up])
}

/// the middle of a box model's content quad (eight numbers: four corners)
pub fn quad_centre(quad: &[Value]) -> Option<(f64, f64)> {
    let n: Vec<f64> = quad.iter().filter_map(Value::as_f64).collect();
    if n.len() < 8 {
        return None;
    }
    Some(((n[0] + n[2] + n[4] + n[6]) / 4.0, (n[1] + n[3] + n[5] + n[7]) / 4.0))
}

/// the backend ids a `getPartialAXTree` reply names
pub fn backends_of(nodes: &[Value]) -> HashSet<i64> {
    nodes.iter().filter_map(|n| n["backendDOMNodeId"].as_i64()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, role: &str, name: &str, backend: i64, children: &[&str]) -> Value {
        json!({"nodeId": id, "ignored": false, "role": {"type": "role", "value": role}, "name": {"type": "computedString", "value": name},
               "backendDOMNodeId": backend, "childIds": children})
    }

    fn page() -> Vec<Value> {
        let mut link = node("5", "link", "More information...", 50, &["6"]);
        link["properties"] = json!([{"name": "url", "value": {"type": "string", "value": "https://www.iana.org/domains/example"}}]);
        let mut heading = node("3", "heading", "Example Domain", 30, &["4"]);
        heading["properties"] = json!([{"name": "level", "value": {"type": "integer", "value": 1}}]);
        let mut pw = node("8", "textbox", "Password", 80, &[]);
        pw["value"] = json!({"type": "string", "value": "hunter2"});
        let mut mail = node("9", "textbox", "Email", 90, &[]);
        mail["value"] = json!({"type": "string", "value": "a@b.example"});
        let mut off = node("10", "button", "Hidden", 100, &[]);
        off["ignored"] = json!(true);
        vec![
            node("1", "RootWebArea", "Example Domain", 10, &["2", "7", "8", "9", "10"]),
            node("2", "generic", "", 20, &["3", "11", "5"]),
            heading,
            node("4", "StaticText", "Example Domain", 40, &["12"]),
            link,
            node("6", "StaticText", "More information...", 60, &[]),
            node("7", "paragraph", "", 70, &[]),
            pw,
            mail,
            off,
            node("11", "paragraph", "", 110, &["13", "14", "15"]),
            node("12", "InlineTextBox", "Example Domain", 120, &[]),
            node("13", "StaticText", "This domain is ", 130, &[]),
            node("14", "StaticText", "for examples.", 140, &[]),
            node("15", "InlineTextBox", "x", 150, &[]),
        ]
    }

    #[test]
    fn a_snapshot_drops_the_noise_and_numbers_what_can_be_acted_on() {
        let mut table = RefTable::default();
        let lines = snapshot(&page(), &|b| b == 80, &mut table);
        let text = lines.join("\n");
        assert_eq!(
            text,
            "page \"Example Domain\"\n  heading level=1 \"Example Domain\"\n  This domain is for examples.\n  [e1] link \"More information...\" -> https://www.iana.org/domains/example\n  \
             [e2] textbox \"Password\" value=[blanked: a secret field]\n  [e3] textbox \"Email\" value=\"a@b.example\""
        );
        assert!(!text.contains("InlineTextBox") && !text.contains("paragraph") && !text.contains("hunter2") && !text.contains("Hidden"));
        assert_eq!(table.get(1), Some(&RefEntry { backend: 50, role: "link".into(), name: "More information...".into() }));
        assert_eq!(table.get(9), None);
    }

    #[test]
    fn a_secret_field_with_no_name_does_not_show_its_value_through_its_children() {
        let mut field = node("2", "textbox", "", 20, &["3"]);
        field["value"] = json!({"type": "string", "value": "hunter2"});
        let nodes = vec![node("1", "RootWebArea", "t", 1, &["2"]), field, node("3", "StaticText", "hunter2", 30, &[])];
        let lines = snapshot(&nodes, &|b| b == 20, &mut RefTable::default()).join("\n");
        assert!(!lines.contains("hunter2") && lines.contains("[blanked: a secret field]"), "{lines}");
        // a field that is not secret still shows its children
        let lines = snapshot(&nodes, &|_| false, &mut RefTable::default()).join("\n");
        assert!(lines.contains("hunter2"), "{lines}");
    }

    #[test]
    fn a_ref_stays_with_its_element_across_snapshots_and_a_gone_one_is_dropped() {
        let mut table = RefTable::default();
        snapshot(&page(), &|_| false, &mut table);
        let mut again = page();
        again.retain(|n| n["nodeId"] != "5"); // the link is gone
        again[1]["childIds"] = json!(["3", "11"]);
        let lines = snapshot(&again, &|_| false, &mut table);
        assert!(lines.iter().any(|l| l.contains("[e3] textbox \"Email\"")), "{lines:?}");
        assert_eq!(table.get(1), None);
        assert_eq!(table.get(3).map(|e| e.backend), Some(90));
    }

    #[test]
    fn token_shaped_text_is_blanked_in_a_snapshot() {
        let mut nodes = vec![node("1", "RootWebArea", "t", 1, &["2"]), node("2", "StaticText", "key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789 end", 2, &[])];
        nodes[0]["childIds"] = json!(["2"]);
        let lines = snapshot(&nodes, &|_| false, &mut RefTable::default());
        assert!(lines.join("\n").contains("key [token blanked] end"), "{lines:?}");
    }

    #[test]
    fn secret_fields_are_found_by_their_attributes() {
        let attrs = |v: Vec<&str>| v.into_iter().map(|s| json!(s)).collect::<Vec<_>>();
        assert!(secret_attributes(&attrs(vec!["id", "p", "type", "password"])));
        assert!(secret_attributes(&attrs(vec!["TYPE", "Hidden"])));
        assert!(secret_attributes(&attrs(vec!["autocomplete", "one-time-code"])));
        for ac in ["current-password", "new-password", "cc-number", "cc-csc", "section-x billing cc-number", "CC-CSC"] {
            assert!(secret_attributes(&attrs(vec!["autocomplete", ac])), "{ac}");
        }
        assert!(!secret_attributes(&attrs(vec!["autocomplete", "email"])));
        assert!(!secret_attributes(&attrs(vec!["autocomplete", "cc-name"])));
        assert!(!secret_attributes(&attrs(vec!["type", "text", "name", "q"])));
        assert!(!secret_attributes(&[]));
        assert_eq!(field_backends(&page()), vec![80, 90]);
    }

    #[test]
    fn refs_parse_in_the_forms_a_model_writes() {
        for (text, n) in [("e12", Some(12)), ("12", Some(12)), ("[e12]", Some(12)), (" E7 ", Some(7)), ("link", None), ("", None)] {
            assert_eq!(parse_ref(text), n, "{text}");
        }
    }

    #[test]
    fn a_diff_shows_only_what_changed() {
        let old: Vec<String> = ["page", "  a", "  b", "  c"].iter().map(|s| s.to_string()).collect();
        let new: Vec<String> = ["page", "  a", "  B", "  c", "  d"].iter().map(|s| s.to_string()).collect();
        assert_eq!(diff(&old, &new, 10), "-   b\n+   B\n+   d");
        assert_eq!(diff(&old, &old, 10), "");
        assert!(diff(&old, &new, 1).ends_with("... and 2 more changed lines"));
    }

    #[test]
    fn keys_are_a_small_closed_set_and_clipboard_combinations_are_refused() {
        let enter = key_events("Enter").unwrap();
        assert_eq!(enter[0]["type"], "keyDown");
        assert_eq!(enter[0]["text"], "\r");
        assert_eq!(enter[1]["type"], "keyUp");
        assert_eq!(key_events("Tab").unwrap()[0]["type"], "rawKeyDown");
        assert_eq!(key_events("Shift+Tab").unwrap()[0]["modifiers"], 8);
        let a = key_events("a").unwrap();
        assert_eq!((a[0]["code"].as_str(), a[0]["windowsVirtualKeyCode"].as_i64()), (Some("KeyA"), Some(65)));
        assert_eq!(key_events("+").unwrap()[0]["text"], "+");
        for refused in ["Control+v", "Meta+a", "Cmd+c", "Alt+Left", "Hyper+x"] {
            assert!(key_events(refused).unwrap_err().starts_with("error:"), "{refused}");
        }
        assert!(key_events("F13").unwrap_err().contains("unknown key"));
    }

    #[test]
    fn the_middle_of_a_quad() {
        let quad: Vec<Value> = [10.0, 20.0, 30.0, 20.0, 30.0, 40.0, 10.0, 40.0].iter().map(|n| json!(n)).collect();
        assert_eq!(quad_centre(&quad), Some((20.0, 30.0)));
        assert_eq!(quad_centre(&quad[..4]), None);
    }
}
