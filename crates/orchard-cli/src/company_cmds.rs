//! `company setup` and `company show`: one file fits a store to a company. The work is done by
//! `orchard_net::company`; names, answers and texts are those of the JavaScript version.

use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_net::company::{read_setup, setup, show};
use serde_json::Value as JsonValue;

fn word(v: &JsonValue) -> String {
    match v {
        JsonValue::Null | JsonValue::Bool(false) => "(none)".into(),
        JsonValue::String(s) if s.is_empty() => "\"\"".into(),
        JsonValue::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn setup_text(d: &JsonValue) -> String {
    let steps = d["steps"].as_array().map_or(&[][..], Vec::as_slice);
    let name = |s: &JsonValue| s["name"].as_str().unwrap_or("").to_string();
    let line = |s: &JsonValue| {
        let part = s["part"].as_str().unwrap_or("");
        if s["to"].is_boolean() && part != "rules" { format!("  {part}  add {}", name(s)) } else { format!("  {part}  {}: {} -> {}", name(s), word(&s["from"]), word(&s["to"])) }
    };
    let mut lines: Vec<String> = steps.iter().filter(|s| s["change"] == true).map(line).collect();
    let late = steps.iter().filter(|s| s["waits"] == true).map(|s| format!("NOT PROTECTED YET: the {} is not in the store. Read it in on a line of your own, then run this command again.", name(s)));
    let head = match (lines.is_empty(), d["applied"] == true) {
        (true, _) => "Nothing to change now.".to_string(),
        (_, true) => format!("Set up. {} changes were made:", d["changes"]),
        _ => format!("The file would make {} changes. Nothing was changed yet:", d["changes"]),
    };
    let ask = !lines.is_empty() && d["applied"] != true;
    lines.insert(0, head);
    lines.extend(late);
    if ask {
        lines.push("To make them, run the same command with --yes.".into());
    }
    lines.join("\n")
}

pub fn handle_company(store_dir: &Path, pos: &[String], opts: &BTreeMap<String, Vec<String>>, signer: &KeySigner) -> Result<(JsonValue, String, u8)> {
    match pos.get(1).map_or("", String::as_str) {
        "setup" => {
            let file = pos.get(2).ok_or_else(|| OrchardError::new(ErrorCode::Usage, "company setup needs the setup file: orchard company setup FILE [--yes]"))?;
            let yes = opts.contains_key("yes");
            let mut store = Store::open(store_dir, !yes)?;
            let reason = opts.get("reason").and_then(|v| v.last()).map(String::as_str);
            let done = setup(&mut store, signer, &read_setup(Path::new(file))?, yes, reason)?;
            let text = setup_text(&done);
            Ok((done, text, 0))
        }
        "show" => {
            let d = show(&Store::open(store_dir, true)?, signer)?;
            let text = serde_json::to_string_pretty(&d).unwrap_or_default();
            Ok((d, text, 0))
        }
        other => fail(ErrorCode::Usage, format!("orchard company knows no \"{other}\" (company setup FILE [--yes], company show)")),
    }
}
