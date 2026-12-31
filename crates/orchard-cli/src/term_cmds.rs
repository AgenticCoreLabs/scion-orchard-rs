//! `term list|show|certify|uncertify`: the business words of the company, what they mean, who
//! owns them, and whether the owner has checked them. How the page of a word is written and what
//! a check covers is in `orchard_graph::terms`.
//!
//! Only the person the page names as the owner checks a word, with their own key: never an AI
//! actor or a machine, and also not a person who may write the page.

use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, now_ms, put_text_content};
use orchard_core::store::Store;
use orchard_governance::gate::{caller, read_gate};
use orchard_governance::signing::append_ledger;
use orchard_graph::schema::{day, SCHEMA_LOG};
use orchard_graph::terms::{is_term_vouched, term_list, term_show, TERM_CERTIFY};
use orchard_vcs::door::check_line_is_open;
use serde_json::{json, Value as JsonValue};

use crate::schema_cmds::table;

fn s<'a>(v: &'a JsonValue, name: &str) -> &'a str {
    v[name].as_str().unwrap_or("")
}

fn or<'a>(text: &'a str, other: &'a str) -> &'a str {
    if text.is_empty() { other } else { text }
}

fn rows_of<'a>(v: &'a JsonValue, name: &str) -> &'a [JsonValue] {
    v[name].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn problems(d: &JsonValue) -> Vec<&str> {
    rows_of(d, "problems").iter().filter_map(JsonValue::as_str).collect()
}

fn list_text(d: &JsonValue) -> String {
    let terms = rows_of(d, "terms");
    if terms.is_empty() {
        return "No business words that you may read. Write a page for one in the folder terms/, such as terms/active-customer.md, with the keys term, owner, tables and code between two \"---\" lines and the meaning below them.".to_string();
    }
    let rows: Vec<Vec<String>> = terms
        .iter()
        .map(|t| {
            let checked = format!("{}{}", s(t, "certified"), if problems(t).is_empty() { "" } else { " (has a problem)" });
            vec![s(t, "term").into(), or(s(t, "owner"), "-").into(), checked, s(t, "path").into(), or(s(t, "meaning"), "-").into()]
        })
        .collect();
    table(&["word", "owner", "checked", "page", "meaning"], &rows).join("\n")
}

fn show_text(d: &JsonValue) -> String {
    let c = &d["certified"];
    let checked = match s(c, "state") {
        "no" => "nobody has checked it yet".to_string(),
        state => format!(
            "{} by {} on {}",
            if state == "yes" { "checked" } else { "OUT OF DATE: checked before it changed," },
            or(s(c, "by"), "a person"),
            day(c["at"].as_i64().unwrap_or(0))
        ),
    };
    let mut out = vec![
        s(d, "term").to_string(),
        format!("  meaning: {}", or(s(d, "meaning"), "none written yet")),
        format!("  owner: {}", or(s(d, "owner"), "nobody")),
        format!("  checked: {checked}"),
        format!("  page: {}", s(d, "path")),
    ];
    for (kind, title) in [("table", "Held in:"), ("code", "Worked out by:")] {
        let links: Vec<&JsonValue> = rows_of(d, "links").iter().filter(|l| s(l, "kind") == kind).collect();
        if !links.is_empty() {
            out.push(title.to_string());
        }
        for l in links {
            let at = if l["there"].as_bool() == Some(true) { format!("({}:{})", s(l, "path"), l["line"]) } else { "(not there, or not yours to read)".to_string() };
            out.push(format!("  {}  {at}", s(l, "name")));
        }
    }
    let wrong = problems(d);
    if !wrong.is_empty() {
        out.push("It cannot be checked while:".to_string());
        out.extend(wrong.iter().map(|p| format!("  {p}")));
    }
    out.join("\n")
}

pub fn handle_term(store_dir: &Path, pos: &[String], opts: &BTreeMap<String, Vec<String>>, signer: &KeySigner) -> Result<(JsonValue, String, u8)> {
    let one = |name: &str| opts.get(name).and_then(|v| v.last()).map(String::as_str);
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    if !matches!(sub, "list" | "show" | "certify" | "uncertify") {
        return fail(ErrorCode::Usage, "unknown term subcommand (use list, show, certify, uncertify)");
    }
    let mut store = Store::open(store_dir, false)?;
    let gate = read_gate(&store, Some(signer))?;
    let may = |p: &str| gate.may(p);
    let line = one("line").unwrap_or("main");
    check_line_is_open(&store, &signer.key_id, line)?;
    if sub == "list" {
        let d = term_list(&store, line, &may)?;
        return Ok((d.clone(), list_text(&d), 0));
    }
    let name = pos.get(2).ok_or_else(|| OrchardError::new(ErrorCode::Usage, format!("term {sub} needs TERM, such as \"active customer\"")))?;
    if sub == "show" {
        let d = term_show(&store, line, name, &may)?;
        return Ok((d.clone(), show_text(&d), 0));
    }
    let yes = sub == "certify";
    if line != "main" {
        return fail(ErrorCode::Usage, "a business word is checked as it stands on the line main");
    }
    let who = caller(&store, signer)?;
    let why = one("reason").map(str::trim).unwrap_or("");
    if why.chars().count() < 3 {
        return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
    }
    let d = term_show(&store, "main", name, &may)?;
    let (term, path, owner) = (s(&d, "term").to_string(), s(&d, "path").to_string(), s(&d, "owner"));
    if yes && d["mark"].is_null() {
        return fail(ErrorCode::NotAllowed, format!("\"{term}\" cannot be checked: {}", problems(&d).join("; ")));
    }
    if owner != who.person {
        return fail(ErrorCode::NotAllowed, if owner.is_empty() {
            format!("the page of \"{term}\" names no owner; add the key \"owner\" to it first")
        } else {
            format!("\"{term}\" is checked by its owner, {owner}; you are {}", who.person)
        });
    }
    if !yes && !is_term_vouched(&store, &term)? {
        return fail(ErrorCode::Unknown, format!("nobody vouches for \"{term}\" now; there is nothing to take back"));
    }
    let mark = match d["mark"].as_str() {
        Some(m) => hex::decode(m).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?,
        None => vec![0; 32],
    };
    let why = content_id_val(&put_text_content(&mut store, why)?)?;
    let payload = BTreeMap::from([
        ("term".to_string(), Value::Text(term.clone())),
        ("path".to_string(), Value::Text(path.clone())),
        ("mark".to_string(), Value::Bytes(mark)),
        ("yes".to_string(), Value::Bool(yes)),
        ("why".to_string(), why),
    ]);
    let ev = append_ledger(&store, SCHEMA_LOG, TERM_CERTIFY, payload, &[signer], now_ms())?;
    let text = if yes { format!("Recorded ({}): you say that \"{term}\" is right.", ev.id) } else { format!("Recorded ({}): nobody vouches for \"{term}\" now.", ev.id) };
    Ok((json!({ "id": ev.id, "term": term, "path": path, "yes": yes }), text, 0))
}
