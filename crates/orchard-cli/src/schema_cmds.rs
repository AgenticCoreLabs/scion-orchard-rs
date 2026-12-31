//! `schema list|show|certify|uncertify`: the database tables of the store, what they mean, and
//! who vouches for that. How a table is read is in `orchard_graph::schema`.

use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, now_ms, put_text_content};
use orchard_core::store::Store;
use orchard_governance::gate::{caller, read_gate};
use orchard_governance::{register_of, rights::access_check, signing::append_ledger};
pub use orchard_graph::schema::day;
use orchard_graph::schema::{is_vouched, schema_list, schema_show, SCHEMA_CERTIFY, SCHEMA_LOG};
use orchard_graph::ensure_graph;
use orchard_vcs::door::check_line_is_open;
use serde_json::{json, Value as JsonValue};

type Opts = BTreeMap<String, Vec<String>>;

fn one<'a>(opts: &'a Opts, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.last()).map(String::as_str)
}

fn s<'a>(v: &'a JsonValue, name: &str) -> &'a str {
    v[name].as_str().unwrap_or("")
}

fn or_dash(t: &str) -> String {
    if t.is_empty() { "-" } else { t }.to_string()
}

fn rows_of<'a>(v: &'a JsonValue, name: &str) -> &'a [JsonValue] {
    v[name].as_array().map(Vec::as_slice).unwrap_or_default()
}

/// Columns side by side, two spaces apart, as the JavaScript version prints a table.
pub fn table(head: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    let all: Vec<Vec<String>> = std::iter::once(head.iter().map(ToString::to_string).collect()).chain(rows.iter().cloned()).collect();
    let wide: Vec<usize> = (0..head.len()).map(|i| all.iter().map(|r| r[i].chars().count()).max().unwrap_or(0)).collect();
    let line = |r: &Vec<String>| r.iter().zip(&wide).map(|(c, w)| format!("{c:<w$}")).collect::<Vec<_>>().join("  ").trim_end().to_string();
    all.iter().map(line).collect()
}

fn early(d: &JsonValue, mut out: Vec<String>) -> String {
    if d["stopped"].as_bool() == Some(true) {
        out.push("There are more database files than one question looks at; the rest is left out.".to_string());
    }
    out.join("\n")
}

fn list_text(d: &JsonValue) -> String {
    let tables = rows_of(d, "tables");
    if tables.is_empty() {
        return early(d, vec!["No tables that you may read. Orchard finds them in .sql and .ddl files, and in the CREATE TABLE texts of your programs.".to_string()]);
    }
    let rows: Vec<Vec<String>> = tables
        .iter()
        .map(|t| {
            let personal = if t["personal"].as_bool() == Some(true) { "yes" } else { "-" };
            vec![s(t, "name").into(), s(t, "kind").into(), t["columns"].to_string(), s(t, "certified").into(), personal.into(), format!("{}:{}", s(t, "path"), t["line"]), or_dash(s(t, "meaning"))]
        })
        .collect();
    let mut out = table(&["name", "kind", "columns", "checked", "personal data", "file", "meaning"], &rows);
    if let Some(n) = d["leftOut"].as_u64().filter(|n| *n > 0) {
        out.push(format!("{n} more tables left out (a limit was reached)."));
    }
    early(d, out)
}

fn show_text(d: &JsonValue) -> String {
    let c = &d["certified"];
    let checked = match s(c, "state") {
        "no" => "nobody has checked it yet".to_string(),
        state => format!(
            "{} by {} on {}",
            if state == "yes" { "checked" } else { "OUT OF DATE: checked before it changed," },
            c["by"].as_str().unwrap_or("a person"),
            day(c["at"].as_i64().unwrap_or(0))
        ),
    };
    let meaning = if s(d, "meaning").is_empty() { "none written yet (add a line above it: -- @business-def …)" } else { s(d, "meaning") };
    let files: Vec<String> = rows_of(d, "files").iter().map(|f| format!("{}:{}", s(f, "path"), f["line"])).collect();
    let mut out = vec![
        format!("{} {}{}", s(d, "kind"), s(d, "name"), if d["bridge"].as_bool() == Some(true) { "  (joins other tables)" } else { "" }),
        format!("  meaning: {meaning}"),
        format!("  checked: {checked}"),
        format!("  file: {}", files.join(", ")),
    ];
    let reads: Vec<&str> = rows_of(d, "reads").iter().filter_map(JsonValue::as_str).collect();
    if !reads.is_empty() {
        out.push(format!("  made from: {}", reads.join(", ")));
    }
    let columns = rows_of(d, "columns");
    if !columns.is_empty() {
        out.push("Columns:".to_string());
        let rows: Vec<Vec<String>> = columns
            .iter()
            .map(|c| {
                let on = |n: &str| c[n].as_bool() == Some(true);
                let rules: Vec<&str> = [(on("key"), "key"), (on("required") && !on("key"), "required"), (on("unique") && !on("key"), "unique"), (on("personal"), "personal data")]
                    .into_iter()
                    .filter_map(|(yes, word)| yes.then_some(word))
                    .collect();
                let to = &c["to"];
                let points = if to.is_object() {
                    let column = if s(to, "column").is_empty() { String::new() } else { format!(".{}", s(to, "column")) };
                    format!("{}{column} ({})", s(to, "table"), s(to, "how"))
                } else {
                    "-".to_string()
                };
                vec![s(c, "name").into(), or_dash(s(c, "type")), or_dash(&rules.join(", ")), points, or_dash(s(c, "meaning"))]
            })
            .collect();
        out.extend(table(&["name", "type", "rules", "points to", "meaning"], &rows).into_iter().map(|r| format!("  {r}")));
    }
    let told = |name: String, list: &[JsonValue]| -> Vec<String> { list.iter().map(|x| format!("  {name}{}  ({}:{})", s(x, "text"), s(x, "path"), x["line"])).collect() };
    let mut said = told(String::new(), rows_of(d, "definitions"));
    for c in columns {
        said.extend(told(format!("{}: ", s(c, "name")), rows_of(c, "definitions")));
    }
    let mut part = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out.push(title.to_string());
            out.extend(lines);
        }
    };
    part("Defined in other files:", said);
    part("Metrics:", rows_of(d, "metrics").iter().map(|m| format!("  {} = {}", s(m, "name"), s(m, "formula"))).collect());
    part("Pointed to by:", rows_of(d, "from").iter().map(|f| format!("  {}.{} ({})", s(f, "table"), s(f, "column"), s(f, "how"))).collect());
    let used = rows_of(d, "usedBy");
    part("Used by:", used.iter().map(|u| format!("  {}  ({}, line {})", s(u, "place"), s(u, "kind"), u["line"])).collect());
    if used.is_empty() {
        out.push("No code that the graph knows uses it.".to_string());
    }
    if let Some(n) = d["leftOut"].as_u64().filter(|n| *n > 0) {
        out.push(format!("  {n} more left out (a limit was reached)."));
    }
    early(d, out)
}

pub fn handle_schema(store_dir: &Path, pos: &[String], opts: &Opts, signer: &KeySigner) -> Result<(JsonValue, String, u8)> {
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = one(opts, "line").unwrap_or("main");
    if !matches!(sub, "list" | "show" | "certify" | "uncertify") {
        return fail(ErrorCode::Usage, "unknown schema subcommand (use list, show, certify, uncertify)");
    }
    let mut store = Store::open(store_dir, false)?;
    check_line_is_open(&store, &signer.key_id, line)?;
    let gate = read_gate(&store, Some(signer))?;
    let register = register_of(&store)?;
    let mut snap = ensure_graph(&store, line)?;
    snap.keep_paths(&|p| gate.may(p));
    if sub == "list" {
        let limit = one(opts, "limit").map(|n| n.parse::<usize>().map_err(|_| OrchardError::new(ErrorCode::Usage, "--limit is a whole number"))).transpose()?;
        let d = schema_list(&store, &register, &snap, limit)?;
        return Ok((d.clone(), list_text(&d), 0));
    }
    let name = pos.get(2).ok_or_else(|| OrchardError::new(ErrorCode::Usage, format!("schema {sub} needs TABLE")))?;
    if sub == "show" {
        let d = schema_show(&store, &register, &snap, name)?;
        return Ok((d.clone(), show_text(&d), 0));
    }
    let yes = sub == "certify";
    let who = caller(&store, signer)?;
    let why = one(opts, "reason").map(str::trim).unwrap_or("");
    if why.chars().count() < 3 {
        return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
    }
    let d = schema_show(&store, &register, &snap, name)?;
    let (table, path) = (s(&d, "name").to_string(), s(&d["files"][0], "path").to_string());
    if !access_check(&store, &register, &who.person, Some(&path))?.write {
        return fail(ErrorCode::NotAllowed, format!("you may not write {path}, so you cannot vouch for what stands in it"));
    }
    if !yes && !is_vouched(&store, &table)? {
        return fail(ErrorCode::Unknown, format!("nobody vouches for the table \"{table}\" now; there is nothing to take back"));
    }
    let mark = hex::decode(s(&d, "mark")).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let why = content_id_val(&put_text_content(&mut store, why)?)?;
    let payload = BTreeMap::from([
        ("table".to_string(), Value::Text(table.clone())),
        ("path".to_string(), Value::Text(path.clone())),
        ("mark".to_string(), Value::Bytes(mark)),
        ("yes".to_string(), Value::Bool(yes)),
        ("why".to_string(), why),
    ]);
    let ev = append_ledger(&store, SCHEMA_LOG, SCHEMA_CERTIFY, payload, &[signer], now_ms())?;
    let text = if yes { format!("Recorded ({}): you vouch for the table {table}.", ev.id) } else { format!("Recorded ({}): nobody vouches for the table {table} now.", ev.id) };
    Ok((json!({ "id": ev.id, "table": table, "path": path, "yes": yes }), text, 0))
}
