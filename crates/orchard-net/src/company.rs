//! One company, one setup file: how a company fits the program to its own way of working
//! without changing the program. The file, the checks, the answers and the texts are those of
//! the JavaScript version (front/commands/company.mjs), so that one file sets up both.
//!
//! The file only adds and changes. What it does not name stays as it is; nothing is removed.
//! It holds no key, no password and no token.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::rulebook::{clean_rule, default_rules, load_checked_rules};
use orchard_core::store::Store;
use orchard_governance::gate::caller;
use orchard_governance::people::{is_word, load_people_state, team_add_why};
use orchard_governance::register_of;
use orchard_governance::rights::{clean_path, restricted_add, restricted_list};
use orchard_governance::signing::set_rules;
use serde::Serialize;
use serde_json::{json, Map, Value as JsonValue};

use crate::models::{is_valid_model_name, list_models, model_set, validate_model_address};
use crate::util::list_all_refs;

const PARTS: [&str; 6] = ["company", "rules", "login", "teams", "models", "restricted"];
const LOGIN: [(&str, &str); 2] = [("issuer", "login.issuer"), ("audience", "login.audience")];
const MAX_FILE: u64 = 1024 * 1024;

pub struct Model {
    name: String,
    kind: String,
    address: String,
}

/// What a setup file asks for, checked as a whole.
pub struct Setup {
    rules: BTreeMap<String, Value>,
    teams: Vec<String>,
    models: Vec<Model>,
    /// (folder or file, path)
    restricted: Vec<(String, String)>,
}

/// One line of the file, with what stands now. `waits`: a restricted place that is in no line
/// yet; it is marked by a later run.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub part: &'static str,
    pub name: String,
    pub from: JsonValue,
    pub to: JsonValue,
    pub change: bool,
    pub waits: bool,
}

fn usage<T>(text: impl Into<String>) -> Result<T> {
    fail(ErrorCode::Usage, text)
}

fn only<'a>(v: &'a JsonValue, names: &[&str], what: &str) -> Result<&'a Map<String, JsonValue>> {
    let Some(m) = v.as_object() else { return usage(format!("{what} is one object")) };
    match m.keys().find(|k| !names.contains(&k.as_str())) {
        Some(odd) => usage(format!("{what} knows no \"{}\" (it knows: {})", odd.chars().take(40).collect::<String>(), names.join(", "))),
        None => Ok(m),
    }
}

fn list_of<'a>(file: &'a Map<String, JsonValue>, what: &str) -> Result<&'a [JsonValue]> {
    match file.get(what) {
        None => Ok(&[]),
        Some(JsonValue::Array(l)) if l.len() <= 1000 => Ok(l),
        Some(_) => usage(format!("\"{what}\" is a list")),
    }
}

fn text_of<'a>(m: &'a Map<String, JsonValue>, name: &str) -> &'a str {
    m.get(name).and_then(JsonValue::as_str).unwrap_or("")
}

pub fn value_to_json(v: &Value) -> JsonValue {
    match v {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => json!(b),
        Value::Int(n) => json!(n),
        Value::Bytes(b) => json!(hex::encode(b)),
        Value::Text(s) => json!(s),
        Value::List(l) => JsonValue::Array(l.iter().map(value_to_json).collect()),
        Value::Map(m) => JsonValue::Object(m.iter().map(|(k, v)| (k.clone(), value_to_json(v))).collect()),
    }
}

pub fn value_from_json(name: &str, v: &JsonValue) -> Result<Value> {
    Ok(match v {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(b) => Value::Bool(*b),
        JsonValue::Number(n) => match n.as_i64() {
            Some(n) => Value::Int(n),
            None => return usage(format!("the value of \"{name}\" is not a whole number")),
        },
        JsonValue::String(s) => Value::Text(s.clone()),
        JsonValue::Array(l) => Value::List(l.iter().map(|x| value_from_json(name, x)).collect::<Result<_>>()?),
        JsonValue::Object(m) => Value::Map(m.iter().map(|(k, x)| Ok((k.clone(), value_from_json(name, x)?))).collect::<Result<_>>()?),
    })
}

/// The whole file is checked before the first change is made.
pub fn read_setup(file: &Path) -> Result<Setup> {
    let unreadable = || OrchardError::new(ErrorCode::Usage, format!("the setup file {} does not hold one JSON object", file.display()));
    if std::fs::metadata(file).map_err(|_| unreadable())?.len() > MAX_FILE {
        return fail(ErrorCode::TooBig, format!("the setup file is at most {MAX_FILE} bytes"));
    }
    let raw = std::fs::read_to_string(file).map_err(|_| unreadable())?;
    let doc: JsonValue = serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|_| unreadable())?;
    let file = only(&doc, &PARTS, "the setup file")?;
    if file.get("company") != Some(&json!(1)) {
        return usage("the setup file starts with \"company\": 1 (the form of the file)");
    }
    let mut asked: BTreeMap<String, &JsonValue> = BTreeMap::new();
    if let Some(rules) = file.get("rules") {
        let Some(m) = rules.as_object() else { return usage("\"rules\" is one object of settings") };
        asked.extend(m.iter().map(|(k, v)| (k.clone(), v)));
    }
    if let Some(login) = file.get("login") {
        let m = only(login, &LOGIN.map(|(k, _)| k), "\"login\"")?;
        asked.extend(LOGIN.iter().filter_map(|(k, name)| Some(((*name).to_string(), m.get(*k)?))));
    }
    let rules = asked.into_iter().map(|(k, v)| Ok((k.clone(), clean_rule(&k, value_from_json(&k, v)?)?))).collect::<Result<_>>()?;

    let mut names = BTreeSet::new();
    let mut once = |what: &str, word: &str| {
        if names.insert(format!("{what} {word}")) { Ok(()) } else { usage(format!("the setup file names the {what} \"{word}\" twice")) }
    };
    let mut out = Setup { rules, teams: vec![], models: vec![], restricted: vec![] };
    for t in list_of(file, "teams")? {
        let Some(team) = t.as_str().filter(|t| is_word(t)) else { return usage("a team is a short word, such as \"backend\"") };
        once("team", team)?;
        out.teams.push(team.to_string());
    }
    for v in list_of(file, "models")? {
        let m = only(v, &["name", "kind", "address"], "a model")?;
        let (name, kind, address) = (text_of(m, "name"), text_of(m, "kind"), text_of(m, "address"));
        if !is_valid_model_name(name) {
            return usage("the name of a model is a short word, such as \"local-llm\" or \"qwen2.5:1.5b\"");
        }
        if !matches!(kind, "inside" | "outside") {
            return usage(format!("the model \"{name}\" is \"inside\" or \"outside\" the company"));
        }
        validate_model_address(address).map_err(|e| OrchardError::new(e.code, format!("the model \"{name}\": {}", e.message)))?;
        once("model", name)?;
        out.models.push(Model { name: name.into(), kind: kind.into(), address: address.into() });
    }
    for v in list_of(file, "restricted")? {
        let m = only(v, &["kind", "path"], "a restricted place")?;
        let kind = text_of(m, "kind");
        let path = clean_path(text_of(m, "path")).filter(|_| matches!(kind, "folder" | "file"));
        let Some(path) = path else { return usage("a restricted place is { \"kind\": \"folder\" or \"file\", \"path\": \"…\" }") };
        once(kind, &path)?;
        out.restricted.push((kind.into(), path));
    }
    Ok(out)
}

/// Every folder and file of the lines that are not private to one builder.
fn places(store: &Store) -> Result<BTreeSet<(&'static str, String)>> {
    let mut out = BTreeSet::new();
    for line in list_all_refs(&store.records)? {
        let private = ["auto/", "actor/", "shelf/"].iter().any(|p| line.name.starts_with(p));
        let Some(head) = line.target.filter(|_| !private) else { continue };
        for path in store.files_at(Some(&head))?.into_keys() {
            out.extend(path.match_indices('/').map(|(i, _)| ("folder", path[..i].to_string())));
            out.insert(("file", path));
        }
    }
    Ok(out)
}

fn marks_of(store: &Store) -> Result<BTreeSet<(String, String)>> {
    Ok(restricted_list(store, false)?.into_iter().filter(|m| m.kind != "item").map(|m| (m.kind, m.thing)).collect())
}

pub fn plan(store: &Store, want: &Setup) -> Result<Vec<Step>> {
    let teams = load_people_state(store)?.teams;
    let marks = marks_of(store)?;
    let there = if want.restricted.is_empty() { BTreeSet::new() } else { places(store)? };
    let models: BTreeMap<String, String> = list_models(store)?.into_iter().map(|m| (m.name, format!("{} {}", m.kind, m.address))).collect();
    let rules = load_checked_rules(&store.records, &store.id, &register_of(store)?)?;
    let mut steps = vec![];
    for t in &want.teams {
        let known = teams.contains_key(t);
        steps.push(Step { part: "teams", name: t.clone(), from: json!(known), to: json!(true), change: !known, waits: false });
    }
    for (kind, path) in &want.restricted {
        let known = marks.contains(&(kind.clone(), path.clone()));
        let waits = !known && !there.contains(&(if kind == "file" { "file" } else { "folder" }, path.clone()));
        steps.push(Step { part: "restricted", name: format!("{kind} {path}"), from: json!(known), to: json!(true), change: !known && !waits, waits });
    }
    for m in &want.models {
        let to = format!("{} {}", m.kind, m.address);
        let from = models.get(&m.name);
        steps.push(Step { part: "models", name: m.name.clone(), from: json!(from), change: from != Some(&to), to: json!(to), waits: false });
    }
    for (k, v) in &want.rules {
        let from = rules.get(k).unwrap_or(&Value::Null);
        steps.push(Step { part: "rules", name: k.clone(), from: value_to_json(from), to: value_to_json(v), change: from != v, waits: false });
    }
    Ok(steps)
}

/// Shows (`yes` is false) or makes the changes, each through the act that every other command
/// uses, so nothing passes a rule that a person could not.
pub fn setup(store: &mut Store, signer: &KeySigner, want: &Setup, yes: bool, reason: Option<&str>) -> Result<JsonValue> {
    if !caller(store, signer)?.owner {
        return fail(ErrorCode::NotAllowed, "the setup of the company is made by the owner");
    }
    if let Some(m) = want.models.iter().find(|m| m.kind == "outside" && store.genesis.cls != "code") {
        return fail(ErrorCode::StaysInside, format!("the model \"{}\" runs outside the company; it is named only in a code store, and this is a store of class \"{}\"", m.name, store.genesis.cls));
    }
    let steps = plan(store, want)?;
    let todo: BTreeSet<(&str, &str)> = steps.iter().filter(|s| s.change).map(|s| (s.part, s.name.as_str())).collect();
    if yes && !todo.is_empty() {
        let why = reason.unwrap_or("company setup");
        if why.trim().chars().count() < 3 {
            return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
        }
        for t in want.teams.iter().filter(|t| todo.contains(&("teams", t.as_str()))) {
            team_add_why(store, signer, t, Some(why))?;
        }
        for (kind, path) in want.restricted.iter().filter(|(k, p)| todo.contains(&("restricted", format!("{k} {p}").as_str()))) {
            restricted_add(store, signer, kind, path, why)?;
        }
        for m in want.models.iter().filter(|m| todo.contains(&("models", m.name.as_str()))) {
            model_set(store, signer, &m.name, &m.kind, &m.address, why)?;
        }
        let changes: BTreeMap<String, Value> = want.rules.iter().filter(|(k, _)| todo.contains(&("rules", k.as_str()))).map(|(k, v)| (k.clone(), v.clone())).collect();
        if !changes.is_empty() {
            set_rules(store, signer, changes, now_ms())?;
        }
    }
    Ok(json!({ "applied": yes, "changes": todo.len(), "steps": steps }))
}

/// The setup of this store in the form of the setup file.
pub fn show(store: &Store, signer: &KeySigner) -> Result<JsonValue> {
    let who = caller(store, signer)?;
    if !who.top() && !who.auditor {
        return fail(ErrorCode::NotAllowed, "the setup is shown to the owner, the admins and the auditor");
    }
    let now = load_checked_rules(&store.records, &store.id, &register_of(store)?)?;
    let base = default_rules();
    let is_login = |k: &str| LOGIN.iter().any(|(_, name)| *name == k);
    let rules: Map<String, JsonValue> = base.iter().filter(|(k, v)| !is_login(k) && now.get(*k).is_some_and(|n| n != *v)).map(|(k, _)| (k.clone(), value_to_json(&now[k]))).collect();
    let login: Map<String, JsonValue> = LOGIN.iter().map(|(k, name)| ((*k).to_string(), now.get(*name).map_or(json!(""), value_to_json))).collect();
    let models: Vec<JsonValue> = list_models(store)?.iter().map(|m| json!({ "name": m.name, "kind": m.kind, "address": m.address })).collect();
    let restricted: Vec<JsonValue> = marks_of(store)?.iter().map(|(kind, path)| json!({ "kind": kind, "path": path })).collect();
    let teams: Vec<String> = load_people_state(store)?.teams.into_keys().collect();
    Ok(json!({ "company": 1, "rules": rules, "login": login, "teams": teams, "models": models, "restricted": restricted }))
}
