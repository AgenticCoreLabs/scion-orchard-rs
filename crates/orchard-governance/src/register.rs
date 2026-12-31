use crate::gate::{caller, owner_or_admin};
use crate::people::{add_working_days, load_people_state, PeopleState};
use crate::signing::{append_checked_key_event, append_ledger};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::adminlog::{fact, log_act};
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_all_rows, read_ledger,
    record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::rulebook::{load_checked_rules, rule_num, rule_on};
use orchard_core::store::{Store, StoreWriteLock};
use serde::Serialize;

pub const REGISTER_LOG: &str = "register";
pub const DENY_LOG: &str = "deny";
pub const TOOL_LOG: &str = "tools";
const TOOL_ROW_FORMAT: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct RegisterEntry {
    pub id: String,
    pub name: String,
    pub entry_type: String,
    pub version: String,
    pub content_hash: String,
    pub state: String,
    pub by: String,
    pub at: i64,
    pub reviewed_by: Option<String>,
    /// The persons who said yes. It enters with two different ones.
    pub signed: Vec<String>,
    /// A security fix: its review has the shorter target time.
    pub fix: bool,
    /// The builders who wrote it: they never sign it.
    pub wrote: Vec<String>,
    /// The target time of its review.
    pub due: i64,
    pub late: bool,
    pub denied: bool,
    pub removed: bool,
    pub tool_marks: BTreeMap<String, String>,
    /// The entries that a Plugin bundles, each by its id, so by its exact content.
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DenyBlock {
    pub id: String,
    pub name: String,
    pub hash: Option<String>,
    pub active: bool,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PickRecord {
    pub entry: String,
    pub person: String,
    pub allowed: bool,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolLogRow {
    pub seq: i64,
    pub time: i64,
    pub who: String,
    pub tool: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct RegisterState {
    pub entries: BTreeMap<String, RegisterEntry>,
    pub blocks: BTreeMap<String, DenyBlock>,
    pub picks: BTreeMap<(String, String), PickRecord>,
}

/// The pool: who holds the reviewer role now, and what the rule book asks of it.
#[derive(Debug, Clone, Serialize)]
pub struct Pool {
    pub have: usize,
    pub want: i64,
    /// Below the number wanted.
    pub low: bool,
    /// Fewer than two: no entry enters the register.
    pub stopped: bool,
    #[serde(rename = "adminsGive")]
    pub admins_give: bool,
    #[serde(rename = "reviewDays")]
    pub review_days: i64,
    #[serde(rename = "fixDays")]
    pub fix_days: i64,
    pub reviewers: Vec<String>,
}

fn pool_in(store: &Store, register: &Register) -> Result<Pool> {
    let rules = load_checked_rules(&store.records, &store.id, register)?;
    let reviewers: Vec<String> = register.persons_with(|k| k.roles.iter().any(|r| r == "reviewer")).into_iter().collect();
    let (have, want) = (reviewers.len(), rule_num(&rules, "register.reviewers_min"));
    Ok(Pool {
        have,
        want,
        low: (have as i64) < want,
        stopped: have < 2,
        admins_give: rule_on(&rules, "register.admins_give"),
        review_days: rule_num(&rules, "register.review_days"),
        fix_days: rule_num(&rules, "register.fix_days"),
        reviewers,
    })
}

pub fn pool_of(store: &Store) -> Result<Pool> {
    pool_in(store, &crate::register_of(store)?)
}

/// Who may sign this entry now: the pool, without its proposer, its writers and who signed.
pub fn signers_of(pool: &Pool, register: &Register, e: &RegisterEntry) -> Vec<String> {
    let proposer = register.person_of(&e.by).unwrap_or("");
    pool.reviewers.iter().filter(|p| *p != proposer && !e.wrote.contains(p) && !e.signed.contains(p)).cloned().collect()
}

pub fn load_register_state(store: &Store) -> Result<RegisterState> {
    let mut state = RegisterState::default();
    let register = crate::register_of(store)?;
    let pool = pool_in(store, &register)?;
    let now = now_ms();

    for ev in read_ledger(store, REGISTER_LOG)? {
        match ev.kind.as_str() {
            "register-propose" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let entry_type = ev
                    .payload
                    .get("type")
                    .or_else(|| ev.payload.get("kind"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("skill")
                    .to_string();
                let version = ev
                    .payload
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("1.0.0")
                    .to_string();
                let content_hash = ev
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .or_else(|| ev.payload.get("content").and_then(value_to_content_id))
                    .unwrap_or_default();
                let mut tool_marks = BTreeMap::new();
                // (The JavaScript version keeps a list of [name, mark].)
                for t in ev.payload.get("tools").and_then(Value::as_list).into_iter().flatten().filter_map(Value::as_list) {
                    if let [name, mark] = t {
                        if let (Some(n), Some(m)) = (name.as_str(), mark.as_str()) {
                            tool_marks.insert(n.to_string(), m.to_string());
                        }
                    }
                }
                let fix = ev.payload.get("fix").and_then(Value::as_bool) == Some(true);
                let wrote = ev.payload.get("wrote").and_then(Value::as_list).into_iter().flatten().filter_map(Value::as_str).map(ToString::to_string).collect();
                let members = ev.payload.get("members").and_then(Value::as_list).into_iter().flatten().filter_map(value_to_record_id).collect();
                let due = add_working_days(ev.at, if fix { pool.fix_days } else { pool.review_days });
                if let Some(tm) = ev.payload.get("tools").and_then(Value::as_map) {
                    for (k, v) in tm {
                        if let Some(m) = v.as_str() {
                            tool_marks.insert(k.clone(), m.to_string());
                        }
                    }
                }
                state.entries.insert(
                    ev.id.clone(),
                    RegisterEntry {
                        id: ev.id,
                        name,
                        entry_type,
                        version,
                        content_hash,
                        state: "waiting".to_string(),
                        by: ev.who,
                        at: ev.at,
                        reviewed_by: None,
                        signed: vec![],
                        fix,
                        wrote,
                        due,
                        late: false,
                        denied: false,
                        removed: false,
                        tool_marks,
                        members,
                    },
                );
            }
            "approval-decide" => {
                let named = ev.payload.get("approval").or_else(|| ev.payload.get("entry"));
                let Some(e) = named.and_then(value_to_record_id).and_then(|id| state.entries.get_mut(&id)) else { continue };
                if e.state != "waiting" {
                    continue;
                }
                let yes = ev.payload.get("answer").and_then(|v| v.as_str()) == Some("yes");
                let Some(person) = register.person_of(&ev.who) else { continue };
                e.reviewed_by = Some(ev.who.clone());
                if !yes {
                    e.state = "refused".to_string();
                } else if !e.signed.iter().any(|p| p == person) {
                    e.signed.push(person.to_string());
                    if e.signed.len() >= 2 {
                        e.state = "approved".to_string();
                    }
                }
            }
            "register-remove" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = state.entries.get_mut(&eid) {
                        e.removed = true;
                        e.state = "removed".to_string();
                    }
                }
            }
            "register-pick" => {
                let entry = ev
                    .payload
                    .get("entry")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let person = ev
                    .payload
                    .get("person")
                    .and_then(|v| v.as_str())
                    // (In the JavaScript version a Director picks for the part of the tree
                    // under them, so the record names no person.)
                    .or_else(|| register.person_of(&ev.who))
                    .unwrap_or("")
                    .to_string();
                let allowed = ev
                    .payload
                    .get("allow")
                    .or_else(|| ev.payload.get("on"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if !entry.is_empty() && !person.is_empty() {
                    state.picks.insert(
                        (person.clone(), entry.clone()),
                        PickRecord {
                            entry,
                            person,
                            allowed,
                            at: ev.at,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    for ev in read_ledger(store, DENY_LOG)? {
        match ev.kind.as_str() {
            "deny-block" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let hash = ev
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                state.blocks.insert(
                    ev.id.clone(),
                    DenyBlock {
                        id: ev.id,
                        name,
                        hash,
                        active: true,
                        by: ev.who,
                        at: ev.at,
                        why,
                    },
                );
            }
            "deny-lift" => {
                if let Some(bid) = ev.payload.get("block").and_then(value_to_record_id) {
                    if let Some(b) = state.blocks.get_mut(&bid) {
                        b.active = false;
                    }
                }
            }
            _ => {}
        }
    }

    // Mark denied entries
    for e in state.entries.values_mut() {
        let is_denied = state.blocks.values().any(|b| {
            b.active
                && (b.name == e.name
                    || b.hash
                        .as_deref()
                        .map(|h| h == e.content_hash)
                        .unwrap_or(false))
        });
        if is_denied {
            e.denied = true;
        }
        e.late = e.state == "waiting" && now > e.due;
    }

    Ok(state)
}

/// The entry that a word names: its id, its name with the version (`render@1.0.0`), or its
/// name. A name alone means the newest version that was approved; with none, the newest one.
pub fn entry_named<'a>(st: &'a RegisterState, word: &'a str) -> Option<&'a RegisterEntry> {
    st.entries.get(word).or_else(|| named(st, word).max_by_key(|e| rank(e)))
}

fn named<'a>(st: &'a RegisterState, word: &'a str) -> impl Iterator<Item = &'a RegisterEntry> {
    st.entries.values().filter(move |e| e.id == word || e.name == word || word.strip_prefix(e.name.as_str()).and_then(|v| v.strip_prefix('@')) == Some(e.version.as_str()))
}

fn rank(e: &RegisterEntry) -> (bool, bool, i64) {
    (e.state == "approved", e.state == "waiting", e.at)
}

/// The answer of `register check`.
#[derive(Debug, Clone, Serialize)]
pub struct Usable {
    pub ok: bool,
    pub reason: &'static str,
    pub entry: Option<RegisterEntry>,
    /// The member that stops a Plugin.
    pub stopped: Option<RegisterEntry>,
}

/// May this entry be used now? `hash` is the fingerprint of what is about to be loaded: it must
/// be the one that was reviewed. One member that is blocked or not approved stops a Plugin.
pub fn usable(st: &RegisterState, word: &str, hash: Option<&str>) -> Usable {
    let not = |reason, entry: Option<&RegisterEntry>, stopped: Option<&RegisterEntry>| Usable { ok: false, reason, entry: entry.cloned(), stopped: stopped.cloned() };
    // Of several entries with this name, the one with the fingerprint is meant.
    let with_hash = hash.and_then(|h| st.entries.values().filter(|e| e.content_hash == h && (word.is_empty() || named(st, word).any(|n| n.id == e.id))).max_by_key(|e| rank(e)));
    let Some(e) = with_hash.or_else(|| entry_named(st, word)) else { return not("not-registered", None, None) };
    let why = |x: &RegisterEntry| match x.state.as_str() {
        _ if x.denied => Some("denied"),
        _ if x.removed => Some("removed"),
        "approved" => None,
        _ => Some("not-approved"),
    };
    if let Some(reason) = why(e) {
        return not(reason, Some(e), None);
    }
    let members: Vec<_> = e.members.iter().map(|id| st.entries.get(id)).collect();
    if let Some(m) = members.iter().flatten().find(|m| m.denied) {
        return not("member-denied", Some(e), Some(m));
    }
    if let Some(m) = members.into_iter().find(|m| m.is_none_or(|m| why(m).is_some())) {
        return not("member-not-approved", Some(e), m);
    }
    if hash.is_some_and(|h| h != e.content_hash) {
        return not("hash-changed", Some(e), None);
    }
    Usable { ok: true, reason: "approved", entry: Some(e.clone()), stopped: None }
}

/// Parses `CONNECTOR.md` YAML frontmatter `tools:` entries and requires every
/// tool to carry an explicit `reads` or `changes` mark.
pub fn parse_connector_tool_marks(folder: &Path) -> Result<BTreeMap<String, String>> {
    let conn_file = if folder.is_file() {
        folder.to_path_buf()
    } else {
        folder.join("CONNECTOR.md")
    };
    if !conn_file.exists() {
        return fail(
            ErrorCode::Usage,
            format!("connector folder {} is missing CONNECTOR.md", folder.display()),
        );
    }
    let text = std::fs::read_to_string(&conn_file)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return fail(
            ErrorCode::Usage,
            "CONNECTOR.md must start with a YAML frontmatter block between --- lines",
        );
    }
    let Some(end_idx) = lines.iter().enumerate().skip(1).find(|(_, l)| l.trim() == "---").map(|(i, _)| i) else {
        return fail(
            ErrorCode::Usage,
            "CONNECTOR.md is missing the closing --- frontmatter line",
        );
    };
    let mut in_tools = false;
    let mut marks = BTreeMap::new();
    for raw in &lines[1..end_idx] {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(rest) = t.strip_prefix("- ") {
            if in_tools {
                let Some((tool_raw, mark_raw)) = rest.split_once(':') else {
                    return fail(
                        ErrorCode::Usage,
                        format!("connector tool '{}' must declare an explicit ': reads' or ': changes' mark", rest.trim()),
                    );
                };
                let tool = tool_raw.trim().trim_matches('"').trim_matches('\'');
                let mark = mark_raw.trim().trim_matches('"').trim_matches('\'');
                if tool.is_empty() {
                    return fail(ErrorCode::Usage, "connector tool name cannot be empty");
                }
                if mark != "reads" && mark != "changes" {
                    return fail(
                        ErrorCode::Usage,
                        format!("connector tool '{tool}' has invalid mark '{mark}'; expected 'reads' or 'changes'"),
                    );
                }
                marks.insert(tool.to_string(), mark.to_string());
            }
            continue;
        }
        in_tools = t == "tools:" || t.starts_with("tools:");
        if let Some(rest) = t.strip_prefix("tools:") {
            let inline = rest.trim();
            if inline.starts_with('[') && inline.ends_with(']') {
                for item in inline[1..inline.len() - 1].split(',') {
                    let it = item.trim();
                    if it.is_empty() {
                        continue;
                    }
                    let Some((tool_raw, mark_raw)) = it.split_once(':') else {
                        return fail(
                            ErrorCode::Usage,
                            format!("connector tool '{it}' must declare ': reads' or ': changes'"),
                        );
                    };
                    let tool = tool_raw.trim().trim_matches('"').trim_matches('\'');
                    let mark = mark_raw.trim().trim_matches('"').trim_matches('\'');
                    if mark != "reads" && mark != "changes" {
                        return fail(
                            ErrorCode::Usage,
                            format!("connector tool '{tool}' has invalid mark '{mark}'; expected 'reads' or 'changes'"),
                        );
                    }
                    marks.insert(tool.to_string(), mark.to_string());
                }
                in_tools = false;
            }
        }
    }
    if marks.is_empty() {
        return fail(
            ErrorCode::Usage,
            "CONNECTOR.md must declare at least one tool with an explicit 'reads' or 'changes' mark under tools:",
        );
    }
    Ok(marks)
}

/// The Connector of Orchard's own tool server, as it stands in the register.
pub const ORCHARD_CONNECTOR: (&str, &str) = ("orchard", "1.0.0");

/// May the AI actors of this person call this tool of the tool server? The Connector "orchard"
/// 1.0.0 must stand in the register with its two reviewers, be on no deny list, be picked for
/// this person, and list the tool with the mark that is true for it.
pub fn check_orchard_tool(store: &Store, person: &str, tool: &str, writes: bool) -> Result<()> {
    let (name, version) = ORCHARD_CONNECTOR;
    let label = format!("the Connector \"{name}\" {version}");
    let st = load_register_state(store)?;
    let mut all: Vec<_> = st.entries.values().filter(|e| e.entry_type == "connector" && e.name == name && e.version == version && !e.removed).collect();
    all.sort_by_key(|e| e.at);
    if all.iter().any(|e| e.denied) {
        return fail(ErrorCode::NotAllowed, format!("{label} is on the deny list: it does not run"));
    }
    let Some(entry) = all.iter().rev().find(|e| e.state == "approved") else {
        return fail(ErrorCode::NotAllowed, match all.last() {
            None => format!("{label} is not in the register of Skills, Connectors and Plugins: no tool runs before it is (orchard tools list shows its definition)"),
            Some(e) => format!("{label} is not in the register yet: it has {} of its 2 reviewers ({})", e.signed.len(), e.state),
        });
    };
    if !picked_for(&st, &load_people_state(store)?, person, &entry.id) {
        return fail(ErrorCode::NotAllowed, format!("{label} was not picked for the AI actors of {person}; that person or a manager above picks it: orchard register allow {} --person {person}", entry.id));
    }
    let is = if writes { "changes" } else { "reads" };
    match entry.tool_marks.get(tool).map(String::as_str) {
        None => fail(ErrorCode::NotAllowed, format!("{label} does not list the tool \"{tool}\": it does not run")),
        Some(m) if m != is => fail(ErrorCode::NotAllowed, format!("{label} lists the tool \"{tool}\" as \"{m}\", and its true mark is \"{is}\": it does not run")),
        Some(_) => Ok(()),
    }
}

/// The pick for the person itself decides; without one, the pick for the nearest manager above.
fn picked_for(st: &RegisterState, people: &PeopleState, person: &str, entry: &str) -> bool {
    let (above, _) = people.line_of(person);
    std::iter::once(person)
        .chain(above.iter().map(String::as_str))
        .find_map(|p| st.picks.get(&(p.to_string(), entry.to_string())))
        .is_some_and(|p| p.allowed)
}

/// Checks whether a registered connector tool is permitted in the current phase.
/// Blocks any `changes`-marked tool when `read_only_phase` is true.
pub fn check_connector_tool_in_phase(
    store: &Store,
    connector_name: &str,
    tool_name: &str,
    read_only_phase: bool,
) -> Result<String> {
    let st = load_register_state(store)?;
    let entry = st
        .entries
        .values()
        .rev()
        .find(|e| {
            e.entry_type == "connector"
                && e.name == connector_name
                && e.state == "approved"
                && !e.denied
                && !e.removed
        })
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::NotAllowed,
                format!("connector '{connector_name}' is not approved in the register"),
            )
        })?;
    let Some(mark) = entry.tool_marks.get(tool_name) else {
        return fail(
            ErrorCode::NotAllowed,
            format!("tool '{tool_name}' is not declared with a reads/changes mark in connector '{connector_name}'"),
        );
    };
    if read_only_phase && mark == "changes" {
        return fail(
            ErrorCode::NotAllowed,
            format!("tool '{tool_name}' is marked 'changes' and is blocked during a read-only phase"),
        );
    }
    Ok(mark.clone())
}

/// The file at the top of an entry that says which of the three it is.
pub const DEFINITION_FILES: [(&str, &str); 3] = [("SKILL.md", "skill"), ("CONNECTOR.md", "connector"), ("PLUGIN.md", "plugin")];

/// What the definition file of an entry says about it.
pub struct Definition {
    pub file: &'static str,
    pub kind: &'static str,
    pub name: Option<String>,
    pub version: Option<String>,
    /// What a Plugin bundles: kind, name and exact version of each member.
    pub members: Vec<(&'static str, String, String)>,
}

/// The members in the top block of `PLUGIN.md`: the lists `skills:` and `connectors:`, each
/// line as `name@version`, or all in one line as `[one@1.0.0, two@1.0.0]`.
fn members_in(top: &[&str]) -> Result<Vec<(&'static str, String, String)>> {
    let mut out: Vec<(&'static str, String, String)> = Vec::new();
    let mut kind = None;
    let bare = |s: &str| s.trim().trim_matches('"').trim_matches('\'').trim().to_string();
    for line in top.iter().map(|l| l.trim_end()).filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')) {
        let found: Vec<String> = if let Some(item) = line.trim_start().strip_prefix('-') {
            vec![bare(item)]
        } else {
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            kind = match key {
                "skills" => Some("skill"),
                "connectors" => Some("connector"),
                _ => None,
            };
            value.trim().trim_start_matches('[').trim_end_matches(']').split(',').map(bare).filter(|s| !s.is_empty()).collect()
        };
        let Some(kind) = kind else { continue };
        for word in found {
            let Some((name, version)) = word.rsplit_once('@').filter(|(n, v)| !n.is_empty() && !v.is_empty()) else {
                return fail(ErrorCode::Usage, format!("a member of a Plugin is named with its exact version, as name@1.0.0; \"{word}\" is not"));
            };
            if out.iter().any(|(k, n, _)| *k == kind && n == name) {
                return fail(ErrorCode::Usage, format!("the {kind} \"{name}\" stands twice in PLUGIN.md"));
            }
            out.push((kind, name.to_string(), version.to_string()));
        }
    }
    Ok(out)
}

/// Reads the one definition file at the top of the folder.
pub fn definition_in(folder: &Path) -> Result<Definition> {
    if !folder.exists() {
        return fail(ErrorCode::Unknown, format!("folder {} does not exist", folder.display()));
    }
    let at = |file: &str| if folder.is_file() { folder.to_path_buf() } else { folder.join(file) };
    let is_here = |file: &str| if folder.is_file() { folder.file_name().is_some_and(|n| n == file) } else { folder.join(file).is_file() };
    let here: Vec<_> = DEFINITION_FILES.iter().filter(|(file, _)| is_here(file)).collect();
    let [(file, kind)] = here[..] else {
        let how = if here.is_empty() { "none" } else { "more than one" };
        return fail(ErrorCode::Usage, format!("the folder holds {how} of SKILL.md, CONNECTOR.md and PLUGIN.md at its top; an entry is exactly one of the three"));
    };
    let bytes = std::fs::read(at(file)).map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    let (mut name, mut version, mut members) = (None, None, Vec::new());
    if lines.next().map(str::trim) == Some("---") {
        let top: Vec<&str> = lines.take_while(|l| l.trim() != "---").collect();
        if kind == &"plugin" {
            members = members_in(&top)?;
        }
        // Only the keys at the left edge: a line further in belongs to another key.
        for line in top.into_iter().filter(|l| !l.starts_with([' ', '\t', '-', '#'])) {
            let Some((key, value)) = line.split_once(':') else { continue };
            let value = value.trim().trim_matches('"').trim_matches('\'').trim();
            match key.trim() {
                "name" if !value.is_empty() => name = Some(value.to_string()),
                "version" if !value.is_empty() => version = Some(value.to_string()),
                _ => {}
            }
        }
    }
    Ok(Definition { file, kind, name, version, members })
}

/// The fingerprint of an entry: of every file in its folder and in all folders below, each
/// with its path. A link is not followed; where it leads to is part of the fingerprint.
/// (`.git` and `.orchard` belong to the tools and are no part of an entry.)
fn fingerprint(folder: &Path) -> Result<String> {
    let fault = |p: &Path, e: std::io::Error| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("cannot read {}: {e}", p.display()));
    if folder.is_file() {
        return Ok(id_of(Domain::Content, &std::fs::read(folder).map_err(|e| fault(folder, e))?));
    }
    let mut files = BTreeMap::new();
    let mut open = vec![(folder.to_path_buf(), String::new())];
    while let Some((dir, at)) = open.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| fault(&dir, e))? {
            let entry = entry.map_err(|e| fault(&dir, e))?;
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            let rel = if at.is_empty() { name.clone() } else { format!("{at}/{name}") };
            let kind = entry.file_type().map_err(|e| fault(&path, e))?;
            if kind.is_symlink() {
                let to = std::fs::read_link(&path).map_err(|e| fault(&path, e))?;
                files.insert(rel, Value::Text(to.to_string_lossy().into_owned()));
            } else if kind.is_dir() {
                if name != ".git" && name != ".orchard" {
                    open.push((path, rel));
                }
            } else {
                files.insert(rel, Value::Bytes(std::fs::read(&path).map_err(|e| fault(&path, e))?));
            }
        }
    }
    let list = files.into_iter().map(|(rel, what)| Value::List(vec![Value::Text(rel), what])).collect();
    Ok(id_of(Domain::Content, &encode(&Value::List(list))?))
}

pub fn register_add_folder(
    store: &mut Store,
    signer: &KeySigner,
    folder: &Path,
    entry_type: &str,
    version: &str,
    fix: bool,
    wrote: &[String],
) -> Result<RegisterEntry> {
    if !folder.exists() {
        return fail(
            ErrorCode::Unknown,
            format!("folder {} does not exist", folder.display()),
        );
    }
    caller(store, signer)?;
    // The definition file says what the entry is and what it is called. The name of the folder
    // counts only when the file gives none.
    // (A PLUGIN.md whose members cannot be read is refused, not taken as one without members.)
    let said = if entry_type == "plugin" { Some(definition_in(folder)?) } else { definition_in(folder).ok() };
    if let Some(d) = said.as_ref().filter(|d| d.kind != entry_type) {
        return fail(ErrorCode::Usage, format!("the folder holds {}, so it is a {} and not a {entry_type}", d.file, d.kind));
    }
    let (named, bundled) = said.map_or((None, Vec::new()), |d| (d.name, d.members));
    let name = named.unwrap_or_else(|| {
        folder.file_name().and_then(|s| s.to_str()).unwrap_or("entry").to_string()
    });
    // One version is one content for good. (One that was refused or removed may be offered again.)
    let st = load_register_state(store)?;
    let standing = |kind: &str, name: &str, version: &str| {
        let same = |e: &&RegisterEntry| e.entry_type == kind && e.name == name && e.version == version && !e.removed && e.state != "refused";
        st.entries.values().filter(same).max_by_key(|e| rank(e))
    };
    if standing(entry_type, &name, version).is_some() {
        return fail(ErrorCode::Exists, format!("the {entry_type} \"{name}\" {version} was proposed already; a changed entry is a new version with its own review"));
    }
    let mut members = Vec::new();
    for (kind, name, version) in &bundled {
        let Some(m) = standing(kind, name, version) else {
            return fail(ErrorCode::Unknown, format!("the {kind} \"{name}\" {version} is not in the register and was not proposed; propose it first, a Plugin points to its members"));
        };
        members.push(m.id.clone());
    }
    let content_hash = fingerprint(folder)?;
    let _ = put_text_content(store, &format!("{name}@{version}:{content_hash}"))?;

    let tool_marks = if entry_type == "connector" {
        parse_connector_tool_marks(folder)?
    } else {
        BTreeMap::new()
    };
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.clone()));
    payload.insert("type".to_string(), Value::Text(entry_type.to_string()));
    payload.insert("version".to_string(), Value::Text(version.to_string()));
    payload.insert("hash".to_string(), Value::Text(content_hash.clone()));
    if !tool_marks.is_empty() {
        let mut tm = BTreeMap::new();
        for (k, v) in &tool_marks {
            tm.insert(k.clone(), Value::Text(v.clone()));
        }
        payload.insert("tools".to_string(), Value::Map(tm));
    }
    if !members.is_empty() {
        payload.insert("members".to_string(), Value::List(members.iter().map(|m| record_id_val(m)).collect::<Result<_>>()?));
    }

    if fix {
        payload.insert("fix".to_string(), Value::Bool(true));
    }
    let known = crate::register_of(store)?.persons_with(|_| true);
    if let Some(w) = wrote.iter().find(|w| !known.contains(*w)) {
        return fail(ErrorCode::Unknown, format!("there is no person \"{w}\" with a live key in this store"));
    }
    if !wrote.is_empty() {
        payload.insert("wrote".to_string(), Value::List(wrote.iter().map(|w| Value::Text(w.clone())).collect()));
    }
    let pool = pool_of(store)?;

    let ev = append_ledger(
        store,
        REGISTER_LOG,
        "register-propose",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(RegisterEntry {
        id: ev.id,
        name,
        entry_type: entry_type.to_string(),
        version: version.to_string(),
        content_hash,
        state: "waiting".to_string(),
        by: ev.who,
        at: ev.at,
        reviewed_by: None,
        signed: vec![],
        fix,
        wrote: wrote.to_vec(),
        due: add_working_days(ev.at, if fix { pool.fix_days } else { pool.review_days }),
        late: false,
        denied: false,
        removed: false,
        tool_marks,
        members,
    })
}

pub fn register_review(
    store: &mut Store,
    signer: &KeySigner,
    entry_id: &str,
    approve: bool,
    reason: Option<&str>,
) -> Result<RegisterEntry> {
    let st = load_register_state(store)?;
    let mut e = st.entries.get(entry_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown register entry {entry_id}"),
        )
    })?;
    let register = crate::register_of(store)?;
    let me = caller(store, signer)?.person;
    if !register.get(&signer.key_id).is_some_and(|k| k.kind == "person" && k.roles.iter().any(|r| r == "reviewer")) {
        return fail(ErrorCode::NotAllowed, "an entry of the register is signed with a key that holds the reviewer role now; this key does not hold it");
    }
    if e.state != "waiting" {
        return fail(ErrorCode::Stale, format!("this entry waits for no review ({})", e.state));
    }
    let pool = pool_in(store, &register)?;
    if !signers_of(&pool, &register, &e).contains(&me) {
        return fail(ErrorCode::NotAllowed, "who proposed an entry, who wrote it and who signed it already does not sign it");
    }
    if approve && pool.stopped {
        return fail(ErrorCode::NotAllowed, "the pool holds fewer than two reviewers: no new entry and no new version enters the register until the owner names another reviewer");
    }
    if approve && e.denied {
        return fail(ErrorCode::NotAllowed, "this version is on the deny list; a blocked version does not enter the register");
    }
    let mut payload = BTreeMap::new();
    payload.insert("approval".to_string(), record_id_val(entry_id)?);
    payload.insert(
        "answer".to_string(),
        Value::Text(if approve { "yes" } else { "no" }.to_string()),
    );
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        REGISTER_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    if approve {
        e.signed.push(me);
    }
    e.state = match (approve, e.signed.len()) {
        (false, _) => "refused",
        (true, 0 | 1) => "waiting",
        _ => "approved",
    }
    .to_string();
    e.reviewed_by = Some(signer.key_id.clone());
    Ok(e)
}

pub fn register_deny(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    hash: Option<&str>,
    reason: Option<&str>,
) -> Result<DenyBlock> {
    let who = caller(store, signer)?;
    let reviewer = crate::register_of(store)?.get(&signer.key_id).is_some_and(|k| k.roles.iter().any(|r| r == "reviewer"));
    if !who.top() && !reviewer {
        return fail(ErrorCode::NotAllowed, "an entry is blocked by an admin, a reviewer of the register or the owner");
    }
    if name.trim().is_empty() && hash.is_none_or(|h| h.trim().is_empty()) {
        return fail(ErrorCode::Usage, "say what is blocked: register deny NAME --reason TEXT, or --hash HASH");
    }
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(h) = hash {
        payload.insert("hash".to_string(), Value::Text(h.to_string()));
    }
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, DENY_LOG, "deny-block", payload, &[signer], now_ms())?;
    Ok(DenyBlock {
        id: ev.id,
        name: name.to_string(),
        hash: hash.map(|s| s.to_string()),
        active: true,
        by: ev.who,
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}

pub fn register_undeny(
    store: &mut Store,
    signer: &KeySigner,
    block_id: &str,
    reason: Option<&str>,
) -> Result<DenyBlock> {
    let st = load_register_state(store)?;
    let mut b = st.blocks.get(block_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown deny block {block_id}"),
        )
    })?;
    owner_or_admin(store, signer, "lifting a block")?;
    let mut payload = BTreeMap::new();
    payload.insert("block".to_string(), record_id_val(block_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, DENY_LOG, "deny-lift", payload, &[signer], now_ms())?;
    b.active = false;
    Ok(b)
}

pub fn register_pick(
    store: &Store,
    signer: &KeySigner,
    entry_id: &str,
    person: &str,
    allow: bool,
) -> Result<PickRecord> {
    let who = caller(store, signer)?;
    if !who.top() && person != who.person && !load_people_state(store)?.is_above(&who.person, person) {
        return fail(ErrorCode::NotAllowed, "you pick for yourself and for those who report to you; the owner or an admin picks for anyone");
    }
    let state = load_register_state(store)?;
    let Some(entry) = state.entries.get(entry_id) else {
        return fail(ErrorCode::Unknown, format!("there is no entry {entry_id} in the register"));
    };
    if allow && (entry.state != "approved" || entry.denied) {
        return fail(ErrorCode::NotAllowed, format!("{} {} is not open for use ({}); what is not in the register, or is on the deny list, cannot be picked", entry.name, entry.version, if entry.denied { "denied" } else { &entry.state }));
    }
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    payload.insert("allow".to_string(), Value::Bool(allow));
    let ev = append_ledger(
        store,
        REGISTER_LOG,
        "register-pick",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(PickRecord {
        entry: entry_id.to_string(),
        person: person.to_string(),
        allowed: allow,
        at: ev.at,
    })
}

pub fn register_remove(store: &Store, signer: &KeySigner, entry_id: &str) -> Result<RegisterEntry> {
    let st = load_register_state(store)?;
    let mut e = st.entries.get(entry_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown register entry {entry_id}"),
        )
    })?;
    let who = caller(store, signer)?;
    let own = e.state == "waiting" && crate::register_of(store)?.person_of(&e.by) == Some(who.person.as_str());
    if !who.top() && !own {
        return fail(ErrorCode::NotAllowed, "an entry is taken out of the register by the owner or an admin; its proposer takes back one that still waits");
    }
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    append_ledger(
        store,
        REGISTER_LOG,
        "register-remove",
        payload,
        &[signer],
        now_ms(),
    )?;
    e.removed = true;
    e.state = "removed".to_string();
    Ok(e)
}

/// Gives the reviewer role to a key of a person, or takes it away. The owner gives it alone;
/// two admins together only where the setting `register.admins_give` allows it. One admin or
/// the owner takes it away, with a reason.
pub fn register_reviewer_set(store: &mut Store, signers: &[&KeySigner], key: &str, give: bool, reason: Option<&str>) -> Result<Pool> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = crate::register_of(store)?;
    let me = caller(store, signers[0])?;
    let is_admin = |s: &&KeySigner| register.get(&s.key_id).is_some_and(|k| !k.revoked && k.kind == "person" && k.roles.iter().any(|r| r == "admin"));
    let owner_alone = signers.len() == 1 && me.owner;
    let persons: BTreeSet<&str> = signers.iter().filter_map(|s| register.person_of(&s.key_id)).collect();
    if give && !owner_alone {
        if persons.len() < 2 || !signers.iter().all(is_admin) {
            return fail(ErrorCode::NotAllowed, "the reviewer role is given by the owner, with the owner key alone");
        }
        if !pool_in(store, &register)?.admins_give {
            return fail(ErrorCode::NotAllowed, "two admins give the reviewer role only where the rule book allows it (the setting register.admins_give); in this store the owner gives it");
        }
    }
    if !give && !owner_alone && !(signers.len() == 1 && is_admin(&signers[0])) {
        return fail(ErrorCode::NotAllowed, "the reviewer role is taken away by one admin or the owner, alone");
    }
    if !give && reason.is_none_or(|r| r.trim().chars().count() < 3) {
        return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
    }
    let Some(k) = register.get(key).filter(|k| !k.revoked) else {
        return fail(ErrorCode::Unknown, format!("there is no live key {key} in this store"));
    };
    if k.kind != "person" {
        return fail(ErrorCode::NotAllowed, "the key of an AI actor or of a machine can never hold the reviewer role");
    }
    let has = k.roles.iter().any(|r| r == "reviewer");
    if give && has {
        return fail(ErrorCode::Exists, format!("the key {key} holds the reviewer role already"));
    }
    if !give && !has {
        return fail(ErrorCode::Usage, format!("the key {key} does not hold the reviewer role"));
    }
    let act = if give { "reviewer-give" } else { "reviewer-take" };
    let mut roles: Vec<String> = k.roles.iter().filter(|r| *r != "owner" && *r != "reviewer").cloned().collect();
    if give {
        roles.push("reviewer".into());
    }
    let list = |l: &[String]| {
        let sorted: BTreeSet<&String> = l.iter().collect();
        Value::List(sorted.into_iter().map(|w| Value::Text(w.clone())).collect())
    };
    let key_bytes = Value::Bytes(id_to_bytes(key, Some(Domain::Key))?);
    let body = BTreeMap::from([
        ("id".to_string(), key_bytes.clone()),
        ("roles".to_string(), list(&roles)),
        ("rights".to_string(), list(&k.rights)),
        ("route".to_string(), Value::Text(act.into())),
    ]);
    let mut payload = BTreeMap::from([("key".to_string(), key_bytes)]);
    if let Some(r) = reason {
        payload.insert("why".to_string(), content_id_val(&put_text_content(store, r)?)?);
    }
    let now = now_ms();
    append_checked_key_event(store, signers, "set", body, now)?;
    append_ledger(store, REGISTER_LOG, act, payload, signers, now)?;
    let pool = pool_of(store)?;
    let by: Vec<&str> = signers.iter().map(|s| s.key_id.as_str()).collect();
    let alerts: &[&str] = if pool.low { &[act, "reviewers-low"] } else { &[act] };
    log_act(store, act, now, &by, &[("key", fact(key)), ("person", fact(&k.person)), ("pool", Value::Int(pool.have as i64))], alerts)?;
    store.records.settle()?;
    Ok(pool)
}

pub fn append_tool_log(
    store: &Store,
    who_key_id: &str,
    tool: &str,
    ok: bool,
    detail: &str,
) -> Result<i64> {
    let now = now_ms();
    let kb = id_to_bytes(who_key_id, Some(Domain::Key))?;
    let body = encode(&Value::List(vec![
        Value::Int(TOOL_ROW_FORMAT),
        Value::Int(now),
        Value::Bytes(kb),
        Value::Text(tool.to_string()),
        Value::Bool(ok),
        Value::Text(detail.to_string()),
    ]))?;
    let head = store.records.append(TOOL_LOG, who_key_id, &body)?;
    store.records.settle()?;
    Ok(head.seq)
}

pub fn read_tool_log(store: &Store, after: i64, limit: usize) -> Result<Vec<ToolLogRow>> {
    let rows = read_all_rows(store, TOOL_LOG)?;
    let mut out = Vec::new();
    for row in rows {
        if row.seq <= after {
            continue;
        }
        if let Ok(Value::List(l)) = decode(&row.body) {
            if l.len() >= 6 {
                let time = l[1].as_i64().unwrap_or(0);
                let who = l[2]
                    .as_bytes()
                    .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
                    .unwrap_or_else(|| row.key.clone());
                let tool = l[3].as_str().unwrap_or("").to_string();
                let ok = l[4].as_bool().unwrap_or(true);
                let detail = l[5].as_str().unwrap_or("").to_string();
                out.push(ToolLogRow {
                    seq: row.seq,
                    time,
                    who,
                    tool,
                    ok,
                    detail,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}
