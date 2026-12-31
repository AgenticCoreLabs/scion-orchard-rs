use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, now_ms, put_text_content, read_ledger, LedgerEntry,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use orchard_governance::gate::{caller, caller_of, owner_or_admin, Caller};
use orchard_governance::people::load_people_state;
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use serde::Serialize;

use crate::team::{rules_in, steps_in, team_issues, StepSpec};

pub const PLAYBOOKS_LOG: &str = "playbooks";
/// Meanings one phase waits for, and the characters of the name of one.
const MAX_NEEDS: usize = 20;
const MAX_NEED_CHARS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct PhaseSpec {
    pub name: String,
    pub accountable: Option<String>,
    pub after: Vec<String>,
    pub read_only: bool,
    /// The business words and tables whose meaning a person must have checked before the pieces
    /// of this phase go on (key `needs-checked`; enforced while the rule
    /// `playbooks.needs_checked` is on).
    pub needs_checked: Vec<String>,
    /// The steps of the phase: the sections of its file.
    pub steps: Vec<StepSpec>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookCheckResult {
    pub folder: String,
    pub ok: bool,
    pub title: String,
    pub sections: Vec<String>,
    pub phases: Vec<String>,
    pub phase_specs: Vec<PhaseSpec>,
    /// The key `goal` of PLAYBOOK.md, and the rules of the owner for whoever does the work.
    pub goal: Option<String>,
    pub rules: Vec<String>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookRecord {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub change: Option<String>,
    pub path: Option<String>,
    pub owner: Option<String>,
    pub reviewers: Vec<String>,
    pub retired: bool,
    pub derived_from: Option<String>,
    pub published_by: String,
    pub published_at: i64,
    pub phase_specs: Vec<PhaseSpec>,
    pub goal: Option<String>,
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamPlace {
    pub place: String,
    pub who: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default)]
pub struct PlaybooksState {
    pub playbooks: BTreeMap<String, PlaybookRecord>,
    pub teamplaces: BTreeMap<String, TeamPlace>,
}

fn has_nested_playbook(dir: &Path, is_root: bool) -> Option<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return None;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() {
            if !is_root && ent.file_name() == "PLAYBOOK.md" {
                return Some(p);
            }
        } else if p.is_dir() {
            if let Some(found) = has_nested_playbook(&p, false) {
                return Some(found);
            }
        }
    }
    None
}

/// One phase file, whether it says itself what comes before it (key `after`, also when empty),
/// and what is wrong with its steps.
fn parse_phase_file(path: &Path) -> (PhaseSpec, bool, Vec<String>) {
    let fallback = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("phase")
        .to_string();
    let mut name = fallback;
    let mut accountable: Option<String> = None;
    let mut after: Vec<String> = Vec::new();
    let mut says_after = false;
    let mut read_only = false;
    let mut needs_checked: Vec<String> = Vec::new();

    let text = std::fs::read_to_string(path).ok();
    if let Some(text) = &text {
        let lines: Vec<&str> = text.lines().collect();
        if lines.first().map(|l| l.trim()) == Some("---") {
            if let Some(end_idx) = lines
                .iter()
                .enumerate()
                .skip(1)
                .find(|(_, l)| l.trim() == "---")
                .map(|(i, _)| i)
            {
                let mut in_after = false;
                let mut in_needs = false;
                for raw in &lines[1..end_idx] {
                    let t = raw.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Some(item) = t.strip_prefix("- ") {
                        if in_after {
                            let v = item.trim().trim_matches('"').trim_matches('\'');
                            if !v.is_empty() {
                                after.push(v.to_string());
                            }
                        } else if in_needs {
                            needs_checked.push(item.to_string());
                        }
                        continue;
                    }
                    in_after = false;
                    in_needs = false;
                    if let Some((k, v)) = t.split_once(':') {
                        let key = k.trim();
                        let val = v.trim().trim_matches('"').trim_matches('\'');
                        match key {
                            "phase" => {
                                if !val.is_empty() {
                                    name = val.to_string();
                                }
                            }
                            "accountable" => {
                                if !val.is_empty() {
                                    accountable = Some(val.to_string());
                                }
                            }
                            "read-only" | "read_only" => {
                                read_only = matches!(val, "true" | "yes" | "1");
                            }
                            "after" => {
                                says_after = true;
                                if val.is_empty() {
                                    in_after = true;
                                } else if val.starts_with('[') && val.ends_with(']') {
                                    for part in val[1..val.len() - 1].split(',') {
                                        let p = part.trim().trim_matches('"').trim_matches('\'');
                                        if !p.is_empty() {
                                            after.push(p.to_string());
                                        }
                                    }
                                } else {
                                    for part in val.split(',') {
                                        let p = part.trim().trim_matches('"').trim_matches('\'');
                                        if !p.is_empty() {
                                            after.push(p.to_string());
                                        }
                                    }
                                }
                            }
                            "needs-checked" | "needs_checked" => {
                                let v = v.trim();
                                in_needs = v.is_empty();
                                let inner = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(v);
                                needs_checked.extend(inner.split(',').map(ToString::to_string));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    let (steps, issues) = steps_in(&name, text.as_deref().unwrap_or_default());
    let spec = PhaseSpec {
        name,
        accountable,
        after,
        read_only,
        needs_checked: clean_names(&needs_checked),
        steps,
    };
    (spec, says_after, issues)
}

/// A phase that does not say what comes before it comes after the phase that stands before it in
/// the list `phases` of PLAYBOOK.md.
fn order_by_list(specs: &mut [PhaseSpec], listed: &[String], says_after: &BTreeSet<String>) {
    let mut before: Option<&String> = None;
    for word in listed {
        let Some(spec) = specs.iter_mut().find(|s| s.name == *word) else { continue };
        if let Some(b) = before {
            if !says_after.contains(word) {
                spec.after = vec![b.clone()];
            }
        }
        before = Some(word);
    }
}

/// What would keep a run from ever going on: a phase that waits for one that is not there, and
/// phases that wait for each other.
fn order_issues(specs: &[PhaseSpec]) -> Vec<String> {
    let mut issues = Vec::new();
    for s in specs {
        for a in s.after.iter().filter(|a| !specs.iter().any(|o| o.name == **a)) {
            issues.push(format!("the phase \"{}\" waits for \"{a}\", and there is no such phase", s.name));
        }
    }
    let mut left: Vec<&PhaseSpec> = specs.iter().collect();
    loop {
        let names: BTreeSet<&str> = left.iter().map(|s| s.name.as_str()).collect();
        let count = left.len();
        left.retain(|s| s.after.iter().any(|a| names.contains(a.as_str())));
        if left.len() == count {
            break;
        }
    }
    if !left.is_empty() {
        let names: Vec<&str> = left.iter().map(|s| s.name.as_str()).collect();
        issues.push(format!("the phases wait for each other in a circle: {}", names.join(", ")));
    }
    issues
}

/// Each name once, without its quotes, with single spaces.
fn clean_names(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in raw {
        let name = r.trim().trim_matches('"').trim_matches('\'').split_whitespace().collect::<Vec<_>>().join(" ");
        if !name.is_empty() && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

pub fn check_playbook_folder(folder: &Path) -> Result<PlaybookCheckResult> {
    let mut issues = Vec::new();
    let pb_file = folder.join("PLAYBOOK.md");
    let mut title = folder
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("playbook")
        .to_string();
    let mut sections = Vec::new();
    // The names under the key "phases", in the order of the work.
    let mut listed: Vec<String> = Vec::new();
    // The keys "goal" and "builder", and the rules of the owner for whoever does the work.
    let mut goal: Option<String> = None;
    let mut lead: Option<String> = None;
    let mut rules: Vec<String> = Vec::new();

    // PLAYBOOK_NESTED: check both nested PLAYBOOK.md below and enclosing PLAYBOOK.md above
    if let Some(nested) = has_nested_playbook(folder, true) {
        issues.push(format!(
            "PLAYBOOK_NESTED: nested Playbook found at {}",
            nested.display()
        ));
    }
    let mut anc = folder.parent();
    while let Some(parent) = anc {
        if parent.join("PLAYBOOK.md").exists() {
            issues.push(format!(
                "PLAYBOOK_NESTED: folder sits inside enclosing Playbook at {}",
                parent.display()
            ));
            break;
        }
        anc = parent.parent();
    }

    if !pb_file.exists() {
        issues.push("missing PLAYBOOK.md".to_string());
    } else if let Ok(text) = std::fs::read_to_string(&pb_file) {
        let mut has_frontmatter = false;
        let lines: Vec<&str> = text.lines().collect();
        if lines.first().map(|l| l.trim()) == Some("---") {
            if let Some(end_idx) = lines.iter().enumerate().skip(1).find(|(_, l)| l.trim() == "---").map(|(i, _)| i) {
                has_frontmatter = true;
                let mut in_phases = false;
                for raw in &lines[1..end_idx] {
                    let t = raw.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Some(item) = t.strip_prefix("- ") {
                        if in_phases {
                            listed.push(item.to_string());
                        }
                        continue;
                    }
                    in_phases = false;
                    if let Some((k, v)) = t.split_once(':') {
                        if k.trim() == "title" && !v.trim().is_empty() {
                            title = v.trim().trim_matches('"').trim_matches('\'').to_string();
                        } else if matches!(k.trim(), "goal" | "builder") && !v.trim().is_empty() {
                            let said = Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
                            *(if k.trim() == "goal" { &mut goal } else { &mut lead }) = said;
                        } else if k.trim() == "phases" {
                            in_phases = v.trim().is_empty();
                            listed.extend(v.split(',').map(ToString::to_string));
                        }
                    }
                }
            }
        }
        for line in &lines {
            let trimmed = line.trim();
            if let Some(h1) = trimmed.strip_prefix("# ") {
                if !h1.trim().is_empty() {
                    title = h1.trim().to_string();
                }
            } else if let Some(h2) = trimmed.strip_prefix("## ") {
                if !h2.trim().is_empty() {
                    sections.push(h2.trim().to_string());
                }
            }
        }
        if sections.is_empty() && !has_frontmatter {
            issues.push("PLAYBOOK.md has no ## sections or frontmatter".to_string());
        }
        let (said, wrong) = rules_in(&text);
        rules = said;
        issues.extend(wrong);
    }

    let mut phase_specs = Vec::new();
    let mut says_after = BTreeSet::new();
    let phases_dir = folder.join("phases");
    if phases_dir.is_dir() {
        let mut files = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&phases_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md") {
                    files.push(p);
                }
            }
        }
        files.sort();
        for f in files {
            let (spec, says, wrong) = parse_phase_file(&f);
            issues.extend(wrong);
            if says {
                says_after.insert(spec.name.clone());
            }
            if spec.needs_checked.len() > MAX_NEEDS || spec.needs_checked.iter().any(|n| n.chars().count() > MAX_NEED_CHARS) {
                issues.push(format!("the phase \"{}\" names more than {MAX_NEEDS} meanings under \"needs-checked\", or a name of more than {MAX_NEED_CHARS} characters", spec.name));
            }
            phase_specs.push(spec);
        }
    }
    let listed: Vec<String> = listed.iter().map(|l| l.trim().trim_matches(|c| matches!(c, '[' | ']')).to_string()).collect();
    let listed = clean_names(&listed);
    if !listed.is_empty() {
        for word in listed.iter().filter(|w| !phase_specs.iter().any(|s| s.name == **w)) {
            issues.push(format!("the phase \"{word}\" stands in the list \"phases\", and there is no file for it in the folder phases"));
        }
        for s in phase_specs.iter().filter(|s| !listed.contains(&s.name)) {
            issues.push(format!("the phase \"{}\" has a file, and it does not stand in the list \"phases\" of PLAYBOOK.md", s.name));
        }
    }
    order_by_list(&mut phase_specs, &listed, &says_after);
    issues.extend(order_issues(&phase_specs));
    let team_file = folder.join("team.md");
    let team = std::fs::read_to_string(&team_file).ok();
    if team.is_none() && team_file.exists() {
        issues.push("PLAYBOOK_FORMAT: team.md cannot be read as text".to_string());
    } else {
        let steps: Vec<_> = phase_specs.iter().map(|s| (s.name.as_str(), s.accountable.as_deref(), s.steps.as_slice())).collect();
        issues.extend(team_issues(team.as_deref(), lead.as_deref(), &steps));
    }
    let phases: Vec<String> = phase_specs.iter().map(|ps| ps.name.clone()).collect();

    Ok(PlaybookCheckResult {
        folder: folder.display().to_string(),
        ok: issues.is_empty(),
        title,
        sections,
        phases,
        phase_specs,
        goal,
        rules,
        issues,
    })
}

pub fn check_playbook_folder_strict(folder: &Path) -> Result<PlaybookCheckResult> {
    let res = check_playbook_folder(folder)?;
    if !res.ok {
        return fail(
            ErrorCode::PlaybookRule,
            format!("Playbook rule violation: {}", res.issues.join("; ")),
        );
    }
    Ok(res)
}

/// A step as the record of a version holds it.
fn step_value(s: &StepSpec) -> Value {
    let words = [("name", Some(&s.name)), ("builder", s.builder.as_ref()), ("actor", s.actor.as_ref()), ("does", s.does.as_ref()), ("done_when", s.done_when.as_ref())];
    Value::Map(words.into_iter().filter_map(|(k, v)| Some((k.to_string(), Value::Text(v?.clone())))).collect())
}

fn step_of(v: &Value) -> Option<StepSpec> {
    let m = v.as_map()?;
    let word = |k: &str| m.get(k).and_then(|v| v.as_str()).map(ToString::to_string);
    Some(StepSpec { name: word("name")?, builder: word("builder"), actor: word("actor"), does: word("does"), done_when: word("done_when") })
}

pub fn load_playbooks_state(store: &Store) -> Result<PlaybooksState> {
    playbooks_state_at(store, i64::MAX)
}

/// The Playbooks as they were published up to this time.
pub fn playbooks_state_at(store: &Store, until: i64) -> Result<PlaybooksState> {
    let entries = read_ledger(store, PLAYBOOKS_LOG)?;
    let mut state = PlaybooksState::default();

    for ev in entries.into_iter().filter(|e| e.at <= until) {
        match ev.kind.as_str() {
            "playbook-publish" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                let change = ev
                    .payload
                    .get("change")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let path = ev
                    .payload
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let derived_from = ev
                    .payload
                    .get("from")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let prev = state.playbooks.get(&name);
                let version = prev.map(|p| p.version + 1).unwrap_or(1);
                let owner = prev.and_then(|p| p.owner.clone()).or_else(|| Some(ev.who.clone()));
                let reviewers = prev.map(|p| p.reviewers.clone()).unwrap_or_default();
                state.playbooks.insert(
                    name.clone(),
                    PlaybookRecord {
                        id: ev.id,
                        name,
                        version,
                        change,
                        path,
                        owner,
                        reviewers,
                        retired: false,
                        derived_from,
                        published_by: ev.who,
                        published_at: ev.at,
                        phase_specs: ev
                            .payload
                            .get("phase_specs")
                            .and_then(|v| v.as_list())
                            .map(|list| {
                                list.iter()
                                    .filter_map(|item| {
                                        let m = item.as_map()?;
                                        let pname = m.get("name")?.as_str()?.to_string();
                                        let accountable = m
                                            .get("accountable")
                                            .and_then(|v| v.as_str())
                                            .map(ToString::to_string);
                                        let after = m
                                            .get("after")
                                            .and_then(|v| v.as_list())
                                            .map(|al| {
                                                al.iter()
                                                    .filter_map(|x| x.as_str().map(ToString::to_string))
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        let read_only = m
                                            .get("read_only")
                                            .and_then(|v| v.as_bool())
                                            .unwrap_or(false);
                                        Some(PhaseSpec {
                                            name: pname,
                                            accountable,
                                            after,
                                            read_only,
                                            needs_checked: m
                                                .get("needs_checked")
                                                .and_then(|v| v.as_list())
                                                .map(|l| l.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect())
                                                .unwrap_or_default(),
                                            steps: m.get("steps").and_then(|v| v.as_list()).map(|l| l.iter().filter_map(step_of).collect()).unwrap_or_default(),
                                        })
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                        goal: ev.payload.get("goal").and_then(|v| v.as_str()).map(ToString::to_string),
                        rules: ev
                            .payload
                            .get("rules")
                            .and_then(|v| v.as_list())
                            .map(|l| l.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect())
                            .unwrap_or_default(),
                    },
                );
            }
            "playbook-owner-set" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).map(|s| s.to_string());
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.owner = person;
                }
            }
            "playbook-reviewer-add" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(pb) = state.playbooks.get_mut(name) {
                    if !person.is_empty() && !pb.reviewers.contains(&person.to_string()) {
                        pb.reviewers.push(person.to_string());
                        pb.reviewers.sort();
                    }
                }
            }
            "playbook-reviewer-remove" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let person = ev.payload.get("person").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.reviewers.retain(|r| r != person);
                }
            }
            "playbook-retire" => {
                let name = ev.payload.get("playbook").and_then(|v| v.as_str()).unwrap_or("");
                let back = ev.payload.get("back").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Some(pb) = state.playbooks.get_mut(name) {
                    pb.retired = !back;
                }
            }
            "teamplace-fill" => {
                let place = ev.payload.get("place").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let who = ev.payload.get("who").and_then(|v| v.as_str()).map(|s| s.to_string());
                if !place.is_empty() {
                    state.teamplaces.insert(
                        place.clone(),
                        TeamPlace {
                            place,
                            who,
                            updated_at: ev.at,
                        },
                    );
                }
            }
            "teamplace-clear" => {
                let place = ev.payload.get("place").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if !place.is_empty() {
                    state.teamplaces.insert(
                        place.clone(),
                        TeamPlace {
                            place,
                            who: None,
                            updated_at: ev.at,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    Ok(state)
}

/// Puts what a Playbook says into the record of a version: its phases, its goal and its rules.
fn put_content(payload: &mut BTreeMap<String, Value>, phases: &[PhaseSpec], goal: Option<String>, rules: Vec<String>) {
    let texts = |list: &[String]| Value::List(list.iter().map(|t| Value::Text(t.clone())).collect());
    let phase = |ps: &PhaseSpec| {
        let mut m = BTreeMap::from([
            ("name".to_string(), Value::Text(ps.name.clone())),
            ("after".to_string(), texts(&ps.after)),
            ("read_only".to_string(), Value::Bool(ps.read_only)),
        ]);
        if let Some(acc) = &ps.accountable {
            m.insert("accountable".to_string(), Value::Text(acc.clone()));
        }
        if !ps.needs_checked.is_empty() {
            m.insert("needs_checked".to_string(), texts(&ps.needs_checked));
        }
        if !ps.steps.is_empty() {
            m.insert("steps".to_string(), Value::List(ps.steps.iter().map(step_value).collect()));
        }
        Value::Map(m)
    };
    if !phases.is_empty() {
        payload.insert("phase_specs".to_string(), Value::List(phases.iter().map(phase).collect()));
    }
    if let Some(g) = goal {
        payload.insert("goal".to_string(), Value::Text(g));
    }
    if !rules.is_empty() {
        payload.insert("rules".to_string(), texts(&rules));
    }
}

pub fn playbook_publish(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    change: Option<&str>,
    path: Option<&str>,
    derived_from: Option<&str>,
    reason: Option<&str>,
) -> Result<PlaybookRecord> {
    if name.is_empty() {
        return fail(ErrorCode::Usage, "playbook name is required");
    }
    let me = caller(store, signer)?;
    if derived_from.is_none() {
        may_publish(store, &me, name)?;
    }
    if let Some(c) = change {
        if store.records.get("changes", c)?.is_none() {
            return fail(
                ErrorCode::Unknown,
                format!("playbook change '{c}' does not exist in store"),
            );
        }
    }
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(c) = change {
        payload.insert("change".to_string(), Value::Text(c.to_string()));
    }
    if let Some(p) = path {
        payload.insert("path".to_string(), Value::Text(p.to_string()));
        let folder_path = Path::new(p);
        if folder_path.is_dir() {
            let checked = check_playbook_folder_strict(folder_path)?;
            put_content(&mut payload, &checked.phase_specs, checked.goal, checked.rules);
        }
    }
    if let Some(f) = derived_from {
        // A new Playbook starts with the goal, the rules and the phases of the old one, and it
        // never takes the place of one that is there.
        let mut st = load_playbooks_state(store)?;
        if st.playbooks.contains_key(name) {
            return fail(ErrorCode::Exists, format!("there is a Playbook \"{name}\" already; give the new one another name"));
        }
        let Some(old) = st.playbooks.remove(f) else {
            return fail(ErrorCode::Unknown, format!("there is no Playbook \"{f}\" to start from (orchard playbook list)"));
        };
        put_content(&mut payload, &old.phase_specs, old.goal, old.rules);
        payload.insert("from".to_string(), Value::Text(f.to_string()));
    }
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-publish",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st = load_playbooks_state(store)?;
    st.playbooks.get(name).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {name} missing after append")))
}

/// The first version of a Playbook is published by any person who works here, and it is theirs.
/// A later one comes from its owner or one of its reviewers. When the owner left, their manager
/// stands in, and the owner of the store for somebody who has no manager.
fn may_publish(store: &Store, me: &Caller, name: &str) -> Result<()> {
    let Some(pb) = load_playbooks_state(store)?.playbooks.remove(name) else { return Ok(()) };
    if pb.retired {
        return fail(ErrorCode::NotAllowed, format!("the Playbook \"{name}\" is retired; its owner brings it back first (orchard playbook retire {name} --back)"));
    }
    let register = register_of(store)?;
    let people = load_people_state(store)?;
    let here = |person: &str| {
        register.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == person) && !people.builders.get(person).is_some_and(|b| b.off)
    };
    let recorded = pb.owner.as_deref().map(|o| register.person_of(o).unwrap_or(o)).unwrap_or_default();
    let owner = if here(recorded) { recorded } else { people.manager_of(recorded).unwrap_or(&people.owner) };
    if me.person == owner || pb.reviewers.iter().any(|r| me.is(&register, r)) {
        return Ok(());
    }
    fail(ErrorCode::NotAllowed, format!("a new version of the Playbook \"{name}\" is published by its owner ({owner}) or one of its reviewers"))
}

/// Whether the people who signed a record of this log were allowed to make it. The acts here ask
/// that before they write; a server asks it of a record that comes with a push.
pub fn check_pushed(store: &Store, ev: &LedgerEntry) -> Result<()> {
    let signers: Vec<Caller> = ev.sigs.iter().map(|(id, _)| caller_of(store, id)).collect::<Result<_>>()?;
    let Some(me) = signers.first() else { return fail(ErrorCode::NotAllowed, "a signed record needs a key") };
    let text = |f: &str| ev.payload.get(f).and_then(Value::as_str).unwrap_or("");
    match ev.kind.as_str() {
        "playbook-publish" => may_publish(store, me, text("name")),
        "playbook-owner-set" => owns(store, me, text("playbook"), "a new owner is named"),
        "playbook-reviewer-add" => owns(store, me, text("playbook"), "a reviewer is added"),
        "playbook-reviewer-remove" if me.admin => Ok(()),
        "playbook-reviewer-remove" => owns(store, me, text("playbook"), "a reviewer is removed"),
        "playbook-retire" => owns(store, me, text("playbook"), "a Playbook is retired or brought back"),
        "teamplace-fill" if me.top() => fits_place(store, text("place"), text("who")),
        "teamplace-fill" => fail(ErrorCode::NotAllowed, "a team place is filled by the owner or an admin"),
        "teamplace-clear" => may_clear(store, me, text("place")),
        kind => fail(ErrorCode::NotAllowed, format!("\"{kind}\" is no act of a Playbook")),
    }
}

/// Refuses everybody but the owner of the Playbook and the owner of the store.
fn owns(store: &Store, me: &Caller, playbook: &str, what: &str) -> Result<()> {
    let st = load_playbooks_state(store)?;
    let Some(pb) = st.playbooks.get(playbook) else {
        return fail(ErrorCode::Unknown, format!("unknown playbook '{playbook}'"));
    };
    let register = register_of(store)?;
    if !me.owner && !pb.owner.as_deref().is_some_and(|o| me.is(&register, o)) {
        return fail(ErrorCode::NotAllowed, format!("{what} by the owner of the Playbook \"{playbook}\" or the owner of the store"));
    }
    Ok(())
}

pub fn playbook_owner_set(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    person: &str,
) -> Result<PlaybookRecord> {
    let me = caller(store, signer)?;
    owns(store, &me, playbook, "a new owner is named")?;
    if person.trim().is_empty() {
        return fail(ErrorCode::Usage, "say who the new owner is: playbook owner-set PLAYBOOK PERSON");
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-owner-set",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

pub fn playbook_reviewer_update(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    person: &str,
    add: bool,
) -> Result<PlaybookRecord> {
    let me = caller(store, signer)?;
    if add || !me.admin {
        owns(store, &me, playbook, if add { "a reviewer is added" } else { "a reviewer is removed" })?;
    } else if !load_playbooks_state(store)?.playbooks.contains_key(playbook) {
        return fail(ErrorCode::Unknown, format!("unknown playbook '{playbook}'"));
    }
    if person.trim().is_empty() {
        return fail(ErrorCode::Usage, "say who the reviewer is: playbook reviewer-add|reviewer-remove PLAYBOOK PERSON");
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("person".to_string(), Value::Text(person.to_string()));
    let kind = if add {
        "playbook-reviewer-add"
    } else {
        "playbook-reviewer-remove"
    };
    append_ledger(store, PLAYBOOKS_LOG, kind, payload, &[signer], now_ms())?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

pub fn playbook_retire(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    back: bool,
) -> Result<PlaybookRecord> {
    let me = caller(store, signer)?;
    owns(store, &me, playbook, "a Playbook is retired or brought back")?;
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("back".to_string(), Value::Bool(back));
    append_ledger(
        store,
        PLAYBOOKS_LOG,
        "playbook-retire",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st2 = load_playbooks_state(store)?;
    st2.playbooks.get(playbook).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("playbook {playbook} missing after append")))
}

/// The person in a builder place of a Playbook.
pub(crate) struct InPlace {
    place: String,
    /// The one who fills it. A Playbook without a `team.md` may also name a person directly.
    who: Option<String>,
    /// While nobody fills it: the owner of the Playbook and the owner of the store.
    until_then: Vec<String>,
}

impl InPlace {
    pub(crate) fn new(register: &Register, st: &PlaybooksState, owner: Option<&str>, place: &str) -> Self {
        let person = |name: &str| register.person_of(name).unwrap_or(name).to_string();
        let named = || register.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == place).then(|| place.to_string());
        Self {
            place: place.to_string(),
            who: st.teamplaces.get(place).and_then(|t| t.who.as_deref()).map(person).or_else(named),
            until_then: [owner, Some(register.owner.as_str())].into_iter().flatten().map(person).collect(),
        }
    }

    pub(crate) fn is(&self, person: &str) -> bool {
        match &self.who {
            Some(who) => who == person,
            None => self.until_then.iter().any(|p| p == person),
        }
    }

    /// In words, for a refusal.
    pub(crate) fn text(&self) -> String {
        match &self.who {
            Some(who) if *who == self.place => who.clone(),
            Some(who) => format!("{who}, who fills the place \"{}\"", self.place),
            None if self.place.is_empty() => "the owner of the Playbook or of the store, because the Playbook names no person for it".to_string(),
            None => format!("the owner of the Playbook or of the store, because nobody fills the place \"{0}\" yet (orchard teamplace fill {0} PERSON)", self.place),
        }
    }
}

/// An AI actor fills only the places that work for the person behind it: the key `of` of the
/// place, which is the builder of each of its steps.
fn fits_place(store: &Store, place: &str, who: &str) -> Result<()> {
    let register = register_of(store)?;
    let Some(actor) = register.get(who).filter(|k| k.kind == "actor") else { return Ok(()) };
    let st = load_playbooks_state(store)?;
    let mut other = None;
    for pb in st.playbooks.values().filter(|p| !p.retired) {
        for step in pb.phase_specs.iter().flat_map(|ph| &ph.steps).filter(|s| s.actor.as_deref() == Some(place)) {
            let behind = InPlace::new(&register, &st, pb.owner.as_deref(), step.builder.as_deref().unwrap_or_default());
            if behind.is(&actor.person) {
                return Ok(());
            }
            other = Some(behind);
        }
    }
    match other {
        Some(behind) => fail(ErrorCode::NotAllowed, format!("the AI actor \"{}\" works for {}; the place \"{place}\" takes only an AI actor of {}", actor.name, actor.person, behind.text())),
        None => Ok(()),
    }
}

pub fn teamplace_fill(
    store: &Store,
    signer: &KeySigner,
    place: &str,
    who: &str,
) -> Result<TeamPlace> {
    owner_or_admin(store, signer, "filling a team place")?;
    if place.trim().is_empty() || who.trim().is_empty() {
        return fail(ErrorCode::Usage, "write it as: orchard teamplace fill PLACE PERSON");
    }
    let register = register_of(store)?;
    let person = register.person_of(who).unwrap_or(who);
    let live = register.keys.values().any(|k| !k.revoked && k.person == person);
    if !live || load_people_state(store)?.builders.get(person).is_some_and(|b| b.off) {
        return fail(ErrorCode::Unknown, format!("\"{who}\" is nobody with a live key in this store, so the place \"{place}\" stays as it is (orchard builder list shows who is there)"));
    }
    fits_place(store, place, who)?;
    let mut payload = BTreeMap::new();
    payload.insert("place".to_string(), Value::Text(place.to_string()));
    payload.insert("who".to_string(), Value::Text(who.to_string()));
    let ev = append_ledger(
        store,
        PLAYBOOKS_LOG,
        "teamplace-fill",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(TeamPlace {
        place: place.to_string(),
        who: Some(who.to_string()),
        updated_at: ev.at,
    })
}

fn may_clear(store: &Store, me: &Caller, place: &str) -> Result<()> {
    let holder = load_playbooks_state(store)?.teamplaces.remove(place).and_then(|t| t.who);
    let register = register_of(store)?;
    if !me.top() && !holder.is_some_and(|h| me.is(&register, &h)) {
        return fail(ErrorCode::NotAllowed, "a team place is emptied by the owner, an admin, or the one who fills it");
    }
    Ok(())
}

pub fn teamplace_clear(store: &Store, signer: &KeySigner, place: &str) -> Result<TeamPlace> {
    let me = caller(store, signer)?;
    may_clear(store, &me, place)?;
    if place.trim().is_empty() {
        return fail(ErrorCode::Usage, "write it as: orchard teamplace clear PLACE");
    }
    let mut payload = BTreeMap::new();
    payload.insert("place".to_string(), Value::Text(place.to_string()));
    let ev = append_ledger(
        store,
        PLAYBOOKS_LOG,
        "teamplace-clear",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(TeamPlace {
        place: place.to_string(),
        who: None,
        updated_at: ev.at,
    })
}

pub fn playbook_reviewers_all(store: &Store, playbook: Option<&str>) -> Result<Vec<String>> {
    let st = load_playbooks_state(store)?;
    let mut set = BTreeSet::new();
    for (name, pb) in &st.playbooks {
        if playbook.is_none() || playbook == Some(name.as_str()) {
            for r in &pb.reviewers {
                set.insert(r.clone());
            }
        }
    }
    Ok(set.into_iter().collect())
}
