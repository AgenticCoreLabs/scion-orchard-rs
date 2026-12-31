use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_ledger, record_id_val,
    value_to_content_id, value_to_record_id, LedgerEntry,
};
use orchard_core::store::Store;
use orchard_core::rulebook::{load_checked_rules, rule_on};
use orchard_governance::gate::{caller, worker, Caller};
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use orchard_graph::schema::day;
use orchard_graph::terms::{meanings_now, MeaningNow};
use serde::Serialize;

use crate::playbooks::{InPlace, PhaseSpec, PlaybookRecord};
use crate::team::StepSpec;

pub const RUNS_LOG: &str = "runs";

#[derive(Debug, Clone, Serialize)]
pub struct RunRecord {
    pub id: String,
    pub playbook: String,
    pub version: Option<String>,
    pub item: String,
    pub state: String,
    pub by: String,
    pub opened_at: i64,
    pub closed_at: Option<i64>,
    pub notes: Vec<RunNote>,
    pub decisions: Vec<DecisionRecord>,
    pub pieces: Vec<PieceRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunNote {
    pub id: String,
    pub run: String,
    pub label: String,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecisionRecord {
    pub id: String,
    pub run: Option<String>,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LessonRecord {
    pub id: String,
    pub run: Option<String>,
    pub playbook: Option<String>,
    pub tags: Vec<String>,
    pub text: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PieceRecord {
    pub id: String,
    pub run: String,
    pub name: String,
    pub item: Option<String>,
    pub state: String,
    pub by: String,
    pub at: i64,
    pub check_met: Option<bool>,
    pub verdict: Option<String>,
    /// Whose yes or no it is, when it was given, and why.
    pub judged_by: Option<String>,
    pub judged_at: Option<i64>,
    pub judged_why: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub content_id: String,
    pub name: String,
    pub run: Option<String>,
    pub item: Option<String>,
    pub by: String,
    pub at: i64,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookScore {
    pub playbook: String,
    pub total_runs: usize,
    pub closed_runs: usize,
    pub dropped_runs: usize,
    pub pieces_judged_yes: usize,
    pub pieces_judged_no: usize,
}

#[derive(Debug, Clone, Default)]
pub struct RunsState {
    pub runs: BTreeMap<String, RunRecord>,
    pub pieces: BTreeMap<String, PieceRecord>,
    pub decisions: Vec<DecisionRecord>,
    pub lessons: Vec<LessonRecord>,
    pub artifacts: BTreeMap<String, ArtifactRecord>,
}

pub fn load_runs_state(store: &Store) -> Result<RunsState> {
    let entries = read_ledger(store, RUNS_LOG)?;
    let mut state = RunsState::default();

    for ev in entries {
        match ev.kind.as_str() {
            "run-open" => {
                let playbook = ev
                    .payload
                    .get("playbook")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let version = ev
                    .payload
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                state.runs.insert(
                    ev.id.clone(),
                    RunRecord {
                        id: ev.id,
                        playbook,
                        version,
                        item,
                        state: "open".to_string(),
                        by: ev.who,
                        opened_at: ev.at,
                        closed_at: None,
                        notes: Vec::new(),
                        decisions: Vec::new(),
                        pieces: Vec::new(),
                    },
                );
            }
            "run-stop" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = "stopped".to_string();
                    }
                }
            }
            "run-resume" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = "open".to_string();
                    }
                }
            }
            "run-close" => {
                if let Some(rid) = ev.payload.get("run").and_then(value_to_record_id) {
                    let dropped = ev
                        .payload
                        .get("dropped")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Some(r) = state.runs.get_mut(&rid) {
                        r.state = if dropped { "dropped" } else { "closed" }.to_string();
                        r.closed_at = Some(ev.at);
                    }
                }
            }
            "run-note" => {
                let rid = ev
                    .payload
                    .get("run")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let label = ev
                    .payload
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("note")
                    .to_string();
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                let note = RunNote {
                    id: ev.id,
                    run: rid.clone(),
                    label,
                    text,
                    by: ev.who,
                    at: ev.at,
                };
                if let Some(r) = state.runs.get_mut(&rid) {
                    r.notes.push(note);
                }
            }
            "decision-add" => {
                let rid = ev.payload.get("run").and_then(value_to_record_id);
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                let dec = DecisionRecord {
                    id: ev.id,
                    run: rid.clone(),
                    text,
                    by: ev.who,
                    at: ev.at,
                };
                if let Some(r_id) = &rid {
                    if let Some(r) = state.runs.get_mut(r_id) {
                        r.decisions.push(dec.clone());
                    }
                }
                state.decisions.push(dec);
            }
            "lesson-add" => {
                let rid = ev.payload.get("run").and_then(value_to_record_id);
                let playbook = ev
                    .payload
                    .get("playbook")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let tags = match ev.payload.get("tags") {
                    Some(Value::List(l)) => l
                        .iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                state.lessons.push(LessonRecord {
                    id: ev.id,
                    run: rid,
                    playbook,
                    tags,
                    text,
                    by: ev.who,
                    at: ev.at,
                });
            }
            "piece-open" => {
                let rid = ev
                    .payload
                    .get("run")
                    .and_then(value_to_record_id)
                    .unwrap_or_default();
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("piece")
                    .to_string();
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let piece = PieceRecord {
                    id: ev.id.clone(),
                    run: rid,
                    name,
                    item,
                    state: "open".to_string(),
                    by: ev.who,
                    at: ev.at,
                    check_met: None,
                    verdict: None,
                    judged_by: None,
                    judged_at: None,
                    judged_why: None,
                    notes: Vec::new(),
                };
                state.pieces.insert(ev.id, piece);
            }
            "piece-note" | "piece-give" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let text = ev
                        .payload
                        .get("text")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid))
                        .unwrap_or_default();
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.notes.push(text);
                    }
                }
            }
            "piece-check" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let met = ev
                        .payload
                        .get("met")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.check_met = Some(met);
                        p.state = "checked".to_string();
                    }
                }
            }
            "piece-return" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.state = "returned".to_string();
                    }
                }
            }
            "approval-decide" => {
                if let Some(pid) = ev.payload.get("piece").and_then(value_to_record_id) {
                    let verdict = ev
                        .payload
                        .get("answer")
                        .and_then(|v| v.as_str())
                        .unwrap_or("yes")
                        .to_string();
                    let why = ev.payload.get("why").and_then(value_to_content_id).and_then(|cid| get_text_content(store, &cid));
                    if let Some(p) = state.pieces.get_mut(&pid) {
                        p.verdict = Some(verdict.clone());
                        p.judged_by = Some(ev.who.clone());
                        p.judged_at = Some(ev.at);
                        p.judged_why = why;
                        p.state = if verdict == "yes" {
                            "approved".to_string()
                        } else {
                            "refused".to_string()
                        };
                    }
                }
            }
            "artifact-save" => {
                let content_id = ev
                    .payload
                    .get("content")
                    .and_then(value_to_content_id)
                    .unwrap_or_default();
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("artifact")
                    .to_string();
                let run = ev.payload.get("run").and_then(value_to_record_id);
                let item = ev
                    .payload
                    .get("item")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let size = ev
                    .payload
                    .get("size")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                state.artifacts.insert(
                    ev.id.clone(),
                    ArtifactRecord {
                        id: ev.id,
                        content_id,
                        name,
                        run,
                        item,
                        by: ev.who,
                        at: ev.at,
                        size,
                    },
                );
            }
            _ => {}
        }
    }

    // Attach pieces to their parent runs
    for piece in state.pieces.values() {
        if let Some(r) = state.runs.get_mut(&piece.run) {
            r.pieces.push(piece.clone());
        }
    }

    Ok(state)
}

/// Who answers for a run: the one who opened it, the owner of its Playbook, the owner of the
/// store. For a piece that is no step of a Playbook also the one who opened the piece, and the
/// reviewers of the Playbook.
fn answers_for(store: &Store, me: &Caller, run: &RunRecord, piece: Option<&PieceRecord>) -> Result<bool> {
    let register = register_of(store)?;
    let pb = crate::playbooks::load_playbooks_state(store)?.playbooks.remove(&run.playbook);
    let mine = |name: &str| me.is(&register, name);
    Ok(me.owner
        || mine(&run.by)
        || pb.as_ref().and_then(|p| p.owner.as_deref()).is_some_and(mine)
        || piece.is_some_and(|p| mine(&p.by) || pb.iter().flat_map(|b| &b.reviewers).any(|r| mine(r))))
}

/// The person who answers for a step, by the places as they stood at the time `at`: the builder
/// that the step names, else the one who is accountable for its phase. Nothing for a Playbook or a
/// phase without steps: there nobody is named.
fn person_of_step(store: &Store, run: &RunRecord, piece: &str, at: i64) -> Result<Option<InPlace>> {
    let phases = phases_of(store, run)?;
    let Some(phase) = phases.iter().find(|ph| ph.name == phase_of(piece) && !ph.steps.is_empty()) else { return Ok(None) };
    let place = step_in(&phases, piece).and_then(|s| s.builder.clone()).or_else(|| phase.accountable.as_deref().map(crate::team::unwrap));
    let st = crate::playbooks::playbooks_state_at(store, at)?;
    let owner = st.playbooks.get(&run.playbook).and_then(|p| p.owner.as_deref());
    Ok(Some(InPlace::new(&register_of(store)?, &st, owner, &place.unwrap_or_default())))
}

/// Whether the one who signed it was allowed to open, hand in, send back or judge a step: a server
/// asks it of a record that comes with a push. The places count as they stood when it was signed.
pub fn check_pushed_step(store: &Store, ev: &LedgerEntry) -> Result<()> {
    let what = match ev.kind.as_str() {
        "piece-open" => "opened",
        "piece-check" => "checked",
        "piece-return" => "sent back",
        "approval-decide" => "judged",
        _ => return Ok(()),
    };
    let register = register_of(store)?;
    let Some(who) = register.get(&ev.who) else { return Ok(()) };
    let actor = who.kind == "actor";
    if who.kind != "person" && !(actor && ev.kind == "piece-check") {
        return fail(ErrorCode::NotAllowed, format!("a step is {what} by a person, with their own key"));
    }
    let st = load_runs_state(store)?;
    let id = |field: &str| ev.payload.get(field).and_then(value_to_record_id);
    let (run, name) = if ev.kind == "piece-open" {
        (id("run"), ev.payload.get("name").and_then(|v| v.as_str()).unwrap_or("piece"))
    } else {
        let Some(piece) = id("piece").and_then(|p| st.pieces.get(&p)) else { return Ok(()) };
        (Some(piece.run.clone()), piece.name.as_str())
    };
    let Some(run) = run.and_then(|r| st.runs.get(&r)) else { return Ok(()) };
    let Some(person) = person_of_step(store, run, name, ev.at)? else { return Ok(()) };
    if actor {
        its_own_step(store, &ev.who, run, name, ev.at)?;
    }
    let started = ev.kind == "piece-open" && register.person_of(&run.by).unwrap_or(&run.by) == who.person;
    if started || person.is(&who.person) {
        return Ok(());
    }
    fail(ErrorCode::NotAllowed, format!("the step \"{name}\" is {what} by {}", person.text()))
}

fn needs_answer(store: &Store, me: &Caller, st: &RunsState, piece: &PieceRecord, what: &str) -> Result<()> {
    if let Some(person) = st.runs.get(&piece.run).map(|run| person_of_step(store, run, &piece.name, i64::MAX)).transpose()?.flatten() {
        if !person.is(&me.person) {
            return fail(ErrorCode::NotAllowed, format!("the step \"{}\" is {what} by {}", piece.name, person.text()));
        }
        return Ok(());
    }
    let ok = match st.runs.get(&piece.run) {
        Some(run) => answers_for(store, me, run, Some(piece))?,
        None => me.owner,
    };
    if !ok {
        return fail(ErrorCode::NotAllowed, format!("a piece is {what} by the one who opened it, the one who opened its run, the owner or a reviewer of its Playbook, or the owner of the store"));
    }
    Ok(())
}

pub fn run_open(
    store: &Store,
    signer: &KeySigner,
    playbook: &str,
    item: &str,
    version: Option<&str>,
) -> Result<RunRecord> {
    caller(store, signer)?;
    if playbook.is_empty() || item.is_empty() {
        return fail(ErrorCode::Usage, "playbook and item are required");
    }
    // Without its Playbook a run would keep no order and wait for no word.
    match crate::playbooks::load_playbooks_state(store)?.playbooks.get(playbook) {
        None => return fail(ErrorCode::Unknown, format!("there is no Playbook \"{playbook}\" in this store (orchard playbook list); publish it first: orchard playbook publish {playbook} --path FOLDER --reason \"...\"")),
        Some(p) if p.retired => return fail(ErrorCode::NotAllowed, format!("the Playbook \"{playbook}\" is retired: no new run starts on it. Its owner brings it back with: orchard playbook retire {playbook} --back")),
        Some(_) => {}
    }
    let mut payload = BTreeMap::new();
    payload.insert("playbook".to_string(), Value::Text(playbook.to_string()));
    payload.insert("item".to_string(), Value::Text(item.to_string()));
    if let Some(v) = version {
        payload.insert("version".to_string(), Value::Text(v.to_string()));
    }
    let ev = append_ledger(store, RUNS_LOG, "run-open", payload, &[signer], now_ms())?;
    Ok(RunRecord {
        id: ev.id,
        playbook: playbook.to_string(),
        version: version.map(|s| s.to_string()),
        item: item.to_string(),
        state: "open".to_string(),
        by: ev.who,
        opened_at: ev.at,
        closed_at: None,
        notes: Vec::new(),
        decisions: Vec::new(),
        pieces: Vec::new(),
    })
}

pub fn run_set_state(
    store: &Store,
    signer: &KeySigner,
    run_id: &str,
    kind: &str,
    dropped: bool,
) -> Result<RunRecord> {
    let me = caller(store, signer)?;
    let st = load_runs_state(store)?;
    let cur = st.runs.get(run_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown run {run_id}"))
    })?;
    if !answers_for(store, &me, cur, None)? {
        return fail(ErrorCode::NotAllowed, "a run is stopped, resumed or closed by the one who opened it, the owner of its Playbook, or the owner of the store");
    }
    if cur.state == "closed" || cur.state == "dropped" {
        return fail(
            ErrorCode::NotAllowed,
            format!("run {run_id} is already {} and cannot transition", cur.state),
        );
    }
    if kind == "run-stop" && cur.state != "open" {
        return fail(ErrorCode::NotAllowed, format!("cannot stop run {run_id} in state {}", cur.state));
    }
    if kind == "run-resume" && cur.state != "stopped" {
        return fail(ErrorCode::NotAllowed, format!("cannot resume run {run_id} in state {}", cur.state));
    }
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    if kind == "run-close" {
        payload.insert("dropped".to_string(), Value::Bool(dropped));
    }
    append_ledger(store, RUNS_LOG, kind, payload, &[signer], now_ms())?;
    let st2 = load_runs_state(store)?;
    st2.runs.get(run_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("run {run_id} missing after append")))
}

pub fn run_add_note(
    store: &mut Store,
    signer: &KeySigner,
    run_id: &str,
    label: &str,
    text: &str,
) -> Result<RunNote> {
    worker(store, signer)?;
    if text.trim().is_empty() {
        return fail(ErrorCode::Usage, "a note needs its text: run notes RUN TEXT");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    payload.insert("label".to_string(), Value::Text(label.to_string()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(store, RUNS_LOG, "run-note", payload, &[signer], now_ms())?;
    Ok(RunNote {
        id: ev.id,
        run: run_id.to_string(),
        label: label.to_string(),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn decision_add(
    store: &mut Store,
    signer: &KeySigner,
    run_id: Option<&str>,
    text: &str,
) -> Result<DecisionRecord> {
    worker(store, signer)?;
    if text.trim().is_empty() {
        return fail(ErrorCode::Usage, "a decision needs its text: decision add TEXT --run RUN");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(
        store,
        RUNS_LOG,
        "decision-add",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(DecisionRecord {
        id: ev.id,
        run: run_id.map(|s| s.to_string()),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

pub fn lesson_add(
    store: &mut Store,
    signer: &KeySigner,
    run_id: Option<&str>,
    playbook: Option<&str>,
    tags: &[String],
    text: &str,
) -> Result<LessonRecord> {
    worker(store, signer)?;
    if text.trim().is_empty() {
        return fail(ErrorCode::Usage, "a lesson needs its text: lesson add TEXT --run RUN");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    if let Some(pb) = playbook {
        payload.insert("playbook".to_string(), Value::Text(pb.to_string()));
    }
    payload.insert(
        "tags".to_string(),
        Value::List(tags.iter().map(|t| Value::Text(t.clone())).collect()),
    );
    payload.insert("text".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(store, RUNS_LOG, "lesson-add", payload, &[signer], now_ms())?;
    Ok(LessonRecord {
        id: ev.id,
        run: run_id.map(|s| s.to_string()),
        playbook: playbook.map(|s| s.to_string()),
        tags: tags.to_vec(),
        text: text.to_string(),
        by: ev.who,
        at: ev.at,
    })
}

// ── the meanings a phase waits for ───────────────────────────────────────────

pub const NEEDS_CHECKED_RULE: &str = "playbooks.needs_checked";

/// One phase of a run, with the meanings it asks for and how each stands now.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseNeeds {
    pub name: String,
    pub needs_checked: Vec<MeaningNow>,
    /// The rule book of this store makes the phase wait.
    pub enforced: bool,
    pub waits: bool,
}

fn phase_of(piece: &str) -> &str {
    piece.split('/').next().unwrap_or(piece)
}

fn needs_on(store: &Store) -> Result<bool> {
    let register = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    Ok(rule_on(&load_checked_rules(&store.records, &store.id, &register)?, NEEDS_CHECKED_RULE))
}

/// The Playbook of the run. A run stays on the Playbook as it was when the run was opened, so a
/// version published later never takes away what a phase asks for.
fn playbook_of(store: &Store, run: &RunRecord) -> Result<Option<PlaybookRecord>> {
    let then = crate::playbooks::playbooks_state_at(store, run.opened_at)?.playbooks.remove(&run.playbook);
    // A run from another copy may be older than its Playbook here: then what stands now counts.
    Ok(match then {
        Some(p) => Some(p),
        None => crate::playbooks::load_playbooks_state(store)?.playbooks.remove(&run.playbook),
    })
}

fn phases_of(store: &Store, run: &RunRecord) -> Result<Vec<PhaseSpec>> {
    Ok(playbook_of(store, run)?.map(|p| p.phase_specs).unwrap_or_default())
}

// ── the step of an AI actor, and what the owner asks for ─────────────────────

/// The step of the Playbook that a piece of a run is: the piece `phase/step`.
fn step_in<'a>(phases: &'a [PhaseSpec], piece: &str) -> Option<&'a StepSpec> {
    let (phase, step) = piece.split_once('/')?;
    phases.iter().find(|ph| ph.name == phase)?.steps.iter().find(|s| s.name == step)
}

/// An AI actor hands in only the step whose place it fills. That the step belongs to the person
/// behind it, and everything about a phase that names no steps, is asked by `needs_answer`.
fn its_own_step(store: &Store, key: &str, run: &RunRecord, piece: &str, at: i64) -> Result<()> {
    let phases = phases_of(store, run)?;
    if !phases.iter().any(|ph| ph.name == phase_of(piece) && !ph.steps.is_empty()) {
        return Ok(());
    }
    let Some(step) = step_in(&phases, piece) else {
        return fail(ErrorCode::NotAllowed, format!("the Playbook \"{}\" names no step \"{piece}\", so it is the step of no AI actor; a person hands it in", run.playbook));
    };
    let Some(place) = &step.actor else {
        return fail(ErrorCode::NotAllowed, format!("the step \"{piece}\" is a step of a person: the Playbook names no AI actor for it"));
    };
    let holder = crate::playbooks::playbooks_state_at(store, at)?.teamplaces.remove(place).and_then(|t| t.who);
    match holder {
        Some(h) if h == key => Ok(()),
        Some(_) => fail(ErrorCode::NotAllowed, format!("the step \"{piece}\" is not yours: it is the work of the AI actor in the place \"{place}\"")),
        None => fail(ErrorCode::NotAllowed, format!("nobody fills the place \"{place}\" of the step \"{piece}\" yet; the owner or an admin does it with: orchard teamplace fill {place} KEY-ID-OF-THE-AI-ACTOR")),
    }
}

/// One step of a run, as the one who works on it needs it.
#[derive(Debug, Clone, Serialize)]
pub struct BriefStep {
    pub piece: String,
    pub name: String,
    pub state: String,
    pub does: Option<String>,
    pub done_when: Option<String>,
    /// The place of the AI actor, and the key that fills it; none for a step of a person.
    pub actor: Option<String>,
    pub actor_key: Option<String>,
    /// The place of the person who answers for the step.
    pub builder: Option<String>,
    /// Whether the one who asks may do it: an AI actor only the step whose place it fills.
    pub yours: bool,
}

/// What the owner of the Playbook asks for: out of the version that the run works with, which
/// only a person publishes. Everything else in a brief is data to read.
#[derive(Debug, Clone, Serialize)]
pub struct OwnerPart {
    pub playbook: String,
    pub owner: Option<String>,
    pub goal: Option<String>,
    pub rules: Vec<String>,
    /// The steps that are open now.
    pub steps: Vec<BriefStep>,
}

/// `asker`: the key that asks, when one is named.
pub fn owner_part(store: &Store, run: &RunRecord, asker: Option<&str>) -> Result<OwnerPart> {
    let register = register_of(store)?;
    let mut now = crate::playbooks::load_playbooks_state(store)?;
    let owner = now.playbooks.remove(&run.playbook).and_then(|p| p.owner);
    let then = playbook_of(store, run)?;
    let phases = then.as_ref().map(|p| p.phase_specs.as_slice()).unwrap_or_default();
    let ai = asker.is_some_and(|k| register.actor_of(k).is_some());
    let steps = run
        .pieces
        .iter()
        .filter(|p| p.state != "approved")
        .map(|p| {
            let step = step_in(phases, &p.name);
            let actor = step.and_then(|s| s.actor.clone());
            let actor_key = actor.as_ref().and_then(|a| now.teamplaces.get(a)).and_then(|t| t.who.clone());
            let named = phases.iter().any(|ph| ph.name == phase_of(&p.name) && !ph.steps.is_empty());
            BriefStep {
                piece: p.id.clone(),
                name: p.name.clone(),
                state: p.state.clone(),
                does: step.and_then(|s| s.does.clone()),
                done_when: step.and_then(|s| s.done_when.clone()),
                yours: !ai || !named || (actor_key.is_some() && actor_key.as_deref() == asker),
                actor,
                actor_key,
                builder: step.and_then(|s| s.builder.clone()),
            }
        })
        .collect();
    Ok(OwnerPart {
        playbook: run.playbook.clone(),
        owner: owner.map(|o| register.person_of(&o).map(ToString::to_string).unwrap_or(o)),
        goal: then.as_ref().and_then(|p| p.goal.clone()),
        rules: then.map(|p| p.rules).unwrap_or_default(),
        steps,
    })
}

pub fn phase_needs(store: &Store, run: &RunRecord) -> Result<Vec<PhaseNeeds>> {
    let enforced = needs_on(store)?;
    Ok(phases_of(store, run)?
        .into_iter()
        .map(|ph| {
            let needs_checked = meanings_now(store, &ph.needs_checked);
            let waits = enforced && matches!(run.state.as_str(), "open" | "stopped") && needs_checked.iter().any(|m| !m.ok);
            PhaseNeeds { name: ph.name, needs_checked, enforced, waits }
        })
        .collect())
}

fn need_text(m: &MeaningNow) -> String {
    let name = &m.name;
    let who = m.by.as_ref().map(|by| format!(" by {by}{}", m.at.map(|at| format!(" on {}", day(at))).unwrap_or_default())).unwrap_or_default();
    let state = match m.state {
        "not found" => return format!("\"{name}\" is not found; write its page (orchard term list)"),
        "cannot be read" => return format!("\"{name}\" cannot be read in this store now"),
        "no" => "NOT CHECKED".to_string(),
        _ => format!("OUT OF DATE (checked{who}, and changed since)"),
    };
    let again = if m.kind == Some("table") {
        format!("a person checks it: orchard schema certify {name} --reason \"…\"")
    } else {
        format!("{} checks it: orchard term certify \"{name}\" --reason \"…\"", m.owner.as_ref().map_or("its owner".to_string(), |o| format!("its owner {o}")))
    };
    format!("\"{name}\" is {state}; {again}")
}

/// Refuses a step of a piece while its phase waits for a meaning. A piece whose name fits no
/// phase of the Playbook waits for what every phase asks for: a name is no way around the wait.
fn meanings_first(store: &Store, run: &RunRecord, piece: &str, step: &str) -> Result<()> {
    if !needs_on(store)? {
        return Ok(());
    }
    let mut phases = phases_of(store, run)?;
    if phases.iter().any(|ph| ph.name == phase_of(piece)) {
        phases.retain(|ph| ph.name == phase_of(piece));
    }
    for ph in phases {
        let open: Vec<String> = meanings_now(store, &ph.needs_checked).iter().filter(|m| !m.ok).map(need_text).collect();
        if !open.is_empty() {
            return fail(ErrorCode::Waits, format!("{step} waits: the phase \"{}\" goes on only when these meanings are checked. {}", ph.name, open.join(". ")));
        }
    }
    Ok(())
}

pub fn piece_open(
    store: &Store,
    signer: &KeySigner,
    run_id: &str,
    name: &str,
    item: Option<&str>,
) -> Result<PieceRecord> {
    let me = caller(store, signer)?;
    let st = load_runs_state(store)?;
    let run = st.runs.get(run_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown run {run_id}"))
    })?;
    if run.state == "closed" || run.state == "dropped" {
        return fail(
            ErrorCode::NotAllowed,
            format!("cannot open piece on {} run {run_id}", run.state),
        );
    }
    let person = person_of_step(store, run, name, i64::MAX)?.filter(|p| !p.is(&me.person));
    if let Some(person) = person.filter(|_| register_of(store).is_ok_and(|r| !me.is(&r, &run.by))) {
        return fail(ErrorCode::NotAllowed, format!("the step \"{name}\" is opened by the one who started the run, or by {}", person.text()));
    }
    if st
        .pieces
        .values()
        .any(|p| p.run == run_id && p.name == name && p.state != "dropped" && p.state != "done")
    {
        return fail(
            ErrorCode::Exists,
            format!("piece '{name}' is already open on run {run_id}"),
        );
    }
    // The order of the phases: a phase waits until the phases before it are done.
    let target_phase = phase_of(name);
    let phases = phases_of(store, run)?;
    let spec = phases.iter().find(|ph| ph.name == target_phase);
    for dep in spec.map(|s| s.after.as_slice()).unwrap_or_default() {
        let dep_pieces: Vec<&PieceRecord> = st.pieces.values().filter(|p| p.run == run_id && phase_of(&p.name) == dep).collect();
        let dep_done = !dep_pieces.is_empty()
            && dep_pieces
                .iter()
                .all(|p| matches!(p.state.as_str(), "done" | "accepted" | "closed") || matches!(p.verdict.as_deref(), Some("yes" | "accepted" | "worked")));
        if !dep_done {
            return fail(ErrorCode::Waits, format!("phase '{target_phase}' waits on upstream phase '{dep}' to finish first"));
        }
    }
    meanings_first(store, run, name, &format!("opening the piece \"{name}\""))?;
    // A name that fits no phase is no way around the order either.
    if spec.is_none() && !phases.is_empty() {
        let names: Vec<&str> = phases.iter().map(|ph| ph.name.as_str()).collect();
        return fail(ErrorCode::Unknown, format!("the Playbook \"{}\" has no phase \"{target_phase}\"; its phases: {}", run.playbook, names.join(", ")));
    }
    let mut payload = BTreeMap::new();
    payload.insert("run".to_string(), record_id_val(run_id)?);
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(it) = item {
        payload.insert("item".to_string(), Value::Text(it.to_string()));
    }
    let ev = append_ledger(store, RUNS_LOG, "piece-open", payload, &[signer], now_ms())?;
    Ok(PieceRecord {
        id: ev.id,
        run: run_id.to_string(),
        name: name.to_string(),
        item: item.map(|s| s.to_string()),
        state: "open".to_string(),
        by: ev.who,
        at: ev.at,
        check_met: None,
        verdict: None,
        judged_by: None,
        judged_at: None,
        judged_why: None,
        notes: Vec::new(),
    })
}

pub fn piece_note(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    kind: &str,
    text: &str,
) -> Result<PieceRecord> {
    let me = worker(store, signer)?;
    let pre = load_runs_state(store)?;
    let Some(piece) = pre.pieces.get(piece_id) else {
        return fail(ErrorCode::Unknown, format!("unknown piece {piece_id}"));
    };
    if kind == "piece-return" {
        needs_answer(store, &me, &pre, piece, "sent back")?;
    }
    if kind == "piece-note" && text.trim().is_empty() {
        return fail(ErrorCode::Usage, "a note needs its text: piece note PIECE TEXT");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert("text".to_string(), content_id_val(&cid)?);
    append_ledger(store, RUNS_LOG, kind, payload, &[signer], now_ms())?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn piece_check(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    met: bool,
    note: Option<&str>,
) -> Result<PieceRecord> {
    let me = worker(store, signer)?;
    let pre = load_runs_state(store)?;
    let Some(piece) = pre.pieces.get(piece_id) else {
        return fail(ErrorCode::Unknown, format!("unknown piece {piece_id}"));
    };
    // An AI actor: the owner gave it a place, and with it the steps of that place, whoever opened
    // the piece. Any other step it does not hand in.
    let run = pre.runs.get(&piece.run);
    if let Some(run) = run.filter(|_| register_of(store).is_ok_and(|r| r.actor_of(&me.key).is_some())) {
        its_own_step(store, &me.key, run, &piece.name, i64::MAX)?;
    }
    needs_answer(store, &me, &pre, piece, "checked")?;
    if let Some(run) = pre.runs.get(&piece.run).filter(|_| met) {
        meanings_first(store, run, &piece.name, &format!("handing in the piece \"{}\"", piece.name))?;
    }
    let mut payload = BTreeMap::new();
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert("met".to_string(), Value::Bool(met));
    if let Some(n) = note {
        let cid = put_text_content(store, n)?;
        payload.insert("note".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, RUNS_LOG, "piece-check", payload, &[signer], now_ms())?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn piece_judge(
    store: &mut Store,
    signer: &KeySigner,
    piece_id: &str,
    yes: bool,
    note: Option<&str>,
) -> Result<PieceRecord> {
    let me = caller(store, signer)?;
    let pre = load_runs_state(store)?;
    let piece = pre.pieces.get(piece_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })?;
    needs_answer(store, &me, &pre, piece, "judged")?;
    if piece.state == "approved" || piece.state == "refused" {
        return fail(
            ErrorCode::Exists,
            format!("piece {piece_id} is already {}", piece.state),
        );
    }
    if let Some(run) = pre.runs.get(&piece.run).filter(|_| yes) {
        meanings_first(store, run, &piece.name, &format!("the yes for the piece \"{}\"", piece.name))?;
    }
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text("judgment".to_string()));
    payload.insert("piece".to_string(), record_id_val(piece_id)?);
    payload.insert(
        "answer".to_string(),
        Value::Text(if yes { "yes" } else { "no" }.to_string()),
    );
    if let Some(n) = note {
        let cid = put_text_content(store, n)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(
        store,
        RUNS_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    let st = load_runs_state(store)?;
    st.pieces.get(piece_id).cloned().ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown piece {piece_id}"),
        )
    })
}

pub fn artifact_save(
    store: &mut Store,
    signer: &KeySigner,
    file_path: &Path,
    name: Option<&str>,
    run_id: Option<&str>,
    item: Option<&str>,
) -> Result<ArtifactRecord> {
    worker(store, signer)?;
    let bytes = std::fs::read(file_path).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("cannot read {}: {e}", file_path.display()),
        )
    })?;
    let size = bytes.len();
    let content_id = content::put_bytes(&mut store.files, &bytes)?;
    store.files.flush()?;
    let label = name
        .map(|s| s.to_string())
        .or_else(|| {
            file_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "artifact".to_string());

    let mut payload = BTreeMap::new();
    payload.insert("content".to_string(), content_id_val(&content_id)?);
    payload.insert("name".to_string(), Value::Text(label.clone()));
    payload.insert("size".to_string(), Value::Int(size as i64));
    if let Some(rid) = run_id {
        payload.insert("run".to_string(), record_id_val(rid)?);
    }
    if let Some(it) = item {
        payload.insert("item".to_string(), Value::Text(it.to_string()));
    }
    let ev = append_ledger(
        store,
        RUNS_LOG,
        "artifact-save",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(ArtifactRecord {
        id: ev.id,
        content_id,
        name: label,
        run: run_id.map(|s| s.to_string()),
        item: item.map(|s| s.to_string()),
        by: ev.who,
        at: ev.at,
        size,
    })
}

pub fn playbook_score(store: &Store, playbook: &str) -> Result<PlaybookScore> {
    let st = load_runs_state(store)?;
    let mut total = 0usize;
    let mut closed = 0usize;
    let mut dropped = 0usize;
    let mut yes = 0usize;
    let mut no = 0usize;
    for r in st.runs.values() {
        if r.playbook != playbook {
            continue;
        }
        total += 1;
        if r.state == "closed" {
            closed += 1;
        } else if r.state == "dropped" {
            dropped += 1;
        }
        for p in &r.pieces {
            match p.verdict.as_deref() {
                Some("yes") => yes += 1,
                Some("no") => no += 1,
                _ => {}
            }
        }
    }
    Ok(PlaybookScore {
        playbook: playbook.to_string(),
        total_runs: total,
        closed_runs: closed,
        dropped_runs: dropped,
        pieces_judged_yes: yes,
        pieces_judged_no: no,
    })
}
