use std::collections::{BTreeMap, BTreeSet};

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_ledger, record_id_val,
    value_to_content_id, value_to_record_id,
};
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::Store;
use orchard_governance::people::{load_people_state, PeopleState};
use orchard_governance::signing::{append_ledger, live_key};
use serde::Serialize;

pub const ITEMS_LOG: &str = "items";

#[derive(Debug, Clone, Serialize)]
pub struct WorkItem {
    pub id: String,
    pub kind: String, // "goal" | "item"
    pub title: String,
    pub text: String,
    pub giver: String,
    pub receiver: String,
    pub above: Option<String>,
    pub state: String, // open | given | asked | planned | started | handed | returned | done | declined | refused | ended | met | dropped | replaced
    pub result: Option<String>,
    pub reason: Option<String>,
    pub replaced_by: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainLink {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub state: String,
    pub giver: String,
    pub receiver: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BoardView {
    pub person: String,
    pub backlog: Vec<WorkItem>,
    pub planned: Vec<WorkItem>,
    pub in_progress: Vec<WorkItem>,
    pub in_review: Vec<WorkItem>,
    pub done: Vec<WorkItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CyclesReport {
    pub goals_open: usize,
    pub goals_closed: usize,
    pub items_open: usize,
    pub items_done: usize,
    pub items_asked: usize,
    pub items_handed: usize,
    pub total_events: usize,
}

/// An item goes to a builder who is on. Before any builder was added, every person of the
/// register stands for one; the owner always does.
fn live_receiver(store: &Store, people: &PeopleState, person: &str) -> Result<()> {
    match people.builders.get(person) {
        Some(b) if b.off => return fail(ErrorCode::NotAllowed, format!("the builder \"{person}\" is switched off")),
        Some(_) => return Ok(()),
        None if person == people.owner => return Ok(()),
        None => {}
    }
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    if people.builders.is_empty() && register.persons_with(|_| true).contains(person) {
        return Ok(());
    }
    fail(ErrorCode::Unknown, format!("\"{person}\" is not a builder; an item goes to a builder (orchard builder list)"))
}

fn person_of_key(store: &Store, key_id: &str) -> Result<String> {
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let k = reg.get(key_id).ok_or_else(|| {
        OrchardError::new(
            ErrorCode::NotAllowed,
            format!("key '{key_id}' is not registered in this store"),
        )
    })?;
    if k.revoked || k.kind != "person" {
        return fail(
            ErrorCode::NotAllowed,
            format!("key '{key_id}' is not an active person key"),
        );
    }
    live_key(store, key_id)?;
    Ok(k.person.clone())
}

fn is_live_state(state: &str) -> bool {
    matches!(
        state,
        "open" | "given" | "asked" | "planned" | "started" | "handed" | "returned"
    )
}

fn title_from_text(title: Option<&str>, text: &str) -> Result<String> {
    let candidate = title
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| {
            text.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("")
                .to_string()
        });
    if candidate.is_empty() {
        return fail(ErrorCode::Usage, "item or goal text/title cannot be empty");
    }
    Ok(candidate.chars().take(80).collect())
}

pub fn load_items(store: &Store) -> Result<BTreeMap<String, WorkItem>> {
    let mut items: BTreeMap<String, WorkItem> = BTreeMap::new();
    for ev in read_ledger(store, ITEMS_LOG)? {
        match ev.kind.as_str() {
            "goal-set" | "item-add" | "item-give" | "item-ask" => {
                let kind = if ev.kind == "goal-set" { "goal" } else { "item" }.to_string();
                let title = ev
                    .payload
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let text = ev
                    .payload
                    .get("text")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid))
                    .unwrap_or_default();
                let giver = ev
                    .payload
                    .get("giver")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| ev.who.clone());
                let receiver = ev
                    .payload
                    .get("to")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| giver.clone());
                let above = ev.payload.get("above").and_then(value_to_record_id);
                let state = match ev.kind.as_str() {
                    "goal-set" => "open",
                    "item-ask" => "asked",
                    _ => "given",
                }
                .to_string();
                items.insert(
                    ev.id.clone(),
                    WorkItem {
                        id: ev.id,
                        kind,
                        title,
                        text,
                        giver,
                        receiver,
                        above,
                        state,
                        result: None,
                        reason: None,
                        replaced_by: None,
                        created_at: ev.at,
                        updated_at: ev.at,
                    },
                );
            }
            "goal-close" => {
                if let Some(gid) = ev.payload.get("goal").and_then(value_to_record_id) {
                    let how = ev
                        .payload
                        .get("how")
                        .and_then(|v| v.as_str())
                        .unwrap_or("met")
                        .to_string();
                    let why = ev
                        .payload
                        .get("why")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(g) = items.get_mut(&gid) {
                        g.state = how.clone();
                        g.reason = why;
                        g.updated_at = ev.at;
                    }
                    if how == "dropped" {
                        let to_end: Vec<String> = items
                            .values()
                            .filter(|it| it.above.as_deref() == Some(gid.as_str()) && is_live_state(&it.state))
                            .map(|it| it.id.clone())
                            .collect();
                        for cid in to_end {
                            if let Some(child) = items.get_mut(&cid) {
                                child.state = "ended".to_string();
                                child.updated_at = ev.at;
                            }
                        }
                    }
                }
            }
            "goal-replace" => {
                if let Some(old_gid) = ev.payload.get("goal").and_then(value_to_record_id) {
                    let title = ev
                        .payload
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let text = ev
                        .payload
                        .get("text")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid))
                        .unwrap_or_default();
                    let giver = ev
                        .payload
                        .get("giver")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| ev.who.clone());
                    let why = ev
                        .payload
                        .get("why")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    let new_id = ev.id.clone();
                    if let Some(old_g) = items.get_mut(&old_gid) {
                        old_g.state = "replaced".to_string();
                        old_g.replaced_by = Some(new_id.clone());
                        old_g.reason = why;
                        old_g.updated_at = ev.at;
                    }
                    // Move open direct children under the new goal
                    for child in items.values_mut() {
                        if child.above.as_deref() == Some(old_gid.as_str()) && is_live_state(&child.state) {
                            child.above = Some(new_id.clone());
                            child.updated_at = ev.at;
                        }
                    }
                    items.insert(
                        new_id.clone(),
                        WorkItem {
                            id: new_id,
                            kind: "goal".to_string(),
                            title,
                            text,
                            giver: giver.clone(),
                            receiver: giver,
                            above: None,
                            state: "open".to_string(),
                            result: None,
                            reason: None,
                            replaced_by: None,
                            created_at: ev.at,
                            updated_at: ev.at,
                        },
                    );
                }
            }
            "item-agree" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    let ans = ev.payload.get("answer").and_then(|v| v.as_str()).unwrap_or("no");
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = if ans == "yes" { "given" } else { "refused" }.to_string();
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-plan" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "planned".to_string();
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-start" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "started".to_string();
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-hand" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    let res = ev
                        .payload
                        .get("result")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "handed".to_string();
                        it.result = res;
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-accept" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "done".to_string();
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-return" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    let changes = ev
                        .payload
                        .get("changes")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "returned".to_string();
                        it.reason = changes;
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-decline" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    let why = ev
                        .payload
                        .get("why")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "declined".to_string();
                        it.reason = why;
                        it.updated_at = ev.at;
                    }
                }
            }
            "item-end" => {
                if let Some(iid) = ev.payload.get("item").and_then(value_to_record_id) {
                    let why = ev
                        .payload
                        .get("why")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(it) = items.get_mut(&iid) {
                        it.state = "ended".to_string();
                        it.reason = why;
                        it.updated_at = ev.at;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(items)
}

pub fn goal_set(
    store: &mut Store,
    signer: &KeySigner,
    title: Option<&str>,
    text: &str,
) -> Result<WorkItem> {
    let giver = person_of_key(store, &signer.key_id)?;
    let t = title_from_text(title, text)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("title".to_string(), Value::Text(t.clone()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    payload.insert("giver".to_string(), Value::Text(giver.clone()));
    let ev = append_ledger(store, ITEMS_LOG, "goal-set", payload, &[signer], now_ms())?;
    Ok(WorkItem {
        id: ev.id,
        kind: "goal".to_string(),
        title: t,
        text: text.to_string(),
        giver: giver.clone(),
        receiver: giver,
        above: None,
        state: "open".to_string(),
        result: None,
        reason: None,
        replaced_by: None,
        created_at: ev.at,
        updated_at: ev.at,
    })
}

pub fn goal_close(
    store: &mut Store,
    signer: &KeySigner,
    goal_id: &str,
    how: &str,
    why: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    if how != "met" && how != "dropped" {
        return fail(ErrorCode::Usage, "goal close how must be 'met' or 'dropped'");
    }
    let items = load_items(store)?;
    let g = items.get(goal_id).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!("unknown goal '{goal_id}'"))
    })?;
    if g.kind != "goal" {
        return fail(ErrorCode::Usage, format!("'{goal_id}' is an item, not a goal"));
    }
    if g.state != "open" {
        return fail(ErrorCode::Stale, format!("goal '{goal_id}' is already {}", g.state));
    }
    if g.giver != me {
        return fail(ErrorCode::NotAllowed, "only the setter of a goal can close it");
    }
    let mut payload = BTreeMap::new();
    payload.insert("goal".to_string(), record_id_val(goal_id)?);
    payload.insert("how".to_string(), Value::Text(how.to_string()));
    if let Some(w) = why {
        let cid = put_text_content(store, w)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, ITEMS_LOG, "goal-close", payload, &[signer], now_ms())?;
    load_items(store)?
        .remove(goal_id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "goal missing after close"))
}

pub fn goal_replace(
    store: &mut Store,
    signer: &KeySigner,
    goal_id: &str,
    title: Option<&str>,
    text: &str,
    why: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    let items = load_items(store)?;
    let g = items.get(goal_id).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!("unknown goal '{goal_id}'"))
    })?;
    if g.kind != "goal" || g.state != "open" {
        return fail(ErrorCode::Stale, format!("goal '{goal_id}' is not an open goal"));
    }
    if g.giver != me {
        return fail(ErrorCode::NotAllowed, "only the setter of a goal can replace it");
    }
    let t = title_from_text(title, text)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("goal".to_string(), record_id_val(goal_id)?);
    payload.insert("title".to_string(), Value::Text(t));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    payload.insert("giver".to_string(), Value::Text(me));
    if let Some(w) = why {
        let wcid = put_text_content(store, w)?;
        payload.insert("why".to_string(), content_id_val(&wcid)?);
    }
    let ev = append_ledger(store, ITEMS_LOG, "goal-replace", payload, &[signer], now_ms())?;
    load_items(store)?
        .remove(&ev.id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "replacement goal missing"))
}

fn validate_above(items: &BTreeMap<String, WorkItem>, me: &str, above: Option<&str>) -> Result<Option<String>> {
    let Some(aid) = above else {
        return Ok(None);
    };
    let parent = items.get(aid).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!("unknown parent item/goal '{aid}'"))
    })?;
    if parent.receiver != me && parent.giver != me {
        return fail(
            ErrorCode::NotAllowed,
            format!("parent '{aid}' is not held by '{me}'"),
        );
    }
    if !is_live_state(&parent.state) {
        return fail(
            ErrorCode::NotAllowed,
            format!("parent '{aid}' is {} and cannot take new child items", parent.state),
        );
    }
    Ok(Some(aid.to_string()))
}

pub fn item_add(
    store: &mut Store,
    signer: &KeySigner,
    title: Option<&str>,
    text: &str,
    above: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    let items = load_items(store)?;
    let above_id = validate_above(&items, &me, above)?;
    let t = title_from_text(title, text)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("title".to_string(), Value::Text(t.clone()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    payload.insert("giver".to_string(), Value::Text(me.clone()));
    payload.insert("to".to_string(), Value::Text(me.clone()));
    if let Some(ref a) = above_id {
        payload.insert("above".to_string(), record_id_val(a)?);
    }
    let ev = append_ledger(store, ITEMS_LOG, "item-add", payload, &[signer], now_ms())?;
    Ok(WorkItem {
        id: ev.id,
        kind: "item".to_string(),
        title: t,
        text: text.to_string(),
        giver: me.clone(),
        receiver: me,
        above: above_id,
        state: "given".to_string(),
        result: None,
        reason: None,
        replaced_by: None,
        created_at: ev.at,
        updated_at: ev.at,
    })
}

pub fn item_give(
    store: &mut Store,
    signer: &KeySigner,
    to_person: &str,
    title: Option<&str>,
    text: &str,
    above: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    if to_person == me {
        return fail(ErrorCode::Usage, "use 'item add' for an item of your own");
    }
    let people = load_people_state(store)?;
    live_receiver(store, &people, to_person)?;
    if !people.reports_of(&me).iter().any(|r| r == to_person) {
        return fail(
            ErrorCode::NotAllowed,
            format!("\"{to_person}\" does not report to you directly; give the item to the builder in between, who passes it on"),
        );
    }
    let items = load_items(store)?;
    let above_id = validate_above(&items, &me, above)?;
    let t = title_from_text(title, text)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("title".to_string(), Value::Text(t.clone()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    payload.insert("giver".to_string(), Value::Text(me.clone()));
    payload.insert("to".to_string(), Value::Text(to_person.to_string()));
    if let Some(ref a) = above_id {
        payload.insert("above".to_string(), record_id_val(a)?);
    }
    let ev = append_ledger(store, ITEMS_LOG, "item-give", payload, &[signer], now_ms())?;
    Ok(WorkItem {
        id: ev.id,
        kind: "item".to_string(),
        title: t,
        text: text.to_string(),
        giver: me,
        receiver: to_person.to_string(),
        above: above_id,
        state: "given".to_string(),
        result: None,
        reason: None,
        replaced_by: None,
        created_at: ev.at,
        updated_at: ev.at,
    })
}

pub fn item_ask(
    store: &mut Store,
    signer: &KeySigner,
    to_person: &str,
    title: Option<&str>,
    text: &str,
    above: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    if to_person == me {
        return fail(ErrorCode::Usage, "use 'item add' for an item of your own");
    }
    let people = load_people_state(store)?;
    live_receiver(store, &people, to_person)?;
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let rules = load_checked_rules(&store.records, &store.id, &reg)?;
    let crossing = match rules.get("items.cross_team_ask").and_then(Value::as_str) {
        Some("all") => true,
        Some("directors") => matches!(people.word_of(to_person), "director" | "manager" | "lead"),
        _ => false,
    };
    let one_team = people.is_on(&me) && people.is_on(to_person) && !people.teams_of(&me).is_disjoint(&people.teams_of(to_person));
    if !one_team && !crossing {
        return fail(
            ErrorCode::NotAllowed,
            format!("\"{to_person}\" is not in a team of yours; ask a builder of your own team, ask your manager, or set items.cross_team_ask=directors"),
        );
    }

    let items = load_items(store)?;
    let above_id = validate_above(&items, &me, above)?;
    let t = title_from_text(title, text)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("title".to_string(), Value::Text(t.clone()));
    payload.insert("text".to_string(), content_id_val(&cid)?);
    payload.insert("giver".to_string(), Value::Text(me.clone()));
    payload.insert("to".to_string(), Value::Text(to_person.to_string()));
    if let Some(ref a) = above_id {
        payload.insert("above".to_string(), record_id_val(a)?);
    }
    let ev = append_ledger(store, ITEMS_LOG, "item-ask", payload, &[signer], now_ms())?;
    Ok(WorkItem {
        id: ev.id,
        kind: "item".to_string(),
        title: t,
        text: text.to_string(),
        giver: me,
        receiver: to_person.to_string(),
        above: above_id,
        state: "asked".to_string(),
        result: None,
        reason: None,
        replaced_by: None,
        created_at: ev.at,
        updated_at: ev.at,
    })
}

pub fn item_agree(
    store: &Store,
    signer: &KeySigner,
    item_id: &str,
    answer: &str,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    if answer != "yes" && answer != "no" {
        return fail(ErrorCode::Usage, "item agree answer must be 'yes' or 'no'");
    }
    let items = load_items(store)?;
    let it = items.get(item_id).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!("unknown item '{item_id}'"))
    })?;
    if it.receiver != me {
        return fail(ErrorCode::NotAllowed, "only the receiver of an ask can agree yes or no");
    }
    if it.state != "asked" {
        return fail(ErrorCode::Stale, format!("item '{item_id}' is in state '{}', not 'asked'", it.state));
    }
    let mut payload = BTreeMap::new();
    payload.insert("item".to_string(), record_id_val(item_id)?);
    payload.insert("answer".to_string(), Value::Text(answer.to_string()));
    append_ledger(store, ITEMS_LOG, "item-agree", payload, &[signer], now_ms())?;
    load_items(store)?
        .remove(item_id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "item missing after agree"))
}

pub fn item_transition(
    store: &mut Store,
    signer: &KeySigner,
    item_id: &str,
    action: &str,
    note: Option<&str>,
) -> Result<WorkItem> {
    let me = person_of_key(store, &signer.key_id)?;
    let items = load_items(store)?;
    let it = items.get(item_id).ok_or_else(|| {
        OrchardError::new(ErrorCode::Unknown, format!("unknown item '{item_id}'"))
    })?;
    if it.kind == "goal" {
        return fail(ErrorCode::Usage, "use 'goal close' or 'goal replace' on a goal");
    }
    let mut payload = BTreeMap::new();
    payload.insert("item".to_string(), record_id_val(item_id)?);
    let kind = match action {
        "plan" => {
            if it.receiver != me {
                return fail(ErrorCode::NotAllowed, "only the receiver can plan an item");
            }
            if !matches!(it.state.as_str(), "given" | "returned") {
                return fail(ErrorCode::Stale, format!("cannot plan item in state '{}'", it.state));
            }
            "item-plan"
        }
        "start" => {
            if it.receiver != me {
                return fail(ErrorCode::NotAllowed, "only the receiver can start an item");
            }
            if !matches!(it.state.as_str(), "given" | "planned" | "returned") {
                return fail(ErrorCode::Stale, format!("cannot start item in state '{}'", it.state));
            }
            "item-start"
        }
        "hand" => {
            if it.receiver != me {
                return fail(ErrorCode::NotAllowed, "only the receiver can hand in an item");
            }
            if !matches!(it.state.as_str(), "given" | "planned" | "started" | "returned") {
                return fail(ErrorCode::Stale, format!("cannot hand in item in state '{}'", it.state));
            }
            let res_text = note.unwrap_or("completed");
            let cid = put_text_content(store, res_text)?;
            payload.insert("result".to_string(), content_id_val(&cid)?);
            "item-hand"
        }
        "accept" => {
            if it.giver != me {
                return fail(ErrorCode::NotAllowed, "only the giver can accept an item");
            }
            if it.state != "handed" {
                return fail(ErrorCode::Stale, format!("cannot accept item in state '{}'; it must be handed first", it.state));
            }
            "item-accept"
        }
        "return" => {
            if it.giver != me {
                return fail(ErrorCode::NotAllowed, "only the giver can return an item");
            }
            if it.state != "handed" {
                return fail(ErrorCode::Stale, format!("cannot return item in state '{}'", it.state));
            }
            let ch = note.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                OrchardError::new(ErrorCode::NoReason, "item return requires --reason / changes text")
            })?;
            let cid = put_text_content(store, ch)?;
            payload.insert("changes".to_string(), content_id_val(&cid)?);
            "item-return"
        }
        "decline" => {
            if it.receiver != me {
                return fail(ErrorCode::NotAllowed, "only the receiver can decline an item");
            }
            let why = note.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                OrchardError::new(ErrorCode::NoReason, "item decline requires --reason")
            })?;
            let cid = put_text_content(store, why)?;
            payload.insert("why".to_string(), content_id_val(&cid)?);
            "item-decline"
        }
        "end" => {
            if it.giver != me {
                return fail(ErrorCode::NotAllowed, "only the giver can end an item");
            }
            let why = note.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                OrchardError::new(ErrorCode::NoReason, "item end requires --reason")
            })?;
            let cid = put_text_content(store, why)?;
            payload.insert("why".to_string(), content_id_val(&cid)?);
            "item-end"
        }
        _ => return fail(ErrorCode::Usage, format!("unknown item action '{action}'")),
    };
    append_ledger(store, ITEMS_LOG, kind, payload, &[signer], now_ms())?;
    load_items(store)?
        .remove(item_id)
        .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "item missing after update"))
}

pub fn item_chain(store: &Store, item_id: &str) -> Result<Vec<ChainLink>> {
    let items = load_items(store)?;
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cur = Some(item_id.to_string());
    while let Some(id) = cur {
        if !visited.insert(id.clone()) {
            break;
        }
        let it = items.get(&id).ok_or_else(|| {
            OrchardError::new(ErrorCode::Unknown, format!("unknown item '{id}'"))
        })?;
        chain.push(ChainLink {
            id: it.id.clone(),
            kind: it.kind.clone(),
            title: it.title.clone(),
            state: it.state.clone(),
            giver: it.giver.clone(),
            receiver: it.receiver.clone(),
        });
        cur = it.above.clone();
    }
    Ok(chain)
}

pub fn board_for(store: &Store, person: &str) -> Result<BoardView> {
    let items = load_items(store)?;
    let mut view = BoardView {
        person: person.to_string(),
        backlog: Vec::new(),
        planned: Vec::new(),
        in_progress: Vec::new(),
        in_review: Vec::new(),
        done: Vec::new(),
    };
    for it in items.into_values() {
        if it.receiver == person {
            match it.state.as_str() {
                "given" | "asked" | "returned" | "open" => view.backlog.push(it),
                "planned" => view.planned.push(it),
                "started" => view.in_progress.push(it),
                "done" | "met" => view.done.push(it),
                _ => {}
            }
        } else if it.giver == person && it.state == "handed" {
            view.in_review.push(it);
        }
    }
    Ok(view)
}

pub fn cycles_report(store: &Store) -> Result<CyclesReport> {
    let entries = read_ledger(store, ITEMS_LOG)?;
    let items = load_items(store)?;
    let mut goals_open = 0;
    let mut goals_closed = 0;
    let mut items_open = 0;
    let mut items_done = 0;
    let mut items_asked = 0;
    let mut items_handed = 0;
    for it in items.values() {
        if it.kind == "goal" {
            if it.state == "open" {
                goals_open += 1;
            } else {
                goals_closed += 1;
            }
        } else {
            match it.state.as_str() {
                "done" => items_done += 1,
                "asked" => {
                    items_asked += 1;
                    items_open += 1;
                }
                "handed" => {
                    items_handed += 1;
                    items_open += 1;
                }
                s if is_live_state(s) => items_open += 1,
                _ => {}
            }
        }
    }
    Ok(CyclesReport {
        goals_open,
        goals_closed,
        items_open,
        items_done,
        items_asked,
        items_handed,
        total_events: entries.len(),
    })
}
