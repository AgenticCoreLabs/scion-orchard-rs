use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_ledger, record_id_val,
    value_to_content_id, value_to_record_id,
};
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::{load_checked_rules, rule_num};
use orchard_core::store::Store;
use orchard_governance::gate::{caller, worker, Caller};
use orchard_governance::people::load_people_state;
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use serde::Serialize;

pub const WORKSPACE_LOG: &str = "workspace";

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceEntry {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub content_id: String,
    pub text: Option<String>,
    pub owner: String,
    pub pinned: bool,
    pub deleted: bool,
    pub expired: bool,
    pub uses: i64,
    pub created_at: i64,
    pub updated_at: i64,
    /// The last use: a save, an edit, a pin, a restore, or its loading into a session.
    pub used_at: i64,
    /// When its keeping time ends (the setting `keep.days`); never while it is pinned.
    pub expires: Option<i64>,
}

pub fn load_workspace_entries(
    store: &Store,
    include_text: bool,
) -> Result<Vec<WorkspaceEntry>> {
    let entries = read_ledger(store, WORKSPACE_LOG)?;
    let mut map: BTreeMap<String, WorkspaceEntry> = BTreeMap::new();

    for ev in entries {
        match ev.kind.as_str() {
            "workspace-save" => {
                let kind = ev
                    .payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("draft")
                    .to_string();
                let title = ev
                    .payload
                    .get("title")
                    .or_else(|| ev.payload.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let content_id = ev
                    .payload
                    .get("content")
                    .and_then(value_to_content_id)
                    .unwrap_or_default();
                let text = if include_text && !content_id.is_empty() {
                    get_text_content(store, &content_id)
                } else {
                    None
                };
                map.insert(
                    ev.id.clone(),
                    WorkspaceEntry {
                        id: ev.id,
                        kind,
                        title,
                        content_id,
                        text,
                        owner: ev.who,
                        pinned: false,
                        deleted: false,
                        expired: false,
                        uses: 0,
                        created_at: ev.at,
                        updated_at: ev.at,
                        used_at: ev.at,
                        expires: None,
                    },
                );
            }
            "workspace-edit" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    let content_id = ev.payload.get("content").and_then(value_to_content_id);
                    let title = ev
                        .payload
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(e) = map.get_mut(&eid) {
                        if let Some(cid) = content_id {
                            if include_text {
                                e.text = get_text_content(store, &cid);
                            }
                            e.content_id = cid;
                        }
                        if let Some(t) = title {
                            e.title = t;
                        }
                        e.used_at = ev.at;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-delete" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.deleted = true;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-restore" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.deleted = false;
                        e.expired = false;
                        e.used_at = ev.at;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-pin" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    let off = ev
                        .payload
                        .get("off")
                        .and_then(|v| v.as_bool())
                        .unwrap_or_else(|| ev.payload.get("on").and_then(|v| v.as_bool()) == Some(false));
                    if let Some(e) = map.get_mut(&eid) {
                        e.pinned = !off;
                        e.used_at = ev.at;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-use" => {
                if let Some(eid) = ev.payload.get("entry").and_then(value_to_record_id) {
                    if let Some(e) = map.get_mut(&eid) {
                        e.uses += 1;
                        e.used_at = ev.at;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-expire" => {
                let named = ev.payload.get("entries").and_then(Value::as_list).into_iter().flatten().chain(ev.payload.get("entry"));
                for id in named.filter_map(value_to_record_id) {
                    if let Some(e) = map.get_mut(&id) {
                        e.expired = true;
                        e.updated_at = ev.at;
                    }
                }
            }
            "workspace-handover" => {
                let from = ev.payload.get("from").and_then(|v| v.as_str()).unwrap_or("");
                let to = ev.payload.get("to").and_then(|v| v.as_str()).unwrap_or("");
                if !from.is_empty() && !to.is_empty() {
                    for e in map.values_mut() {
                        if e.owner == from {
                            e.owner = to.to_string();
                            e.updated_at = ev.at;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let keep = keep_ms(store)?;
    let now = now_ms();
    for e in map.values_mut() {
        e.expires = (!e.pinned).then_some(e.used_at + keep);
        e.expired = e.expired || e.expires.is_some_and(|t| now >= t);
    }
    Ok(map.into_values().collect())
}

/// The setting `keep.days`, in milliseconds.
fn keep_ms(store: &Store) -> Result<i64> {
    let rules = load_checked_rules(&store.records, &store.id, &load_checked_register(&store.records, &store.id, &store.genesis.owner)?)?;
    Ok(rule_num(&rules, "keep.days") * 86_400_000)
}

fn entry_of(store: &Store, id: &str) -> Result<WorkspaceEntry> {
    match load_workspace_entries(store, false)?.into_iter().find(|e| e.id == id) {
        Some(e) => Ok(e),
        None => fail(ErrorCode::Unknown, format!("unknown workspace entry {id}")),
    }
}

/// A workspace is one person's own: they alone change it. An AI actor changes only what it
/// kept itself.
fn need_own(store: &Store, me: &Caller, e: &WorkspaceEntry) -> Result<()> {
    let register = register_of(store)?;
    let actor = register.get(&me.key).is_some_and(|k| k.kind == "actor");
    if !(if actor { e.owner == me.key } else { me.is(&register, &e.owner) }) {
        return fail(ErrorCode::NotAllowed, "this entry is in the workspace of somebody else; only its own builder changes it");
    }
    Ok(())
}

fn need_live(e: &WorkspaceEntry) -> Result<()> {
    if e.deleted {
        return fail(ErrorCode::Stale, "this entry is hidden; its builder brings it back first (orchard workspace restore)");
    }
    if e.expired {
        return fail(ErrorCode::Stale, "the keeping time of this entry ended; its builder brings it back first (orchard workspace restore)");
    }
    Ok(())
}

/// The entries whose keeping time ended and that no record moved to hidden yet: the own
/// ones, or for the owner and an admin those of everyone. `carry_out` writes the record.
pub fn workspace_expire(store: &Store, signer: &KeySigner, carry_out: bool) -> Result<Vec<WorkspaceEntry>> {
    let register = register_of(store)?;
    let me = caller(store, signer)?;
    let mut told = Vec::new();
    for ev in read_ledger(store, WORKSPACE_LOG)? {
        match ev.kind.as_str() {
            "workspace-expire" => told.extend(ev.payload.get("entries").and_then(Value::as_list).into_iter().flatten().chain(ev.payload.get("entry")).filter_map(value_to_record_id)),
            "workspace-restore" => {
                let back = ev.payload.get("entry").and_then(value_to_record_id);
                told.retain(|id| Some(id) != back.as_ref());
            }
            _ => {}
        }
    }
    let mut due = load_workspace_entries(store, false)?;
    due.retain(|e| e.expired && !e.deleted && !told.contains(&e.id) && (me.top() || me.is(&register, &e.owner)));
    if carry_out {
        for part in due.chunks(200) {
            let ids = part.iter().map(|e| record_id_val(&e.id)).collect::<Result<Vec<_>>>()?;
            append_ledger(store, WORKSPACE_LOG, "workspace-expire", BTreeMap::from([("entries".to_string(), Value::List(ids))]), &[signer], now_ms())?;
        }
    }
    Ok(due)
}

pub fn workspace_save(
    store: &mut Store,
    signer: &KeySigner,
    kind: &str,
    title: &str,
    text: &str,
) -> Result<WorkspaceEntry> {
    worker(store, signer)?;
    if text.is_empty() {
        return fail(ErrorCode::Usage, "text content is required");
    }
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("title".to_string(), Value::Text(title.to_string()));
    payload.insert("content".to_string(), content_id_val(&cid)?);
    let ev = append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-save",
        payload,
        &[signer],
        now_ms(),
    )?;
    Ok(WorkspaceEntry {
        id: ev.id,
        kind: kind.to_string(),
        title: title.to_string(),
        content_id: cid,
        text: Some(text.to_string()),
        owner: ev.who,
        pinned: false,
        deleted: false,
        expired: false,
        uses: 0,
        created_at: ev.at,
        updated_at: ev.at,
        used_at: ev.at,
        expires: Some(ev.at + keep_ms(store)?),
    })
}

pub fn workspace_edit(
    store: &mut Store,
    signer: &KeySigner,
    entry_id: &str,
    title: Option<&str>,
    text: &str,
) -> Result<WorkspaceEntry> {
    let me = worker(store, signer)?;
    let e = entry_of(store, entry_id)?;
    need_own(store, &me, &e)?;
    need_live(&e)?;
    let cid = put_text_content(store, text)?;
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    payload.insert("content".to_string(), content_id_val(&cid)?);
    if let Some(t) = title {
        payload.insert("title".to_string(), Value::Text(t.to_string()));
    }
    append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-edit",
        payload,
        &[signer],
        now_ms(),
    )?;
    let list = load_workspace_entries(store, true)?;
    list.into_iter().find(|e| e.id == entry_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown workspace entry {entry_id}"),
        )
    })
}

pub fn workspace_flag(
    store: &Store,
    signer: &KeySigner,
    entry_id: &str,
    kind: &str,
    off: bool,
) -> Result<WorkspaceEntry> {
    let me = worker(store, signer)?;
    let e = entry_of(store, entry_id)?;
    need_own(store, &me, &e)?;
    match kind {
        "workspace-pin" | "workspace-use" => need_live(&e)?,
        "workspace-restore" if !e.deleted && !e.expired => return fail(ErrorCode::Usage, "this entry is not hidden"),
        _ => {}
    }
    let mut payload = BTreeMap::new();
    payload.insert("entry".to_string(), record_id_val(entry_id)?);
    if kind == "workspace-pin" {
        payload.insert("off".to_string(), Value::Bool(off));
        payload.insert("on".to_string(), Value::Bool(!off));
    }
    append_ledger(store, WORKSPACE_LOG, kind, payload, &[signer], now_ms())?;
    let list = load_workspace_entries(store, false)?;
    list.into_iter().find(|e| e.id == entry_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown workspace entry {entry_id}"),
        )
    })
}

pub fn workspace_handover(
    store: &Store,
    signer: &KeySigner,
    from: &str,
    to: &str,
) -> Result<usize> {
    let me = caller(store, signer)?;
    let register = register_of(store)?;
    if !me.owner && !me.hr {
        return fail(ErrorCode::NotAllowed, "the hand-over of a workspace is signed by the owner, or by a key with the right hr");
    }
    if from.trim().is_empty() || to.trim().is_empty() {
        return fail(ErrorCode::Usage, "write it as: orchard workspace handover PERSON --to PERSON");
    }
    if me.is(&register, to) {
        return fail(ErrorCode::NotAllowed, "nobody hands a workspace over to themselves; the owner or another holder of the right hr signs it");
    }
    // Somebody who is still here keeps their own workspace.
    let person = register.person_of(from).unwrap_or(from);
    let off = load_people_state(store)?.builders.get(person).is_some_and(|b| b.off);
    let here = !off && register.keys.values().any(|k| k.person == person && !k.revoked);
    if here && !me.is(&register, from) {
        return fail(ErrorCode::NotAllowed, "a workspace is handed over only after its builder left (was switched off)");
    }
    let mut payload = BTreeMap::new();
    payload.insert("from".to_string(), Value::Text(from.to_string()));
    payload.insert("to".to_string(), Value::Text(to.to_string()));
    append_ledger(
        store,
        WORKSPACE_LOG,
        "workspace-handover",
        payload,
        &[signer],
        now_ms(),
    )?;
    let list = load_workspace_entries(store, false)?;
    Ok(list.iter().filter(|e| e.owner == to).count())
}
