use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_ledger, record_id_val,
    value_to_content_id, value_to_record_id,
};
use orchard_core::store::Store;
use orchard_governance::gate::worker;
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use serde::Serialize;

pub const SESSIONS_LOG: &str = "sessions";

#[derive(Debug, Clone, Serialize)]
pub struct SessionEvent {
    pub id: String,
    pub kind: String,
    pub by: String,
    pub at: i64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionRecord {
    pub id: String,
    pub actor: String,
    pub grant: Option<String>,
    pub state: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub events: Vec<SessionEvent>,
}

pub fn load_sessions(store: &Store) -> Result<Vec<SessionRecord>> {
    let entries = read_ledger(store, SESSIONS_LOG)?;
    let mut sessions: BTreeMap<String, SessionRecord> = BTreeMap::new();

    for ev in entries {
        match ev.kind.as_str() {
            "session-start" => {
                let grant = ev.payload.get("grant").and_then(value_to_record_id);
                let actor = ev
                    .payload
                    .get("actor")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| ev.who.clone());
                let detail = ev
                    .payload
                    .get("detail")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                sessions.insert(
                    ev.id.clone(),
                    SessionRecord {
                        id: ev.id.clone(),
                        actor,
                        grant,
                        state: "open".to_string(),
                        started_at: ev.at,
                        ended_at: None,
                        events: vec![SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail,
                        }],
                    },
                );
            }
            "session-end" => {
                if let Some(sid) = ev.payload.get("session").and_then(value_to_record_id) {
                    if let Some(s) = sessions.get_mut(&sid) {
                        s.state = "ended".to_string();
                        s.ended_at = Some(ev.at);
                        s.events.push(SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail: None,
                        });
                    }
                }
            }
            "session-helper" | "session-ask" | "session-hand" => {
                if let Some(sid) = ev.payload.get("session").and_then(value_to_record_id) {
                    let detail = ev
                        .payload
                        .get("detail")
                        .and_then(value_to_content_id)
                        .and_then(|cid| get_text_content(store, &cid));
                    if let Some(s) = sessions.get_mut(&sid) {
                        s.events.push(SessionEvent {
                            id: ev.id,
                            kind: ev.kind,
                            by: ev.who,
                            at: ev.at,
                            detail,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    Ok(sessions.into_values().collect())
}

/// Enforces default-deny on `actors.own_tools` from the store rulebook.
/// An empty list denies all own tools (`own-not-allowed`); only explicitly
/// listed tool names (or `"*"`) are permitted.
pub fn check_own_tool_allowed(store: &Store, tool: &str) -> Result<()> {
    let reg = orchard_core::registry::load_checked_register(
        &store.records,
        &store.id,
        &store.genesis.owner,
    )?;
    let rules = orchard_core::rulebook::load_checked_rules(&store.records, &store.id, &reg)?;
    let allowed: Vec<String> = rules
        .get("actors.own_tools")
        .and_then(|v| v.as_list())
        .map(|items| {
            items
                .iter()
                .filter_map(|it| it.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if allowed.is_empty() || (!allowed.iter().any(|a| a == "*" || a == tool)) {
        return fail(
            ErrorCode::NotAllowed,
            format!("own-not-allowed: tool '{tool}' is not in actors.own_tools"),
        );
    }
    Ok(())
}

fn is_actor(store: &Store, key: &str) -> Result<bool> {
    Ok(register_of(store)?.get(key).is_some_and(|k| k.kind == "actor"))
}

pub fn session_event(
    store: &mut Store,
    signer: &KeySigner,
    event_type: &str,
    session_id: Option<&str>,
    grant_id: Option<&str>,
    detail: Option<&str>,
) -> Result<SessionEvent> {
    let me = worker(store, signer)?;
    let kind = match event_type {
        "start" | "session-start" => "session-start",
        "end" | "session-end" => "session-end",
        "helper" | "session-helper" => "session-helper",
        "ask" | "session-ask" => "session-ask",
        "hand" | "session-hand" => "session-hand",
        "own-tool" | "pre-tool" => {
            let tool = detail.unwrap_or("").trim();
            if tool.is_empty() {
                return fail(ErrorCode::Usage, "own-tool event requires tool name in detail");
            }
            check_own_tool_allowed(store, tool)?;
            "session-helper"
        }
        _ => {
            return fail(
                ErrorCode::Usage,
                "session event type must be start, end, helper, ask, hand, or own-tool",
            )
        }
    };
    if let Some(sid) = session_id.filter(|_| kind != "session-start") {
        let Some(s) = load_sessions(store)?.into_iter().find(|s| s.id == sid) else {
            return fail(ErrorCode::Unknown, format!("unknown session {sid}"));
        };
        // Its own actor, or the builder behind it; the owner and an admin may end it.
        let builder = me.key == s.actor || (!is_actor(store, &me.key)? && me.is(&register_of(store)?, &s.actor));
        if !builder && !(kind == "session-end" && me.top()) {
            return fail(ErrorCode::NotAllowed, "a session is written by its own AI actor or the builder behind it; the owner or an admin may end it");
        }
    }
    let mut payload = BTreeMap::new();
    if let Some(sid) = session_id {
        payload.insert("session".to_string(), record_id_val(sid)?);
    }
    if let Some(gid) = grant_id {
        payload.insert("grant".to_string(), record_id_val(gid)?);
    }
    payload.insert("actor".to_string(), Value::Text(signer.key_id.clone()));
    if let Some(d) = detail {
        let cid = put_text_content(store, d)?;
        payload.insert("detail".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SESSIONS_LOG, kind, payload, &[signer], now_ms())?;
    Ok(SessionEvent {
        id: ev.id,
        kind: kind.to_string(),
        by: ev.who,
        at: ev.at,
        detail: detail.map(|s| s.to_string()),
    })
}
