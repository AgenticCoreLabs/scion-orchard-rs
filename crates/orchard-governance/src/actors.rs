use crate::gate::{caller, owner_or_admin};
use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, key_id_val, now_ms, put_text_content, read_ledger,
    record_id_val, value_to_content_id, value_to_key_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::Store;
use serde::Serialize;

use crate::rights::{access_check, clean_path, covers, own_view};
use crate::signing::append_ledger;

pub const ACTORS_LOG: &str = "actors";

#[derive(Debug, Clone, Serialize)]
pub struct ActorDef {
    pub id: String,
    pub name: String,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActorRecord {
    pub id: String,
    pub def: String,
    pub name: String,
    pub person: String,
    pub state: String,
    pub off: bool,
    pub line: String,
    pub added_at: i64,
    pub grant: Option<GrantRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantRecord {
    pub id: String,
    pub actor: String,
    pub by: String,
    pub at: i64,
    pub until: i64,
    pub folders: Option<Vec<String>>,
    pub points: Vec<String>,
    pub item: Option<String>,
    pub ended: bool,
    /// When it was ended or replaced, before its time was up.
    #[serde(skip)]
    pub ended_at: Option<i64>,
}

impl GrantRecord {
    /// Did this grant stand at that time?
    pub fn stood_at(&self, t: i64) -> bool {
        self.at <= t && t < self.until && self.ended_at.is_none_or(|e| t < e)
    }

    /// The folders and the single files that it opens; `None`: everything the builder reaches.
    pub fn reach(&self) -> Option<Reach> {
        let files = self.points.iter().filter_map(|p| p.strip_prefix(FILE_POINT)).map(ToString::to_string).collect();
        self.folders.clone().map(|folders| Reach { folders, files })
    }
}

/// How a grant names one single file: `file:src/a.py`.
const FILE_POINT: &str = "file:";

/// What a grant with a scope opens. An empty one opens nothing.
#[derive(Debug, Clone, Default)]
pub struct Reach {
    folders: Vec<String>,
    files: Vec<String>,
}

impl Reach {
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.files.is_empty()
    }

    pub fn opens(&self, path: &str) -> bool {
        self.folders.iter().any(|f| covers(Some(f), path)) || self.files.iter().any(|f| f == path)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GrantCheckResult {
    pub key: String,
    pub path: String,
    pub allowed: bool,
    pub rule: String,
    pub grant_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ActorsState {
    pub defs: BTreeMap<String, ActorDef>,
    pub actors: BTreeMap<String, ActorRecord>,
    pub grants: BTreeMap<String, GrantRecord>,
}

pub fn load_actors_state(store: &Store) -> Result<ActorsState> {
    let entries = read_ledger(store, ACTORS_LOG)?;
    let mut state = ActorsState::default();
    if entries.is_empty() {
        return Ok(state);
    }
    let register = crate::register_of(store)?;
    let now = now_ms();

    for ev in entries {
        match ev.kind.as_str() {
            "actor-define" => {
                let name = ev
                    .payload
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                if !name.is_empty() {
                    state.defs.insert(
                        name.clone(),
                        ActorDef {
                            id: ev.id,
                            name,
                            by: ev.who,
                            at: ev.at,
                            why,
                        },
                    );
                }
            }
            "actor-add" => {
                let key = match ev.payload.get("key").and_then(value_to_key_id) {
                    Some(k) => k,
                    None => continue,
                };
                let def = ev
                    .payload
                    .get("def")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // The person behind an actor is the one its key is registered for.
                let person = register.person_of(&key).unwrap_or("").to_string();
                let line = format!("actor/{}/{}", person, def);
                state.actors.insert(
                    key.clone(),
                    ActorRecord {
                        id: key,
                        def: def.clone(),
                        name: def,
                        person,
                        state: "live".to_string(),
                        off: false,
                        line,
                        added_at: ev.at,
                        grant: None,
                    },
                );
            }
            "actor-off" => {
                if let Some(actor_id) = ev.payload.get("actor").and_then(value_to_key_id) {
                    if let Some(a) = state.actors.get_mut(&actor_id) {
                        a.off = true;
                        a.state = "off".to_string();
                        a.grant = None;
                    }
                    for g in state.grants.values_mut() {
                        if g.actor == actor_id {
                            g.ended_at = g.ended_at.or(Some(ev.at));
                            g.ended = true;
                        }
                    }
                }
            }
            "grant-give" => {
                let actor_id = match ev.payload.get("actor").and_then(value_to_key_id) {
                    Some(k) => k,
                    None => continue,
                };
                let until = ev.payload.get("until").and_then(|v| v.as_i64()).unwrap_or(0);
                // End prior grants for this actor
                for g in state.grants.values_mut() {
                    if g.actor == actor_id {
                        g.ended_at = g.ended_at.or(Some(ev.at));
                        g.ended = true;
                    }
                }
                // The scope is one part of the grant; older versions of this program wrote its
                // two lists beside each other.
                let scope = ev.payload.get("scope").and_then(Value::as_map).unwrap_or(&ev.payload);
                let list = |name: &str| {
                    let l = scope.get(name)?.as_list()?;
                    Some(l.iter().filter_map(|x| x.as_str().map(ToString::to_string)).collect::<Vec<String>>())
                };
                let (folders, points) = (list("folders"), list("points").unwrap_or_default());
                let item = ev.payload.get("item").and_then(value_to_record_id);
                let grant = GrantRecord {
                    id: ev.id.clone(),
                    actor: actor_id.clone(),
                    by: ev.who,
                    at: ev.at,
                    until,
                    folders,
                    points,
                    item,
                    ended: until <= now,
                    ended_at: None,
                };
                if let Some(a) = state.actors.get_mut(&actor_id) {
                    if !a.off && !grant.ended {
                        a.grant = Some(grant.clone());
                    }
                }
                state.grants.insert(ev.id, grant);
            }
            "grant-end" => {
                if let Some(gid) = ev.payload.get("grant").and_then(value_to_record_id) {
                    if let Some(g) = state.grants.get_mut(&gid) {
                        g.ended_at = g.ended_at.or(Some(ev.at));
                        g.ended = true;
                        let aid = g.actor.clone();
                        if let Some(a) = state.actors.get_mut(&aid) {
                            if a.grant.as_ref().map(|x| x.id.as_str()) == Some(gid.as_str()) {
                                a.grant = None;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(state)
}

pub fn actor_define(
    store: &mut Store,
    signer: &KeySigner,
    name: &str,
    reason: Option<&str>,
) -> Result<ActorDef> {
    if name.is_empty() || name.len() > 64 {
        return fail(ErrorCode::Usage, "actor definition name must be 1..64 chars");
    }
    owner_or_admin(store, signer, "making an actor definition")?;
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, ACTORS_LOG, "actor-define", payload, &[signer], now_ms())?;
    Ok(ActorDef {
        id: ev.id,
        name: name.to_string(),
        by: ev.who,
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}

pub fn actor_add(
    store: &mut Store,
    register: &Register,
    signer: &KeySigner,
    actor_key_id: &str,
    def_name: &str,
    reason: Option<&str>,
) -> Result<ActorRecord> {
    let st = load_actors_state(store)?;
    if !st.defs.contains_key(def_name) {
        return fail(
            ErrorCode::Unknown,
            format!("no actor definition named '{def_name}'; run 'orchard actor define {def_name}' first"),
        );
    }
    let actor_key = register.get(actor_key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("actor key {actor_key_id} is not registered"),
        )
    })?;
    let who = caller(store, signer)?;
    if actor_key.revoked {
        return fail(ErrorCode::NotAllowed, format!("the key {actor_key_id} was revoked; a revoked key is never an actor again"));
    }
    if actor_key.kind != "actor" {
        return fail(ErrorCode::NotAllowed, format!("the key {actor_key_id} is the key of a {}; an AI actor has a key of the kind actor", actor_key.kind));
    }
    if actor_key.person != who.person {
        return fail(ErrorCode::NotAllowed, format!("the key {actor_key_id} answers to {}; the builder behind an AI actor registers it themselves", actor_key.person));
    }
    let person = who.person;

    let mut payload = BTreeMap::new();
    payload.insert("key".to_string(), key_id_val(actor_key_id)?);
    payload.insert("def".to_string(), Value::Text(def_name.to_string()));
    payload.insert("person".to_string(), Value::Text(person.clone()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, ACTORS_LOG, "actor-add", payload, &[signer], now_ms())?;
    let st2 = load_actors_state(store)?;
    st2.actors.get(actor_key_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("actor {actor_key_id} missing after append")))
}

pub fn actor_off(
    store: &mut Store,
    signer: &KeySigner,
    actor_key_id: &str,
    reason: Option<&str>,
) -> Result<ActorRecord> {
    let st = load_actors_state(store)?;
    let Some(actor) = st.actors.get(actor_key_id) else {
        return fail(ErrorCode::Unknown, format!("unknown actor {actor_key_id}"));
    };
    let who = caller(store, signer)?;
    if !who.top() && actor.person != who.person {
        return fail(ErrorCode::NotAllowed, "an AI actor is switched off by the builder behind it, the owner or an admin");
    }
    let mut payload = BTreeMap::new();
    payload.insert("actor".to_string(), key_id_val(actor_key_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, ACTORS_LOG, "actor-off", payload, &[signer], now_ms())?;
    let st2 = load_actors_state(store)?;
    st2.actors.get(actor_key_id).cloned().ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Fault, format!("actor {actor_key_id} missing after append")))
}

pub fn grant_give(
    store: &Store,
    signer: &KeySigner,
    actor_key_id: &str,
    minutes: i64,
    folders: Option<Vec<String>>,
    points: Vec<String>,
    item: Option<String>,
) -> Result<GrantRecord> {
    let rules = load_checked_rules(&store.records, &store.id, &crate::register_of(store)?)?;
    let most = rules.get("actors.grant_minutes").and_then(Value::as_i64).unwrap_or(60);
    if minutes <= 0 || minutes > most {
        return fail(ErrorCode::Usage, format!("a grant is short-lived: at most {most} minutes (the setting actors.grant_minutes)"));
    }
    let st = load_actors_state(store)?;
    let actor = st.actors.get(actor_key_id).ok_or_else(|| {
        orchard_core::errors::OrchardError::new(
            ErrorCode::Unknown,
            format!("unknown actor {actor_key_id}"),
        )
    })?;
    if actor.off {
        return fail(ErrorCode::NotAllowed, "this AI actor is switched off");
    }
    let who = caller(store, signer)?;
    if actor.person != who.person {
        return fail(ErrorCode::NotAllowed, "this is the AI actor of another builder; only the builder behind an actor gives it a grant");
    }
    // A folder is kept in one form, so that "src/" opens the same files as "src".
    let one_form = |f: &String| {
        clean_path(f).ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Usage, format!("\"{f}\" is no folder in the project; write it with \"/\", such as src/app"))
        })
    };
    let folders = folders.map(|list| list.iter().map(one_form).collect::<Result<Vec<_>>>()).transpose()?;
    let one_file = |p: &String| {
        let file = p.strip_prefix(FILE_POINT).unwrap_or(p);
        let kind = file.len() == p.len() && p.split_once(':').is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase()));
        clean_path(file).filter(|_| !kind).ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Usage, format!("\"{p}\" is no file in the project; --exact takes one file, such as src/a.py (a task is named with --item)"))
        })
    };
    let files = points.iter().map(one_file).collect::<Result<Vec<_>>>()?;
    let points: Vec<String> = files.iter().map(|f| format!("{FILE_POINT}{f}")).collect();
    // By the rights of the builder: what was shared with a person is not for their AI.
    let view = own_view(store, &crate::register_of(store)?, &who.person)?;
    for f in folders.iter().flatten().chain(&files) {
        if !view.check(f).read {
            return fail(ErrorCode::NotAllowed, format!("you do not read \"{f}\" yourself, so your AI actor cannot be given it"));
        }
    }
    let now = now_ms();
    let until = now + minutes * 60_000;
    let mut payload = BTreeMap::new();
    payload.insert("actor".to_string(), key_id_val(actor_key_id)?);
    payload.insert("until".to_string(), Value::Int(until));
    let words = |list: &[String]| Value::List(list.iter().map(|s| Value::Text(s.clone())).collect());
    // No scope at all: everything that the builder reaches. Points alone open no folder.
    let folders = folders.or_else(|| (!points.is_empty()).then(Vec::new));
    let scope = match &folders {
        None => Value::Null,
        Some(f) => Value::Map(BTreeMap::from([("folders".to_string(), words(f)), ("points".to_string(), words(&points))])),
    };
    payload.insert("scope".to_string(), scope);
    if let Some(it) = &item {
        payload.insert("item".to_string(), record_id_val(it).unwrap_or_else(|_| Value::Text(it.clone())));
    }
    let ev = append_ledger(store, ACTORS_LOG, "grant-give", payload, &[signer], now)?;
    Ok(GrantRecord {
        id: ev.id,
        actor: actor_key_id.to_string(),
        by: ev.who,
        at: ev.at,
        until,
        folders,
        points,
        item,
        ended: false,
        ended_at: None,
    })
}

pub fn grant_end(store: &Store, signer: &KeySigner, grant_id: &str) -> Result<GrantRecord> {
    let st = load_actors_state(store)?;
    let mut g = st
        .grants
        .get(grant_id)
        .cloned()
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown grant {grant_id}"),
            )
        })?;
    let who = caller(store, signer)?;
    if !who.top() && st.actors.get(&g.actor).is_none_or(|a| a.person != who.person) {
        return fail(ErrorCode::NotAllowed, "a grant is ended by the builder who gave it, the owner or an admin");
    }
    let mut payload = BTreeMap::new();
    payload.insert("grant".to_string(), record_id_val(grant_id)?);
    append_ledger(store, ACTORS_LOG, "grant-end", payload, &[signer], now_ms())?;
    g.ended = true;
    Ok(g)
}

pub fn grant_check(
    store: &Store,
    register: &Register,
    key_id: &str,
    path: &str,
) -> Result<GrantCheckResult> {
    let st = load_actors_state(store)?;
    if let Some(actor) = st.actors.get(key_id) {
        if actor.off {
            return Ok(GrantCheckResult {
                key: key_id.to_string(),
                path: path.to_string(),
                allowed: false,
                rule: "actor-off".to_string(),
                grant_id: None,
            });
        }
        let grant = match &actor.grant {
            Some(g) if !g.ended && g.until > now_ms() => g,
            _ => {
                return Ok(GrantCheckResult {
                    key: key_id.to_string(),
                    path: path.to_string(),
                    allowed: false,
                    rule: "no-live-grant".to_string(),
                    grant_id: None,
                })
            }
        };
        if grant.reach().is_some_and(|r| !r.opens(path)) {
            return Ok(GrantCheckResult {
                key: key_id.to_string(),
                path: path.to_string(),
                allowed: false,
                rule: "outside-grant-scope".to_string(),
                grant_id: Some(grant.id.clone()),
            });
        }
        let builder_check = own_view(store, register, &actor.person)?.check(path);
        return Ok(GrantCheckResult {
            key: key_id.to_string(),
            path: path.to_string(),
            allowed: builder_check.read,
            rule: if builder_check.read {
                "actor-grant".to_string()
            } else {
                format!("builder-{}", builder_check.rule)
            },
            grant_id: Some(grant.id.clone()),
        });
    }
    // Non-actor person key
    let person = register
        .get(key_id)
        .map(|k| k.person.clone())
        .unwrap_or_default();
    let check = access_check(store, register, &person, Some(path))?;
    Ok(GrantCheckResult {
        key: key_id.to_string(),
        path: path.to_string(),
        allowed: check.read,
        rule: check.rule,
        grant_id: None,
    })
}
