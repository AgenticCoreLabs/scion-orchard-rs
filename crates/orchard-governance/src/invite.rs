//! Invites and leavers: a new person gets in without sending a key to anybody, and a leaver
//! loses everything in one command. The records (log `invites`) and the two texts that people
//! pass on are the same, byte for byte, as in the JavaScript version (truth/invites.mjs):
//!
//! * the token `orchard-invite-…` holds the private half of a key pair made for this one
//!   invite; the store keeps the public half only, and an invite opens nothing by itself;
//! * the request `orchard-join-…` is signed by that key AND by the new person's own key;
//! * `invite-approve` registers the key, adds the builder and uses the invite up in one step.
//!
//! One admin alone lets nobody in: the key register judges the key event, as every other.

use std::collections::BTreeMap;

use crate::actors::{grant_end, load_actors_state};
use crate::gate::{caller, owner_or_admin};
use crate::people::{builder_add_record, builder_switch, load_people_state, people_state, person_word_of, put_card, NewBuilder, Parts, PEOPLE_LOG};
use crate::signing::{append_checked_key_event, append_ledger, append_ledger_in};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::{key_id_of, verify_signature, KeySigner};
use orchard_core::ledger::{content_id_val, encode_ledger_row, encode_request, now_ms, put_text_content, read_ledger};
use orchard_core::store::Store;
use serde::Serialize;

pub const INVITES_LOG: &str = "invites";
const TOKEN: &str = "orchard-invite-";
const REQUEST: &str = "orchard-join-";
const MINUTE: i64 = 60_000;

#[derive(Debug, Clone, Serialize)]
pub struct Invite {
    pub invite: String,
    /// open, asked, used, ended or expired
    pub state: String,
    pub until: i64,
    #[serde(rename = "fn")]
    pub fn_name: Option<String>,
    pub teams: Vec<String>,
    pub manager: Option<String>,
    pub by: Option<String>,
    pub at: i64,
    pub ask: Option<String>,
    pub key: Option<String>,
    pub public: Option<String>,
    #[serde(skip)]
    invite_key: Vec<u8>,
}

fn usage<T>(text: impl Into<String>) -> Result<T> {
    fail(ErrorCode::Usage, text)
}

/// What a token holds.
pub struct Token {
    pub store: String,
    pub invite: String,
    pub signer: KeySigner,
    pub until: i64,
}

fn opened(text: &str, head: &str, what: &str) -> Result<Vec<Value>> {
    let word = text.trim();
    let Some(inner) = word.strip_prefix(head).filter(|_| word.len() <= 4096) else {
        return usage(format!("this is not {what}: it starts with \"{head}\" and is copied whole, in one piece"));
    };
    match URL_SAFE_NO_PAD.decode(inner).ok().and_then(|b| decode(&b).ok()) {
        Some(Value::List(l)) => Ok(l),
        _ => usage(format!("{what} is not readable; copy it again, whole")),
    }
}

pub fn decode_token(text: &str) -> Result<Token> {
    let v = opened(text, TOKEN, "an invite token")?;
    let bad = || OrchardError::new(ErrorCode::Usage, "this invite token is not readable; copy it again, whole");
    let id = |i: usize| v.get(i).and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Record)).ok()).ok_or_else(bad);
    if v.len() != 5 || v[0].as_i64() != Some(1) {
        return Err(bad());
    }
    let seed: [u8; 32] = v[3].as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(bad)?;
    Ok(Token { store: id(1)?, invite: id(2)?, signer: KeySigner::from_seed(&seed), until: v[4].as_i64().ok_or_else(bad)? })
}

pub fn invites(store: &Store, now: i64) -> Result<Vec<Invite>> {
    let register = crate::register_of(store)?;
    let mut all: Vec<Invite> = Vec::new();
    for e in read_ledger(store, INVITES_LOG)? {
        let p = &e.payload;
        let text = |n: &str| p.get(n).and_then(Value::as_str).map(ToString::to_string);
        if e.kind == "invite-create" {
            let (Some(key), Some(until)) = (p.get("invite").and_then(Value::as_bytes).filter(|b| b.len() == 32), p.get("until").and_then(Value::as_i64)) else {
                continue;
            };
            let teams = match p.get("team") {
                Some(Value::List(l)) => l.iter().filter_map(Value::as_str).map(ToString::to_string).collect(),
                Some(Value::Text(t)) => vec![t.clone()],
                _ => vec![],
            };
            let by = register.person_of(&e.who).map(ToString::to_string);
            all.push(Invite { invite: e.id.clone(), state: "open".into(), until, fn_name: text("fn"), teams, manager: text("manager"), by, at: e.at, ask: None, key: None, public: None, invite_key: key.to_vec() });
            continue;
        }
        let id = p.get("invite").and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Record)).ok());
        let Some(i) = all.iter_mut().find(|i| Some(&i.invite) == id.as_ref() && matches!(i.state.as_str(), "open" | "asked")) else {
            continue;
        };
        match e.kind.as_str() {
            "join-ask" if i.ask.is_none() => {
                if let Some(k) = p.get("key").and_then(Value::as_bytes).filter(|b| b.len() == 32) {
                    (i.ask, i.key, i.public, i.state) = (Some(e.id.clone()), Some(key_id_of(k)?), Some(hex::encode(k)), "asked".into());
                }
            }
            "invite-approve" => i.state = "used".into(),
            "invite-end" => i.state = "ended".into(),
            _ => {}
        }
    }
    for i in &mut all {
        if matches!(i.state.as_str(), "open" | "asked") && now >= i.until {
            i.state = "expired".into();
        }
    }
    Ok(all)
}

/// The list as it is shown: to the owner, the admins and the auditor.
pub fn invite_list(store: &Store, signer: &KeySigner, all: bool) -> Result<Vec<Invite>> {
    let who = caller(store, signer)?;
    if !who.top() && !who.auditor {
        return fail(ErrorCode::NotAllowed, "the invites are shown to the owner, the admins and the auditor");
    }
    Ok(invites(store, now_ms())?.into_iter().filter(|i| all || matches!(i.state.as_str(), "open" | "asked")).collect())
}

fn invite_in(store: &Store, id: &str, want: &[&str]) -> Result<Invite> {
    let Some(i) = invites(store, now_ms())?.into_iter().find(|i| i.invite == id) else {
        return fail(ErrorCode::Unknown, format!("there is no invite {id} in this store"));
    };
    if want.contains(&i.state.as_str()) {
        return Ok(i);
    }
    match i.state.as_str() {
        "open" => fail(ErrorCode::Waits, "nobody has asked to join with this invite yet. If the person sent you a join request by hand, give it: --join-request orchard-join-…"),
        "used" => fail(ErrorCode::Stale, "this invite was used; it works once; make a new one (orchard invite create)"),
        "ended" => fail(ErrorCode::Stale, "this invite was taken back; make a new one (orchard invite create)"),
        _ => fail(ErrorCode::Stale, "the time of this invite is over; make a new one (orchard invite create)"),
    }
}

fn why_val(store: &mut Store, reason: Option<&str>) -> Result<Value> {
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) => content_id_val(&put_text_content(store, r)?),
        None => Ok(Value::Null),
    }
}

fn parts_check(store: &Store, parts: &Parts) -> Result<()> {
    let st = load_people_state(store)?;
    // The person has no word yet; the same checks run again, with it, when they are let in.
    builder_add_record(&st, &NewBuilder { key: &store_owner(store)?, card: None, parts: parts.clone() }, "p-new", true, Value::Null).map(|_| ())
}

fn store_owner(store: &Store) -> Result<String> {
    Ok(crate::register_of(store)?.owner)
}

/// Makes an invite. Returns it with its token, which is shown once and kept nowhere.
pub fn invite_create(store: &mut Store, signer: &KeySigner, parts: Parts, ttl_ms: i64, reason: Option<&str>) -> Result<(Invite, String)> {
    owner_or_admin(store, signer, "making an invite")?;
    if !(5 * MINUTE..=7 * 24 * 60 * MINUTE).contains(&ttl_ms) {
        return usage("an invite stands from 5 minutes to 7 days");
    }
    parts_check(store, &parts)?;
    let own = KeySigner::generate();
    let now = now_ms();
    let until = now + ttl_ms;
    let text = |v: &Option<String>| v.clone().map_or(Value::Null, Value::Text);
    let payload = BTreeMap::from([
        ("invite".to_string(), Value::Bytes(own.public_key.to_vec())),
        ("until".to_string(), Value::Int(until)),
        ("fn".to_string(), text(&parts.fn_name)),
        ("team".to_string(), Value::List(parts.teams.iter().cloned().map(Value::Text).collect())),
        ("manager".to_string(), text(&parts.manager)),
        ("why".to_string(), why_val(store, reason)?),
    ]);
    let ev = append_ledger(store, INVITES_LOG, "invite-create", payload, &[signer], now)?;
    let token = encode(&Value::List(vec![
        Value::Int(1),
        Value::Bytes(id_to_bytes(&store.id, Some(Domain::Record))?),
        Value::Bytes(id_to_bytes(&ev.id, Some(Domain::Record))?),
        Value::Bytes(own.seed().to_vec()),
        Value::Int(until),
    ]))?;
    Ok((invite_in(store, &ev.id, &["open"])?, format!("{TOKEN}{}", URL_SAFE_NO_PAD.encode(token))))
}

pub fn invite_end(store: &mut Store, signer: &KeySigner, id: &str, reason: Option<&str>) -> Result<Invite> {
    owner_or_admin(store, signer, "taking an invite back")?;
    let mut i = invite_in(store, id, &["open", "asked"])?;
    let payload = BTreeMap::from([("invite".to_string(), Value::Bytes(id_to_bytes(id, Some(Domain::Record))?)), ("why".to_string(), why_val(store, reason)?)]);
    append_ledger(store, INVITES_LOG, "invite-end", payload, &[signer], now_ms())?;
    i.state = "ended".into();
    Ok(i)
}

/// The request of the new person, as the text they pass on (or send to the server).
pub fn join_request(token: &Token, signer: &KeySigner, now: i64) -> Result<String> {
    if now >= token.until {
        return fail(ErrorCode::Stale, "the time of this invite is over; ask for a new one");
    }
    let payload = BTreeMap::from([
        ("invite".to_string(), Value::Bytes(id_to_bytes(&token.invite, Some(Domain::Record))?)),
        ("key".to_string(), Value::Bytes(signer.public_key.to_vec())),
        ("at".to_string(), Value::Int(now)),
    ]);
    let body = encode_request("join-ask", &token.store, payload)?;
    let sig = |s: &KeySigner| -> Result<Value> { Ok(Value::List(vec![Value::Bytes(id_to_bytes(&s.key_id, Some(Domain::Key))?), Value::Bytes(s.sign(&body).to_vec())])) };
    let sigs = Value::List(vec![sig(signer)?, sig(&token.signer)?]);
    Ok(format!("{REQUEST}{}", URL_SAFE_NO_PAD.encode(encode(&Value::List(vec![Value::Bytes(body.clone()), sigs]))?)))
}

/// Takes a join request in. It is the one record that comes from keys the store does not
/// know: it proves both keys, and all it may do is wait. The first request of an invite
/// stands, so what an approver looked at is what they approve.
pub fn join_ask(store: &Store, text: &str) -> Result<Invite> {
    let bad = || OrchardError::new(ErrorCode::Usage, "the join request is not readable; copy it again, whole");
    let v = opened(text, REQUEST, "a join request")?;
    let (Some(body), Some(Value::List(pairs))) = (v.first().and_then(Value::as_bytes), v.get(1)) else {
        return Err(bad());
    };
    if v.len() != 2 || body.len() > 1024 || pairs.len() != 2 {
        return Err(bad());
    }
    let mut sigs: Vec<(String, Vec<u8>)> = Vec::new();
    for p in pairs {
        let p = p.as_list().filter(|p| p.len() == 2).ok_or_else(bad)?;
        let (Some(id), Some(sig)) = (p[0].as_bytes(), p[1].as_bytes()) else {
            return Err(bad());
        };
        sigs.push((id_from_bytes(id, Some(Domain::Key)).map_err(|_| bad())?, sig.to_vec()));
    }
    let inner = decode(body).map_err(|_| bad())?;
    if encode(&inner)? != body {
        return Err(bad());
    }
    let list = inner.as_list().filter(|l| l.len() == 4).ok_or_else(bad)?;
    let p = list[3].as_map().ok_or_else(bad)?;
    let bytes = |n: &str| p.get(n).and_then(Value::as_bytes);
    let (Some(invite), Some(key)) = (bytes("invite"), bytes("key").filter(|k| k.len() == 32)) else {
        return Err(bad());
    };
    if p.len() != 3 || p.get("at").and_then(Value::as_i64).is_none() || list[0].as_i64() != Some(1) || list[1].as_str() != Some("join-ask") {
        return Err(bad());
    }
    if list[2].as_bytes().and_then(|b| id_from_bytes(b, Some(Domain::Record)).ok()).as_deref() != Some(store.id.as_str()) {
        return fail(ErrorCode::NotAllowed, "the request was made for another store");
    }
    let invite = id_from_bytes(invite, Some(Domain::Record)).map_err(|_| bad())?;
    let record = id_of(Domain::Record, body);
    let known = invites(store, now_ms())?.into_iter().find(|i| i.invite == invite);
    let Some(known) = known else {
        return fail(ErrorCode::Unknown, "this store knows no such invite");
    };
    for public in [known.invite_key.as_slice(), key] {
        let id = key_id_of(public)?;
        if !sigs.iter().any(|(k, sig)| *k == id && verify_signature(public, body, sig)) {
            return fail(ErrorCode::BadSignature, "the request is not signed by the key of the invite and by the new key; run orchard join again");
        }
    }
    if known.ask.as_deref() == Some(record.as_str()) {
        return Ok(known);
    }
    let i = invite_in(store, &invite, &["open", "asked"])?;
    let key_id = key_id_of(key)?;
    if let Some(first) = &i.key {
        return fail(ErrorCode::Exists, if *first == key_id { "this request waits already; an admin says yes to it" } else { "somebody has asked to join with this invite already, with another key. If that was not you, tell the person who invited you: they take the invite back and make a new one" });
    }
    if crate::register_of(store)?.get(&key_id).is_some() {
        return fail(ErrorCode::Exists, "this key is registered in the store already");
    }
    // The first signer of the record is the new person.
    sigs.sort_by_key(|(k, _)| *k != key_id);
    store.records.append(INVITES_LOG, &record, &encode_ledger_row(body, &sigs, now_ms())?)?;
    store.records.settle()?;
    invite_in(store, &invite, &["asked"])
}

/// The words of the person card, typed by the one who lets the person in.
#[derive(Default)]
pub struct CardWords<'a> {
    pub name: Option<&'a str>,
    pub email: Option<&'a str>,
    pub handle: Option<&'a str>,
}

/// Lets a person in: the owner alone, or two admins together.
pub fn invite_approve(store: &mut Store, signers: &[&KeySigner], id: &str, card: &CardWords, reason: Option<&str>) -> Result<(Invite, crate::people::Done)> {
    let Some(first) = signers.first() else {
        return usage("a signed request needs a key");
    };
    let who = owner_or_admin(store, first, "letting a new person in")?;
    for s in &signers[1..] {
        caller(store, s)?;
    }
    let mut i = invite_in(store, id, &["asked"])?;
    let (Some(ask), Some(key_id), Some(public)) = (i.ask.clone(), i.key.clone(), i.public.as_deref().and_then(|p| hex::decode(p).ok())) else {
        return fail(ErrorCode::Fault, "the join request is not readable");
    };
    let person = person_word_of(&key_id);
    let card = put_card(store, card.name, card.email, card.handle)?;
    let why = why_val(store, reason.or(Some("joined with an invite")))?;
    let parts = Parts { manager: i.manager.clone(), teams: i.teams.clone(), fn_name: i.fn_name.clone() };
    let register = crate::register_of(store)?;
    let record = builder_add_record(&people_state(store, &register)?, &NewBuilder { key: &key_id, card, parts }, &person, who.owner, why)?;
    let key_body = BTreeMap::from([
        ("key".to_string(), Value::Bytes(public)),
        ("name".to_string(), Value::Text("key".to_string())),
        ("kind".to_string(), Value::Text("person".to_string())),
        ("person".to_string(), Value::Text(person.clone())),
        ("roles".to_string(), Value::List(vec![])),
        ("rights".to_string(), Value::List(vec![])),
        ("vault".to_string(), Value::Null),
    ]);
    let end = BTreeMap::from([
        ("invite".to_string(), Value::Bytes(id_to_bytes(id, Some(Domain::Record))?)),
        ("ask".to_string(), Value::Bytes(id_to_bytes(&ask, Some(Domain::Record))?)),
    ]);
    let now = now_ms();
    let st: &Store = store;
    let builder = st.records.transaction(|_| {
        // Asked again inside the step: two approvals at the same moment let one person in once.
        invite_in(st, id, &["asked"])?;
        append_checked_key_event(st, signers, "add", key_body, now)?;
        let builder = append_ledger_in(st, PEOPLE_LOG, "builder-add", record, signers, now)?;
        append_ledger_in(st, INVITES_LOG, "invite-approve", end, signers, now)?;
        Ok(builder.id)
    })?;
    store.records.settle()?;
    i.state = "used".into();
    Ok((i, crate::people::done(store, &person, &builder)?))
}

/// Something of a leaver that this key could not end, and how it is ended.
#[derive(Debug, Clone, Serialize)]
pub struct Left {
    pub what: String,
    pub id: String,
    pub code: String,
    pub next: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Offboarded {
    pub person: String,
    pub off: bool,
    #[serde(rename = "alreadyOff")]
    pub already_off: bool,
    pub keys: Vec<String>,
    pub grants: Vec<String>,
    pub login: Option<String>,
    pub card: String,
    pub left: Vec<Left>,
    pub complete: bool,
}

/// A person leaves. The first step alone ends every access: each key of the person, and of
/// their AI actors, is refused from then on. What follows cleans up, and may be run again.
pub fn offboard(store: &mut Store, signers: &[&KeySigner], person: &str, reason: &str) -> Result<Offboarded> {
    if reason.trim().chars().count() < 3 {
        return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
    }
    let Some(first) = signers.first() else {
        return usage("a signed request needs a key");
    };
    let who = caller(store, first)?;
    if !who.top() && !who.hr {
        return fail(ErrorCode::NotAllowed, "a person is taken out by the owner, an admin or a holder of the right hr");
    }
    let register = crate::register_of(store)?;
    let keys: Vec<(String, bool)> = register.keys.values().filter(|k| k.person == person && !k.revoked).map(|k| (k.id.clone(), k.kind == "actor")).collect();
    let builder = load_people_state(store)?.builders.get(person).cloned();
    if builder.is_none() && keys.is_empty() {
        return fail(ErrorCode::Unknown, format!("there is no person \"{person}\" in this store"));
    }
    if keys.iter().any(|(k, _)| *k == register.owner) {
        return fail(ErrorCode::NotAllowed, "the owner is not switched off: the store is handed over first (orchard key handover)");
    }
    let mut out = Offboarded { person: person.to_string(), off: builder.is_some(), already_off: builder.as_ref().is_some_and(|b| b.off), card: "kept".into(), ..Default::default() };
    if builder.is_some_and(|b| !b.off) {
        builder_switch(store, signers, person, true, Some(reason))?;
    } else {
        caller(store, first)?;
    }
    let mut left = |what: &str, id: &str, e: OrchardError, next: String| -> Result<()> {
        if e.code == ErrorCode::Fault {
            return Err(e);
        }
        out.left.push(Left { what: what.into(), id: id.into(), code: e.code.info().code.to_string(), next });
        Ok(())
    };
    let actors = load_actors_state(store)?;
    for g in actors.grants.values().filter(|g| !g.ended && g.until > now_ms() && keys.iter().any(|(k, actor)| *actor && *k == g.actor)) {
        match grant_end(store, first, &g.id) {
            Ok(_) => out.grants.push(g.id.clone()),
            Err(e) => left("grant", &g.id, e, format!("orchard grant end {}", g.id))?,
        }
    }
    for (k, _) in &keys {
        let body = BTreeMap::from([("id".to_string(), Value::Bytes(id_to_bytes(k, Some(Domain::Key))?)), ("why".to_string(), Value::Text("the person left".into()))]);
        match append_checked_key_event(store, signers, "revoke", body, now_ms()) {
            Ok(_) => out.keys.push(k.clone()),
            Err(e) => left("key", k, e, format!("the owner, or two admins together: orchard key revoke {k} --reason \"the person left\""))?,
        }
    }
    store.records.settle()?;
    out.complete = out.left.is_empty();
    Ok(out)
}
