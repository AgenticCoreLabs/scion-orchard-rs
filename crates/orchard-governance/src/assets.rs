//! The edit locks of design files: while one stands, a change to that path by anybody but the
//! holder is refused at the door. The records are those of `src/truth/assets.mjs` of the
//! JavaScript version. (The states and the end dates of design files are kept only there.)

use std::collections::BTreeMap;

use orchard_core::adminlog::{fact, log_act};
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, get_text_content, put_text_content, read_ledger, value_to_content_id};
use orchard_core::registry::Register;
use orchard_core::rulebook::{load_checked_rules, rule_num};
use orchard_core::store::{Store, StoreWriteLock};
use serde::Serialize;

use crate::gate::{caller, write_gate_of};
use crate::people::load_people_state;
use crate::signing::append_ledger;

pub const ASSETS_LOG: &str = "assets";
const MINUTE: i64 = 60_000;

#[derive(Debug, Clone, Serialize)]
pub struct AssetLock {
    pub path: String,
    /// The person who holds it.
    pub holder: String,
    pub since: i64,
    pub until: i64,
    /// The record that set it.
    pub lock: String,
    pub why: Option<String>,
}

/// Every lock that stands at `now`, by its path in small letters. A lock never stands longer
/// than the setting `assets.lock_minutes` as it is now.
fn standing(store: &Store, register: &Register, now: i64) -> Result<BTreeMap<String, AssetLock>> {
    if store.records.head(ASSETS_LOG)?.seq == 0 {
        return Ok(BTreeMap::new());
    }
    let most = rule_num(&load_checked_rules(&store.records, &store.id, register)?, "assets.lock_minutes");
    let mut all = BTreeMap::new();
    for ev in read_ledger(store, ASSETS_LOG)? {
        let Some(path) = ev.payload.get("path").and_then(Value::as_str) else { continue };
        let key = path.to_lowercase();
        match ev.kind.as_str() {
            "asset-lock" => {
                let Some(minutes) = ev.payload.get("minutes").and_then(Value::as_i64).filter(|m| *m > 0) else { continue };
                let holder = register.person_of(&ev.who).unwrap_or("").to_string();
                let why = ev.payload.get("why").and_then(value_to_content_id).and_then(|id| get_text_content(store, &id));
                all.insert(key, AssetLock { path: path.to_string(), holder, since: ev.at, until: ev.at + minutes.min(most) * MINUTE, lock: ev.id, why });
            }
            "asset-unlock" => {
                all.remove(&key);
            }
            _ => {}
        }
    }
    all.retain(|_, l| now < l.until);
    Ok(all)
}

pub fn locks_now(store: &Store, now: i64) -> Result<Vec<AssetLock>> {
    Ok(standing(store, &crate::register_of(store)?, now)?.into_values().collect())
}

/// Refuses these paths when a lock of another person stands on one of them.
pub fn check_locks<'a>(store: &Store, register: &Register, person: &str, paths: impl Iterator<Item = &'a str>, now: i64) -> Result<()> {
    let all = standing(store, register, now)?;
    for path in paths {
        if let Some(l) = all.get(&path.to_lowercase()).filter(|l| l.holder.is_empty() || l.holder != person) {
            let holder = if l.holder.is_empty() { "another person" } else { &l.holder };
            return fail(ErrorCode::NotAllowed, format!("\"{path}\" is locked for editing by {holder} for {} more minutes; a second writer is refused. Ask them to release it, or wait until the lock ends (a Lead above them or an admin can release it: orchard asset unlock)", (l.until - now + MINUTE - 1) / MINUTE));
        }
    }
    Ok(())
}

fn ready(store: &Store, path: &str, reason: Option<&str>) -> Result<String> {
    if store.genesis.cls != "internal" {
        return fail(ErrorCode::NotAllowed, format!("design assets are kept in a store of class \"internal\"; this store is of class \"{}\"", store.genesis.cls));
    }
    if path.is_empty() || path.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return fail(ErrorCode::Usage, "the path of the asset is a path of a file in the store, such as brand/logo.psd");
    }
    match reason.map(str::trim).filter(|r| r.chars().count() >= 3) {
        Some(r) => Ok(r.to_string()),
        None => fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters"),
    }
}

/// Takes the edit lock of a path, or takes it again. No minutes: as long as the rules allow.
pub fn asset_lock(store: &mut Store, signer: &KeySigner, path: &str, minutes: Option<i64>, reason: Option<&str>, now: i64) -> Result<AssetLock> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let reason = ready(store, path, reason)?;
    let register = crate::register_of(store)?;
    let me = caller(store, signer)?.person;
    if register.get(&signer.key_id).is_none_or(|k| k.kind == "machine") || load_people_state(store)?.builders.get(&me).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, "a lock is taken by a builder who is switched on");
    }
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let most = rule_num(&rules, "assets.lock_minutes");
    let minutes = minutes.unwrap_or(most);
    if !(1..=most).contains(&minutes) {
        return fail(ErrorCode::Usage, format!("a lock stands 1 to {most} minutes (the rule book: assets.lock_minutes)"));
    }
    write_gate_of(store, &register, &signer.key_id, &rules)?.check(path)?;
    check_locks(store, &register, &me, std::iter::once(path), now)?;
    let why = content_id_val(&put_text_content(store, &reason)?)?;
    let payload = BTreeMap::from([("path".to_string(), Value::Text(path.into())), ("minutes".to_string(), Value::Int(minutes)), ("why".to_string(), why)]);
    let ev = append_ledger(store, ASSETS_LOG, "asset-lock", payload, &[signer], now)?;
    Ok(AssetLock { path: path.into(), holder: me, since: now, until: now + minutes * MINUTE, lock: ev.id, why: Some(reason) })
}

/// Releases a lock before its time: the holder; a Lead or above of their line; an admin.
pub fn asset_unlock(store: &mut Store, signer: &KeySigner, path: &str, reason: Option<&str>, now: i64) -> Result<AssetLock> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let reason = ready(store, path, reason)?;
    let register = crate::register_of(store)?;
    let who = caller(store, signer)?;
    if register.get(&signer.key_id).is_none_or(|k| k.kind != "person") {
        return fail(ErrorCode::NotAllowed, "a lock is released by a person, with their own key");
    }
    let Some(held) = standing(store, &register, now)?.remove(&path.to_lowercase()) else {
        return fail(ErrorCode::Unknown, format!("no lock stands on \"{path}\" (a lock ends by itself after its time)"));
    };
    let own = held.holder == who.person;
    let people = load_people_state(store)?;
    let above = people.is_above(&who.person, &held.holder) && matches!(people.word_of(&who.person), "lead" | "manager" | "director");
    if !own && !who.admin && !above {
        return fail(ErrorCode::NotAllowed, format!("the lock of \"{path}\" is that of {}; before its time it is released by them, by a Lead or above of their line, or by an admin", held.holder));
    }
    let why = content_id_val(&put_text_content(store, &reason)?)?;
    let payload = BTreeMap::from([("path".to_string(), Value::Text(path.into())), ("why".to_string(), why)]);
    append_ledger(store, ASSETS_LOG, "asset-unlock", payload, &[signer], now)?;
    if !own {
        let role = if who.admin { "admin" } else { "line" };
        log_act(store, "asset-unlock", now, &[&signer.key_id], &[("lock", fact(&held.lock)), ("holder", fact(&held.holder)), ("as", fact(role))], &["asset-unlock"])?;
        store.records.settle()?;
    }
    Ok(held)
}
