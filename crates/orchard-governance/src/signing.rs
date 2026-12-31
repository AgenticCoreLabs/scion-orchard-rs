//! The one check of everything that is signed. A key that was taken back signs nothing more, and
//! neither does any key of a builder who was switched off: their own keys, and those of the AI
//! actors and machines they answer for. Every act that writes a signed record, a key event or a
//! version of the rule book writes it through this file, so no act can leave the check out. The
//! acts that sign a request of another form (a change, a vote, a hide, a purge, a release) ask
//! for a live key before they start. The key of the auditor writes none of it: the auditor reads
//! and changes nothing. One thing stays open to every key: its holder takes it back.

use std::collections::BTreeMap;

use orchard_core::enc::{decode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{self, read_all_rows, LedgerEntry};
use orchard_core::registry::{self, Register};
use orchard_core::rulebook;
use orchard_core::store::Store;

use crate::people::{people_state, PeopleState};
use crate::register_of;

fn live_in(register: &Register, people: &PeopleState, key_id: &str) -> Result<()> {
    let Some(k) = register.get(key_id) else {
        return fail(ErrorCode::NotAllowed, "this key is not registered in this store");
    };
    if k.revoked {
        return fail(ErrorCode::NotAllowed, "this key was revoked");
    }
    if people.builders.get(&k.person).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, format!("the builder of the key \"{}\" is switched off; every key tied to that builder is refused", k.name));
    }
    Ok(())
}

/// Refuses a key that is not live, and every key of a builder who is switched off.
pub fn live_key(store: &Store, key_id: &str) -> Result<()> {
    let register = register_of(store)?;
    live_in(&register, &people_state(store, &register)?, key_id)
}

fn live_signers(store: &Store, signers: &[&KeySigner]) -> Result<Register> {
    let register = register_of(store)?;
    let people = people_state(store, &register)?;
    signers.iter().try_for_each(|s| live_in(&register, &people, &s.key_id))?;
    Ok(register)
}

/// Refuses the key of the auditor. (The owner who is also the auditor still acts as the owner.)
pub fn refuse_auditor(register: &Register, key_id: &str) -> Result<()> {
    match register.get(key_id).filter(|k| k.id != register.owner && k.roles.iter().any(|r| r == "auditor")) {
        Some(k) => fail(ErrorCode::NotAllowed, format!("\"{}\" is the key of the auditor: it reads every log and signs anchors, and it changes nothing", k.name)),
        None => Ok(()),
    }
}

/// Live keys, and none of them the auditor's.
fn writers(store: &Store, signers: &[&KeySigner]) -> Result<()> {
    let register = live_signers(store, signers)?;
    signers.iter().try_for_each(|s| refuse_auditor(&register, &s.key_id))
}

/// Writes one signed record.
pub fn append_ledger(store: &Store, log: &str, kind: &str, payload: BTreeMap<String, Value>, signers: &[&KeySigner], time: i64) -> Result<LedgerEntry> {
    writers(store, signers)?;
    ledger::append_ledger(store, log, kind, payload, signers, time)
}

/// The same within a step that writes several records, and settles them itself afterwards.
pub fn append_ledger_in(store: &Store, log: &str, kind: &str, payload: BTreeMap<String, Value>, signers: &[&KeySigner], time: i64) -> Result<LedgerEntry> {
    writers(store, signers)?;
    ledger::append_ledger_in(store, log, kind, payload, signers, time)
}

/// Writes a change of the key register, after the register judged it.
pub fn append_checked_key_event(store: &Store, signers: &[&KeySigner], kind: &str, body: BTreeMap<String, Value>, time: i64) -> Result<i64> {
    live_signers(store, signers)?;
    registry::append_checked_key_event(&store.records, &store.id, &store.genesis.owner, signers, kind, body, time)
}

/// The same for the steps of a hand-over, which the command judges itself.
pub fn append_key_event(store: &Store, signer: &KeySigner, kind: &str, body: BTreeMap<String, Value>, time: i64) -> Result<i64> {
    writers(store, &[signer])?;
    registry::append_key_event(&store.records, &store.id, signer, kind, body, time)
}

/// Writes a new version of the rule book.
pub fn set_rules(store: &Store, signer: &KeySigner, updates: BTreeMap<String, Value>, time: i64) -> Result<BTreeMap<String, Value>> {
    live_key(store, &signer.key_id)?;
    rulebook::set_rules(&store.records, &store.id, &register_of(store)?, signer, updates, time)
}

/// The keys of the auditors, each with the time since when.
pub fn auditors_since(store: &Store) -> Result<BTreeMap<String, i64>> {
    let register = register_of(store)?;
    let mut since = registry::role_since(&store.records, "auditor")?;
    since.retain(|id, _| *id != register.owner);
    Ok(since)
}

/// The keys that sign nothing more, each with the time since when, and why.
pub fn stopped_keys(store: &Store) -> Result<BTreeMap<String, (i64, String)>> {
    let register = register_of(store)?;
    let people = people_state(store, &register)?;
    let mut revoked: BTreeMap<String, i64> = BTreeMap::new();
    for row in read_all_rows(store, "keys")? {
        let Ok(Value::List(l)) = decode(&row.body) else { continue };
        let [_, Value::Text(kind), Value::Map(body), _, Value::Int(time)] = l.as_slice() else { continue };
        let key = body.get("id").and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok());
        if let Some(key) = key.filter(|_| kind == "revoke") {
            revoked.entry(key).or_insert(*time);
        }
    }
    let mut out = BTreeMap::new();
    for (id, k) in &register.keys {
        let Err(why) = live_in(&register, &people, id) else { continue };
        let left = people.moves.iter().filter(|m| m.left && m.person == k.person).map(|m| m.at).max();
        let since = if k.revoked { revoked.get(id).copied() } else { left };
        out.insert(id.clone(), (since.unwrap_or(i64::MIN), why.message));
    }
    Ok(out)
}
