//! What a server asks about a move that is pushed to it. The change was made in another store,
//! by a program this server cannot see. So it is not enough that its author signed it: the
//! server asks what the door would have asked, with the keys and the rules that stood at the
//! time of the change. A guarded line takes a change with the votes it needs, and no other.

use orchard_core::change::ChangeRecord;
use orchard_core::enc::Value;
use orchard_core::content::state_of;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::ledger::read_ledger;
use orchard_core::hash::{id_from_bytes, Domain};
use orchard_core::packs::ObjectState;
use orchard_core::refs::{decode_move, MoveRecord};
use orchard_core::registry::{load_register_at, Register, RegisteredKey};
use orchard_core::rulebook::{is_guarded, load_rules_at, rule_num};
use orchard_core::store::Store;
use orchard_governance::actors::load_actors_state;
use orchard_governance::assets::check_locks;
use orchard_governance::gate::write_gate_of;
use orchard_governance::register_of;

use crate::checks::{apply, deletes_many, Files};
use crate::door::{check_held, clean_revert_to, count_votes, private_owner, route_of, Checked, Held, Route, Rules};
use crate::offers::signature_of;
use crate::proposals::{proposal_of, Packet};
use crate::reviews::{landing_mode, review_of, Mode};
use crate::signed::SignedChange;

/// The clocks of two computers may differ by this much.
const CLOCK: i64 = 3_600_000;

fn no<T>(why: impl Into<String>) -> Result<T> {
    fail(ErrorCode::NotAllowed, why)
}

/// The time that a record names. It decides which keys and rules are asked, so it may not lie
/// before the work it is built on.
fn check_time(time: i64, before: Option<i64>, now: i64) -> Result<()> {
    if time > now + CLOCK {
        return no("is dated more than an hour ahead of this server; look at the clock of the computer it was made on");
    }
    if before.is_some_and(|b| time < b - CLOCK) {
        return no("is dated more than an hour before the change it stands on; look at the clock of the computer it was made on");
    }
    Ok(())
}

fn as_of(store: &Store, time: i64) -> Result<(Register, Rules)> {
    let register = load_register_at(&store.records, &store.id, &store.genesis.owner, time)?;
    let rules = load_rules_at(&store.records, &store.id, &register, time)?;
    Ok((register, rules))
}

fn signer<'a>(register: &'a Register, key: &str) -> Result<&'a RegisteredKey> {
    let Some(k) = register.get(key).filter(|k| !k.revoked) else {
        return no("is signed by a key that was not a live key of this store at that time");
    };
    let auditor = k.roles.iter().any(|r| r == "auditor") && k.id != register.owner;
    if auditor || k.rights.iter().any(|r| r == "spare-owner") {
        return no("is signed by a key that changes nothing (the auditor, or the spare owner key)");
    }
    Ok(k)
}

fn open_to(register: &Register, who: &RegisteredKey, line: &str) -> Result<()> {
    if who.id != register.owner && private_owner(line).is_some_and(|p| p != who.person) {
        return no(format!("is on \"{line}\", which is the private line of somebody else"));
    }
    Ok(())
}

/// The answer of the door about the files of a change, as the end of "is a move that ...".
fn at_our_door(said: Result<()>) -> Result<()> {
    said.map_err(|e| match e.code {
        ErrorCode::Busy | ErrorCode::Fault | ErrorCode::Damaged => e,
        _ => OrchardError::new(ErrorCode::NotAllowed, format!("the door of this store refuses: {}", e.message)),
    })
}

/// Would the door have taken this offer in? It waits here for votes, so what was sent of it is
/// looked at before that. What was not sent yet is looked at when it lands, like all of it.
pub fn check_offer(store: &Store, packet: &Packet, time: i64, now: i64) -> Result<()> {
    check_time(time, None, now)?;
    let (_, rules) = as_of(store, time)?;
    let here = |id: &str| Ok::<_, OrchardError>(state_of(&store.files, id)? != ObjectState::Absent);
    if !here(&packet.reason)? {
        return Ok(());
    }
    let mut entries = packet.entries.clone();
    for e in &mut entries {
        if e.hash.as_deref().map(here).transpose()? == Some(false) {
            e.hash = None;
        }
    }
    let before = match &packet.base {
        Some(b) if store.change(b)?.is_some() => store.files_at(Some(b))?,
        _ => Files::new(),
    };
    at_our_door(check_held(store, &rules, &Held { line: &packet.line, reason: &packet.reason, entries: &entries, before: &before, gate: None, made: Some(time) }))
}

/// Would the door have landed this change on this line? `merged`: a file of it was put
/// together with newer work of the line.
pub fn check_landing(store: &Store, line: &str, c: &ChangeRecord, signed: &SignedChange, merged: bool, now: i64) -> Result<()> {
    let base = c.parents.first();
    let parent = base.map(|p| store.change(p)).transpose()?.flatten();
    check_time(c.time, parent.map(|p| p.time), now)?;
    let (register, rules) = as_of(store, c.time)?;
    let who = signer(&register, &c.author)?;
    open_to(&register, who, line)?;
    let today = register_of(store)?;
    let live = today.get(&who.id).is_some_and(|k| !k.revoked);
    let gate = live.then(|| write_gate_of(store, &today, &who.id, &rules)).transpose()?;
    let before = store.files_at(base.map(String::as_str))?;
    let held = Held { line, reason: &c.reason, entries: &c.entries, before: &before, gate: gate.as_ref(), made: Some(c.time) };
    at_our_door(check_held(store, &rules, &held))?;
    // An edit lock counts as it stands now: it keeps out whoever comes second.
    at_our_door(check_locks(store, &today, &who.person, c.entries.iter().map(|e| e.path.as_str()), now))?;

    let guarded = is_guarded(&rules, line);
    let packet = &signed.packet;
    if who.kind == "actor" {
        // Its own side line takes the work of an AI actor at once.
        if !guarded && packet.kind().is_none() && load_actors_state(store)?.actors.get(&who.id).is_some_and(|a| a.line == line) {
            return Ok(());
        }
    } else {
        let after = apply(&before, &c.entries)?;
        let revert = packet.kind() == Some("revert");
        let reverts_to = if revert { clean_revert_to(store, base.map(String::as_str), &after)? } else { None };
        if revert && reverts_to.is_none() {
            return no("is marked as a revert, and it does not bring back exactly an earlier state of the line");
        }
        let checked = Checked { deletes_many: guarded && deletes_many(&before, &after, rule_num(&rules, "guard.shrink_percent")), reverts_to };
        let typed = signed.offer.rest.get("why").and_then(Value::as_str);
        if let Route::Land { review, .. } = route_of(store, &rules, &register, packet, &checked, typed, c.time)? {
            if review.is_some() && review_of(store, &today, &c.id)?.is_none() {
                return no("landed without votes and is not on the list for a review by a second person");
            }
            return Ok(());
        }
    }

    // It had to wait: for the votes of others, and an AI actor for its builder too.
    let held = signed.offer.proposal_of(packet).map(|id| proposal_of(store, &id)).transpose()?.flatten();
    let Some(p) = held.filter(|p| p.packet.id == packet.id) else {
        return no(format!("needs the votes of others to land on \"{line}\", and no proposal of it is here"));
    };
    let count = count_votes(store, &register, &rules, &p);
    let named = c.extra.get("a").and_then(Value::as_list).unwrap_or(&[]);
    let named: Option<Vec<String>> = named.iter().map(|v| id_from_bytes(v.as_bytes()?, Some(Domain::Record)).ok()).collect();
    if count.state != "approved" || !named.is_some_and(|n| n.iter().all(|v| count.vote_ids.contains(v))) {
        return no(format!("needs the votes of others to land on \"{line}\", and it does not have them"));
    }
    if who.kind == "actor" && signature_of(store, &register, &p)?.is_none_or(|d| d.answer != "yes") {
        return no("was made by an AI actor, and the builder behind it did not sign it");
    }
    if merged && guarded && landing_mode(store, &register) == Mode::SecondPerson {
        return no("holds a merged text that nobody approved");
    }
    Ok(())
}

/// The moves of a line as they stand in this store, oldest first.
pub fn moves_of(store: &Store, line: &str) -> Result<Vec<MoveRecord>> {
    store.records.find("moves", line)?.iter().map(|row| decode_move(&row.body)).collect()
}

/// The heads that undos took away since the line last went on: a redo brings back the last one.
pub fn undone_heads(moves: &[MoveRecord]) -> Vec<String> {
    let (mut taken, mut from) = (Vec::new(), None);
    for m in moves {
        match m.kind.as_str() {
            "undo" => taken.extend(from.take()),
            "redo" => drop(taken.pop()),
            _ => taken.clear(),
        }
        from = m.to.clone();
    }
    taken
}

/// Where an undo or a redo goes: to the change before the newest one (`parent`), or back to the
/// head that the last undo took away.
pub fn move_aim(m: &MoveRecord, before: &[MoveRecord], parent: Option<String>) -> Option<String> {
    if m.kind == "undo" { parent } else { undone_heads(before).pop() }
}

/// One signed record of a line that was made, ended or brought back by hand.
pub struct LineAct {
    pub kind: String,
    who: String,
    time: i64,
    from: Option<String>,
}

/// The signed records of a line in the log `lines`, oldest first.
pub fn line_acts(store: &Store, line: &str) -> Result<Vec<LineAct>> {
    let mine = |e: &orchard_core::ledger::LedgerEntry| {
        matches!(e.kind.as_str(), "line-make" | "line-restore" | "line-remove") && e.payload.get("name").and_then(Value::as_str) == Some(line)
    };
    Ok(read_ledger(store, "lines")?
        .into_iter()
        .filter(mine)
        .map(|e| LineAct {
            from: e.payload.get("from").and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Change)).ok()),
            kind: e.kind,
            who: e.who,
            time: e.time,
        })
        .collect())
}

impl LineAct {
    /// Is this the record of that move?
    pub fn is_of(&self, m: &MoveRecord) -> bool {
        Some(&self.who) == m.who.as_ref()
            && Some(self.time) == m.time
            && (self.kind == "line-remove") == (m.kind == "drop")
            && (self.kind != "line-make" || self.from == m.to)
    }
}

/// May this move, which is no landing, be made by the person it names? Their signature was
/// checked before. `from`: where the line is.
pub fn check_move(store: &Store, m: &MoveRecord, from: Option<&str>, now: i64) -> Result<()> {
    let (Some(key), Some(time)) = (&m.who, m.time) else { return no("names nobody who made it") };
    let line = m.ref_name.as_str();
    let head = from.map(|id| store.change(id)).transpose()?.flatten();
    check_time(time, head.as_ref().map(|c| c.time), now)?;
    let (register, rules) = as_of(store, time)?;
    let who = signer(&register, key)?;
    open_to(&register, who, line)?;
    let owner = who.id == register.owner;
    let guarded = is_guarded(&rules, line);
    if guarded && !owner {
        return no(format!("moves the guarded line \"{line}\" without the signature of the owner"));
    }
    match m.kind.as_str() {
        "undo" | "redo" => {
            if who.kind != "person" {
                return no("is made by a key that is not the own key of a person");
            }
            if m.at.is_none_or(|at| (at - time).abs() > CLOCK) {
                return no("does not say when it was signed");
            }
            if m.kind == "redo" && (!owner || guarded) {
                return no("is a redo; only the owner makes one, and never on a guarded line");
            }
            if moves_of(store, line)?.iter().any(|old| old.sig == m.sig) {
                return no("repeats a signature that was used before");
            }
        }
        _ if owner => {}
        // Whoever made a line may end it and bring it back.
        kind => {
            let acts = line_acts(store, line)?;
            let nth = moves_of(store, line)?.iter().filter(|m| m.kind == "create" || m.kind == "drop").count();
            let maker = acts.iter().take(nth).rfind(|a| a.kind == "line-make").and_then(|a| register.person_of(&a.who));
            let makes = kind == "create" && acts.get(nth).is_some_and(|a| a.kind == "line-make");
            if !makes && maker != Some(who.person.as_str()) && private_owner(line).is_none() {
                return no(format!("ends or brings back the line \"{line}\", which somebody else made"));
            }
        }
    }
    Ok(())
}
