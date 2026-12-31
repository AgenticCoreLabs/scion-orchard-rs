//! Whether the people who signed a record were allowed to make it. The acts of this crate ask
//! that before they write. A record that comes with a push was written on another computer, so
//! the server asks it here, for the records that say who is who and who may read and write.

use std::collections::BTreeSet;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, Result};
use orchard_core::errors::ErrorCode::NotAllowed;
use orchard_core::ledger::{value_to_record_id, LedgerEntry};
use orchard_core::store::Store;

use crate::gate::{caller_of, Caller};
use crate::people::{self, people_state, PEOPLE_LOG};
use crate::rights::{access_view, covers, own_view, restricted_list, RESTRICTED_LOG, RIGHTS_LOG};
use crate::shares::{confirmers, load_shares, may_end, points_of, SHARES_LOG};

fn no<T>(why: &str) -> Result<T> {
    fail(NotAllowed, why)
}

/// Looks at a record of the logs of people, rights, closed folders and shares, as the store
/// stands before it. A record of another log is not judged here.
pub fn check_allowed(store: &Store, log: &str, ev: &LedgerEntry) -> Result<()> {
    if ![PEOPLE_LOG, RIGHTS_LOG, RESTRICTED_LOG, SHARES_LOG].contains(&log) {
        return Ok(());
    }
    let signers: Vec<Caller> = ev.sigs.iter().map(|(id, _)| caller_of(store, id)).collect::<Result<_>>()?;
    let Some(me) = signers.first() else { return no("a signed record needs a key") };
    match log {
        PEOPLE_LOG => check_people(store, ev, me, &signers),
        RIGHTS_LOG => {
            let admins: BTreeSet<&str> = signers.iter().filter(|c| c.admin).map(|c| c.person.as_str()).collect();
            if ev.kind != "access-set" || (!signers.iter().any(|c| c.owner) && admins.len() < 2) {
                return no("a right is given or taken by the owner or by two different admins");
            }
            Ok(())
        }
        RESTRICTED_LOG => check_restricted(store, ev, me),
        _ => check_share(store, ev, me),
    }
}

fn check_restricted(store: &Store, ev: &LedgerEntry, me: &Caller) -> Result<()> {
    let register = crate::register_of(store)?;
    let text = |f: &str| ev.payload.get(f).and_then(Value::as_str).unwrap_or("");
    let ok = match ev.kind.as_str() {
        "restricted-add" => me.top() || (text("kind") != "item" && access_view(store, &register, &me.person)?.check(text("id")).read),
        "restricted-remove" => {
            let mark = ev.payload.get("mark").and_then(value_to_record_id);
            let by = restricted_list(store, false)?.into_iter().find(|m| Some(&m.id) == mark.as_ref()).map(|m| m.by);
            me.owner || by.is_some_and(|by| me.is(&register, &by))
        }
        _ => false,
    };
    if ok { Ok(()) } else { no("a place is closed by someone who can read it, and opened again by the same person or the owner") }
}

fn check_share(store: &Store, ev: &LedgerEntry, me: &Caller) -> Result<()> {
    let register = crate::register_of(store)?;
    let points = points_of(&ev.payload);
    let reaches = |points: &[String]| own_view(store, &register, &me.person).map(|v| !points.is_empty() && points.iter().all(|p| v.reaches(p)));
    let (shares, _) = load_shares(store)?;
    let named = ev.payload.get("share").or_else(|| ev.payload.get("approval")).and_then(value_to_record_id);
    let share = shares.iter().find(|s| Some(&s.id) == named.as_ref());
    let to_me = ev.payload.get("to").and_then(Value::as_str).is_some_and(|to| me.is(&register, to));
    match (ev.kind.as_str(), share) {
        ("share-ask", _) => Ok(()),
        ("share-give", None) if !to_me && reaches(&points)? => Ok(()),
        ("share-pass", Some(s)) => {
            let until = ev.payload.get("until").and_then(Value::as_i64);
            let within = !points.is_empty() && points.iter().all(|p| s.points.iter().any(|q| covers(Some(q), p)));
            let longer = s.until.is_some_and(|end| until.is_none_or(|u| u > end));
            if !to_me && s.pass && !matches!(s.state.as_str(), "ended" | "to-confirm") && me.is(&register, &s.to) && within && !longer {
                return Ok(());
            }
            no("a share is passed on by the one who holds it, when its giver allowed that, and never wider")
        }
        ("share-end", Some(s)) => may_end(store, me, s, &shares),
        ("approval-decide" | "share-confirm", Some(s)) if s.state != "ended" => {
            let holder = s.wait.as_ref().map_or_else(|| register.person_of(&s.from).unwrap_or("").to_string(), |w| w.holder.clone());
            let refused = matches!(ev.payload.get("answer").and_then(Value::as_str), Some("no" | "refuse"));
            if confirmers(&people_state(store, &register)?, &holder, &s.to).contains(&me.person) && (refused || reaches(&s.points)?) {
                return Ok(());
            }
            no("a share is confirmed by the person above its giver, who reaches the place too")
        }
        _ => no("a share is never wider than its giver, and it goes to another person"),
    }
}

fn check_people(store: &Store, ev: &LedgerEntry, me: &Caller, signers: &[Caller]) -> Result<()> {
    let register = crate::register_of(store)?;
    let st = people_state(store, &register)?;
    let text = |f: &str| ev.payload.get(f).and_then(Value::as_str).unwrap_or("");
    let person = text("person");
    let ok = match ev.kind.as_str() {
        "builder-add" => me.top() && ev.payload.contains_key("key") && (text("as") != "owner" || me.owner),
        "builder-off" | "builder-on" => return people::check_switch_by(&register, &st, signers, person, ev.kind == "builder-off"),
        "team-add" => me.top(),
        "top-set" | "tree-top" => me.owner,
        "team-member" if ev.payload.get("put") == Some(&Value::Bool(false)) => {
            let manager = st.manager_of(person).unwrap_or(st.top_person());
            me.person == manager || me.person == st.step_up(manager).unwrap_or(&st.owner)
        }
        // The new manager proposes a move, the manager anything else. Others decide it.
        "team-member" | "tree-propose" if ev.kind == "tree-propose" || ev.payload.get("put") == Some(&Value::Bool(true)) => {
            let new = Some(text("manager")).filter(|m| !m.is_empty() && ev.kind == "tree-propose");
            me.person != person && me.person == new.or(st.manager_of(person)).unwrap_or(st.top_person())
        }
        "approval-decide" => {
            let id = ev.payload.get("approval").and_then(value_to_record_id);
            let asked = people::approvals(store)?.into_iter().find(|a| Some(&a.id) == id.as_ref() && a.state == "open");
            asked.is_some_and(|a| a.deciders.contains(&me.person) && (a.self_decide || a.by.as_deref() != Some(me.person.as_str())))
        }
        "hr-fact" => {
            let leaves = text("fact") == "left" && ev.payload.get("held") != Some(&Value::Bool(true));
            let held = leaves && (person == st.owner || people::role_held(&register, person).is_some());
            me.owner && !(leaves && person == st.owner) || me.hr && !held
        }
        _ => false,
    };
    if ok { Ok(()) } else { no("its signer may not make this change of the people of the store") }
}
