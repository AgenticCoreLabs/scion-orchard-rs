//! Regular reviews: whoever holds a power, or reads the work of others, is looked at again
//! after some months, by another person. Nothing is stored for a review until it is answered;
//! it is worked out from the register, the rule book and the answers given so far. The ids,
//! the dates and the rows are those of `src/truth/cycles.mjs` of the JavaScript version.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Months, TimeDelta};
use orchard_core::adminlog::{fact, log_act};
use orchard_core::enc::{encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, get_text_content, put_text_content, read_ledger, record_id_val, value_to_content_id, value_to_record_id};
use orchard_core::registry::{role_since, Register};
use orchard_core::rulebook::{load_checked_rules, rule_num, rule_words, trusted_since};
use orchard_core::store::{Store, StoreWriteLock};
use serde::Serialize;

use crate::actors::load_actors_state;
use crate::gate::caller;
use crate::hidden::hold_list;
use crate::people::{is_person, load_people_state, PeopleState};
use crate::rights::rights_state;
use crate::signing::{append_checked_key_event, append_ledger, append_ledger_in};

pub const CYCLES_LOG: &str = "reviews2";
const DAY_MS: i64 = 86_400_000;

/// The same day some months later; a day that month does not have runs over into the next.
fn add_months(time: i64, months: i64) -> i64 {
    let Some(d) = DateTime::from_timestamp_millis(time) else { return time };
    let first = d - TimeDelta::days(i64::from(d.day0()));
    let there = first.checked_add_months(Months::new(u32::try_from(months).unwrap_or(0))).unwrap_or(first);
    (there + TimeDelta::days(i64::from(d.day0()))).timestamp_millis()
}

/// One place that is reviewed: who holds it, who reviews it, and since when it stands.
#[derive(Debug, Clone)]
struct Place {
    word: String,
    kind: &'static str,
    person: Option<String>,
    key: Option<String>,
    hold: Option<String>,
    reviewer: String,
    months: i64,
    since: i64,
    moved: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Answered {
    pub review: String,
    pub answer: String,
    pub until: Option<i64>,
    pub at: i64,
    pub by: String,
    pub why: Option<String>,
}

/// One reader that a review took away, and the way they read.
#[derive(Debug, Clone)]
pub struct Removal {
    pub reader: String,
    pub way: String,
    pub reference: String,
}

#[derive(Default)]
struct Answers {
    by_review: BTreeMap<String, Answered>,
    late: Vec<String>,
    removals: Vec<Removal>,
}

fn answers_of(store: &Store, register: &Register) -> Result<Answers> {
    let mut s = Answers::default();
    for e in read_ledger(store, CYCLES_LOG)? {
        let p = &e.payload;
        let text = |k: &str| p.get(k).and_then(Value::as_str);
        let id = p.get(if e.kind == "approval-decide" { "approval" } else { "review" }).and_then(value_to_record_id);
        let Some(id) = id else { continue };
        let yes = match (e.kind.as_str(), text("answer")) {
            ("approval-decide", a) => a == Some("yes"),
            ("review-answer", Some("keep")) => true,
            ("review-answer", Some("remove")) => false,
            ("review-late", _) => {
                s.late.push(id);
                continue;
            }
            _ => continue,
        };
        // The first answer to a review stands.
        if s.by_review.contains_key(&id) {
            continue;
        }
        if let (false, "review-answer", Some(reader), Some(way)) = (yes, e.kind.as_str(), text("reader"), text("way")) {
            let reference = text("ref").map(ToString::to_string).or_else(|| p.get("ref").and_then(value_to_record_id));
            s.removals.extend(reference.map(|reference| Removal { reader: reader.to_string(), way: way.to_string(), reference }));
        }
        let row = Answered {
            review: id.clone(),
            answer: if yes { "keep" } else { "remove" }.to_string(),
            until: p.get("until").and_then(Value::as_i64).filter(|_| yes && e.kind == "review-answer"),
            at: e.time,
            by: register.person_of(&e.who).unwrap_or("").to_string(),
            why: p.get("why").and_then(value_to_content_id).and_then(|c| get_text_content(store, &c)),
        };
        s.by_review.insert(id, row);
    }
    Ok(s)
}

type Rules = BTreeMap<String, Value>;

/// Everything that the reviews are worked out from.
struct Look<'a> {
    store: &'a Store,
    register: Register,
    rules: Rules,
    people: PeopleState,
    answers: Answers,
}

impl<'a> Look<'a> {
    fn new(store: &'a Store) -> Result<Self> {
        let register = crate::register_of(store)?;
        let rules = load_checked_rules(&store.records, &store.id, &register)?;
        Ok(Self { people: load_people_state(store)?, answers: answers_of(store, &register)?, store, register, rules })
    }

    fn owner(&self) -> &str {
        &self.people.owner
    }

    /// The person the owner named for a kind of review (the setting `reviews.named`).
    fn named(&self, kind: &str) -> Option<&str> {
        let list = rule_words(&self.rules, "reviews.named");
        list.iter().rev().filter_map(|x| x.split_once('=')).find(|(k, p)| *k == kind && is_person(p)).map(|(_, p)| p)
    }

    fn places(&self, now: i64) -> Result<Vec<Place>> {
        let owner = Some(self.owner());
        let (months, powerful) = (rule_num(&self.rules, "reviews.months"), rule_num(&self.rules, "reviews.powerful_months"));
        let second = self.rules.get("auditor.second").and_then(Value::as_str);
        let mut out = Vec::new();
        // The first of the list who is not the person of the place reviews it; a place that
        // nobody could review is not listed.
        let mut add = |kind: &'static str, about: &str, person: Option<&str>, key: Option<&str>, list: &[Option<&str>], months: i64, since: i64, moved: Option<i64>| {
            let Some(reviewer) = list.iter().flatten().find(|r| !r.is_empty() && Some(**r) != person) else { return };
            out.push(Place {
                word: format!("{kind}:{about}"),
                kind,
                person: person.map(ToString::to_string),
                key: key.map(ToString::to_string),
                hold: (kind == "holds").then(|| about.to_string()),
                reviewer: (*reviewer).to_string(),
                months,
                since,
                moved,
            });
        };
        for b in self.people.builders.values().filter(|b| !b.off) {
            let moved = self.people.moves.iter().filter(|m| m.person == b.person && !m.left).map(|m| m.at).max();
            add("readers", &b.person, Some(&b.person), None, &[self.people.manager_of(&b.person), self.named("readers"), owner], months, b.since, moved);
        }
        let (admins, auditors) = (role_since(&self.store.records, "admin")?, role_since(&self.store.records, "auditor")?);
        for k in self.register.keys.values().filter(|k| !k.revoked && k.kind == "person") {
            let has = |role: &str| k.roles.iter().any(|r| r == role);
            let is_owner = k.id == self.register.owner;
            if has("admin") && !is_owner && Some(k.person.as_str()) != owner {
                add("admins", &k.id, Some(&k.person), Some(&k.id), &[owner], powerful, admins.get(&k.id).copied().unwrap_or_default(), None);
            }
            if has("auditor") {
                let reviewer = if Some(k.person.as_str()) == owner { second } else { owner };
                add("auditor", &k.id, Some(&k.person), Some(&k.id), &[reviewer], powerful, auditors.get(&k.id).copied().unwrap_or_default(), None);
            }
        }
        let trusted = trusted_since(&self.store.records)?;
        for person in rule_words(&self.rules, "trusted") {
            add("trusted", person, Some(person), None, &[self.named("trusted"), owner], powerful, trusted.get(person).copied().unwrap_or_default(), None);
        }
        let public = crate::publish::public_now(self.store, now)?;
        if let Some(since) = public.iter().map(|r| r.approved.as_ref().map_or(r.time, |a| a.time)).min() {
            add("public", "store", None, None, &[self.named("public"), owner], months, since, None);
        }
        for h in hold_list(self.store, false)? {
            add("holds", &h.id, None, None, &[self.named("holds"), owner], powerful, h.at, None);
        }
        for a in load_actors_state(self.store)?.actors.values().filter(|a| !a.off && !a.person.is_empty()) {
            if self.register.get(&a.id).is_some_and(|k| !k.revoked) {
                add("actors", &a.id, Some(&a.person), Some(&a.id), &[self.people.manager_of(&a.person), owner], powerful, a.added_at, None);
            }
        }
        Ok(out)
    }

    fn review_id(&self, place: &str, n: i64) -> Result<String> {
        let v = Value::List(vec![Value::Text("orchard-review".into()), Value::Text(self.store.id.clone()), Value::Text(place.into()), Value::Int(n)]);
        Ok(id_of(Domain::Record, &encode(&v)?))
    }

    fn standing(&self, x: &Place, now: i64) -> Result<Standing> {
        let (mut n, mut last) = (0, None);
        let mut id = self.review_id(&x.word, n)?;
        while let Some(a) = self.answers.by_review.get(&id) {
            last = Some(a.clone());
            n += 1;
            id = self.review_id(&x.word, n)?;
        }
        let mut due = match &last {
            Some(a) => a.until.unwrap_or_else(|| add_months(a.at, x.months)),
            None => add_months(x.since, x.months),
        };
        if let Some(m) = x.moved.filter(|m| *m > last.as_ref().map_or(x.since, |a| a.at)) {
            due = due.min(m);
        }
        let removed = last.as_ref().is_some_and(|a| a.answer == "remove");
        if now < due {
            return Ok(Standing { open: None, last, due, removed });
        }
        let window = rule_num(&self.rules, "reviews.window_days");
        let pause = rule_num(&self.rules, "reviews.pause_day").max(window);
        let late = now >= due + window * DAY_MS;
        let mut deciders = vec![x.reviewer.clone()];
        if late && x.kind == "readers" && x.reviewer != self.owner() {
            deciders.extend(self.people.step_up(&x.reviewer).map(ToString::to_string));
        }
        deciders.retain(|d| Some(d) != x.person.as_ref());
        deciders.sort();
        deciders.dedup();
        let open = Review {
            kind: x.kind,
            place: x.word.clone(),
            person: x.person.clone(),
            key: x.key.clone(),
            hold: x.hold.clone(),
            reviewer: x.reviewer.clone(),
            deciders,
            asked: due,
            due: due + window * DAY_MS,
            late,
            paused: matches!(x.kind, "trusted" | "actors") && now >= due + pause * DAY_MS,
            late_told: self.answers.late.contains(&id),
            months: x.months,
            id,
        };
        Ok(Standing { open: Some(open), last, due, removed })
    }
}

struct Standing {
    open: Option<Review>,
    last: Option<Answered>,
    due: i64,
    removed: bool,
}

/// A review that is due.
#[derive(Debug, Clone, Serialize)]
pub struct Review {
    pub id: String,
    pub kind: &'static str,
    pub place: String,
    pub person: Option<String>,
    pub key: Option<String>,
    pub hold: Option<String>,
    pub reviewer: String,
    pub deciders: Vec<String>,
    pub asked: i64,
    pub due: i64,
    pub late: bool,
    /// Late for so long that the place does not count until it is kept.
    pub paused: bool,
    #[serde(rename = "lateTold")]
    pub late_told: bool,
    pub months: i64,
}

pub fn open_reviews(store: &Store, now: i64) -> Result<Vec<Review>> {
    let look = Look::new(store)?;
    let mut out = Vec::new();
    for x in look.places(now)? {
        out.extend(look.standing(&x, now)?.open);
    }
    out.sort_by(|a, b| (a.asked, &a.id).cmp(&(b.asked, &b.id)));
    Ok(out)
}

/// Every place that is reviewed, with its last answer and the day it is due.
#[derive(Debug, Clone, Serialize)]
pub struct PlaceView {
    pub place: String,
    pub kind: &'static str,
    pub reviewer: String,
    pub due: i64,
    pub open: bool,
    pub last: Option<Answered>,
}

pub fn review_places(store: &Store, now: i64) -> Result<Vec<PlaceView>> {
    let look = Look::new(store)?;
    let view = |x: Place| {
        let s = look.standing(&x, now)?;
        Ok(PlaceView { place: x.word, kind: x.kind, reviewer: x.reviewer, due: s.due, open: s.open.is_some(), last: s.last })
    };
    look.places(now)?.into_iter().map(view).collect()
}

/// What the review of a place says about it now.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Trust {
    pub paused: bool,
    pub removed: bool,
    pub reviewer: Option<String>,
    pub review: Option<String>,
}

fn trust_at(store: &Store, place: &str, now: i64) -> Result<Trust> {
    let look = Look::new(store)?;
    let Some(x) = look.places(now)?.into_iter().find(|p| p.word == place) else { return Ok(Trust::default()) };
    let s = look.standing(&x, now)?;
    Ok(Trust { paused: s.open.as_ref().is_some_and(|o| o.paused), removed: s.removed, reviewer: Some(x.reviewer), review: s.open.map(|o| o.id) })
}

/// `None` when the setting `trusted` does not name the person.
pub fn trust_of(store: &Store, person: &str, now: i64) -> Result<Option<Trust>> {
    let rules = load_checked_rules(&store.records, &store.id, &crate::register_of(store)?)?;
    if !rule_words(&rules, "trusted").contains(&person) {
        return Ok(None);
    }
    Ok(Some(trust_at(store, &format!("trusted:{person}"), now)?))
}

pub fn actor_review_of(store: &Store, key: &str, now: i64) -> Result<Trust> {
    trust_at(store, &format!("actors:{key}"), now)
}

/// The folders whose rights a review took away from this reader.
pub fn removed_rights(store: &Store, register: &Register, reader: &str) -> Result<Vec<String>> {
    if store.records.head(CYCLES_LOG)?.seq == 0 {
        return Ok(vec![]);
    }
    Ok(answers_of(store, register)?.removals.into_iter().filter(|r| r.reader == reader && r.way == "right").map(|r| r.reference).collect())
}

/// The answer to a review.
pub enum Say<'a> {
    Keep { until: Option<i64> },
    Remove { reader: Option<&'a str>, way: Option<&'a str>, reference: Option<&'a str> },
}

fn day(t: i64) -> String {
    DateTime::from_timestamp_millis(t).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default()
}

/// The reviewer keeps a place, or removes it. A removal takes effect at once.
pub fn answer_review(store: &mut Store, signer: &KeySigner, id: &str, say: &Say, reason: Option<&str>, now: i64) -> Result<Answered> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let who = caller(store, signer)?;
    let register = crate::register_of(store)?;
    if register.get(&signer.key_id).is_none_or(|k| k.kind != "person") {
        return fail(ErrorCode::NotAllowed, "an approval is decided by a person, with their own key; the key of an AI actor or of a machine cannot decide");
    }
    let Some(a) = open_reviews(store, now)?.into_iter().find(|r| r.id == id) else {
        if answers_of(store, &register)?.by_review.contains_key(id) {
            return fail(ErrorCode::Stale, "this was decided already");
        }
        return fail(ErrorCode::Unknown, format!("there is no open review {id} in this store"));
    };
    if a.person.as_ref() == Some(&who.person) {
        return fail(ErrorCode::NotAllowed, "nobody reviews their own place");
    }
    if !a.deciders.contains(&who.person) {
        return fail(ErrorCode::NotAllowed, "this key is not among those who may decide this");
    }
    let text = reason.map(str::trim).filter(|r| !r.is_empty());
    let mut payload = BTreeMap::from([("review".to_string(), record_id_val(id)?)]);
    let mut about = vec![("review", fact(id)), ("kind", Value::Text(a.kind.into())), ("person", a.person.as_deref().map_or(Value::Null, fact))];
    let mut takes_role = None;
    let mut alerts: &[&str] = &[];
    match say {
        Say::Keep { until } => {
            let most = add_months(now, a.months);
            let until = until.unwrap_or(most);
            if until <= now {
                return fail(ErrorCode::Usage, "the \"kept until\" date is a date after today");
            }
            if until > most {
                return fail(ErrorCode::Usage, format!("a keep reaches at most one cycle ahead ({} months), to {}", a.months, day(most)));
            }
            payload.insert("answer".into(), Value::Text("keep".into()));
            payload.insert("until".into(), Value::Int(until));
            about.extend([("answer", Value::Text("keep".into())), ("until", Value::Int(until))]);
        }
        Say::Remove { reader, way, reference } => {
            if text.is_none_or(|t| t.chars().count() < 3) {
                return fail(ErrorCode::NeedsReason, "the reason of the remove is needed, in at least 3 characters");
            }
            payload.insert("answer".into(), Value::Text("remove".into()));
            about.push(("answer", Value::Text("remove".into())));
            alerts = &["review-remove"];
            match a.kind {
                "holds" => return fail(ErrorCode::Usage, "a hold is not ended by its review: keep it, or ask for its end (orchard hold end, two people)"),
                "readers" => {
                    let (Some(reader), Some("right"), Some(reference)) = (reader, way, reference) else {
                        return fail(
                            ErrorCode::Usage,
                            "a remove of a reader names --reader, --way right and --ref (the id of the right, as \"orchard access show\" prints it). A team, a share or an item is ended where it was given: orchard team member, orchard share end, orchard item",
                        );
                    };
                    let (_, rights, _) = rights_state(store)?;
                    if !rights.iter().any(|r| r.id == *reference && r.whom == "person" && r.name.as_deref() == Some(*reader)) {
                        return fail(ErrorCode::Usage, format!("\"{reader}\" does not read by the right {reference} now (orchard access show)"));
                    }
                    payload.insert("reader".into(), Value::Text((*reader).into()));
                    payload.insert("way".into(), Value::Text("right".into()));
                    payload.insert("ref".into(), record_id_val(reference)?);
                    about.extend([("reader", fact(reader)), ("way", Value::Text("right".into()))]);
                }
                "admins" | "auditor" => {
                    let role = if a.kind == "admins" { "admin" } else { "auditor" };
                    let own = register.is_owner(&signer.key_id);
                    about.extend([("key", fact(a.key.as_deref().unwrap_or_default())), ("taken", Value::Bool(own))]);
                    if own {
                        takes_role = a.key.as_deref().and_then(|k| register.get(k)).map(|k| (k.clone(), role));
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(t) = text {
        payload.insert("why".into(), content_id_val(&put_text_content(store, t)?)?);
    }
    if let Some((k, role)) = &takes_role {
        let words = |list: Vec<&String>| Value::List(list.into_iter().map(|w| Value::Text(w.clone())).collect());
        let body = BTreeMap::from([
            ("id".to_string(), Value::Bytes(id_to_bytes(&k.id, Some(Domain::Key))?)),
            ("roles".to_string(), words(k.roles.iter().filter(|r| *r != "owner" && r != role).collect())),
            ("rights".to_string(), words(k.rights.iter().collect())),
            ("route".to_string(), Value::Text("review".into())),
        ]);
        append_checked_key_event(store, &[signer], "set", body, now)?;
    }
    store.records.transaction(|_| {
        append_ledger_in(store, CYCLES_LOG, "review-answer", payload, &[signer], now)?;
        log_act(store, "review-answer", now, &[&signer.key_id], &about, alerts)
    })?;
    store.records.settle()?;
    let register = crate::register_of(store)?;
    answers_of(store, &register)?.by_review.remove(id).ok_or_else(|| OrchardError::new(ErrorCode::Fault, "the answer was not written"))
}

/// Tells the owner and the auditor once of each review that is late. Returns how many.
pub fn tell_late(store: &Store, signer: &KeySigner, now: i64) -> Result<usize> {
    caller(store, signer)?;
    let list: Vec<Review> = open_reviews(store, now)?.into_iter().filter(|r| r.late && !r.late_told).collect();
    for r in &list {
        append_ledger(store, CYCLES_LOG, "review-late", BTreeMap::from([("review".to_string(), record_id_val(&r.id)?)]), &[signer], now)?;
        log_act(store, "review-late", now, &[&signer.key_id], &[("review", fact(&r.id)), ("kind", Value::Text(r.kind.into())), ("person", r.person.as_deref().map_or(Value::Null, fact))], &["review-late"])?;
    }
    Ok(list.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn months_run_over_like_a_calendar() {
        let t = |d: &str| DateTime::parse_from_rfc3339(&format!("{d}T10:00:00Z")).unwrap().timestamp_millis();
        assert_eq!(add_months(t("2026-01-15"), 3), t("2026-04-15"));
        assert_eq!(add_months(t("2026-01-31"), 1), t("2026-03-03"));
        assert_eq!(add_months(t("2026-11-30"), 3), t("2027-03-02"));
    }
}
