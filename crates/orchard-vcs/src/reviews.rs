//! What happens after a change landed without votes: it is on a list, and another person
//! reviews it in time. Also here: the way a store lets changes land. The rows are those of
//! `src/truth/reviews.mjs` of the JavaScript version.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::enc::Value;
use orchard_core::errors::Result;
use orchard_core::ledger::{decode_event, read_all_rows};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

pub const REVIEWS_LOG: &str = "reviews";
pub const CODE_RIGHT: &str = "code";
/// Why a change is on the list.
const REVIEW_KINDS: [&str; 3] = ["trusted", "weaker", "break-glass"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Not a code store: trusted persons land at once, and are reviewed afterwards.
    TrustedSources,
    /// A code store in which two or more persons hold the code right: one of them, not the
    /// author, approves first.
    SecondPerson,
    /// A code store in which fewer than two persons hold the code right.
    Weaker,
}

impl Mode {
    pub const fn word(self) -> &'static str {
        match self {
            Self::TrustedSources => "trusted-sources",
            Self::SecondPerson => "second-person",
            Self::Weaker => "weaker",
        }
    }
}

pub fn landing_mode(store: &Store, register: &Register) -> Mode {
    if store.genesis.cls != "code" {
        Mode::TrustedSources
    } else if register.holders(CODE_RIGHT).len() >= 2 {
        Mode::SecondPerson
    } else {
        Mode::Weaker
    }
}

/// The review that a change is owed.
#[derive(Debug, Clone, Serialize)]
pub struct Owed {
    pub change: String,
    pub why: String,
    pub person: String,
    pub due: i64,
    #[serde(skip)]
    pub open: bool,
}

fn owed(store: &Store, register: &Register) -> Result<BTreeMap<String, Owed>> {
    let mut out: BTreeMap<String, Owed> = BTreeMap::new();
    for row in read_all_rows(store, REVIEWS_LOG)? {
        let ev = decode_event(&row.body)?;
        let text = |k: &str| ev.data.get(k).and_then(Value::as_str).unwrap_or("");
        if ev.kind == "need" && REVIEW_KINDS.contains(&text("why")) {
            out.entry(row.key.clone()).or_insert_with(|| Owed {
                change: row.key.clone(),
                why: text("why").to_string(),
                person: ev.who.as_deref().and_then(|k| register.person_of(k)).unwrap_or("").to_string(),
                due: ev.data.get("due").and_then(Value::as_i64).unwrap_or_default(),
                open: true,
            });
        } else if ev.kind == "done" && text("verdict") == "ok" {
            if let Some(o) = out.get_mut(&row.key) {
                o.open = false;
            }
        }
    }
    Ok(out)
}

/// Is this change on the list, and was it reviewed?
pub fn review_of(store: &Store, register: &Register, change: &str) -> Result<Option<Owed>> {
    Ok(owed(store, register)?.remove(change))
}

pub fn open_reviews(store: &Store, register: &Register) -> Result<Vec<Owed>> {
    Ok(owed(store, register)?.into_values().filter(|o| o.open).collect())
}

/// The reviews of this person's own landings that nobody gave in time. A store with one
/// person has nobody who could.
pub fn overdue_of(store: &Store, register: &Register, person: &str, now: i64) -> Result<Vec<Owed>> {
    if register.persons_with(|_| true).len() < 2 {
        return Ok(vec![]);
    }
    Ok(open_reviews(store, register)?.into_iter().filter(|o| o.person == person && o.due < now).collect())
}

/// The break-glass changes in the history of this version that nobody has reviewed: nothing
/// that holds one of them leaves the store.
pub fn held_from_leaving(store: &Store, register: &Register, head: &str) -> Result<Vec<String>> {
    let held: BTreeSet<String> = open_reviews(store, register)?.into_iter().filter(|o| o.why == "break-glass").map(|o| o.change).collect();
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut todo = vec![head.to_string()];
    while let Some(id) = todo.pop().filter(|_| found.len() < held.len()) {
        if !seen.insert(id.clone()) {
            continue;
        }
        if held.contains(&id) {
            found.insert(id.clone());
        }
        if let Some(c) = store.change(&id)? {
            todo.extend(c.parents);
        }
    }
    Ok(found.into_iter().collect())
}
