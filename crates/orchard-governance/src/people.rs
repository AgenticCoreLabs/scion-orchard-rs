//! Builders, teams and who reports to whom. The records and the rules are those of the
//! JavaScript version (`src/truth/people.mjs` and `src/door/people.mjs`), so a store reads the
//! same in both. Records written by older versions of this program (`tree-set`, `tree-top`, a
//! `team-member` with `way`, a card in JSON) are still read as they were meant then.
//!
//! What widens somebody's reading waits for a second person; what narrows it applies at once.
//! When the owner asks and nobody stands above, the owner's one command writes the proposal
//! and the decision together.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::content;
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, key_id_val, now_ms, put_text_content, read_ledger,
    record_id_val, value_to_content_id, value_to_key_id, value_to_record_id, LedgerEntry,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

use crate::gate::{caller, owner_only, owner_or_admin, Caller};
use crate::signing::{append_ledger, append_ledger_in};

pub const PEOPLE_LOG: &str = "people";
pub const REGISTER_LOG: &str = "register";
/// Working days before the next person up may decide as well.
pub const STEP_UP_DAYS: i64 = 3;
pub const HR_FACTS: [&str; 7] = ["joined", "moved", "left", "team-in", "team-out", "manager", "function"];

#[derive(Debug, Clone, Serialize)]
pub struct Builder {
    pub person: String,
    pub card: Option<String>,
    pub name: Option<String>,
    pub email: Option<String>,
    pub handle: Option<String>,
    #[serde(rename = "fn")]
    pub fn_name: Option<String>,
    pub teams: Vec<String>,
    pub manager: Option<String>,
    pub off: bool,
    pub since: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamInfo {
    pub team: String,
    pub members: Vec<String>,
    pub since: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HrFact {
    pub id: String,
    pub person: String,
    pub fact: String,
    pub by: String,
    pub at: i64,
    /// `applied`, `review`, `waits` or `noted`.
    pub effect: String,
    pub change: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Persona {
    pub name: String,
    pub shows: Vec<String>,
    pub layers: Vec<String>,
    pub by: String,
    pub at: i64,
}

/// What a change asks to set.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Parts {
    pub manager: Option<String>,
    pub teams: Vec<String>,
    #[serde(rename = "fn")]
    pub fn_name: Option<String>,
}

impl Parts {
    fn is_empty(&self) -> bool {
        self.manager.is_none() && self.fn_name.is_none() && self.teams.is_empty()
    }
}

/// A change of the tree: asked by one person, decided by another.
#[derive(Debug, Clone)]
pub struct Change {
    pub id: String,
    /// The kind of the record that asked: `tree-propose`, `team-member`, `builder-add`, `hr-fact`.
    pub source: String,
    /// `true`: a manager proposed it; `false`: a review opened by an admin or by HR.
    pub proposed: bool,
    pub person: String,
    pub parts: Parts,
    pub old_manager: Option<String>,
    pub by_key: String,
    pub asked: i64,
    pub state: String,
    pub decided: Option<(String, i64)>,
}

/// Who may decide a change now.
#[derive(Debug, Clone, Default)]
pub struct Deciders {
    pub deciders: Vec<String>,
    /// The owner asked and nobody stands above, so the owner confirms it.
    pub self_decide: bool,
}

/// One change of the place of a person: switched off, out of a team, a new manager.
#[derive(Debug, Clone)]
pub struct Move {
    pub person: String,
    pub at: i64,
    /// Switched off.
    pub left: bool,
    /// Away from a team or a manager: what they shared needs a new yes.
    pub away: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PeopleState {
    pub builders: BTreeMap<String, Builder>,
    pub teams: BTreeMap<String, TeamInfo>,
    /// The builder the owner named as the top, as recorded. `top_person` is who it is now.
    pub top: Option<String>,
    pub moves: Vec<Move>,
    pub hr_facts: Vec<HrFact>,
    pub changes: Vec<Change>,
    /// The person word of the owner key.
    pub owner: String,
}

/// Computes `p-` + first 10 hex characters of the key ID (after `y_`).
pub fn person_word_of(key_id: &str) -> String {
    let hex_part = key_id.strip_prefix("y_").unwrap_or(key_id);
    let prefix: String = hex_part.chars().take(10).collect();
    format!("p-{prefix}")
}

fn short_word(text: &str, max: usize) -> bool {
    let b = text.as_bytes();
    let small = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty() && b.len() <= max && small(b[0]) && b.iter().all(|&c| small(c) || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_person(text: &str) -> bool {
    short_word(text, 40)
}

pub fn is_word(text: &str) -> bool {
    short_word(text, 64)
}

// ── The fold ────────────────────────────────────────────────────────────────

fn text_of(p: &BTreeMap<String, Value>, name: &str) -> Option<String> {
    p.get(name).and_then(Value::as_str).filter(|s| !s.is_empty()).map(ToString::to_string)
}

fn teams_in(v: Option<&Value>) -> Vec<String> {
    let list: Vec<String> = match v {
        Some(Value::Text(t)) => vec![t.clone()],
        other => value_str_list(other),
    };
    list.into_iter().filter(|t| is_word(t)).collect::<BTreeSet<_>>().into_iter().collect()
}

fn parts_of(p: &BTreeMap<String, Value>) -> Parts {
    Parts {
        manager: text_of(p, "manager").filter(|m| is_person(m)),
        teams: teams_in(p.get("team")),
        fn_name: text_of(p, "fn").filter(|f| is_word(f)),
    }
}

/// The Plugins each function was limited to, over time: (function, time, plugins).
type PluginHistory = Vec<(String, i64, BTreeSet<String>)>;

fn plugin_history(store: &Store) -> Result<PluginHistory> {
    let mut out = Vec::new();
    for ev in read_ledger(store, REGISTER_LOG)? {
        if ev.kind != "persona-set" {
            continue;
        }
        if let (Some(f), Some(list)) = (text_of(&ev.payload, "fn"), ev.payload.get("plugins").and_then(Value::as_list)) {
            out.push((f, ev.time, list.iter().filter_map(value_to_record_id).collect()));
        }
    }
    Ok(out)
}

/// Does this change of function give the builder's AI actors no new Plugin, judged on the
/// personas as they stood before `time`?
fn gives_no_plugin(history: &PluginHistory, from: Option<&str>, to: &str, time: i64) -> bool {
    let at = |f: Option<&str>| history.iter().rev().find(|(name, t, _)| Some(name.as_str()) == f && *t < time).map(|x| &x.2);
    match (at(from), at(Some(to))) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(old), Some(new)) => new.is_subset(old),
    }
}

impl PeopleState {
    fn apply(&mut self, person: &str, parts: &Parts) {
        let teams: Vec<String> = parts.teams.iter().filter(|t| self.teams.contains_key(*t)).cloned().collect();
        for t in &teams {
            self.put_in(person, t);
        }
        if let Some(b) = self.builders.get_mut(person) {
            if parts.manager.is_some() {
                b.manager = parts.manager.clone();
            }
            if parts.fn_name.is_some() {
                b.fn_name = parts.fn_name.clone();
            }
        }
    }

    fn put_in(&mut self, person: &str, team: &str) {
        for list in [self.teams.get_mut(team).map(|t| (&mut t.members, person)), self.builders.get_mut(person).map(|b| (&mut b.teams, team))]
            .into_iter()
            .flatten()
        {
            if !list.0.iter().any(|x| x == list.1) {
                list.0.push(list.1.to_string());
                list.0.sort();
            }
        }
    }

    fn moved(&mut self, person: &str, at: i64, away: bool) {
        self.moves.push(Move { person: person.to_string(), at, left: false, away });
    }

    fn take_out(&mut self, person: &str, team: &str, at: i64) {
        if self.builders.get(person).is_some_and(|b| b.teams.iter().any(|t| t == team)) {
            self.moved(person, at, true);
        }
        if let Some(t) = self.teams.get_mut(team) {
            t.members.retain(|m| m != person);
        }
        if let Some(b) = self.builders.get_mut(person) {
            b.teams.retain(|t| t != team);
        }
    }

    fn open(&mut self, ev: &LedgerEntry, person: &str, parts: Parts, proposed: bool) {
        self.changes.push(Change {
            id: ev.id.clone(),
            source: ev.kind.clone(),
            proposed,
            person: person.to_string(),
            parts,
            old_manager: self.builders.get(person).and_then(|b| b.manager.clone()),
            by_key: ev.who.clone(),
            asked: ev.time,
            state: "open".to_string(),
            decided: None,
        });
    }

    /// The team is made when an old record names one that was never added.
    fn old_team(&mut self, team: &str, at: i64) {
        self.teams.entry(team.to_string()).or_insert_with(|| TeamInfo { team: team.to_string(), members: Vec::new(), since: at });
    }

    fn step(&mut self, store: &Store, register: &Register, plugins: &PluginHistory, ev: &LedgerEntry) {
        let p = &ev.payload;
        let person = text_of(p, "person");
        match ev.kind.as_str() {
            "builder-add" => self.builder_added(store, register, ev, person),
            "builder-off" | "builder-on" => {
                let off = ev.kind == "builder-off";
                let Some(b) = person.and_then(|w| self.builders.get_mut(&w)).filter(|b| b.off != off) else { return };
                b.off = off;
                let who = b.person.clone();
                if off {
                    self.moves.push(Move { person: who, at: ev.time, left: true, away: true });
                } else {
                    // A change that waited when the builder was switched off is asked anew.
                    self.changes.iter_mut().filter(|c| c.person == who && c.state == "open").for_each(|c| c.state = "stopped".to_string());
                }
            }
            "team-add" => {
                if let Some(team) = text_of(p, "team") {
                    self.old_team(&team, ev.time);
                }
            }
            "team-member" => {
                let (Some(person), Some(team)) = (person, text_of(p, "team")) else { return };
                if !p.contains_key("put") {
                    self.old_team(&team, ev.time);
                    if matches!(text_of(p, "way").as_deref(), Some("out" | "remove")) {
                        self.take_out(&person, &team, ev.time);
                    } else {
                        self.put_in(&person, &team);
                    }
                    return;
                }
                if !self.is_on(&person) {
                    return;
                }
                match p.get("put") {
                    Some(Value::Bool(true)) => self.open(ev, &person, Parts { teams: vec![team], ..Parts::default() }, true),
                    Some(Value::Bool(false)) => self.take_out(&person, &team, ev.time),
                    _ => {}
                }
            }
            "tree-set" => {
                if let Some(b) = person.and_then(|w| self.builders.get_mut(&w)) {
                    b.manager = text_of(p, "manager");
                }
            }
            "tree-propose" => {
                let parts = parts_of(p);
                let Some(b) = person.and_then(|w| self.builders.get(&w)).filter(|b| !b.off && !parts.is_empty()) else { return };
                let who = b.person.clone();
                let alone = parts.manager.is_none() && parts.teams.is_empty();
                let at_once = alone && parts.fn_name.as_deref().is_some_and(|f| gives_no_plugin(plugins, b.fn_name.as_deref(), f, ev.time));
                if at_once {
                    self.apply(&who, &parts);
                    self.moved(&who, ev.time, false);
                } else {
                    self.open(ev, &who, parts, true);
                }
            }
            "tree-top" | "top-set" => {
                if person.is_some() {
                    self.top = person;
                }
            }
            "approval-decide" => {
                let id = p.get("approval").and_then(value_to_record_id);
                let Some(c) = self.changes.iter_mut().find(|c| Some(&c.id) == id.as_ref() && c.state == "open") else { return };
                let yes = text_of(p, "answer").as_deref() == Some("yes");
                c.state = if yes { "yes" } else { "no" }.to_string();
                c.decided = Some((ev.who.clone(), ev.time));
                let (person, parts, joins) = (c.person.clone(), c.parts.clone(), c.source == "builder-add");
                if yes && self.is_on(&person) {
                    self.apply(&person, &parts);
                    if !joins {
                        self.moved(&person, ev.time, parts.manager.is_some());
                    }
                }
            }
            "hr-fact" => self.hr_fact(store, ev, person.unwrap_or_default()),
            _ => {}
        }
    }

    fn builder_added(&mut self, store: &Store, register: &Register, ev: &LedgerEntry, old_person: Option<String>) {
        let p = &ev.payload;
        let key = p.get("key").and_then(value_to_key_id);
        let old_form = key.is_none();
        let person = match key {
            Some(id) => register.get(&id).filter(|k| k.kind == "person").map(|k| k.person.clone()),
            None => old_person,
        };
        let Some(person) = person else { return };
        if !old_form && self.builders.contains_key(&person) {
            return;
        }
        let card = p.get("card").and_then(value_to_content_id);
        let (name, email, handle) = card.as_deref().and_then(|cid| read_card(store, cid)).unwrap_or_default();
        self.builders.insert(
            person.clone(),
            Builder { person: person.clone(), card, name, email, handle, fn_name: None, teams: Vec::new(), manager: None, off: false, since: ev.time },
        );
        if old_form {
            if let Some(b) = self.builders.get_mut(&person) {
                b.fn_name = text_of(p, "fn");
                b.manager = text_of(p, "manager");
            }
            return;
        }
        let parts = parts_of(p);
        if parts.is_empty() {
            return;
        }
        if text_of(p, "as").as_deref() == Some("owner") {
            self.apply(&person, &parts);
        } else {
            self.open(ev, &person, parts, false);
        }
    }

    fn hr_fact(&mut self, store: &Store, ev: &LedgerEntry, person: String) {
        let p = &ev.payload;
        let known = text_of(p, "fact").filter(|f| HR_FACTS.contains(&f.as_str()));
        let mut row = HrFact { id: ev.id.clone(), person: person.clone(), fact: String::new(), by: ev.who.clone(), at: ev.at, effect: "noted".to_string(), change: None };
        let Some(fact) = known else {
            // A free note about a person, as this program has always kept them.
            row.fact = p.get("fact").and_then(value_to_content_id).and_then(|cid| get_text_content(store, &cid)).or_else(|| text_of(p, "fact")).unwrap_or_default();
            self.hr_facts.push(row);
            return;
        };
        if self.is_on(&person) {
            let parts = parts_of(p);
            if fact == "left" {
                if p.get("held") == Some(&Value::Bool(true)) {
                    row.effect = "waits".to_string();
                } else {
                    row.effect = "applied".to_string();
                    if let Some(b) = self.builders.get_mut(&person) {
                        b.off = true;
                    }
                    self.moves.push(Move { person, at: ev.time, left: true, away: true });
                }
            } else if fact == "team-out" {
                for t in &parts.teams {
                    if self.builders.get(&person).is_some_and(|b| b.teams.contains(t)) {
                        row.effect = "applied".to_string();
                        self.take_out(&person, t, ev.time);
                    }
                }
            } else if !parts.is_empty() {
                row.effect = "review".to_string();
                row.change = Some(ev.id.clone());
                self.open(ev, &person, parts, false);
            }
        }
        row.fact = fact;
        self.hr_facts.push(row);
    }

    // ── The tree ────────────────────────────────────────────────────────────

    pub fn is_on(&self, person: &str) -> bool {
        self.builders.get(person).is_some_and(|b| !b.off)
    }

    /// The top of the tree now: the builder the owner named, or the owner.
    pub fn top_person(&self) -> &str {
        self.top.as_deref().filter(|t| self.is_on(t)).unwrap_or(&self.owner)
    }

    /// The manager of a person: the named one, else the top. `None` for the top itself.
    pub fn manager_of(&self, person: &str) -> Option<&str> {
        if person == self.top_person() {
            return None;
        }
        self.builders.get(person).map(|b| b.manager.as_deref().unwrap_or(self.top_person()))
    }

    /// Whoever is above this person: their manager, and the owner above the top.
    pub fn step_up(&self, person: &str) -> Option<&str> {
        if person == self.top_person() {
            return Some(self.owner.as_str()).filter(|o| *o != self.top_person());
        }
        self.manager_of(person)
    }

    /// The persons above, up to the owner, as far as the line holds; and the person whose
    /// manager is the problem when it does not.
    pub fn line_of(&self, person: &str) -> (Vec<String>, Option<String>) {
        let (mut line, mut seen, mut cur) = (Vec::new(), BTreeSet::from([person.to_string()]), person.to_string());
        let top = self.top_person().to_string();
        loop {
            if cur == self.owner && top != self.owner {
                return (line, None);
            }
            if cur == top {
                if top != self.owner {
                    line.push(self.owner.clone());
                }
                return (line, None);
            }
            let Some(b) = self.builders.get(&cur).filter(|b| !b.off) else { return (line, None) };
            let up = b.manager.clone().unwrap_or_else(|| top.clone());
            if !seen.insert(up.clone()) || (up != top && up != self.owner && !self.is_on(&up)) {
                return (line, Some(cur));
            }
            line.push(up.clone());
            cur = up;
        }
    }

    pub fn is_above(&self, a: &str, b: &str) -> bool {
        a != b && self.line_of(b).0.iter().any(|x| x == a)
    }

    pub fn reports_of(&self, person: &str) -> Vec<String> {
        let list = self.builders.values().filter(|b| !b.off && b.person != person && self.manager_of(&b.person) == Some(person));
        list.map(|b| b.person.clone()).collect()
    }

    /// The word worked out for a person: junior, lead, manager or director.
    pub fn word_of(&self, person: &str) -> &'static str {
        if person == self.top_person() {
            return "director";
        }
        if !self.is_on(person) {
            return "junior";
        }
        if self.manager_of(person).is_some_and(|m| m == self.top_person() || m == self.owner) {
            return "director";
        }
        let reports = self.reports_of(person);
        if reports.is_empty() {
            "junior"
        } else if reports.iter().any(|r| !self.reports_of(r).is_empty()) {
            "manager"
        } else {
            "lead"
        }
    }

    pub fn teams_of(&self, person: &str) -> BTreeSet<String> {
        let own = self.builders.get(person).map(|b| b.teams.clone()).unwrap_or_default();
        let listed = self.teams.values().filter(|t| t.members.iter().any(|m| m == person)).map(|t| t.team.clone());
        own.into_iter().chain(listed).collect()
    }

    // ── Who decides ─────────────────────────────────────────────────────────

    /// Up the line until somebody who is not left out.
    fn climb(&self, from: Option<&str>, out: &BTreeSet<String>) -> Option<String> {
        let mut cur = from.map(ToString::to_string);
        for _ in 0..64 {
            match cur {
                Some(p) if out.contains(&p) => cur = self.step_up(&p).map(ToString::to_string),
                other => return other,
            }
        }
        None
    }

    pub fn deciders(&self, c: &Change, by: &str, now: i64) -> Deciders {
        let mut out = BTreeSet::from([c.person.clone(), by.to_string()]);
        let old = c.old_manager.clone().unwrap_or_else(|| self.top_person().to_string());
        if c.parts.manager.is_some() && c.parts.manager.as_ref() != Some(&old) && old != self.owner {
            out.insert(old);
        }
        let proposer = if c.proposed {
            by.to_string()
        } else {
            c.parts.manager.clone().or_else(|| self.manager_of(&c.person).map(ToString::to_string)).unwrap_or_else(|| self.top_person().to_string())
        };
        let above = if proposer == self.owner { None } else { self.step_up(&proposer) };
        let approver = self.climb(above, &out).or_else(|| Some(self.owner.clone()).filter(|o| !out.contains(o)));
        let Some(approver) = approver else {
            let own = by == self.owner;
            return Deciders { deciders: if own { vec![self.owner.clone()] } else { Vec::new() }, self_decide: own };
        };
        let mut deciders = vec![approver.clone()];
        if now >= add_working_days(c.asked, STEP_UP_DAYS) && approver != self.owner {
            if let Some(next) = self.climb(self.step_up(&approver), &out).filter(|n| *n != approver) {
                deciders.push(next);
            }
        }
        deciders.sort();
        Deciders { deciders, self_decide: false }
    }
}

pub fn add_working_days(time: i64, days: i64) -> i64 {
    const DAY: i64 = 86_400_000;
    let (mut t, mut left) = (time, days);
    while left > 0 {
        t += DAY;
        // Day 0 of the epoch was a Thursday; 0 is Sunday here.
        let weekday = (t.div_euclid(DAY) + 4).rem_euclid(7);
        if weekday != 0 && weekday != 6 {
            left -= 1;
        }
    }
    t
}

pub fn people_state(store: &Store, register: &Register) -> Result<PeopleState> {
    let mut state = PeopleState { owner: register.person_of(&register.owner).unwrap_or("owner").to_string(), ..PeopleState::default() };
    let entries = read_ledger(store, PEOPLE_LOG)?;
    if entries.is_empty() {
        return Ok(state);
    }
    let plugins = plugin_history(store)?;
    for ev in &entries {
        state.step(store, register, &plugins, ev);
    }
    Ok(state)
}

pub fn load_people_state(store: &Store) -> Result<PeopleState> {
    people_state(store, &crate::register_of(store)?)
}

// ── The person card ─────────────────────────────────────────────────────────

type CardWords = (Option<String>, Option<String>, Option<String>);

/// The words of a person card: `encode([1, name, email, handle])`, or the JSON of old records.
fn read_card(store: &Store, cid: &str) -> Option<CardWords> {
    let bytes = content::get_bytes(&store.files, cid).ok().flatten()?;
    if let Ok(Value::List(l)) = decode(&bytes) {
        let text = |i: usize| l.get(i).and_then(Value::as_str).map(ToString::to_string);
        return (l.len() == 4).then(|| (text(1), text(2), text(3)));
    }
    let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let text = |k: &str| val.get(k).and_then(|v| v.as_str()).map(ToString::to_string);
    Some((text("name"), text("email"), text("handle")))
}

fn card_text(value: Option<&str>, what: &str, max: usize) -> Result<Option<String>> {
    let Some(t) = value.map(str::trim) else { return Ok(None) };
    let n = t.chars().count();
    if n == 0 || n > max || t.chars().any(char::is_control) {
        return fail(ErrorCode::Usage, format!("{what} on the person card is one line of 1 to {max} characters"));
    }
    Ok(Some(t.to_string()))
}

/// Stores a person card and gives its content id. `None` when no name is given.
pub fn put_card(store: &mut Store, name: Option<&str>, email: Option<&str>, handle: Option<&str>) -> Result<Option<String>> {
    let (Some(name), email, handle) = (card_text(name, "the name", 100)?, card_text(email, "the e-mail address", 254)?, card_text(handle, "the handle", 64)?) else {
        if email.is_some() || handle.is_some() {
            return fail(ErrorCode::Usage, "a person card needs the name too: --name \"...\"");
        }
        return Ok(None);
    };
    if let Some(e) = &email {
        let parts: Vec<&str> = e.split('@').collect();
        if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) || parts[0].chars().count() > 64 || parts[1].chars().count() > 190 || e.contains(char::is_whitespace) {
            return fail(ErrorCode::Usage, "the e-mail address on the person card is written like name@example.com");
        }
    }
    if handle.as_ref().is_some_and(|h| h.contains(char::is_whitespace)) {
        return fail(ErrorCode::Usage, "the handle on the person card has no spaces");
    }
    let word = |v: Option<String>| v.map_or(Value::Null, Value::Text);
    let bytes = encode(&Value::List(vec![Value::Int(1), Value::Text(name), word(email), word(handle)]))?;
    let cid = content::put_bytes(&mut store.files, &bytes)?;
    store.files.flush()?;
    Ok(Some(cid))
}

// ── The acts ────────────────────────────────────────────────────────────────

fn text_val(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |t| Value::Text(t.to_string()))
}

fn why_val(store: &mut Store, reason: Option<&str>) -> Result<Value> {
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) if r.chars().count() < 3 => fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters"),
        Some(r) => content_id_val(&put_text_content(store, r)?),
        None => Ok(Value::Null),
    }
}

fn teams_val(teams: &[String]) -> Value {
    if teams.is_empty() {
        return Value::Null;
    }
    Value::List(teams.iter().map(|t| Value::Text(t.clone())).collect())
}

fn on_builder<'a>(st: &'a PeopleState, person: &str) -> Result<&'a Builder> {
    match st.builders.get(person) {
        None => fail(ErrorCode::Unknown, format!("unknown builder {person}")),
        Some(b) if b.off => fail(ErrorCode::NotAllowed, format!("the builder \"{person}\" is switched off")),
        Some(b) => Ok(b),
    }
}

/// Words that a change may set: known teams, a live manager, and no loop in the tree.
fn check_parts(st: &PeopleState, person: &str, parts: &Parts) -> Result<()> {
    if parts.fn_name.as_deref().is_some_and(|f| !is_word(f)) {
        return fail(ErrorCode::Usage, "the function is a short word such as video-editor");
    }
    if let Some(t) = parts.teams.iter().find(|t| !st.teams.contains_key(*t)) {
        return fail(ErrorCode::Unknown, format!("there is no team \"{t}\"; make it first (orchard team add)"));
    }
    if let Some(m) = parts.manager.as_deref() {
        if m == person {
            return fail(ErrorCode::Usage, "a person cannot be their own manager");
        }
        if m != st.top_person() && m != st.owner && !st.is_on(m) {
            return fail(ErrorCode::Unknown, format!("the manager \"{m}\" is not a builder who is switched on"));
        }
        if st.is_above(person, m) {
            return fail(ErrorCode::Usage, format!("setting this manager would create a reporting cycle: \"{m}\" reports to \"{person}\""));
        }
    }
    Ok(())
}

pub struct NewBuilder<'a> {
    pub key: &'a str,
    pub card: Option<String>,
    pub parts: Parts,
}

/// Checks a new builder and gives the record to write. Whoever writes a key event in the same
/// step (an invite) judges the key itself and hands its person word in.
pub(crate) fn builder_add_record(st: &PeopleState, new: &NewBuilder, person: &str, as_owner: bool, why: Value) -> Result<BTreeMap<String, Value>> {
    if st.builders.contains_key(person) {
        return fail(ErrorCode::Exists, format!("\"{person}\" is a builder already (orchard builder show {person})"));
    }
    check_parts(st, person, &new.parts)?;
    Ok(BTreeMap::from([
        ("key".to_string(), key_id_val(new.key)?),
        ("card".to_string(), new.card.as_deref().map_or(Ok(Value::Null), content_id_val)?),
        ("fn".to_string(), text_val(new.parts.fn_name.as_deref())),
        ("team".to_string(), teams_val(&new.parts.teams)),
        ("manager".to_string(), text_val(new.parts.manager.as_deref())),
        ("as".to_string(), Value::Text(if as_owner { "owner" } else { "admin" }.to_string())),
        ("why".to_string(), why),
    ]))
}

/// What an act did: the builder as they are now, and the change that waits, if one does.
#[derive(Debug, Clone)]
pub struct Done {
    pub builder: Builder,
    pub change: Option<String>,
    pub deciders: Vec<String>,
}

pub(crate) fn done(store: &Store, person: &str, record: &str) -> Result<Done> {
    let register = crate::register_of(store)?;
    let st = people_state(store, &register)?;
    let builder = st.builders.get(person).cloned().ok_or_else(|| OrchardError::new(ErrorCode::Fault, "builder record missing"))?;
    let open = st.changes.iter().find(|c| c.id == record && c.state == "open");
    let deciders = open.map(|c| st.deciders(c, register.person_of(&c.by_key).unwrap_or(""), now_ms()).deciders).unwrap_or_default();
    Ok(Done { builder, change: open.map(|c| c.id.clone()), deciders })
}

/// Adds a builder. By the owner it applies at once; by an admin the function, the team and
/// the manager wait for an approval.
pub fn builder_add_full(store: &mut Store, register: &Register, signer: &KeySigner, new: NewBuilder, reason: Option<&str>) -> Result<Done> {
    let who = owner_or_admin(store, signer, "adding a builder")?;
    let Some(key) = register.get(new.key).filter(|k| !k.revoked) else {
        return fail(ErrorCode::Unknown, format!("the key {} is not a live key in the register", new.key));
    };
    if key.kind != "person" {
        return fail(ErrorCode::NotAllowed, "a builder is added with a key of a person; an AI actor or a machine works for a builder");
    }
    let why = why_val(store, reason)?;
    let payload = builder_add_record(&people_state(store, register)?, &new, &key.person, who.owner, why)?;
    let ev = append_ledger(store, PEOPLE_LOG, "builder-add", payload, &[signer], now_ms())?;
    done(store, &key.person, &ev.id)
}

#[allow(clippy::too_many_arguments)]
pub fn builder_add(
    store: &mut Store,
    register: &Register,
    signer: &KeySigner,
    target_key_id: &str,
    name: Option<&str>,
    email: Option<&str>,
    handle: Option<&str>,
    fn_name: Option<&str>,
    manager: Option<&str>,
) -> Result<Builder> {
    owner_or_admin(store, signer, "adding a builder")?;
    let card = put_card(store, name, email, handle)?;
    let parts = Parts { manager: manager.map(ToString::to_string), teams: Vec::new(), fn_name: fn_name.map(ToString::to_string) };
    Ok(builder_add_full(store, register, signer, NewBuilder { key: target_key_id, card, parts }, None)?.builder)
}

/// May these keys switch this builder off or on? Nothing is written.
pub(crate) fn check_switch(store: &Store, register: &Register, st: &PeopleState, signers: &[&KeySigner], person: &str, off: bool) -> Result<()> {
    let who: Vec<Caller> = signers.iter().map(|s| caller(store, s)).collect::<Result<_>>()?;
    check_switch_by(register, st, &who, person, off)
}

pub(crate) fn check_switch_by(register: &Register, st: &PeopleState, signers: &[Caller], person: &str, off: bool) -> Result<()> {
    let Some(who) = signers.first() else {
        return fail(ErrorCode::Usage, "a signed request needs a key");
    };
    let Some(b) = st.builders.get(person) else {
        return fail(ErrorCode::Unknown, format!("unknown builder {person}"));
    };
    if !off {
        if !who.owner {
            return fail(ErrorCode::NotAllowed, "a builder who was switched off is switched on again by the owner key");
        }
        if !b.off {
            return fail(ErrorCode::Usage, format!("the builder \"{person}\" is switched on"));
        }
        return Ok(());
    }
    if !who.top() && !who.hr {
        return fail(ErrorCode::NotAllowed, "a builder is switched off by the owner, an admin or a holder of the right hr");
    }
    if b.off {
        return fail(ErrorCode::NotAllowed, format!("the builder \"{person}\" is switched off"));
    }
    if person == st.owner {
        return fail(ErrorCode::NotAllowed, "the owner is not switched off: the store is handed over first (orchard key handover)");
    }
    let owner = signers.iter().any(|c| c.owner);
    let admins: BTreeSet<&str> = signers.iter().filter(|c| c.admin && c.person != person).map(|c| c.person.as_str()).collect();
    if role_held(register, person).is_some() && !owner && admins.len() < 2 {
        return fail(
            ErrorCode::NotAllowed,
            format!("\"{person}\" holds the admin role or is the auditor: switching them off is an act of the owner, or of two admins together (--also KEY-NAME)"),
        );
    }
    Ok(())
}

/// `admin` or `auditor`, when a live key of this person holds it.
pub fn role_held(register: &Register, person: &str) -> Option<&'static str> {
    let holds = |role: &str| register.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == person && k.roles.iter().any(|r| r == role));
    ["admin", "auditor"].into_iter().find(|r| holds(r))
}

pub fn builder_switch(store: &mut Store, signers: &[&KeySigner], person: &str, off: bool, reason: Option<&str>) -> Result<Builder> {
    let register = crate::register_of(store)?;
    check_switch(store, &register, &people_state(store, &register)?, signers, person, off)?;
    let why = why_val(store, reason)?;
    let payload = BTreeMap::from([("person".to_string(), Value::Text(person.to_string())), ("why".to_string(), why)]);
    let ev = append_ledger(store, PEOPLE_LOG, if off { "builder-off" } else { "builder-on" }, payload, signers, now_ms())?;
    Ok(done(store, person, &ev.id)?.builder)
}

pub fn builder_set_off(store: &mut Store, signer: &KeySigner, person: &str, off: bool, reason: Option<&str>) -> Result<Builder> {
    builder_switch(store, &[signer], person, off, reason)
}

pub fn team_add(store: &Store, signer: &KeySigner, team: &str) -> Result<TeamInfo> {
    owner_or_admin(store, signer, "making a team")?;
    team_add_with(store, signer, team, Value::Null)
}

/// `team_add` with the reason.
pub fn team_add_why(store: &mut Store, signer: &KeySigner, team: &str, reason: Option<&str>) -> Result<TeamInfo> {
    owner_or_admin(store, signer, "making a team")?;
    let why = why_val(store, reason)?;
    team_add_with(store, signer, team, why)
}

fn team_add_with(store: &Store, signer: &KeySigner, team: &str, why: Value) -> Result<TeamInfo> {
    if !is_word(team) {
        return fail(ErrorCode::Usage, "a team is a short word: 1 to 64 small letters, digits, dots, dashes or underscores");
    }
    if load_people_state(store)?.teams.contains_key(team) {
        return fail(ErrorCode::Exists, format!("the team \"{team}\" exists already"));
    }
    let payload = BTreeMap::from([("team".to_string(), Value::Text(team.to_string())), ("why".to_string(), why)]);
    append_ledger(store, PEOPLE_LOG, "team-add", payload, &[signer], now_ms())?;
    team_now(store, team)
}

fn team_now(store: &Store, team: &str) -> Result<TeamInfo> {
    load_people_state(store)?.teams.get(team).cloned().ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no team \"{team}\"")))
}

/// Proposes a change of a builder. The new manager proposes a move, the manager anything else.
fn propose(store: &Store, signer: &KeySigner, person: &str, parts: Parts, kind: &str, why: Value) -> Result<Done> {
    let register = crate::register_of(store)?;
    let st = people_state(store, &register)?;
    let who = caller(store, signer)?;
    let b = on_builder(&st, person)?;
    if parts.is_empty() {
        return fail(ErrorCode::Usage, "say what changes: a new manager, a team or a function");
    }
    check_parts(&st, person, &parts)?;
    if let Some(t) = parts.teams.iter().find(|t| b.teams.contains(t)) {
        return fail(ErrorCode::Usage, format!("\"{person}\" is in the team \"{t}\" already"));
    }
    if parts.fn_name.is_some() && parts.fn_name == b.fn_name {
        return fail(ErrorCode::Usage, format!("\"{person}\" has this function already"));
    }
    if who.person == person {
        return fail(ErrorCode::NotAllowed, "nobody proposes a change of their own manager, team or function; your manager does");
    }
    let proposer = match &parts.manager {
        Some(m) => m.clone(),
        None => st.manager_of(person).unwrap_or(st.top_person()).to_string(),
    };
    if who.person != proposer {
        return fail(ErrorCode::NotAllowed, format!("this change of \"{person}\" is proposed by \"{proposer}\": the new manager for a move, their manager for a team or a function"));
    }
    if parts.manager.as_deref() == st.manager_of(person) {
        // They report to this manager already: nothing to record.
        if parts.teams.is_empty() && parts.fn_name.is_none() {
            return Ok(Done { builder: b.clone(), change: None, deciders: Vec::new() });
        }
        return fail(ErrorCode::Usage, format!("\"{person}\" reports to \"{proposer}\" already"));
    }
    let now = now_ms();
    let mut payload = BTreeMap::from([("person".to_string(), Value::Text(person.to_string())), ("why".to_string(), why)]);
    if kind == "team-member" {
        payload.insert("team".to_string(), Value::Text(parts.teams[0].clone()));
        payload.insert("put".to_string(), Value::Bool(true));
    } else {
        payload.insert("manager".to_string(), text_val(parts.manager.as_deref()));
        payload.insert("team".to_string(), teams_val(&parts.teams));
        payload.insert("fn".to_string(), text_val(parts.fn_name.as_deref()));
    }
    let at_once = parts.manager.is_none()
        && parts.teams.is_empty()
        && parts.fn_name.as_deref().is_some_and(|f| gives_no_plugin(&plugin_history(store).unwrap_or_default(), b.fn_name.as_deref(), f, now));
    let draft = Change {
        id: String::new(),
        source: kind.to_string(),
        proposed: true,
        person: person.to_string(),
        parts,
        old_manager: b.manager.clone(),
        by_key: signer.key_id.clone(),
        asked: now,
        state: "open".to_string(),
        decided: None,
    };
    let d = st.deciders(&draft, &who.person, now);
    if d.deciders.is_empty() {
        return fail(ErrorCode::NotAllowed, "nobody could approve this change; the owner names the top of the tree first (orchard tree top)");
    }
    let id = store.records.transaction(|_| {
        let ev = append_ledger_in(store, PEOPLE_LOG, kind, payload, &[signer], now)?;
        if d.self_decide && !at_once {
            append_ledger_in(store, PEOPLE_LOG, "approval-decide", decision(&ev.id, true, Value::Null)?, &[signer], now)?;
        }
        Ok(ev.id)
    })?;
    store.records.settle()?;
    done(store, person, &id)
}

fn decision(approval: &str, yes: bool, why: Value) -> Result<BTreeMap<String, Value>> {
    Ok(BTreeMap::from([
        ("log".to_string(), Value::Text(PEOPLE_LOG.to_string())),
        ("approval".to_string(), record_id_val(approval)?),
        ("answer".to_string(), Value::Text(if yes { "yes" } else { "no" }.to_string())),
        ("why".to_string(), why),
    ]))
}

/// Puts a builder into a team (a proposal) or takes them out (at once).
pub fn team_member_full(store: &mut Store, signer: &KeySigner, person: &str, team: &str, put: bool, reason: Option<&str>) -> Result<Done> {
    caller(store, signer)?;
    let why = why_val(store, reason)?;
    team_member_with(store, signer, person, team, put, why)
}

fn team_member_with(store: &Store, signer: &KeySigner, person: &str, team: &str, put: bool, why: Value) -> Result<Done> {
    if put {
        let parts = Parts { teams: vec![team.to_string()], ..Parts::default() };
        return propose(store, signer, person, parts, "team-member", why);
    }
    let who = caller(store, signer)?;
    let st = load_people_state(store)?;
    if !on_builder(&st, person)?.teams.iter().any(|t| t == team) {
        return fail(ErrorCode::Usage, format!("\"{person}\" is not in the team \"{team}\""));
    }
    let manager = st.manager_of(person).unwrap_or(st.top_person());
    let approver = st.step_up(manager).unwrap_or(&st.owner);
    if who.person != manager && who.person != approver {
        return fail(ErrorCode::NotAllowed, format!("a builder is taken out of a team by their manager (\"{manager}\") or that team's approver (\"{approver}\")"));
    }
    let payload = BTreeMap::from([
        ("person".to_string(), Value::Text(person.to_string())),
        ("team".to_string(), Value::Text(team.to_string())),
        ("put".to_string(), Value::Bool(false)),
        ("why".to_string(), why),
    ]);
    let ev = append_ledger(store, PEOPLE_LOG, "team-member", payload, &[signer], now_ms())?;
    done(store, person, &ev.id)
}

pub fn team_member(store: &Store, signer: &KeySigner, person: &str, team: &str, way: &str) -> Result<TeamInfo> {
    let put = match way {
        "in" | "add" => true,
        "out" | "remove" => false,
        _ => return fail(ErrorCode::Usage, "way must be 'in' or 'out'"),
    };
    team_member_with(store, signer, person, team, put, Value::Null)?;
    team_now(store, team)
}

/// Proposes a new manager, teams or a function.
pub fn tree_propose(store: &mut Store, signer: &KeySigner, person: &str, parts: Parts, reason: Option<&str>) -> Result<Done> {
    caller(store, signer)?;
    let why = why_val(store, reason)?;
    propose(store, signer, person, parts, "tree-propose", why)
}

pub fn tree_set_manager(store: &Store, signer: &KeySigner, person: &str, manager: Option<&str>) -> Result<Builder> {
    let parts = Parts { manager: manager.map(ToString::to_string), ..Parts::default() };
    Ok(propose(store, signer, person, parts, "tree-propose", Value::Null)?.builder)
}

pub fn tree_set_top(store: &Store, signer: &KeySigner, person: &str) -> Result<String> {
    owner_only(store, signer, "naming the top of the tree")?;
    let st = load_people_state(store)?;
    if person != st.owner && !st.is_on(person) {
        return fail(ErrorCode::Unknown, format!("\"{person}\" is not a builder who is switched on"));
    }
    let payload = BTreeMap::from([("person".to_string(), Value::Text(person.to_string()))]);
    append_ledger(store, PEOPLE_LOG, "top-set", payload, &[signer], now_ms())?;
    Ok(person.to_string())
}

pub fn tree_gaps(store: &Store) -> Result<Vec<String>> {
    let st = load_people_state(store)?;
    Ok(st.builders.values().filter(|b| !b.off && st.line_of(&b.person).1.as_ref() == Some(&b.person)).map(|b| b.person.clone()).collect())
}

/// Brings in a fact from the HR system. It narrows or switches off at once; what would widen
/// opens a review. Any other text is kept as a note about the person.
pub fn hr_fact_full(store: &mut Store, signer: &KeySigner, person: &str, fact: &str, parts: Parts, reason: Option<&str>) -> Result<HrFact> {
    let who = caller(store, signer)?;
    if !who.owner && !who.hr {
        return fail(ErrorCode::NotAllowed, "a fact from the HR system is brought in by a key with the right hr, or by the owner");
    }
    let register = crate::register_of(store)?;
    let st = people_state(store, &register)?;
    let mut payload = BTreeMap::from([("person".to_string(), Value::Text(person.to_string()))]);
    if HR_FACTS.contains(&fact) {
        if !is_person(person) {
            return fail(ErrorCode::Usage, "the builder is a person word, such as p-7f3a9c21e0");
        }
        check_parts(&st, person, &parts)?;
        let needs = match fact {
            "team-in" | "team-out" if parts.teams.is_empty() => Some("the team"),
            "manager" if parts.manager.is_none() => Some("the manager"),
            "function" if parts.fn_name.is_none() => Some("the function"),
            _ => None,
        };
        if let Some(what) = needs {
            return fail(ErrorCode::Usage, format!("a fact \"{fact}\" names {what}"));
        }
        if !st.is_on(person) && (fact != "joined" || !parts.is_empty()) {
            on_builder(&st, person)?;
        }
        if fact == "left" {
            if person == st.owner {
                return fail(ErrorCode::NotAllowed, "the owner is not switched off: the store is handed over first (orchard key handover)");
            }
            if !who.owner && role_held(&register, person).is_some() {
                payload.insert("held".to_string(), Value::Bool(true));
            }
        }
        payload.insert("fact".to_string(), Value::Text(fact.to_string()));
        payload.insert("team".to_string(), teams_val(&parts.teams));
        payload.insert("manager".to_string(), text_val(parts.manager.as_deref()));
        payload.insert("fn".to_string(), text_val(parts.fn_name.as_deref()));
        let why = why_val(store, reason)?;
        payload.insert("why".to_string(), why);
    } else {
        if fact.trim().is_empty() {
            return fail(ErrorCode::Usage, format!("an HR fact is one of: {}; or a note in your own words", HR_FACTS.join(", ")));
        }
        payload.insert("fact".to_string(), content_id_val(&put_text_content(store, fact)?)?);
    }
    let ev = append_ledger(store, PEOPLE_LOG, "hr-fact", payload, &[signer], now_ms())?;
    let st = load_people_state(store)?;
    st.hr_facts.into_iter().find(|f| f.id == ev.id).ok_or_else(|| OrchardError::new(ErrorCode::Fault, "the fact is missing after it was written"))
}

pub fn hr_fact_add(store: &mut Store, signer: &KeySigner, person: &str, fact: &str) -> Result<HrFact> {
    hr_fact_full(store, signer, person, fact, Parts::default(), None)
}

// ── Approvals ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: String,
    pub kind: String,
    pub log: String,
    pub title: String,
    pub about: String,
    pub asked: i64,
    pub by: Option<String>,
    pub deciders: Vec<String>,
    pub state: String,
    pub change: Parts,
    pub decided: Option<ApprovalDecision>,
    #[serde(rename = "selfDecide")]
    pub self_decide: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalDecision {
    pub by: Option<String>,
    pub key: String,
    pub at: i64,
}

fn title_of(c: &Change) -> &'static str {
    let n = usize::from(c.parts.manager.is_some()) + usize::from(!c.parts.teams.is_empty()) + usize::from(c.parts.fn_name.is_some());
    match c.source.as_str() {
        "hr-fact" => "review an HR fact",
        "builder-add" => "place a new builder",
        _ if n > 1 => "change the tree",
        _ if c.parts.manager.is_some() => "move a builder",
        _ if !c.parts.teams.is_empty() => "put a builder into a team",
        _ => "change a function",
    }
}

/// Every change of the tree, open or decided, oldest first.
pub fn approvals(store: &Store) -> Result<Vec<Approval>> {
    let register = crate::register_of(store)?;
    let st = people_state(store, &register)?;
    let now = now_ms();
    let person = |key: &str| register.person_of(key).map(ToString::to_string);
    let row = |c: &Change| {
        let state = if c.state == "open" && !st.is_on(&c.person) { "stopped" } else { &c.state };
        let d = if state == "open" { st.deciders(c, &person(&c.by_key).unwrap_or_default(), now) } else { Deciders::default() };
        Approval {
            id: c.id.clone(),
            kind: "tree-change".to_string(),
            log: PEOPLE_LOG.to_string(),
            title: title_of(c).to_string(),
            about: c.person.clone(),
            asked: c.asked,
            by: person(&c.by_key),
            deciders: d.deciders,
            state: state.to_string(),
            change: c.parts.clone(),
            decided: c.decided.as_ref().map(|(key, at)| ApprovalDecision { by: person(key), key: key.clone(), at: *at }),
            self_decide: d.self_decide,
        }
    };
    Ok(st.changes.iter().map(row).collect())
}

pub fn approval_decide(store: &mut Store, signer: &KeySigner, id: &str, yes: bool, reason: Option<&str>) -> Result<Approval> {
    let who = caller(store, signer)?;
    let find = |store: &Store| -> Result<Approval> {
        approvals(store)?.into_iter().find(|a| a.id == id).ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no approval {id} in this store")))
    };
    let a = find(store)?;
    if a.state != "open" {
        return fail(ErrorCode::Stale, format!("this was decided already ({})", a.state));
    }
    if a.by.as_deref() == Some(who.person.as_str()) && !a.self_decide {
        return fail(ErrorCode::NotAllowed, "nobody decides what they asked for themselves; another person must");
    }
    if !a.deciders.contains(&who.person) {
        return fail(ErrorCode::NotAllowed, "this key is not among those who may decide this");
    }
    if yes {
        check_parts(&load_people_state(store)?, &a.about, &a.change).map_err(|e| OrchardError::new(ErrorCode::Stale, e.message))?;
    } else if reason.map_or(0, |r| r.trim().chars().count()) < 3 {
        return fail(ErrorCode::NeedsReason, "a \"no\" needs a reason: --reason \"what is wrong\"");
    }
    let why = why_val(store, reason)?;
    append_ledger(store, PEOPLE_LOG, "approval-decide", decision(id, yes, why)?, &[signer], now_ms())?;
    find(store)
}

// ── Personas ────────────────────────────────────────────────────────────────

pub fn personas_list(store: &Store) -> Result<Vec<Persona>> {
    let mut map: BTreeMap<String, Persona> = BTreeMap::new();
    for ev in read_ledger(store, REGISTER_LOG)? {
        if ev.kind != "persona-set" {
            continue;
        }
        let Some(name) = text_of(&ev.payload, "fn").or_else(|| text_of(&ev.payload, "name")) else { continue };
        let shows = value_str_list(ev.payload.get("shows"));
        let layers = value_str_list(ev.payload.get("layers"));
        map.insert(name.clone(), Persona { name, shows, layers, by: ev.who, at: ev.at });
    }
    Ok(map.into_values().collect())
}

pub fn persona_set(store: &Store, signer: &KeySigner, name: &str, shows: &[String], layers: &[String]) -> Result<Persona> {
    if name.is_empty() {
        return fail(ErrorCode::Usage, "persona name is required");
    }
    owner_only(store, signer, "setting a persona")?;
    let list = |l: &[String]| Value::List(l.iter().map(|s| Value::Text(s.clone())).collect());
    let payload = BTreeMap::from([
        ("fn".to_string(), Value::Text(name.to_string())),
        ("name".to_string(), Value::Text(name.to_string())),
        ("shows".to_string(), list(shows)),
        ("layers".to_string(), list(layers)),
    ]);
    let ev = append_ledger(store, REGISTER_LOG, "persona-set", payload, &[signer], now_ms())?;
    Ok(Persona { name: name.to_string(), shows: shows.to_vec(), layers: layers.to_vec(), by: ev.who, at: ev.at })
}

pub fn teams_of_person(store: &Store, person: &str) -> Result<BTreeSet<String>> {
    Ok(load_people_state(store)?.teams_of(person))
}

fn value_str_list(v: Option<&Value>) -> Vec<String> {
    let list = v.and_then(Value::as_list).unwrap_or_default();
    list.iter().filter_map(|i| i.as_str().map(ToString::to_string)).collect()
}
