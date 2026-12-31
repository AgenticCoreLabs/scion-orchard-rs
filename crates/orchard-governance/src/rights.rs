use std::collections::BTreeMap;
use std::sync::Arc;

use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_all_rows, read_ledger,
    record_id_val, value_to_content_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;

use crate::gate::caller;
use crate::people::load_people_state;
use crate::shares::{load_shares, ShareRecord, SHARES_LOG};
use crate::signing::append_ledger;

pub const RIGHTS_LOG: &str = "rights";
pub const RESTRICTED_LOG: &str = "restricted";
pub const ACCESS_LOG: &str = "access";
const ACCESS_ROW_FORMAT: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct Right {
    pub id: String,
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub since: i64,
    pub by: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RightChange {
    pub id: String,
    pub seq: i64,
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub before: String,
    pub by: Vec<String>,
    pub at: i64,
    pub why: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestrictedMark {
    pub id: String,
    pub kind: String,
    pub thing: String,
    pub by: String,
    pub at: i64,
    pub why: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessLogRow {
    pub seq: i64,
    pub time: i64,
    pub who: String,
    pub kind: String,
    pub path: String,
    pub allowed: bool,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessCheckResult {
    pub person: String,
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub restricted: bool,
    pub rule: String,
}

pub fn clean_path(text: &str) -> Option<String> {
    let trimmed = text.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    if trimmed
        .split('/')
        .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn covers(folder: Option<&str>, path: &str) -> bool {
    match folder {
        None => true,
        Some(f) => {
            let p = path.trim_matches('/');
            p == f || p.starts_with(&format!("{f}/"))
        }
    }
}

pub fn rights_set_flag(store: &Store) -> Result<bool> {
    Ok(store.records.head(RIGHTS_LOG)?.seq > 0)
}

pub fn rights_state(store: &Store) -> Result<(bool, Vec<Right>, Vec<RightChange>)> {
    let entries = read_ledger(store, RIGHTS_LOG)?;
    let is_set = !entries.is_empty();
    let mut current: BTreeMap<(String, Option<String>, Option<String>), Right> = BTreeMap::new();
    let mut history = Vec::with_capacity(entries.len());

    for ev in entries {
        if ev.kind != "access-set" {
            continue;
        }
        let whom = ev
            .payload
            .get("whom")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = ev
            .payload
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let folder = ev
            .payload
            .get("folder")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let mode = ev
            .payload
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_string();
        let why = ev
            .payload
            .get("why")
            .and_then(value_to_content_id)
            .and_then(|cid| get_text_content(store, &cid));

        let key = (whom.clone(), name.clone(), folder.clone());
        let before = current
            .get(&key)
            .map(|r| r.mode.clone())
            .unwrap_or_else(|| "none".to_string());

        if mode == "none" {
            current.remove(&key);
        } else {
            current.insert(
                key,
                Right {
                    id: ev.id.clone(),
                    whom: whom.clone(),
                    name: name.clone(),
                    folder: folder.clone(),
                    mode: mode.clone(),
                    since: ev.at,
                    by: ev.by.clone(),
                },
            );
        }

        history.push(RightChange {
            id: ev.id,
            seq: ev.seq,
            whom,
            name,
            folder,
            mode,
            before,
            by: ev.by,
            at: ev.at,
            why,
        });
    }

    Ok((is_set, current.into_values().collect(), history))
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessSetResult {
    pub id: String,
    pub whom: String,
    pub name: Option<String>,
    pub folder: Option<String>,
    pub mode: String,
    pub before: String,
    pub first: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn access_set(
    store: &mut Store,
    register: &Register,
    signers: &[&KeySigner],
    whom: &str,
    name: Option<&str>,
    folder: Option<&str>,
    mode: &str,
    reason: &str,
) -> Result<AccessSetResult> {
    if !matches!(mode, "read" | "write" | "none") {
        return fail(ErrorCode::Usage, "the mode is read, write or none");
    }
    if !matches!(whom, "person" | "team" | "all") {
        return fail(ErrorCode::Usage, "whom must be person, team, or all");
    }
    if reason.trim().len() < 3 {
        return fail(ErrorCode::Usage, "a reason of at least 3 characters is required");
    }
    // The owner, or two different admins, each with a live key.
    if signers.is_empty() {
        return fail(ErrorCode::Usage, "key required");
    }
    let mut owner = false;
    let mut admins = std::collections::BTreeSet::new();
    for s in signers {
        let who = caller(store, s)?;
        owner |= who.owner;
        if who.admin {
            admins.insert(who.person);
        }
    }
    if !owner && admins.len() < 2 {
        return fail(ErrorCode::NotAllowed, "access set requires the owner or two different admins");
    }
    // A right for a name nobody has would be a slip of the pen that waits for somebody.
    let people = load_people_state(store)?;
    let named = name.unwrap_or("");
    if mode != "none" && whom == "person" && !people.builders.contains_key(named) && !register.keys.values().any(|k| !k.revoked && k.person == named) {
        return fail(ErrorCode::Unknown, format!("there is no person \"{named}\" in this store"));
    }
    if mode != "none" && whom == "team" && !people.teams.contains_key(named) {
        return fail(ErrorCode::Unknown, format!("there is no team \"{named}\" in this store"));
    }

    let cleaned_folder = match folder {
        Some(f) if !f.is_empty() => Some(
            clean_path(f)
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "invalid folder path"))?,
        ),
        _ => None,
    };

    let (was_set, existing, _) = rights_state(store)?;
    let before = existing
        .iter()
        .find(|r| {
            r.whom == whom
                && r.name.as_deref() == name
                && r.folder.as_deref() == cleaned_folder.as_deref()
        })
        .map(|r| r.mode.clone())
        .unwrap_or_else(|| "none".to_string());
    if before == mode {
        let why = if mode == "none" { "there is no such right to take away".to_string() } else { format!("this right is \"{mode}\" already") };
        return fail(ErrorCode::Usage, why);
    }

    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("whom".to_string(), Value::Text(whom.to_string()));
    payload.insert(
        "name".to_string(),
        match name {
            Some(n) => Value::Text(n.to_string()),
            None => Value::Null,
        },
    );
    payload.insert(
        "folder".to_string(),
        match &cleaned_folder {
            Some(f) => Value::Text(f.clone()),
            None => Value::Null,
        },
    );
    payload.insert("mode".to_string(), Value::Text(mode.to_string()));
    payload.insert("why".to_string(), content_id_val(&why_cid)?);

    let ev = append_ledger(store, RIGHTS_LOG, "access-set", payload, signers, now_ms())?;
    Ok(AccessSetResult {
        id: ev.id,
        whom: whom.to_string(),
        name: name.map(|s| s.to_string()),
        folder: cleaned_folder,
        mode: mode.to_string(),
        before,
        first: !was_set,
    })
}

/// All that decides what one person may read and write, worked out once and then asked for
/// as many paths as needed.
pub struct AccessView {
    person: String,
    /// What was shared with this person by name.
    opened: Vec<Opened>,
    off: bool,
    has_live_key: bool,
    set: bool,
    builder_on: bool,
    teams: std::collections::BTreeSet<String>,
    /// The restricted marks, each with the person who set it.
    marks: Vec<(String, RestrictedMark)>,
    rights: Vec<Right>,
    /// The folders that a regular review took away from this person.
    removed: Vec<Option<String>>,
}

/// A share that has not ended, and those who answer for it. It opens a path only while one of
/// them still reaches that very path.
struct Opened {
    id: String,
    points: Vec<String>,
    by: Vec<Reach>,
}

enum Reach {
    /// The holder of the share, by their own rights.
    Own(Arc<AccessView>),
    /// The share it was passed on from.
    Up(Box<Opened>),
}

impl Opened {
    fn opens(&self, path: &str) -> bool {
        self.points.iter().any(|p| covers(Some(p), path))
            && self.by.iter().any(|r| match r {
                Reach::Own(view) => view.reaches(path),
                Reach::Up(from) => from.opens(path),
            })
    }
}

/// How many times a share may be passed on.
const MAX_PASSED: usize = 16;

struct ShareBook<'a> {
    store: &'a Store,
    register: &'a Register,
    shares: Vec<ShareRecord>,
    views: BTreeMap<String, Arc<AccessView>>,
}

impl ShareBook<'_> {
    fn person_of(&self, name: &str) -> String {
        self.register.person_of(name).unwrap_or(name).to_string()
    }

    fn view(&mut self, person: &str) -> Result<Arc<AccessView>> {
        if let Some(v) = self.views.get(person) {
            return Ok(Arc::clone(v));
        }
        let v = Arc::new(own_view(self.store, self.register, person)?);
        self.views.insert(person.to_string(), Arc::clone(&v));
        Ok(v)
    }

    fn opened(&mut self, share: &ShareRecord, depth: usize) -> Result<Opened> {
        let mut out = Opened { id: share.id.clone(), points: share.points.clone(), by: vec![] };
        let giver = self.person_of(&share.from);
        let from = share.parent.as_ref().map(|id| self.shares.iter().find(|s| s.id == *id).cloned());
        let wait = share.wait.iter().flat_map(|w| w.deciders.iter());
        for who in std::iter::once(&share.holder).chain(wait) {
            match &from {
                // Who passed a share on answers for it by that share, not by their own rights.
                Some(from) if *who == giver => {
                    let Some(from) = from.as_ref().filter(|f| depth < MAX_PASSED && f.state != "ended" && f.pass && self.person_of(&f.to) == giver) else { continue };
                    if self.view(&giver)?.is_live() {
                        let up = self.opened(from, depth + 1)?;
                        out.by.push(Reach::Up(Box::new(up)));
                    }
                }
                _ => {
                    let view = self.view(who)?;
                    out.by.push(Reach::Own(view));
                }
            }
        }
        Ok(out)
    }
}

/// What this person may read and write: by their own rights, and by what was shared with them.
pub fn access_view(store: &Store, register: &Register, person: &str) -> Result<AccessView> {
    let mut view = own_view(store, register, person)?;
    if store.records.head(SHARES_LOG)?.seq == 0 {
        return Ok(view);
    }
    let mut book = ShareBook { store, register, shares: load_shares(store)?.0, views: BTreeMap::new() };
    let mine: Vec<ShareRecord> = book.shares.iter().filter(|s| s.state != "ended" && book.person_of(&s.to) == person).cloned().collect();
    for s in &mine {
        view.opened.push(book.opened(s, 0)?);
    }
    Ok(view)
}

/// What this person may read and write without any share.
pub fn own_view(store: &Store, register: &Register, person: &str) -> Result<AccessView> {
    let people = load_people_state(store)?;
    let builder = people.builders.get(person);
    let (set, rights, _) = rights_state(store)?;
    let gone = crate::cycles::removed_rights(store, register, person)?;
    Ok(AccessView {
        removed: rights.iter().filter(|r| gone.contains(&r.id)).map(|r| r.folder.clone()).collect(),
        person: person.to_string(),
        opened: vec![],
        off: builder.is_some_and(|b| b.off),
        has_live_key: register.keys.values().any(|k| !k.revoked && k.kind != "actor" && k.person == person),
        set,
        builder_on: builder.is_none_or(|b| !b.off),
        teams: people.teams_of(person),
        marks: restricted_list(store, false)?.into_iter().map(|m| (register.person_of(&m.by).unwrap_or("").to_string(), m)).collect(),
        rights,
    })
}

impl AccessView {
    pub fn is_off(&self) -> bool {
        self.off
    }

    /// Whether a right gives this person anything to read at all.
    pub fn reads_something(&self) -> bool {
        self.is_live() && (!self.opened.is_empty() || !self.set || self.rights.iter().any(|r| r.mode != "none" && self.is_mine(r)))
    }

    fn is_live(&self) -> bool {
        !self.off && self.has_live_key
    }

    /// Whether this person may read the store as a whole, with the records of every folder. A
    /// right to one folder is not enough: the records name the files of all others.
    pub fn reads_whole(&self) -> bool {
        self.is_live()
            && !self.removed.iter().any(Option::is_none)
            && (!self.set || self.rights.iter().any(|r| r.folder.is_none() && r.mode != "none" && self.is_mine(r)))
    }

    /// Whether this person reaches a path so that they may share it: by their own rights,
    /// never by a share. What they marked restricted themselves is judged as if the mark were
    /// not there: a mark gives nobody a right.
    pub fn reaches(&self, path: &str) -> bool {
        let target = path.trim_matches('/');
        let others = |(by, m): &(String, RestrictedMark)| m.active && covers(Some(&m.thing), target) && *by != self.person;
        self.is_live() && !self.marks.iter().any(others) && self.by_rights(target).read
    }

    fn is_mine(&self, r: &Right) -> bool {
        match r.whom.as_str() {
            "person" => r.name.as_deref() == Some(self.person.as_str()),
            "team" => r.name.as_deref().is_some_and(|t| self.teams.contains(t)),
            "all" => self.builder_on,
            _ => false,
        }
    }

    /// The rule of writing: once a right was set, a path is written only under a write right.
    pub fn may_write(&self, path: &str) -> bool {
        let target = path.trim_matches('/');
        !self.off && (!self.set || self.rights.iter().any(|r| r.mode == "write" && self.is_mine(r) && covers(r.folder.as_deref(), target)))
    }

    pub fn check(&self, path: &str) -> AccessCheckResult {
        let target = path.trim_matches('/').to_string();
        let answer = |read: bool, write: bool, restricted: bool, rule: &str| AccessCheckResult {
            person: self.person.clone(),
            path: target.clone(),
            read,
            write,
            restricted,
            rule: rule.to_string(),
        };
        if self.off {
            return answer(false, false, false, "switched-off");
        }
        let closed = self.marks.iter().any(|(_, m)| m.active && covers(Some(&m.thing), &target));
        if let Some(s) = self.opened.iter().find(|s| self.has_live_key && s.opens(&target)) {
            return answer(true, self.by_rights(&target).write, closed, &format!("share {}", s.id));
        }
        if closed {
            return answer(false, false, true, "restricted");
        }
        self.by_rights(&target)
    }

    fn by_rights(&self, path: &str) -> AccessCheckResult {
        let target = path.to_string();
        let answer = |read: bool, write: bool, restricted: bool, rule: &str| AccessCheckResult {
            person: self.person.clone(),
            path: target.clone(),
            read,
            write,
            restricted,
            rule: rule.to_string(),
        };
        if self.removed.iter().any(|f| covers(f.as_deref(), &target)) {
            return answer(false, self.may_write(&target), false, "review-removed");
        }
        if !self.set {
            let live = self.has_live_key;
            return answer(live, live, false, if live { "fallback" } else { "no-key" });
        }
        let (mut read, mut write) = (false, false);
        for r in &self.rights {
            let here = if target.is_empty() {
                r.folder.is_none() || r.mode == "write"
            } else {
                covers(r.folder.as_deref(), &target)
            };
            if self.is_mine(r) && here {
                write |= r.mode == "write";
                read |= r.mode == "write" || r.mode == "read";
            }
        }
        answer(read, write, false, if read { "right" } else { "denied" })
    }
}

pub fn access_check(
    store: &Store,
    register: &Register,
    person: &str,
    path: Option<&str>,
) -> Result<AccessCheckResult> {
    Ok(access_view(store, register, person)?.check(path.unwrap_or("")))
}

pub fn restricted_add(
    store: &mut Store,
    signer: &KeySigner,
    kind: &str,
    thing: &str,
    reason: &str,
) -> Result<RestrictedMark> {
    if !matches!(kind, "folder" | "file" | "item" | "path") {
        return fail(ErrorCode::Usage, "what must be folder, file, or item");
    }
    if reason.trim().len() < 3 {
        return fail(ErrorCode::Usage, "a reason of at least 3 characters is required");
    }
    let cleaned = if kind == "item" {
        if thing.trim().is_empty() {
            return fail(ErrorCode::Usage, "say which item it is: restricted add item ID --reason TEXT");
        }
        thing.to_string()
    } else {
        clean_path(thing).ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Usage, "invalid restricted path")
        })?
    };
    let who = caller(store, signer)?;
    if !who.top() {
        let register = crate::register_of(store)?;
        if kind == "item" || !access_view(store, &register, &who.person)?.check(&cleaned).read {
            return fail(ErrorCode::NotAllowed, "a builder marks restricted only what they can read; the owner or an admin marks anything");
        }
    }
    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("id".to_string(), Value::Text(cleaned.clone()));
    payload.insert("why".to_string(), content_id_val(&why_cid)?);

    let ev = append_ledger(store, RESTRICTED_LOG, "restricted-add", payload, &[signer], now_ms())?;
    Ok(RestrictedMark {
        id: ev.id,
        kind: kind.to_string(),
        thing: cleaned,
        by: ev.who,
        at: ev.at,
        why: Some(reason.to_string()),
        active: true,
    })
}

pub fn restricted_remove(
    store: &mut Store,
    signer: &KeySigner,
    mark_id: &str,
    reason: &str,
) -> Result<RestrictedMark> {
    let existing = restricted_list(store, true)?;
    let found = existing
        .into_iter()
        .find(|m| m.id == mark_id && m.active)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("no active restricted mark {mark_id}"),
            )
        })?;
    let who = caller(store, signer)?;
    if !who.owner {
        let register = crate::register_of(store)?;
        if register.person_of(&found.by) != Some(who.person.as_str()) {
            return fail(ErrorCode::NotAllowed, "a restricted mark is taken off by the one who set it, or by the owner");
        }
    }
    let why_cid = put_text_content(store, reason)?;
    let mut payload = BTreeMap::new();
    payload.insert("mark".to_string(), record_id_val(mark_id)?);
    payload.insert("why".to_string(), content_id_val(&why_cid)?);
    append_ledger(
        store,
        RESTRICTED_LOG,
        "restricted-remove",
        payload,
        &[signer],
        now_ms(),
    )?;
    let mut updated = found;
    updated.active = false;
    Ok(updated)
}

pub fn restricted_list(store: &Store, include_removed: bool) -> Result<Vec<RestrictedMark>> {
    let entries = read_ledger(store, RESTRICTED_LOG)?;
    let mut marks: BTreeMap<String, RestrictedMark> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "restricted-add" => {
                let kind = ev
                    .payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("folder")
                    .to_string();
                let thing = ev
                    .payload
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                marks.insert(
                    ev.id.clone(),
                    RestrictedMark {
                        id: ev.id,
                        kind,
                        thing,
                        by: ev.who,
                        at: ev.at,
                        why,
                        active: true,
                    },
                );
            }
            "restricted-remove" => {
                if let Some(mid) = ev.payload.get("mark").and_then(value_to_record_id) {
                    if let Some(m) = marks.get_mut(&mid) {
                        m.active = false;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(marks
        .into_values()
        .filter(|m| include_removed || m.active)
        .collect())
}

pub fn append_access_log(
    store: &Store,
    who_key_id: &str,
    kind: &str,
    path: &str,
    allowed: bool,
    rule: &str,
) -> Result<i64> {
    let now = now_ms();
    let kb = id_to_bytes(who_key_id, Some(Domain::Key))?;
    let body = encode(&Value::List(vec![
        Value::Int(ACCESS_ROW_FORMAT),
        Value::Int(now),
        Value::Bytes(kb),
        Value::Text(kind.to_string()),
        Value::Text(path.to_string()),
        Value::Bool(allowed),
        Value::Text(rule.to_string()),
    ]))?;
    let head = store.records.append(ACCESS_LOG, who_key_id, &body)?;
    store.records.settle()?;
    Ok(head.seq)
}

pub fn read_access_log(
    store: &Store,
    after: i64,
    limit: usize,
) -> Result<Vec<AccessLogRow>> {
    let rows = read_all_rows(store, ACCESS_LOG)?;
    let mut out = Vec::new();
    for row in rows {
        if row.seq <= after {
            continue;
        }
        if let Ok(Value::List(l)) = decode(&row.body) {
            if l.len() >= 7 {
                let time = l[1].as_i64().unwrap_or(0);
                let who = l[2]
                    .as_bytes()
                    .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
                    .unwrap_or_else(|| row.key.clone());
                let kind = l[3].as_str().unwrap_or("").to_string();
                let path = l[4].as_str().unwrap_or("").to_string();
                let allowed = l[5].as_bool().unwrap_or(false);
                let rule = l[6].as_str().unwrap_or("").to_string();
                out.push(AccessLogRow {
                    seq: row.seq,
                    time,
                    who,
                    kind,
                    path,
                    allowed,
                    rule,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    Ok(out)
}
