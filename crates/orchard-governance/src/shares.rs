use std::collections::BTreeMap;

use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{
    content_id_val, get_text_content, now_ms, put_text_content, read_ledger, record_id_val,
    value_to_content_id, value_to_record_id,
};
use orchard_core::registry::Register;
use orchard_core::rulebook::{load_checked_rules, rule_num};
use orchard_core::store::Store;
use serde::Serialize;

use crate::people::{load_people_state, PeopleState};
use crate::rights::{clean_path, covers, own_view};
use crate::signing::append_ledger;

pub const SHARES_LOG: &str = "shares";

#[derive(Debug, Clone, Serialize)]
pub struct ShareRecord {
    pub id: String,
    pub from: String,
    pub to: String,
    pub point: String,
    pub parent: Option<String>,
    pub state: String,
    pub at: i64,
    pub until: Option<i64>,
    pub why: Option<String>,
    pub confirmed_by: Option<String>,
    /// The giver moved or left: until when the share still works, and who may confirm it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait: Option<ShareWait>,
    /// Whether the receiver may pass it on.
    pub pass: bool,
    /// The paths that it opens.
    #[serde(skip)]
    pub points: Vec<String>,
    /// The person who answers for it: its giver, or who confirmed it last.
    #[serde(skip)]
    pub holder: String,
    #[serde(skip)]
    decisions: Vec<(i64, String, bool)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareWait {
    pub from: i64,
    pub due: i64,
    pub holder: String,
    pub deciders: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareAsk {
    pub id: String,
    pub by: String,
    pub point: String,
    pub at: i64,
    pub why: Option<String>,
}

pub fn load_shares(store: &Store) -> Result<(Vec<ShareRecord>, Vec<ShareAsk>)> {
    let entries = read_ledger(store, SHARES_LOG)?;
    let mut shares: BTreeMap<String, ShareRecord> = BTreeMap::new();
    let mut asks: Vec<ShareAsk> = Vec::new();

    for ev in entries {
        match ev.kind.as_str() {
            "share-give" | "share-pass" => {
                let to = ev
                    .payload
                    .get("to")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let points = points_of(&ev.payload);
                let pass = matches!(ev.payload.get("pass"), Some(Value::Bool(true)));
                let parent = ev.payload.get("share").and_then(value_to_record_id);
                let until = ev.payload.get("until").and_then(|v| v.as_i64());
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                shares.insert(
                    ev.id.clone(),
                    ShareRecord {
                        id: ev.id,
                        holder: ev.who.clone(),
                        from: ev.who,
                        to,
                        point: points.join(", "),
                        points,
                        pass,
                        parent,
                        state: "live".to_string(),
                        at: ev.at,
                        until,
                        why,
                        confirmed_by: None,
                        wait: None,
                        decisions: vec![],
                    },
                );
            }
            "share-end" => {
                if let Some(sid) = ev.payload.get("share").and_then(value_to_record_id) {
                    if let Some(s) = shares.get_mut(&sid) {
                        s.state = "ended".to_string();
                    }
                }
            }
            "approval-decide" | "share-confirm" => {
                let named = ev.payload.get("share").or_else(|| ev.payload.get("approval"));
                let Some(s) = named.and_then(value_to_record_id).and_then(|id| shares.get_mut(&id)) else { continue };
                let no = matches!(ev.payload.get("answer").and_then(|v| v.as_str()), Some("no" | "refuse"));
                s.decisions.push((ev.at, ev.who, !no));
            }
            "share-ask" => {
                let point = ev
                    .payload
                    .get("point")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(value_to_content_id)
                    .and_then(|cid| get_text_content(store, &cid));
                asks.push(ShareAsk {
                    id: ev.id,
                    by: ev.who,
                    point,
                    at: ev.at,
                    why,
                });
            }
            _ => {}
        }
    }

    let mut shares: Vec<ShareRecord> = shares.into_values().collect();
    judge(store, &mut shares, now_ms())?;
    Ok((shares, asks))
}

/// What a share opens. (The JavaScript version keeps a list of points.)
pub(crate) fn points_of(payload: &BTreeMap<String, Value>) -> Vec<String> {
    if let Some(p) = payload.get("point").and_then(|v| v.as_str()) {
        return vec![p.trim_matches('/').to_string()];
    }
    let ids = payload.get("points").and_then(Value::as_list).into_iter().flatten().filter_map(|p| {
        let id = p.as_map()?.get("id")?;
        id.as_str().map(ToString::to_string).or_else(|| value_to_record_id(id))
    });
    ids.collect()
}

/// Who confirms a share whose holder moved or left: one step up from the holder, past the
/// receiver and anyone switched off; in the end the owner.
pub(crate) fn confirmers(people: &PeopleState, holder: &str, receiver: &str) -> Vec<String> {
    let bad = |p: &str| p == holder || p == receiver || (p != people.owner && people.builders.get(p).is_none_or(|b| b.off));
    let mut at = people.step_up(holder);
    for _ in 0..64 {
        match at {
            Some(p) if bad(p) => at = people.step_up(p),
            _ => break,
        }
    }
    let found = at.filter(|p| !bad(p)).or(Some(people.owner.as_str()).filter(|o| *o != holder && *o != receiver));
    found.map(ToString::to_string).into_iter().collect()
}

/// The state of each share at `now`. A share whose giver moved to another team or manager,
/// or left, keeps working for the days of the setting `shares.grace_days` and ends unless
/// the person one step up confirms it. A share that was passed on ends with its parent.
fn judge(store: &Store, shares: &mut [ShareRecord], now: i64) -> Result<()> {
    let register = crate::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let grace = rule_num(&rules, "shares.grace_days") * 86_400_000;
    let people = load_people_state(store)?;
    let person = |key: &str| register.person_of(key).unwrap_or(key).to_string();
    for s in shares.iter_mut() {
        if s.state == "ended" || s.until.is_some_and(|u| u <= now) {
            s.state = "ended".into();
            continue;
        }
        let (mut holder, mut since) = (person(&s.from), s.at);
        s.holder.clone_from(&holder);
        loop {
            let moved = people.moves.iter().filter(|m| m.person == holder && (m.left || m.away) && m.at > since).map(|m| m.at).min();
            let from = moved.unwrap_or(i64::MAX);
            let due = from.saturating_add(grace);
            let said = s.decisions.iter().find(|d| d.0 >= since && (d.0 >= from || !d.2 || moved.is_none()) && d.0 < due);
            match (said, moved) {
                (Some((_, key, false)), _) => {
                    s.confirmed_by = Some(key.clone());
                    s.state = "ended".into();
                }
                (Some((at, key, true)), moved) => {
                    s.confirmed_by = Some(key.clone());
                    s.state = "confirmed".into();
                    if moved.is_some() {
                        (holder, since) = (person(key), *at);
                        s.holder.clone_from(&holder);
                        continue;
                    }
                }
                (None, Some(_)) if due <= now => s.state = "ended".into(),
                (None, Some(_)) => {
                    s.state = "to-confirm".into();
                    s.wait = Some(ShareWait { from, due, deciders: confirmers(&people, &holder, &s.to), holder });
                }
                (None, None) => {}
            }
            break;
        }
    }
    // What was passed on ends with the share that it came from.
    for _ in 0..shares.len() {
        let over: Vec<String> = shares.iter().filter(|s| s.state == "ended").map(|s| s.id.clone()).collect();
        let late: Vec<&mut ShareRecord> = shares.iter_mut().filter(|s| s.state != "ended" && s.parent.as_ref().is_some_and(|p| over.contains(p))).collect();
        if late.is_empty() {
            break;
        }
        late.into_iter().for_each(|s| s.state = "ended".into());
    }
    Ok(())
}

/// A share to be given: of one file, or of one folder with all that is in it.
pub struct NewShare<'a> {
    pub to: &'a str,
    pub point: &'a str,
    pub until: Option<i64>,
    /// Whether the receiver may pass it on.
    pub pass: bool,
    pub reason: Option<&'a str>,
}

/// Gives a share that the receiver keeps to themselves.
pub fn share_give(
    store: &mut Store,
    signer: &KeySigner,
    to: &str,
    point: &str,
    until: Option<i64>,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    share_give_as(store, signer, &NewShare { to, point, until, pass: false, reason })
}

/// The path of a share as it is kept, and the person who gets it.
fn share_goes(register: &Register, people: &PeopleState, me: &str, new: &NewShare) -> Result<(String, String)> {
    if new.to.is_empty() || new.point.is_empty() {
        return fail(ErrorCode::Usage, "recipient and point are required");
    }
    let Some(point) = clean_path(new.point) else {
        return fail(ErrorCode::Usage, format!("\"{}\" is no path in the project; write it with \"/\", such as docs/plan.md", new.point));
    };
    let to = register.person_of(new.to).unwrap_or(new.to).to_string();
    if to == me {
        return fail(ErrorCode::Usage, "a share is given to another person, not to yourself");
    }
    let live = register.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == to);
    if !live || people.builders.get(&to).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, format!("\"{to}\" is no person with a live key in this store, so nothing can be shared with them"));
    }
    if new.until.is_some_and(|u| u <= now_ms()) {
        return fail(ErrorCode::Usage, "the end date of a share lies in the future");
    }
    Ok((to, point))
}

/// Gives a share. It is never wider than its giver: they reach the point by their own rights.
pub fn share_give_as(store: &mut Store, signer: &KeySigner, new: &NewShare) -> Result<ShareRecord> {
    let me = crate::gate::caller(store, signer)?;
    let register = crate::register_of(store)?;
    let (to, point) = share_goes(&register, &load_people_state(store)?, &me.person, new)?;
    if !own_view(store, &register, &me.person)?.reaches(&point) {
        return fail(ErrorCode::NotAllowed, format!("you do not reach \"{point}\" by a right of your own, and a share is never wider than its giver"));
    }
    write_share(store, signer, "share-give", None, &NewShare { to: &to, point: &point, ..*new })
}

/// Passes a share on, when its giver allowed that. Each step only narrows it.
pub fn share_pass(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    to: &str,
    point: &str,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    let me = crate::gate::caller(store, signer)?;
    let (shares, _) = load_shares(store)?;
    let Some(parent) = shares.iter().find(|s| s.id == share_id && s.state != "ended") else {
        return fail(ErrorCode::Unknown, format!("no live share {share_id}"));
    };
    let register = crate::register_of(store)?;
    if !me.is(&register, &parent.to) {
        return fail(ErrorCode::NotAllowed, format!("a share is passed on by the one who holds it ({})", parent.to));
    }
    if !parent.pass {
        return fail(ErrorCode::NotAllowed, "this share may not be passed on; its giver allows that with \"orchard share give PERSON PATH --pass\"");
    }
    if parent.state == "to-confirm" {
        return fail(ErrorCode::NotAllowed, "this share waits to be confirmed; until then it is not passed on");
    }
    let new = NewShare { to, point, until: parent.until, pass: true, reason };
    let (to, point) = share_goes(&register, &load_people_state(store)?, &me.person, &new)?;
    if !parent.points.iter().any(|p| covers(Some(p), &point)) {
        return fail(ErrorCode::NotAllowed, format!("\"{point}\" is not in this share ({}); a share that is passed on is never wider", parent.point));
    }
    let id = parent.id.clone();
    write_share(store, signer, "share-pass", Some(&id), &NewShare { to: &to, point: &point, ..new })
}

fn write_share(store: &mut Store, signer: &KeySigner, kind: &str, parent: Option<&str>, new: &NewShare) -> Result<ShareRecord> {
    let mut payload = BTreeMap::new();
    if let Some(p) = parent {
        payload.insert("share".to_string(), record_id_val(p)?);
    }
    payload.insert("to".to_string(), Value::Text(new.to.to_string()));
    payload.insert("point".to_string(), Value::Text(new.point.to_string()));
    if let Some(u) = new.until {
        payload.insert("until".to_string(), Value::Int(u));
    }
    if new.pass {
        payload.insert("pass".to_string(), Value::Bool(true));
    }
    if let Some(r) = new.reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SHARES_LOG, kind, payload, &[signer], now_ms())?;
    Ok(ShareRecord {
        id: ev.id,
        holder: ev.who.clone(),
        from: ev.who,
        to: new.to.to_string(),
        point: new.point.to_string(),
        points: vec![new.point.to_string()],
        pass: new.pass,
        parent: parent.map(ToString::to_string),
        state: "live".to_string(),
        at: ev.at,
        until: new.until,
        why: new.reason.map(|s| s.to_string()),
        confirmed_by: None,
        wait: None,
        decisions: vec![],
    })
}

/// A share is ended by its giver, its holder, the one who must confirm it, the giver of the
/// share it came from, someone above the giver in the reporting line, or the owner.
pub(crate) fn may_end(store: &Store, me: &crate::gate::Caller, share: &ShareRecord, all: &[ShareRecord]) -> Result<()> {
    let register = crate::register_of(store)?;
    let people = load_people_state(store)?;
    let mut givers = vec![share.from.as_str()];
    let mut up = share.parent.as_deref();
    while let Some(p) = up.and_then(|id| all.iter().find(|s| s.id == id)).filter(|_| givers.len() <= all.len()) {
        givers.push(&p.from);
        up = p.parent.as_deref();
    }
    let giver = register.person_of(&share.from).unwrap_or(&share.from);
    let ok = me.owner
        || me.is(&register, &share.to)
        || givers.iter().any(|g| me.is(&register, g))
        || share.wait.as_ref().is_some_and(|w| w.deciders.contains(&me.person))
        || people.line_of(giver).0.contains(&me.person);
    if !ok {
        return fail(ErrorCode::NotAllowed, "a share is ended by its giver, its holder, the one who must confirm it, or someone above the giver in the reporting line");
    }
    Ok(())
}

pub fn share_end(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    let me = crate::gate::caller(store, signer)?;
    let (shares, _) = load_shares(store)?;
    if let Some(s) = shares.iter().find(|s| s.id == share_id) {
        may_end(store, &me, s, &shares)?;
    }
    let existing = shares
        .into_iter()
        .find(|s| s.id == share_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown share {share_id}"),
            )
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("share".to_string(), record_id_val(share_id)?);
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    append_ledger(store, SHARES_LOG, "share-end", payload, &[signer], now_ms())?;
    let mut out = existing;
    out.state = "ended".to_string();
    Ok(out)
}

pub fn share_confirm(
    store: &mut Store,
    signer: &KeySigner,
    share_id: &str,
    answer: &str,
    reason: Option<&str>,
) -> Result<ShareRecord> {
    if !matches!(answer, "yes" | "no") {
        return fail(ErrorCode::Usage, "answer must be yes or no");
    }
    let (shares, _) = load_shares(store)?;
    let existing = shares
        .into_iter()
        .find(|s| s.id == share_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(
                ErrorCode::Unknown,
                format!("unknown share {share_id}"),
            )
        })?;
    if existing.state == "ended" {
        return fail(ErrorCode::Stale, "this share has ended; its giver gives a new one");
    }
    let register = crate::register_of(store)?;
    let me = crate::gate::caller(store, signer)?.person;
    let holder = existing.wait.as_ref().map_or_else(|| register.person_of(&existing.from).unwrap_or("").to_string(), |w| w.holder.clone());
    let deciders = confirmers(&load_people_state(store)?, &holder, &existing.to);
    if !deciders.contains(&me) {
        return fail(ErrorCode::NotAllowed, format!("this share is confirmed by {}", deciders.first().map_or("nobody: its giver and its receiver are the only persons above it", String::as_str)));
    }
    if answer == "yes" {
        let mine = own_view(store, &register, &me)?;
        if let Some(p) = existing.points.iter().find(|p| !mine.reaches(p)) {
            return fail(ErrorCode::NotAllowed, format!("you do not reach \"{p}\" yourself, so you cannot answer for this share; answer no, or end it (orchard share end)"));
        }
    }
    let mut payload = BTreeMap::new();
    if answer == "no" && reason.is_none_or(|r| r.trim().chars().count() < 3) {
        return fail(ErrorCode::NeedsReason, "the reason is needed, in at least 3 characters");
    }
    payload.insert("approval".to_string(), record_id_val(share_id)?);
    if let Some(r) = reason {
        payload.insert("why".to_string(), content_id_val(&put_text_content(store, r)?)?);
    }
    payload.insert("answer".to_string(), Value::Text(answer.to_string()));
    append_ledger(
        store,
        SHARES_LOG,
        "approval-decide",
        payload,
        &[signer],
        now_ms(),
    )?;
    let mut out = existing;
    out.state = if answer == "yes" {
        "confirmed".to_string()
    } else {
        "ended".to_string()
    };
    out.confirmed_by = Some(signer.key_id.clone());
    Ok(out)
}

pub fn share_ask(
    store: &mut Store,
    signer: &KeySigner,
    point: &str,
    reason: Option<&str>,
) -> Result<ShareAsk> {
    crate::gate::caller(store, signer)?;
    if point.trim().is_empty() {
        return fail(ErrorCode::Usage, "say what is asked for: share ask PATH --reason TEXT");
    }
    let mut payload = BTreeMap::new();
    payload.insert("point".to_string(), Value::Text(point.to_string()));
    if let Some(r) = reason {
        let cid = put_text_content(store, r)?;
        payload.insert("why".to_string(), content_id_val(&cid)?);
    }
    let ev = append_ledger(store, SHARES_LOG, "share-ask", payload, &[signer], now_ms())?;
    Ok(ShareAsk {
        id: ev.id,
        by: ev.who,
        point: point.to_string(),
        at: ev.at,
        why: reason.map(|s| s.to_string()),
    })
}
