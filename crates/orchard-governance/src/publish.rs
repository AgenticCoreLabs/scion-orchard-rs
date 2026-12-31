//! What leaves a notes or internal store: one exact version of one file, released by one
//! person and approved by another. The records are those of `src/truth/publish.mjs` and
//! `src/door/publish.mjs` of the JavaScript version.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::adminlog::{fact, log_act};
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_of, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, decode_event, encode_event, encode_request, read_all_rows, record_id_val};
use orchard_core::refs::decode_ref;
use orchard_core::registry::Register;
use orchard_core::rulebook::{load_checked_rules, rule_num, rule_on, rule_words};
use orchard_core::secrets::{scan_and_mask_for, Accepted};
use orchard_core::store::{Store, StoreWriteLock};
use serde::Serialize;

use crate::gate::caller;
use crate::signing::refuse_auditor;

pub const PUBLISH_LOG: &str = "publish";
const PUBLISH_RIGHT: &str = "publish";
const THIRD_RIGHT: &str = "publish-third";
/// The classes from the loosest to the tightest.
const CLASS_ORDER: [&str; 4] = ["public", "code", "internal", "notes"];

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub by: String,
    pub time: i64,
    #[serde(rename = "notBefore", skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Release {
    pub release: String,
    #[serde(rename = "ref")]
    pub line: String,
    pub path: String,
    pub content: String,
    pub kind: String,
    pub batch: Option<String>,
    pub cls: String,
    pub why: String,
    pub by: String,
    pub time: i64,
    pub approved: Option<Step>,
    pub third: Option<Step>,
    pub withdrawn: Option<Step>,
    /// `released`, `waits-third`, `not-yet`, `public` or `withdrawn`, by the rules of now.
    pub state: String,
}

/// Every release for publishing, oldest first.
pub fn releases(store: &Store, now: i64) -> Result<Vec<Release>> {
    let register = crate::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let third_for = rule_words(&rules, "publish.third_for");
    let mut out: Vec<Release> = Vec::new();
    for row in read_all_rows(store, PUBLISH_LOG)? {
        // (Earlier versions of this program kept releases in a form of their own, which named
        // no file: nothing of them was ever public.)
        let Ok(ev) = decode_event(&row.body) else { continue };
        let text = |k: &str| ev.data.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let step = Step { by: ev.who.clone().unwrap_or_default(), time: ev.time, not_before: None };
        let known = out.iter_mut().find(|r| r.release == row.key);
        match (ev.kind.as_str(), known) {
            ("release", None) => out.push(Release {
                release: row.key.clone(),
                line: text("ref"),
                path: text("path"),
                content: text("content"),
                kind: text("kind"),
                batch: Some(text("batch")).filter(|b| !b.is_empty()),
                cls: text("cls"),
                why: text("why"),
                by: step.by,
                time: ev.time,
                approved: None,
                third: None,
                withdrawn: None,
                state: String::new(),
            }),
            ("approve", Some(r)) if r.approved.is_none() => {
                r.approved = Some(Step { not_before: Some(ev.data.get("not_before").and_then(Value::as_i64).unwrap_or_default()), ..step });
            }
            ("third", Some(r)) if r.third.is_none() => r.third = Some(step),
            ("withdraw", Some(r)) if r.withdrawn.is_none() => r.withdrawn = Some(step),
            _ => {}
        }
    }
    for r in &mut out {
        r.state = match &r.approved {
            _ if r.withdrawn.is_some() => "withdrawn",
            None => "released",
            Some(_) if r.third.is_none() && third_for.contains(&r.kind.as_str()) => "waits-third",
            Some(a) if a.not_before.unwrap_or_default() > now => "not-yet",
            Some(_) => "public",
        }
        .to_string();
    }
    Ok(out)
}

/// A version (this content at this path) that was withdrawn under any release is out, and so
/// is one that waits for its time under any release.
fn version_state(all: &[Release], content: &str, path: &str, state: &str) -> bool {
    all.iter().any(|r| r.content == content && r.path == path && r.state == state)
}

/// What the store shows to everybody now: nothing while the setting `publish.on` is false.
pub fn public_now(store: &Store, now: i64) -> Result<Vec<Release>> {
    let rules = load_checked_rules(&store.records, &store.id, &crate::register_of(store)?)?;
    if !rule_on(&rules, "publish.on") {
        return Ok(vec![]);
    }
    let all = releases(store, now)?;
    let blocked = |r: &Release| ["withdrawn", "not-yet", "waits-third"].iter().any(|s| version_state(&all, &r.content, &r.path, s));
    Ok(all.iter().filter(|r| r.state == "public" && !blocked(r)).cloned().collect())
}

fn is_kind_word(w: &str) -> bool {
    let mut b = w.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase()) && w.len() <= 30 && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The one who signs a step: a person with a live key.
struct Asker {
    key: String,
    person: String,
    rights: Vec<String>,
    top: bool,
}

fn asker(store: &Store, register: &Register, signer: &KeySigner) -> Result<Asker> {
    let who = caller(store, signer)?;
    refuse_auditor(register, &signer.key_id)?;
    let key = register.get(&signer.key_id).filter(|k| k.kind == "person");
    let Some(k) = key else {
        return fail(ErrorCode::NotAllowed, "a step of the public release path is signed by one person, with their own key; an AI actor or a machine never releases or approves");
    };
    Ok(Asker { key: k.id.clone(), person: who.person, rights: k.rights.clone(), top: k.roles.iter().any(|r| r == "admin") || register.is_owner(&k.id) })
}

fn typed_reason(rules: &BTreeMap<String, Value>, store: &Store, why: Option<&str>, what: &str) -> Result<String> {
    let min = rule_num(rules, "release.min_chars");
    let text = why.unwrap_or("").trim();
    if (text.chars().count() as i64) < min {
        return fail(ErrorCode::NeedsReason, format!("{what} needs a typed reason of at least {min} characters"));
    }
    if text.encode_utf16().count() > 1000 {
        return fail(ErrorCode::TooBig, format!("the typed reason of {what} is at most 1000 characters"));
    }
    if text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
        return fail(ErrorCode::Usage, format!("the typed reason of {what} holds a character that is not text"));
    }
    if !scan_and_mask_for(text.as_bytes(), &Accepted::of(&store.id, rules)).findings.is_empty() {
        return fail(ErrorCode::Secret, format!("the typed reason of {what} holds a secret; write it without the secret"));
    }
    Ok(text.to_string())
}

/// The class of the item: the class of its store, or a tighter one that the label of the
/// change that brought it says.
fn class_of(store: &Store, head: &str, path: &str, content: &str) -> Result<String> {
    let mine = store.genesis.cls.clone();
    let mut cur = Some(head.to_string());
    while let Some(id) = cur {
        let Some(c) = store.change(&id)? else { break };
        if let Some(e) = c.entries.iter().find(|e| e.path == path) {
            let label = c.extra.get("c").and_then(Value::as_list).and_then(|l| l.first()).and_then(Value::as_str);
            let rank = |cls: &str| CLASS_ORDER.iter().position(|x| *x == cls);
            let tighter = label.filter(|l| e.hash.as_deref() == Some(content) && rank(l) > rank(&mine));
            return Ok(tighter.map_or(mine, ToString::to_string));
        }
        cur = c.parents.first().cloned();
    }
    fail(ErrorCode::Damaged, "the change that put this version of the item at its path is not in the history of the line, so the class of the item cannot be told; nothing was released. Verify the store")
}

pub struct NewRelease<'a> {
    pub line: &'a str,
    pub path: &'a str,
    /// What kind of item it is, in one word, such as `promo` or `press`.
    pub kind: &'a str,
    pub batch: Option<&'a str>,
    pub why: Option<&'a str>,
}

/// The first of the two steps: a person who holds the right says that this version may leave.
pub fn release(store: &Store, signer: &KeySigner, new: &NewRelease, now: i64) -> Result<Release> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = crate::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let who = asker(store, &register, signer)?;
    if store.genesis.cls == "code" {
        return fail(ErrorCode::Usage, "this is a code store: what is in it leaves by the rules of the code store. The public release path is for one item of a notes or internal store");
    }
    if !is_kind_word(new.kind) {
        return fail(ErrorCode::Usage, "a release for publishing says what kind of item it is, in one word (such as \"promo\", \"press\", \"logo\")");
    }
    if new.batch.is_some_and(|b| !is_kind_word(b)) {
        return fail(ErrorCode::Usage, "the batch of a release is named by one word");
    }
    let head = store.records.get("refs", new.line)?.map(|(v, _)| decode_ref(&v)).transpose()?.and_then(|r| r.target);
    let Some(head) = head else {
        return fail(ErrorCode::Unknown, format!("there is no line named \"{}\"", new.line));
    };
    let Some(content) = store.files_at(Some(&head))?.remove(new.path).map(|f| f.hash) else {
        return fail(ErrorCode::Unknown, "there is no file at that path on that line; a release is for one file, never for a folder");
    };
    if store.records.last("gray", &content)?.is_some() {
        return fail(ErrorCode::HiddenContent, "this content is hidden; hidden content is never released");
    }
    if version_state(&releases(store, now)?, &content, new.path, "withdrawn") {
        return fail(ErrorCode::Stale, "this exact version of the item, at this path, was withdrawn from publishing; a withdrawn version is not released again. Release a new version of the item");
    }
    let cls = class_of(store, &head, new.path, &content)?;
    let right = format!("release-{cls}");
    if !who.rights.contains(&right) {
        return fail(ErrorCode::NotAllowed, format!("releasing a {cls} item for publishing needs the right \"{right}\"; {} does not hold it. The owner, or two admins, can give it", who.person));
    }
    let why = typed_reason(&rules, store, new.why, "a release for publishing")?;
    let text = |t: &str| Value::Text(t.to_string());
    let mut payload = BTreeMap::from([
        ("ref".to_string(), text(new.line)),
        ("path".to_string(), text(new.path)),
        ("content".to_string(), content_id_val(&content)?),
        ("kind".to_string(), text(new.kind)),
        ("why".to_string(), text(&why)),
        ("at".to_string(), Value::Int(now)),
    ]);
    if let Some(b) = new.batch {
        payload.insert("batch".into(), text(b));
    }
    let body = encode_request("publish-release", &store.id, payload)?;
    let id = id_of(Domain::Record, &body);
    let data = BTreeMap::from([
        ("ref".to_string(), text(new.line)),
        ("path".to_string(), text(new.path)),
        ("content".to_string(), text(&content)),
        ("kind".to_string(), text(new.kind)),
        ("batch".to_string(), new.batch.map_or(Value::Null, text)),
        ("cls".to_string(), text(&cls)),
        ("why".to_string(), text(&why)),
        ("sig".to_string(), Value::Bytes(signer.sign(&body).to_vec())),
        ("request".to_string(), Value::Bytes(body)),
    ]);
    store.records.transaction(|tx| {
        tx.append(PUBLISH_LOG, &id, &encode_event("release", now, Some(&who.key), data)?)?;
        let about = [
            ("release", fact(&id)),
            ("content", fact(&content)),
            ("cls", text(&cls)),
            ("kind", text(new.kind)),
            ("batch", new.batch.map_or(Value::Null, text)),
            ("on", Value::Bool(rule_on(&rules, "publish.on"))),
        ];
        log_act(store, "publish-release", now, &[&who.key], &about, &["publish-release"])
    })?;
    store.records.settle()?;
    one(store, &id, now)
}

fn one(store: &Store, id: &str, now: i64) -> Result<Release> {
    let found = releases(store, now)?.into_iter().find(|r| r.release == id);
    found.ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("there is no release for publishing {id}")))
}

/// The second step, by another person; and for the kinds of the setting `publish.third_for`
/// a third step, by a third person.
pub fn approve(store: &Store, signer: &KeySigner, ids: &[String], batch: Option<&str>, not_before: i64, now: i64) -> Result<Vec<Release>> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = crate::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let who = asker(store, &register, signer)?;
    let ids: BTreeSet<&String> = ids.iter().collect();
    if ids.is_empty() || ids.len() > 500 {
        return fail(ErrorCode::Usage, "an approval names the releases it approves (1 to 500)");
    }
    if batch.is_some_and(|b| !is_kind_word(b)) {
        return fail(ErrorCode::Usage, "the batch of an approval is named by one word");
    }
    if not_before < 0 {
        return fail(ErrorCode::Usage, "the \"not before\" time of an approval is a time in milliseconds");
    }
    let all = releases(store, now)?;
    let mut steps = Vec::new();
    for id in &ids {
        let Some(r) = all.iter().find(|r| r.release == **id) else {
            return fail(ErrorCode::Unknown, format!("there is no release for publishing {id}"));
        };
        if version_state(&all, &r.content, &r.path, "withdrawn") {
            return fail(ErrorCode::Stale, format!("the release {id}, or another release of the same version, was withdrawn; a withdrawn version is not published again. Release a new version of the item"));
        }
        if batch.is_some() && r.batch.as_deref() != batch {
            return fail(ErrorCode::NotAllowed, format!("the release {id} does not belong to the batch \"{}\"; an approval of a batch covers the releases of that batch only", batch.unwrap_or_default()));
        }
        if register.person_of(&r.by) == Some(who.person.as_str()) {
            return fail(ErrorCode::NotAllowed, "the person who released an item cannot approve its publishing: the two steps are done by two different people");
        }
        let holds = |right: &str| who.rights.iter().any(|x| x == right);
        match &r.approved {
            None if holds(PUBLISH_RIGHT) => steps.push((*id, "approve")),
            None => return fail(ErrorCode::NotAllowed, format!("approving a release for publishing needs the right \"{PUBLISH_RIGHT}\"; {} does not hold it", who.person)),
            Some(a) if r.state == "waits-third" => {
                if register.person_of(&a.by) == Some(who.person.as_str()) {
                    return fail(ErrorCode::NotAllowed, "the third approval is given by a third person: not the one who released, and not the one who approved");
                }
                if !holds(THIRD_RIGHT) {
                    return fail(ErrorCode::NotAllowed, format!("the third approval of a \"{}\" item needs the right \"{THIRD_RIGHT}\"; {} does not hold it", r.kind, who.person));
                }
                steps.push((*id, "third"));
            }
            Some(_) => return fail(ErrorCode::Stale, format!("the release {id} has every approval it needs already")),
        }
    }
    let list = ids.iter().map(|id| record_id_val(id)).collect::<Result<Vec<_>>>()?;
    let mut payload = BTreeMap::from([("releases".to_string(), Value::List(list.clone())), ("at".to_string(), Value::Int(now))]);
    if let Some(b) = batch {
        payload.insert("batch".into(), Value::Text(b.into()));
    }
    if not_before > 0 {
        payload.insert("not_before".into(), Value::Int(not_before));
    }
    let body = encode_request("publish-approve", &store.id, payload)?;
    let batch_val = batch.map_or(Value::Null, |b| Value::Text(b.into()));
    let data = BTreeMap::from([
        ("not_before".to_string(), Value::Int(not_before)),
        ("batch".to_string(), batch_val.clone()),
        ("sig".to_string(), Value::Bytes(signer.sign(&body).to_vec())),
        ("request".to_string(), Value::Bytes(body)),
    ]);
    store.records.transaction(|tx| {
        for (id, step) in &steps {
            tx.append(PUBLISH_LOG, id, &encode_event(step, now, Some(&who.key), data.clone())?)?;
        }
        let about = [
            ("releases", Value::List(list.iter().take(50).cloned().collect())),
            ("count", Value::Int(ids.len() as i64)),
            ("batch", batch_val.clone()),
            ("notbefore", Value::Int(not_before)),
            ("on", Value::Bool(rule_on(&rules, "publish.on"))),
        ];
        log_act(store, "publish-approve", now, &[&who.key], &about, &["publish-approve"])
    })?;
    store.records.settle()?;
    steps.iter().map(|(id, _)| one(store, id, now)).collect()
}

/// Takes a release back, for good: this version is never released again.
pub fn withdraw(store: &Store, signer: &KeySigner, id: &str, why: Option<&str>, now: i64) -> Result<Release> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = crate::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let who = asker(store, &register, signer)?;
    let r = one(store, id, now)?;
    let steps = [Some(&r.by), r.approved.as_ref().map(|s| &s.by), r.third.as_ref().map(|s| &s.by)];
    if !who.top && !steps.iter().flatten().any(|k| register.person_of(k) == Some(who.person.as_str())) {
        return fail(ErrorCode::NotAllowed, "a release is withdrawn by a person who released or approved it, by the owner, or by an admin");
    }
    let why = typed_reason(&rules, store, why, "a withdrawal")?;
    if r.withdrawn.is_some() {
        return Ok(r);
    }
    let payload = BTreeMap::from([("release".to_string(), record_id_val(id)?), ("why".to_string(), Value::Text(why.clone())), ("at".to_string(), Value::Int(now))]);
    let body = encode_request("publish-withdraw", &store.id, payload)?;
    let data = BTreeMap::from([("why".to_string(), Value::Text(why)), ("sig".to_string(), Value::Bytes(signer.sign(&body).to_vec())), ("request".to_string(), Value::Bytes(body))]);
    store.records.transaction(|tx| {
        tx.append(PUBLISH_LOG, id, &encode_event("withdraw", now, Some(&who.key), data)?)?;
        log_act(store, "publish-withdraw", now, &[&who.key], &[("release", fact(id)), ("content", fact(&r.content))], &["publish-withdraw"])
    })?;
    store.records.settle()?;
    one(store, id, now)
}
