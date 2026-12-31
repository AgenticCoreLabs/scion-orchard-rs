//! The one door: every change of a line goes through here. It is checked against the rule
//! book, and then it lands, waits for the votes of other persons, or is in conflict with newer
//! work. The answers, the records and the order of the checks are those of
//! `src/door/door.mjs` of the JavaScript version.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::adminlog::{fact, log_act};
use orchard_core::change::{encode_change, ChangeEntry};
use orchard_core::content::{get_bytes, state_of};
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_to_bytes, is_id, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{encode_event, encode_request};
use orchard_core::packs::ObjectState;
use orchard_core::refs::{decode_move, decode_ref, encode_move, encode_ref, MoveRecord};
use orchard_core::registry::{Register, RegisteredKey};
use orchard_core::rulebook::{is_guarded, load_checked_rules, rule_num, rule_on, rule_words};
use orchard_core::secrets::{scan_and_mask_for, Accepted};
use orchard_core::store::{Store, StoreWriteLock};
use orchard_core::tree::{build_tree_from_flat, read_root, write_root};
use orchard_governance::actors::load_actors_state;
use orchard_governance::assets::check_locks;
use orchard_governance::cycles::trust_of;
use orchard_governance::gate::{limits_readers, read_gate, write_gate_of, ReadGate, WriteGate};
use orchard_governance::hidden::load_gray;
use orchard_governance::people::{add_working_days, load_people_state};
use orchard_governance::register_of;
use orchard_governance::signing::refuse_auditor;
use serde::Serialize;

use crate::checks::{apply, case_clash, deletes_many, path_problem, Files};
use crate::offers::{actor_gate, offer_gate, signature_of};
use crate::proposals::{packet_id_of_change, proposal_of, tally, Conflict, Packet, Proposal, Tally, LANDED_MAP, OPEN_MAP, PROPOSALS_LOG, UNDONE_MAP};
use crate::rebase::{first_parents, rebase, Rebased};
use crate::pushed::{moves_of, undone_heads};
use crate::reviews::{landing_mode, overdue_of, review_of, Mode, CODE_RIGHT, REVIEWS_LOG};
use crate::signed::{move_request, Offered};

pub(crate) type Rules = BTreeMap<String, Value>;
type Data = BTreeMap<String, Value>;

const RETRIES: usize = 4;
const LANDED_REACH: usize = 500;
const REVERT_REACH: usize = 1000;
const HOUR: i64 = 3_600_000;

/// What the door says to an offer, a vote or a withdrawal.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    pub proposal: String,
    /// `landed`, `held`, `conflict`, `rejected`, `withdrawn` or `undone`.
    pub state: String,
    #[serde(rename = "ref")]
    pub line: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed: Option<i64>,
    /// Only the holders of this right decide.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub right: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub round: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline: Option<i64>,
    /// The review by another person that this landing is owed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<ReviewDue>,
    /// Why a change that would land at once waits for votes this time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost_right: Option<String>,
    /// The person is not on the list of the setting `trusted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_trusted: Option<String>,
    /// The one person of this store: nobody else is here to vote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alone: Option<String>,
    /// The builder who must sign the change of their AI actor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tally: Option<Tally>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub merged: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub votes_removed: Option<usize>,
    /// Everything of the change was on the line already.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub already: bool,
    /// The same change was offered before.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub replay: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewDue {
    pub why: &'static str,
    pub due: i64,
}

impl Answer {
    fn of(p: &Proposal) -> Self {
        Self {
            proposal: p.id.clone(),
            state: p.state.clone(),
            line: p.packet.line.clone(),
            change: p.change.clone(),
            why: p.why.clone(),
            version: Some(p.version),
            round: Some(p.round),
            deadline: p.deadline,
            conflicts: if p.state == "conflict" { p.conflicts.clone() } else { vec![] },
            head: p.head.clone(),
            ..Self::default()
        }
    }
}

/// The key that asks: live, its builder here, and not one that may change nothing.
fn sender<'a>(store: &Store, register: &'a Register, key_id: &str) -> Result<&'a RegisteredKey> {
    let Some(k) = register.get(key_id) else {
        return fail(ErrorCode::NotAllowed, "this key is not registered in this store");
    };
    if k.revoked {
        return fail(ErrorCode::NotAllowed, "this key was revoked");
    }
    if load_people_state(store)?.builders.get(&k.person).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, format!("the builder of the key \"{}\" is switched off; every key tied to that builder is refused", k.name));
    }
    if k.rights.iter().any(|r| r == "spare-owner") {
        return fail(ErrorCode::NotAllowed, format!("\"{}\" is the spare owner key: it starts a hand-over of the store, stops one, and revokes the owner key. It signs nothing else", k.name));
    }
    refuse_auditor(register, key_id)?;
    Ok(k)
}

fn event(store: &Store, id: &str, kind: &str, time: i64, who: Option<&str>, data: Data) -> Result<()> {
    store.records.append(PROPOSALS_LOG, id, &encode_event(kind, time, who, data)?)?;
    Ok(())
}

fn data<const N: usize>(rows: [(&str, Value); N]) -> Data {
    rows.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn id_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, None)?))
}

/// A line: its newest change, how often it moved, and the version of the row that says so.
struct Line {
    head: Option<String>,
    moves: i64,
    ver: i64,
}

fn line_of(store: &Store, line: &str) -> Result<Line> {
    Ok(match store.records.get("refs", line)? {
        Some((v, ver)) => {
            let r = decode_ref(&v)?;
            Line { head: r.target, moves: r.moves, ver }
        }
        None => Line { head: None, moves: 0, ver: 0 },
    })
}

pub fn head_of(store: &Store, line: &str) -> Result<Option<String>> {
    Ok(line_of(store, line)?.head)
}

/// `signer`: who moves the line back or forward, and when. They sign it. A landing has the
/// signature in its change.
fn move_line(store: &Store, line: &str, at: &Line, to: &str, kind: &str, signer: Option<(&KeySigner, i64)>) -> Result<()> {
    let sign = |(s, now): (&KeySigner, i64)| Ok(s.sign(&move_request(&store.id, line, kind, at.head.as_deref(), Some(now))?).to_vec());
    let row = encode_move(&MoveRecord {
        ref_name: line.to_string(),
        to: Some(to.to_string()),
        kind: kind.to_string(),
        who: signer.map(|s| s.0.key_id.clone()),
        time: signer.map(|s| s.1),
        at: signer.map(|s| s.1),
        sig: signer.map(sign).transpose()?,
    })?;
    store.records.set("refs", line, &encode_ref(Some(to), at.moves + 1)?, Some(at.ver))?;
    store.records.append("moves", line, &row)?;
    Ok(())
}

/// The person whose private line this is: a shelf, or a line of their autosave or AI actor.
pub(crate) fn private_owner(line: &str) -> Option<&str> {
    let mut parts = line.splitn(3, '/');
    let (first, person, rest) = (parts.next()?, parts.next()?, parts.next()?);
    (matches!(first, "shelf" | "auto" | "actor") && !person.is_empty() && !rest.is_empty()).then_some(person)
}

/// How many changes are looked at to find the line that a change stands on.
const MAX_BEHIND: usize = 200_000;

/// Is one of `heads` this change, or built on it? `None`: the history is too long to say.
fn behind(store: &Store, heads: Vec<String>, change: &str) -> Result<Option<bool>> {
    let (mut seen, mut todo, mut at) = (BTreeSet::new(), heads, 0);
    while let Some(id) = todo.get(at).cloned() {
        if at > MAX_BEHIND {
            return Ok(None);
        }
        if id == change {
            return Ok(Some(true));
        }
        at += 1;
        if let Some(c) = store.change(&id)? {
            todo.extend(c.parents.into_iter().filter(|p| !seen.contains(p)));
        }
        seen.insert(id);
    }
    Ok(Some(false))
}

/// Whether a person may name this line, or this change by its id. A change that stands only on
/// a private line of somebody else (also on one that was taken away) is not open; one that
/// stands on a line that is open to them is, and so is one that stands on no line at all.
fn is_open(store: &Store, person: Option<&str>, name: &str) -> Result<bool> {
    let mine = |line: &str| private_owner(line).is_none_or(|p| person == Some(p));
    if !is_id(name, Some(Domain::Change)) {
        return Ok(mine(name));
    }
    let (mut open, mut closed) = (Vec::new(), Vec::new());
    for row in store.records.keys("refs", "", None)? {
        let head = decode_ref(&row.value)?.target;
        if mine(&row.key) {
            open.extend(head);
        } else {
            let last = || Ok::<_, OrchardError>(moves_of(store, &row.key)?.into_iter().rev().find_map(|m| m.to));
            closed.extend(if head.is_some() { head } else { last()? });
        }
    }
    if closed.is_empty() || open.iter().any(|h| h == name) {
        return Ok(true);
    }
    Ok(match behind(store, open, name)? {
        Some(true) => true,
        Some(false) => behind(store, closed, name)? == Some(false),
        None => false,
    })
}

/// A private line of somebody else is answered as a line that is not there, and a change that
/// stands only on such a line as a change that is not there. The owner may see both.
pub fn check_line_is_open(store: &Store, key_id: &str, line: &str) -> Result<()> {
    let register = register_of(store)?;
    if key_id == register.owner || is_open(store, register.person_of(key_id), line)? {
        return Ok(());
    }
    let what = if is_id(line, Some(Domain::Change)) { format!("change {line}") } else { format!("line named \"{line}\"") };
    fail(ErrorCode::Unknown, format!("there is no {what}"))
}

/// The same for a command that may also run without a key.
pub fn check_open_without_key(store: &Store, signer: Option<&KeySigner>, name: &str) -> Result<()> {
    match signer {
        Some(s) => check_line_is_open(store, &s.key_id, name),
        None if is_open(store, None, name)? => Ok(()),
        None => fail(ErrorCode::NotAllowed, format!("\"{name}\" is the private work of one person; name your key (--key or ORCHARD_KEY)")),
    }
}

/// What the user of this computer may read, for a command that takes files straight out of the
/// store folder. While the store limits nobody, that is everything, and no key is needed. From
/// the first right or restricted mark on, it is what the key may read. `names`: the lines and
/// the changes that the command was given.
pub fn local_reader(store: &Store, command: &str, names: &[&str], key: impl FnOnce() -> Result<KeySigner>) -> Result<ReadGate> {
    let limited = limits_readers(store)?;
    let mut for_all = !limited;
    for name in names {
        for_all = for_all && is_open(store, None, name)?;
    }
    if for_all {
        return Ok(ReadGate::open());
    }
    let signer = key().map_err(|e| match e.code {
        ErrorCode::Usage | ErrorCode::Unknown => OrchardError::new(
            ErrorCode::NotAllowed,
            format!("\"{command}\" needs your key here: every file it reads is checked against what your key may read. {}", e.message),
        ),
        _ => e,
    })?;
    for name in names {
        check_line_is_open(store, &signer.key_id, name)?;
    }
    if !limited {
        return Ok(ReadGate::open());
    }
    let gate = read_gate(store, Some(&signer))?;
    gate.check_reads_something()?;
    Ok(gate)
}

// Proof of possession: a content is taken from a key only when this key sent it, or may read
// it where it stands. The store remembers which contents a person brought, by the same marks
// as the JavaScript version.
fn staged_key(k: &RegisteredKey, content: &str) -> String {
    let word = if k.kind != "actor" && !k.person.is_empty() { &k.person } else { &k.id };
    format!("{word}/{}", content.get(2..34).unwrap_or_default())
}

/// Remembers that this key brought these contents, or may read them.
pub fn note_staged<'a>(store: &Store, key_id: &str, contents: impl Iterator<Item = &'a str>) -> Result<()> {
    let register = register_of(store)?;
    let Some(k) = register.get(key_id) else { return Ok(()) };
    let keys: BTreeSet<String> = contents.map(|c| staged_key(k, c)).collect();
    store.derived.transaction(|d| {
        for key in &keys {
            if d.get("staged", key)?.is_none() {
                d.set("staged", key, &[1], None)?;
            }
        }
        Ok(())
    })
}

/// Whether the person of this key is known to have brought this content, or could read it.
pub fn was_staged(store: &Store, key_id: &str, content: &str) -> Result<bool> {
    let register = register_of(store)?;
    let Some(k) = register.get(key_id) else { return Ok(false) };
    Ok(store.derived.get("staged", &staged_key(k, content))?.is_some())
}

pub(crate) struct Checked {
    pub(crate) deletes_many: bool,
    pub(crate) reverts_to: Option<String>,
}

fn stored_text(store: &Store, id: &str, what: &str, limit: i64) -> Result<Vec<u8>> {
    let Some(b) = get_bytes(&store.files, id)? else {
        return fail(ErrorCode::NotLocal, format!("{what} is not in the store"));
    };
    if b.len() as i64 > limit {
        return fail(ErrorCode::TooBig, format!("{what} has {} bytes; the limit of this store is {limit}", b.len()));
    }
    Ok(b)
}

/// What a change holds: one that is offered here, or one that another store sends.
pub(crate) struct Held<'a> {
    pub(crate) line: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) entries: &'a [ChangeEntry],
    /// The files it stands on.
    pub(crate) before: &'a Files,
    /// Which paths its author may write. `None`: their key is not live any more.
    pub(crate) gate: Option<&'a WriteGate>,
    /// When it was made, if that was in another store. A file that was hidden after that is no
    /// fault of the change, and there is nothing left of it to look at.
    pub(crate) made: Option<i64>,
}

/// The rules about the files, the names and the reason of a change. They are the same at the
/// door of this store and for a change that is pushed to it.
pub(crate) fn check_held(store: &Store, rules: &Rules, c: &Held) -> Result<()> {
    let most = rule_num(rules, "limits.entries");
    if c.entries.len() as i64 > most {
        return fail(ErrorCode::TooBig, format!("the change touches {} files; the limit is {most}", c.entries.len()));
    }
    let gray = if c.made.is_some() { load_gray(store)? } else { BTreeMap::new() };
    for id in c.entries.iter().filter_map(|e| e.hash.as_deref()).chain([c.reason]) {
        let hidden = match c.made {
            Some(made) => gray.get(id).is_some_and(|g| g.hidden_at <= made),
            None => store.records.last("gray", id)?.is_some(),
        };
        if hidden {
            return fail(ErrorCode::HiddenContent, "the change names a content that was hidden or purged in this store; it is not taken in again");
        }
    }
    let gone = |id: &str| gray.contains_key(id);
    let accepted = Accepted::of(&store.id, rules);
    if !gone(c.reason) {
        let reason = stored_text(store, c.reason, "the reason of the change", rule_num(rules, "limits.reason_bytes"))?;
        let words = String::from_utf8(reason).map_err(|_| OrchardError::new(ErrorCode::NoReason, "the reason must be text"))?;
        if words.trim().is_empty() {
            return fail(ErrorCode::NoReason, "every change needs a reason");
        }
        let least = rule_num(rules, "reason.min_chars");
        if (words.trim().chars().count() as i64) < least {
            return fail(ErrorCode::NeedsReason, format!("the reason is shorter than {least} characters; say why the change is made"));
        }
        if !scan_and_mask_for(words.as_bytes(), &accepted).findings.is_empty() {
            return fail(ErrorCode::Secret, "the reason holds a secret that was not masked; write it without the secret");
        }
    }
    let names: Vec<&str> = c.entries.iter().map(|e| e.path.as_str()).chain([c.line]).collect();
    if !scan_and_mask_for(names.join("\n").as_bytes(), &accepted).findings.is_empty() {
        return fail(ErrorCode::Secret, "the name of the line or a path of the change holds a secret; take it out and offer the change again");
    }

    let portable = rule_on(rules, "paths.portable");
    for e in c.entries {
        if let Some(why) = path_problem(&e.path, portable).filter(|_| e.hash.is_some()) {
            let hint = if portable { ". (The owner can set \"paths.portable\" to false in the rule book to keep such paths exactly.)" } else { "" };
            return fail(ErrorCode::BadPath, format!("{why}{hint}"));
        }
        c.gate.map_or(Ok(()), |gate| gate.check(&e.path))?;
    }
    if let Some(why) = case_clash(c.before, c.entries).filter(|_| portable) {
        return fail(ErrorCode::BadPath, why);
    }
    let largest = rule_num(rules, "limits.file_bytes");
    for e in c.entries {
        let Some(h) = e.hash.as_deref().filter(|h| !gone(h)) else { continue };
        let known = c.before.get(&e.path).is_some_and(|f| f.hash == h);
        let b = stored_text(store, h, &format!("\"{}\"", e.path), largest)?;
        if !known && !store.scanned.contains(h) && !scan_and_mask_for(&b, &accepted).findings.is_empty() {
            return fail(ErrorCode::Secret, format!("\"{}\" holds a secret that was not masked", e.path));
        }
    }
    Ok(())
}

/// Every rule that a change must keep, whoever offers it and wherever it goes.
fn check_packet(store: &Store, register: &Register, rules: &Rules, packet: &Packet, allow_stale: bool, now: i64) -> Result<Checked> {
    let Some(who) = register.get(&packet.author) else {
        return fail(ErrorCode::NotAllowed, "the key that offered this change is not registered in this store");
    };
    let head = head_of(store, &packet.line)?;
    let starts = packet.entries.is_empty() && packet.base.is_some() && !packet.extra.contains_key("g") && head.is_none();
    if packet.entries.is_empty() && !packet.extra.contains_key("g") && !starts {
        return fail(ErrorCode::NoChange, "the change touches no file");
    }
    let before = store.files_at(packet.base.as_deref())?;
    let gate = write_gate_of(store, register, &packet.author, rules)?;
    check_held(store, rules, &Held { line: &packet.line, reason: &packet.reason, entries: &packet.entries, before: &before, gate: Some(&gate), made: None })?;
    check_locks(store, register, &who.person, packet.entries.iter().map(|e| e.path.as_str()), now)?;
    if starts {
        for path in before.keys() {
            gate.check(path)?;
        }
    }
    for e in &packet.entries {
        let Some(h) = &e.hash else { continue };
        let known = before.get(&e.path).is_some_and(|f| f.hash == *h);
        if !known && store.derived.get("staged", &staged_key(who, h))?.is_none() {
            return fail(ErrorCode::NotAllowed, format!("this change names a content that you have not sent and may not read: \"{}\". Read the file in from your own folder (orchard read), or take it from a change and a path you may read", e.path));
        }
    }
    if head != packet.base && !(allow_stale && packet.kind().is_none()) {
        return fail(ErrorCode::Cas, format!("the line \"{}\" moved since this change was made; read the line again and offer the change on its new head", packet.line));
    }
    let after = apply(&before, &packet.entries)?;
    let mut reverts_to = None;
    match packet.kind() {
        None | Some("break-glass") => {}
        Some("revert") => {
            reverts_to = clean_revert_to(store, packet.base.as_deref(), &after)?;
            if reverts_to.is_none() {
                return fail(ErrorCode::NotAllowed, "this change is marked as a revert, and it does not bring back exactly an earlier state of this line; offer it as a plain change");
            }
        }
        Some(k) => return fail(ErrorCode::Usage, format!("the door knows no kind of landing \"{k}\"; the kinds are: revert, break-glass")),
    }
    let many = is_guarded(rules, &packet.line) && deletes_many(&before, &after, rule_num(rules, "guard.shrink_percent"));
    Ok(Checked { deletes_many: many, reverts_to })
}

/// The earlier state of the line that these files are exactly, if there is one.
pub fn clean_revert_to(store: &Store, head: Option<&str>, after: &Files) -> Result<Option<String>> {
    let root = build_tree_from_flat(&store.derived, after)?;
    for c in first_parents(store, head).skip(1).take(REVERT_REACH) {
        let id = c?.id;
        if read_root(&store.derived, &id)?.is_none() {
            store.files_at(Some(&id))?;
        }
        if read_root(&store.derived, &id)? == Some(root.clone()) {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Words that a person typed into a record, where no mask can stand: no control characters
/// and no secret.
fn plain_words(text: &str, what: &str) -> Result<()> {
    if text.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
        return fail(ErrorCode::Usage, format!("{what} holds a character that is not text"));
    }
    if !orchard_core::secrets::scan_and_mask(text.as_bytes()).findings.is_empty() {
        return fail(ErrorCode::Secret, format!("{what} holds a secret; write it without the secret"));
    }
    Ok(())
}

pub(crate) enum Route {
    Land { mode: &'static str, review: Option<(&'static str, String)> },
    Hold { mode: &'static str, needed: i64, right: Option<&'static str>, lost_right: Option<String>, signature: Option<String> },
}

fn late_text(late: &[crate::reviews::Owed]) -> String {
    let (one, ids) = (late.len() == 1, late.iter().take(3).map(|r| r.change.as_str()).collect::<Vec<_>>().join(", "));
    format!("{} overdue ({ids}); ask another person to review {}", if one { "1 review of your earlier landing is".to_string() } else { format!("{} reviews of your earlier landings are", late.len()) }, if one { "it" } else { "them" })
}

/// Does the change land at once, or does it wait, and for whom?
pub(crate) fn route_of(store: &Store, rules: &Rules, register: &Register, packet: &Packet, checked: &Checked, typed: Option<&str>, now: i64) -> Result<Route> {
    let who = register.get(&packet.author).ok_or_else(|| OrchardError::new(ErrorCode::NotAllowed, "this key is not registered in this store"))?;
    let mode = landing_mode(store, register);
    let kind = packet.kind();
    let guarded = is_guarded(rules, &packet.line);
    let votes = |lost_right, signature| Route::Hold {
        mode: if guarded { mode.word() } else { "side-line" },
        needed: rule_num(rules, if mode == Mode::SecondPerson { "code.approvals" } else { "votes.required" }),
        right: (mode == Mode::SecondPerson).then_some(CODE_RIGHT),
        lost_right,
        signature,
    };
    if typed.is_some() && kind != Some("break-glass") {
        return fail(ErrorCode::Usage, "a typed reason belongs to a break-glass change only");
    }
    if who.kind == "actor" {
        if kind == Some("break-glass") {
            return fail(ErrorCode::NotAllowed, "break-glass is open only to a person who holds the code right, signing with their own key; never to an AI actor");
        }
        if packet.line.starts_with("shelf/") {
            return fail(ErrorCode::NotAllowed, format!("an AI actor has no shelf, so it offers nothing on \"{}\"; its work is saved on its own side line (actor/<builder>/<actor>)", packet.line));
        }
        if offer_gate(store, register, rules, &who.id, &packet.line, now)?.is_none() {
            return Ok(Route::Land { mode: "side-line", review: None });
        }
        let builder = Some(who.person.clone());
        return Ok(if guarded { votes(None, builder) } else { Route::Hold { mode: "side-line", needed: side_votes(store), right: None, lost_right: None, signature: builder } });
    }
    if !guarded {
        if kind == Some("break-glass") {
            return fail(ErrorCode::Usage, format!("break-glass is for a guarded line; \"{}\" is a side line, where a change lands without votes", packet.line));
        }
        return Ok(Route::Land { mode: "side-line", review: None });
    }
    // A machine never lands alone on a guarded line.
    let own = who.kind == "person";
    let late = if own { overdue_of(store, register, &who.person, now)? } else { vec![] };
    let holder = own && register.holders(CODE_RIGHT).contains(&who.person);
    if mode == Mode::SecondPerson {
        if kind == Some("break-glass") {
            if !holder {
                return fail(ErrorCode::NotAllowed, "break-glass is open only to a person who holds the code right, signing with their own key");
            }
            let min = rule_num(rules, "breakglass.min_chars");
            let words = typed.unwrap_or("").trim();
            if (words.chars().count() as i64) < min {
                return fail(ErrorCode::NeedsReason, format!("break-glass needs a typed reason of at least {min} characters: say what the emergency is"));
            }
            if words.len() > 1000 {
                return fail(ErrorCode::TooBig, "the typed reason of a break-glass change is at most 1000 characters");
            }
            plain_words(words, "the typed reason of the break-glass change")?;
            if checked.deletes_many {
                return fail(ErrorCode::NeverAutomatic, format!("this change deletes more than {}% of the files of \"{}\"; such a change never lands without votes, also not by break-glass", rule_num(rules, "guard.shrink_percent"), packet.line));
            }
            if !late.is_empty() {
                return fail(ErrorCode::NotAllowed, format!("break-glass is closed to you for now: {}", late_text(&late)));
            }
            return Ok(Route::Land { mode: mode.word(), review: Some(("break-glass", words.to_string())) });
        }
        let machine_checked = kind == Some("revert") && undo_rule_for(store, rules, register, who, &packet.line);
        if machine_checked && !checked.deletes_many && packet.extra.len() == 1 && looked_at(store, register, checked.reverts_to.as_deref())? {
            return Ok(Route::Land { mode: mode.word(), review: None });
        }
        return Ok(votes(None, None));
    }
    if kind == Some("break-glass") {
        return fail(ErrorCode::NotAllowed, "break-glass exists only in a code store where a second person with the code right must approve; this store does not run that way");
    }
    let named = own && rule_words(rules, "trusted").contains(&who.person.as_str());
    let trust = if named { trust_of(store, &who.person, now)? } else { None };
    let stopped = trust.as_ref().filter(|t| t.paused || t.removed);
    let trusted = (named && stopped.is_none()) || (mode == Mode::Weaker && holder);
    let all_reviewed = rule_on(rules, "code.require_review");
    if trusted && !checked.deletes_many && late.is_empty() && !all_reviewed {
        return Ok(Route::Land { mode: mode.word(), review: Some((if mode == Mode::Weaker { "weaker" } else { "trusted" }, String::new())) });
    }
    let lost = if trusted && !late.is_empty() {
        Some(format!("your changes wait for votes for now: {}", late_text(&late)))
    } else if trusted && all_reviewed {
        Some("every change of a guarded line waits for the yes of another person here (the setting code.require_review)".into())
    } else if trusted {
        Some(format!("this change deletes more than {}% of the files of the line (the setting guard.shrink_percent)", rule_num(rules, "guard.shrink_percent")))
    } else {
        stopped.map(|t| {
            if t.removed {
                "your changes wait for votes: the review of trusted sources answered \"remove\"".into()
            } else {
                format!("your changes wait for votes for now: the review of your place as a trusted source is late; ask {} to keep it", t.reviewer.as_deref().unwrap_or("the owner"))
            }
        })
    };
    Ok(votes(lost, None))
}

/// Does the setting `land.machine_checked` let this person land a clean revert on this line?
fn undo_rule_for(store: &Store, rules: &Rules, register: &Register, who: &RegisteredKey, line: &str) -> bool {
    who.kind == "person"
        && is_guarded(rules, line)
        && !rule_on(rules, "code.require_review")
        && rule_words(rules, "land.machine_checked").contains(&"revert")
        && landing_mode(store, register) == Mode::SecondPerson
        && register.holders(CODE_RIGHT).contains(&who.person)
}

/// Would these entries, put on the head of the line, land at once as a machine-checked
/// revert? The revert command asks this before it marks its change as one: a marked change
/// is never put onto a newer head, so a change that has to wait for votes is better offered
/// as a plain change. The door judges the marked change again.
pub fn lands_as_revert(store: &Store, key_id: &str, line: &str, head: &str, entries: &[ChangeEntry]) -> Result<bool> {
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    if !register.get(key_id).is_some_and(|who| undo_rule_for(store, &rules, &register, who, line)) {
        return Ok(false);
    }
    let before = store.files_at(Some(head))?;
    let after = apply(&before, entries)?;
    let to = clean_revert_to(store, Some(head), &after)?;
    Ok(!deletes_many(&before, &after, rule_num(&rules, "guard.shrink_percent")) && looked_at(store, &register, to.as_deref())?)
}

/// Did somebody beside the author look at this state of the line? The mark of a revert alone
/// says nothing: on a side line a marked change lands without anybody, so the state it went
/// back to is looked up.
fn looked_at(store: &Store, register: &Register, change: Option<&str>) -> Result<bool> {
    let mut next = change.map(ToString::to_string);
    while let Some(id) = next {
        let Some(c) = store.change(&id)? else { return Ok(false) };
        if c.extra.get("a").and_then(Value::as_list).is_some_and(|a| !a.is_empty()) || review_of(store, register, &id)?.is_some_and(|r| !r.open) {
            return Ok(true);
        }
        if c.extra.get("k").and_then(Value::as_str) != Some("revert") {
            return Ok(false);
        }
        next = clean_revert_to(store, c.parents.first().map(String::as_str), &store.files_at(Some(&id))?)?;
    }
    Ok(false)
}

/// An actor's change for a side line of a code store needs one person beside its builder.
fn side_votes(store: &Store) -> i64 {
    i64::from(store.genesis.cls == "code")
}

pub fn count_votes(store: &Store, register: &Register, rules: &Rules, p: &Proposal) -> Tally {
    let guarded = is_guarded(rules, &p.packet.line);
    if !guarded && register.get(&p.packet.author).is_some_and(|k| k.kind == "actor") {
        return tally(register, p, side_votes(store), None);
    }
    if guarded && landing_mode(store, register) == Mode::SecondPerson {
        return tally(register, p, rule_num(rules, "code.approvals"), Some(CODE_RIGHT));
    }
    tally(register, p, rule_num(rules, "votes.required"), None)
}

enum Landed {
    Done { change: String, merged: Vec<String>, already: bool, branched: bool },
    Conflict { head: Option<String>, conflicts: Vec<Conflict> },
    /// The merged text is one that nobody approved.
    Stale(String),
}

type Also<'a> = &'a dyn Fn(&Store, &str) -> Result<()>;

/// How a packet lands: its votes, the proposal it closes, and what is written with it.
struct Landing<'a> {
    /// How the author signed the packet.
    offer: &'a Offered,
    votes: &'a [String],
    proposal: Option<&'a str>,
    also: Option<Also<'a>>,
    /// Only the very files that were approved: a merge is not taken.
    strict: bool,
    now: i64,
}

fn land(store: &mut Store, packet: &Packet, base: Option<&str>, entries: &[ChangeEntry], more: Data, how: &Landing, expect: Option<&str>) -> Result<String> {
    let mut extra = packet.extra.clone();
    let mut parents: Vec<String> = base.map(ToString::to_string).into_iter().collect();
    if let Some(m) = extra.remove("m") {
        for p in m.as_list().unwrap_or(&[]) {
            parents.push(id_from_bytes(p.as_bytes().unwrap_or_default(), Some(Domain::Change))?);
        }
    }
    extra.extend(more);
    if !how.votes.is_empty() {
        let mut ids = how.votes.to_vec();
        ids.sort();
        extra.insert("a".into(), Value::List(ids.iter().map(|v| id_val(v)).collect::<Result<_>>()?));
    }
    let named = extra.contains_key("p");
    extra.insert("s".into(), how.offer.to_extra(packet, named));
    let (id, bytes) = encode_change(&parents, &packet.author, how.now, &packet.reason, entries, &extra)?;
    for h in entries.iter().filter_map(|e| e.hash.as_deref()).chain([packet.reason.as_str()]) {
        if state_of(&store.files, h)? != ObjectState::Present {
            return fail(ErrorCode::NotLocal, format!("the content {h} named by the change is not in this store"));
        }
    }
    store.files.flush()?;
    let after = apply(&store.files_at(base)?, entries)?;
    let store = &*store;
    store.records.transaction(|tx| {
        let at = line_of(store, &packet.line)?;
        if at.head.as_deref() != expect {
            return fail(ErrorCode::Cas, format!("the line \"{}\" moved since it was read", packet.line));
        }
        if tx.last("changes", &id)?.is_none() {
            tx.append("changes", &id, &bytes)?;
        }
        move_line(store, &packet.line, &at, &id, "land", None)?;
        if let Some(p) = how.proposal {
            tx.set(LANDED_MAP, p, &id_to_bytes(&id, Some(Domain::Change))?, Some(0))?;
            event(store, p, "land", how.now, Some(&packet.author), data([("change", id_val(&id)?)]))?;
            tx.del(OPEN_MAP, p, None)?;
        }
        how.also.map_or(Ok(()), |also| also(store, &id))
    })?;
    let root = build_tree_from_flat(&store.derived, &after)?;
    write_root(&store.derived, &id, root.as_deref())?;
    Ok(id)
}

fn land_on_head(store: &mut Store, packet: &Packet, rules: &Rules, how: &Landing) -> Result<Landed> {
    let accepted = Accepted::of(&store.id, rules);
    let own_id = || -> Result<Data> { Ok(data([("p", id_val(&packet.id)?)])) };
    for _ in 0..RETRIES {
        let head = head_of(store, &packet.line)?;
        let base = packet.base.as_deref();
        // What a change record does not say by itself is kept by naming the packet.
        let plain = !packet.scheduled && !packet.extra.contains_key("c") && !packet.extra.contains_key("m");
        let more = if plain { Data::new() } else { own_id()? };
        let landed = if head.is_none() && base.is_some() {
            land(store, packet, base, &packet.entries, more, how, None).map(|change| Landed::Done { change, merged: vec![], already: false, branched: true })
        } else if head.as_deref() == base {
            land(store, packet, base, &packet.entries, more, how, base).map(|change| Landed::Done { change, merged: vec![], already: false, branched: false })
        } else {
            let head = head.unwrap_or_default();
            if packet.extra.contains_key("g") {
                return fail(ErrorCode::Cas, format!("the line \"{}\" is not at the change this Git commit is built on; a change that came from Git lands only there", packet.line));
            }
            if let Some(k) = packet.kind() {
                return fail(ErrorCode::Cas, format!("the line \"{}\" moved since this change was made; a change that lands as \"{k}\" lands only on the head it was made for. Read the line again and offer the change on its new head", packet.line));
            }
            let (entries, merged) = match rebase(store, packet, &head, &accepted)? {
                Rebased::Conflict(conflicts) => return Ok(Landed::Conflict { head: Some(head), conflicts }),
                Rebased::Clean { entries, merged } => (entries, merged),
            };
            if how.strict && !merged.is_empty() {
                let what = if merged.len() == 1 { format!("\"{}\" was", merged[0]) } else { format!("{} files were", merged.len()) };
                return Ok(Landed::Stale(format!("the line moved, and {what} changed on both sides; the merged text is one nobody approved. Offer the change again on the new head")));
            }
            if entries.is_empty() {
                return Ok(Landed::Done { change: head, merged: vec![], already: true, branched: false });
            }
            if let Some(why) = case_clash(&store.files_at(Some(&head))?, &entries).filter(|_| rule_on(rules, "paths.portable")) {
                return fail(ErrorCode::BadPath, why);
            }
            let mut more = own_id()?;
            if let Some(b) = base {
                more.insert("o".into(), id_val(b)?);
            }
            land(store, packet, Some(&head), &entries, more, how, Some(&head)).map(|change| Landed::Done { change, merged, already: false, branched: false })
        };
        match landed {
            Err(e) if e.code == ErrorCode::Cas => {} // another writer was quicker: once more, on the new head
            other => return other,
        }
    }
    let conflicts = vec![Conflict { kind: "busy".into(), why: Some("other writers kept landing on this line; offer the change again".into()), ..Default::default() }];
    Ok(Landed::Conflict { head: head_of(store, &packet.line)?, conflicts })
}

fn conflict_data(head: Option<&str>, conflicts: &[Conflict]) -> Result<Data> {
    Ok(data([("head", head.map_or(Ok(Value::Null), id_val)?), ("conflicts", Value::List(conflicts.iter().map(Conflict::to_value).collect()))]))
}

/// The change that this very packet landed as, if it did.
fn landed_before(store: &Store, packet: &Packet) -> Result<Option<String>> {
    let head = head_of(store, &packet.line)?;
    for c in first_parents(store, head.as_deref()).take(LANDED_REACH) {
        let c = c?;
        if Some(&c.id) == packet.base.as_ref() {
            break;
        }
        let same_base = c.extra.contains_key("p") || c.parents.first() == packet.base.as_ref();
        if c.parents.len() <= 1 && same_base && packet_id_of_change(&store.id, &packet.line, &c)? == packet.id {
            return Ok(Some(c.id));
        }
    }
    Ok(None)
}

/// A change is offered. `typed`: the typed reason of a break-glass change.
pub fn propose(store: &mut Store, signer: &KeySigner, packet: &Packet, typed: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    propose_in(store, signer, packet, typed, now)
}

/// `propose` for a caller that holds the lock of the writer already.
pub fn propose_in(store: &mut Store, signer: &KeySigner, packet: &Packet, typed: Option<&str>, now: i64) -> Result<Answer> {
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let who = sender(store, &register, &signer.key_id)?;
    if packet.store_id != store.id {
        return fail(ErrorCode::NotAllowed, "the change was made for another store");
    }
    if packet.author != who.id {
        return fail(ErrorCode::NotAllowed, "a change is offered by the key that made it; acting under another name is refused");
    }
    let person = who.kind == "person";
    let alone = (person && register.persons_with(|_| true).len() < 2).then(|| who.person.clone());
    if let Some(known) = proposal_of(store, &packet.id)? {
        let needed = (known.state == "held").then(|| count_votes(store, &register, &rules, &known).needed);
        return Ok(Answer { again: true, needed, alone, ..Answer::of(&known) });
    }
    let base_answer = Answer { proposal: packet.id.clone(), line: packet.line.clone(), alone, ..Answer::default() };
    if let Some(change) = landed_before(store, packet)? {
        return Ok(Answer { state: "landed".into(), change: Some(change), replay: true, ..base_answer });
    }
    if let Some((v, _)) = store.records.get(UNDONE_MAP, &packet.id)? {
        return Ok(Answer {
            state: "undone".into(),
            change: Some(id_from_bytes(&v, Some(Domain::Change))?),
            why: Some("this change landed and was undone afterwards; the owner can bring it back with a redo, or it is offered anew with a reason of its own".into()),
            ..base_answer
        });
    }
    let checked = check_packet(store, &register, &rules, packet, true, now)?;
    // Whatever the answer is, the work of the person is safe in the store from here on.
    store.files.flush()?;
    let route = route_of(store, &rules, &register, packet, &checked, typed, now)?;
    let who_id = who.id.clone();
    let words = typed.map(str::trim).filter(|w| !w.is_empty());
    let offer = Offered::sign(signer, "propose", words.map(|w| ("why".to_string(), Value::Text(w.to_string()))).into_iter().collect(), packet)?;
    let open = |store: &Store, deadline: i64| {
        let mut row = offer.event_data();
        row.extend(data([("packet", Value::Bytes(packet.bytes.clone())), ("deadline", Value::Int(deadline))]));
        event(store, &packet.id, "open", now, Some(&who_id), row)
    };
    let (mode, needed, right, lost_right, signature) = match route {
        Route::Hold { mode, needed, right, lost_right, signature } => (mode, needed, right, lost_right, signature),
        Route::Land { mode, review } => {
            let due = add_working_days(now, rule_num(&rules, "review.window_days"));
            let also = |store: &Store, change: &str| -> Result<()> {
                let Some((why, note)) = &review else { return Ok(()) };
                let need = data([("why", Value::Text((*why).into())), ("ref", Value::Text(packet.line.clone())), ("due", Value::Int(due)), ("note", Value::Text(note.clone()))]);
                store.records.append(REVIEWS_LOG, change, &encode_event("need", now, Some(&who_id), need)?)?;
                if *why == "break-glass" {
                    log_act(store, "break-glass", now, &[&who_id], &[("change", fact(change)), ("ref", fact(&packet.line))], &["break-glass"])?;
                }
                Ok(())
            };
            let how = Landing { offer: &offer, votes: &[], proposal: None, also: Some(&also), strict: false, now };
            return match land_on_head(store, packet, &rules, &how)? {
                Landed::Stale(why) => fail(ErrorCode::Fault, why),
                Landed::Conflict { head, conflicts } => {
                    store.records.transaction(|_| {
                        open(store, 0)?;
                        event(store, &packet.id, "conflict", now, None, conflict_data(head.as_deref(), &conflicts)?)
                    })?;
                    store.records.settle()?;
                    Ok(Answer { state: "conflict".into(), mode: Some(mode), head, conflicts, ..base_answer })
                }
                Landed::Done { change, merged, already, branched } => {
                    store.records.settle()?;
                    let review = review.filter(|_| !already);
                    Ok(Answer {
                        state: "landed".into(),
                        change: Some(change),
                        mode: Some(mode),
                        merged,
                        already,
                        starts_at: packet.base.clone().filter(|_| branched),
                        alerts: review.iter().filter(|r| r.0 == "break-glass").map(|r| r.0).collect(),
                        review: review.map(|(why, _)| ReviewDue { why, due }),
                        ..base_answer
                    })
                }
            };
        }
    };
    let deadline = now + rule_num(&rules, "votes.deadline_ms");
    store.records.transaction(|tx| {
        open(store, deadline)?;
        tx.set(OPEN_MAP, &packet.id, &[], None)?;
        Ok(())
    })?;
    store.records.settle()?;
    let not_trusted = mode != Mode::SecondPerson.word() && person && !rule_words(&rules, "trusted").contains(&who.person.as_str());
    Ok(Answer {
        state: "held".into(),
        mode: Some(mode),
        needed: Some(needed),
        right,
        lost_right,
        signature,
        version: Some(1),
        round: Some(1),
        deadline: Some(deadline),
        not_trusted: not_trusted.then(|| who.person.clone()),
        ..base_answer
    })
}

fn waiting(store: &Store, id: &str, what: &str) -> Result<Proposal> {
    let Some(p) = proposal_of(store, id)? else {
        return fail(ErrorCode::Unknown, format!("there is no proposal {id}"));
    };
    if p.state != "held" {
        return fail(ErrorCode::Stale, format!("the proposal is {}; {what}", p.state));
    }
    Ok(p)
}

/// A person says yes or no to the version of now. With the last vote it needs, it lands.
pub fn vote(store: &mut Store, signer: &KeySigner, id: &str, verdict: &str, note: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    if verdict != "yes" && verdict != "no" {
        return fail(ErrorCode::Usage, "a vote is \"yes\" or \"no\"");
    }
    let register = register_of(store)?;
    let who = sender(store, &register, &signer.key_id)?;
    let p = waiting(store, id, "it takes no more votes")?;
    if p.deadline.is_some_and(|d| now >= d) {
        let next = if p.round == 1 { "a second round opens, and you vote in that" } else { "the proposal is closed, and the change is offered anew" };
        return fail(ErrorCode::Stale, format!("the voting time of round {} of this proposal is over. Let time pass (orchard proposal tick): {next}", p.round));
    }
    let note = note.unwrap_or("");
    if note.chars().count() > 200 {
        return fail(ErrorCode::Usage, "the note of a vote is at most 200 characters");
    }
    plain_words(note, "the note of the vote")?;
    if who.kind == "machine" {
        return fail(ErrorCode::NotAllowed, "a machine key cannot vote");
    }
    let current: Vec<_> = p.votes.iter().filter(|v| v.version == p.version && v.round == p.round).collect();
    if current.iter().any(|v| v.voter == who.id) {
        return fail(ErrorCode::NotAllowed, "this key has voted on this version already");
    }
    if who.kind == "person" {
        if register.person_of(&p.packet.author) == Some(who.person.as_str()) {
            let kind = register.get(&p.packet.author).map_or("person", |k| k.kind.as_str());
            if kind != "person" {
                // Whose changes land at once here needs no vote for the work of the own AI actor.
                let rules = load_checked_rules(&store.records, &store.id, &register)?;
                let trusted = kind == "actor" && rule_words(&rules, "trusted").contains(&who.person.as_str()) && landing_mode(store, &register) != Mode::SecondPerson;
                let actor = if trusted { load_actors_state(store)?.actors.remove(&p.packet.author) } else { None };
                let own = actor.map_or(String::new(), |a| {
                    format!(". You are on the list \"trusted\" of this store, so you can also bring its work in under your own name: orchard propose --from {} --to {} --reason \"...\"", a.line, p.packet.line)
                });
                return fail(ErrorCode::NotAllowed, format!("this change was made by your own {}; another person must approve it{own}", if kind == "actor" { "AI actor" } else { "machine" }));
            }
            let alone = if register.persons_with(|_| true).len() < 2 {
                format!(". You are the only person in this store, so nobody can vote on it: take it back (orchard proposal withdraw {id}) and work on a side line, or, if this store is yours alone, run \"orchard rules set trusted={}\" and offer it again with another --reason", who.person)
            } else {
                String::new()
            };
            return fail(ErrorCode::NotAllowed, format!("you cannot approve your own change{alone}"));
        }
        if register.registrars_of(&p.packet.author).contains(&who.person) {
            return fail(ErrorCode::NotAllowed, "this change was made by a machine whose key you registered yourself, without a signature of the person it is named for; another person must approve it");
        }
        let same_person = |k: &RegisteredKey| !k.revoked && k.kind == "person" && k.person == who.person;
        if current.iter().any(|v| register.get(&v.voter).is_some_and(same_person)) {
            return fail(ErrorCode::NotAllowed, "you have voted on this version already; a person has one vote, whatever key signs it");
        }
    }
    let mut row = data([
        ("packet", id_val(&p.packet.id)?),
        ("version", Value::Int(p.version)),
        ("round", Value::Int(p.round)),
        ("verdict", Value::Text(verdict.into())),
        ("note", Value::Text(note.into())),
    ]);
    let mut payload = row.clone();
    payload.insert("proposal".into(), id_val(id)?);
    let body = encode_request("vote", &store.id, payload)?;
    row.insert("sig".into(), Value::Bytes(signer.sign(&body).to_vec()));
    row.insert("request".into(), Value::Bytes(body));
    event(store, id, "vote", now, Some(&signer.key_id), row)?;
    settle(store, id, now)
}

fn close(store: &Store, id: &str, now: i64, why: &str) -> Result<()> {
    store.records.transaction(|tx| {
        event(store, id, "reject", now, None, data([("why", Value::Text(why.into()))]))?;
        tx.del(OPEN_MAP, id, None)?;
        Ok(())
    })
}

/// Counts the votes of a proposal that waits, and lands or closes it when they are complete.
/// The rules are those of today, not of the day it was offered.
pub fn settle(store: &mut Store, id: &str, now: i64) -> Result<Answer> {
    let Some(p) = proposal_of(store, id)? else {
        return fail(ErrorCode::Unknown, format!("there is no proposal {id}"));
    };
    if p.state != "held" {
        return Ok(Answer::of(&p));
    }
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let count = count_votes(store, &register, &rules, &p);
    let author = register.get(&p.packet.author).filter(|k| !k.revoked);
    let signed = if author.is_some_and(|k| k.kind == "actor") { Some(signature_of(store, &register, &p)?) } else { None };
    if author.is_none() {
        close(store, id, now, "the key that offered this change was revoked")?;
    } else if let Some(Some(no)) = signed.as_ref().map(|d| d.as_ref().filter(|d| d.answer != "yes")) {
        close(store, id, now, if no.second { "refused by a second person; the reason went to the builder behind the AI actor" } else { "refused by the builder behind the AI actor; the reason is kept in the approval record" })?;
    } else if count.state == "rejected" {
        close(store, id, now, &format!("rejected by {}", count.no.join(", ")))?;
    } else if p.offer.is_none() {
        close(store, id, now, "it was offered without a signature that is kept (by an early build); offer the change again")?;
    } else if let (true, Some(offer)) = (count.state == "approved" && !matches!(signed, Some(None)), &p.offer) {
        let strict = landing_mode(store, &register) == Mode::SecondPerson && is_guarded(&rules, &p.packet.line);
        let how = Landing { offer, votes: &count.vote_ids, proposal: Some(id), also: None, strict, now };
        let landed = check_packet(store, &register, &rules, &p.packet, true, now).and_then(|_| land_on_head(store, &p.packet, &rules, &how));
        match landed {
            Ok(Landed::Done { already: false, .. }) => {}
            Ok(Landed::Done { .. }) => close(store, id, now, "everything of this change is in the line already")?,
            Ok(Landed::Stale(why)) => close(store, id, now, &why)?,
            Ok(Landed::Conflict { head, conflicts }) => store.records.transaction(|tx| {
                event(store, id, "conflict", now, None, conflict_data(head.as_deref(), &conflicts)?)?;
                tx.del(OPEN_MAP, id, None)?;
                Ok(())
            })?,
            Err(e) if matches!(e.code, ErrorCode::Fault | ErrorCode::Damaged | ErrorCode::ReadOnly | ErrorCode::Busy) => return Err(e),
            Err(e) if e.code == ErrorCode::Cas => close(store, id, now, "the line moved before the votes were complete; offer the change again on the new head")?,
            Err(e) => close(store, id, now, &format!("it cannot land ({}): {}", e.code.info().code, e.message))?,
        }
    }
    store.records.settle()?;
    let after = proposal_of(store, id)?.unwrap_or(p);
    Ok(Answer { mode: Some(landing_mode(store, &register).word()), needed: Some(count.needed), tally: Some(count), ..Answer::of(&after) })
}

/// The person who offered a change puts a new version in its place. Its votes start again.
/// (The caller holds the lock of the writer.)
pub fn revise_in(store: &mut Store, signer: &KeySigner, id: &str, packet: &Packet, now: i64) -> Result<Answer> {
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let who = sender(store, &register, &signer.key_id)?;
    let p = waiting(store, id, "it cannot be changed")?;
    if packet.store_id != store.id || packet.line != p.packet.line {
        return fail(ErrorCode::NotAllowed, "a proposal stays in its store and on its line");
    }
    if packet.author != who.id || register.person_of(&who.id) != register.person_of(&p.packet.author) {
        return fail(ErrorCode::NotAllowed, "only the proposer changes a proposal");
    }
    if packet.id == p.packet.id {
        return Ok(Answer::of(&p));
    }
    if packet.kind() == Some("break-glass") {
        return fail(ErrorCode::NotAllowed, "a held proposal cannot be turned into a break-glass change; take it back and offer the break-glass change by itself");
    }
    if who.kind == "actor" {
        actor_gate(store, &who.id, now)?;
    }
    check_packet(store, &register, &rules, packet, false, now)?;
    store.files.flush()?;
    let offer = Offered::sign(signer, "revise", data([("proposal", id_val(id)?), ("at", Value::Int(now))]), packet)?;
    let mut row = offer.event_data();
    row.insert("packet".into(), Value::Bytes(packet.bytes.clone()));
    event(store, id, "revise", now, Some(&who.id), row)?;
    store.records.settle()?;
    let after = proposal_of(store, id)?.unwrap_or_else(|| p.clone());
    Ok(Answer { votes_removed: Some(p.votes.iter().filter(|v| v.version == p.version).count()), ..Answer::of(&after) })
}

/// What the proposer put on the line since the conflict, for the files that were in it.
fn solved_on_line(store: &Store, register: &Register, p: &Proposal) -> Result<Option<Value>> {
    let (Some(head), Some(then)) = (head_of(store, &p.packet.line)?, &p.head) else { return Ok(None) };
    let in_conflict: BTreeSet<&str> = p.conflicts.iter().map(|c| c.path.as_str()).filter(|c| !c.is_empty()).collect();
    let person = register.person_of(&p.packet.author);
    let mut touched = BTreeSet::new();
    let mut met = false;
    for c in first_parents(store, Some(&head)).take(REVERT_REACH + 1) {
        let c = c?;
        if c.id == *then {
            met = true;
            break;
        }
        if person.is_some() && register.person_of(&c.author) == person {
            touched.extend(c.entries.into_iter().map(|e| e.path).filter(|e| in_conflict.contains(e.as_str())));
        }
    }
    if !met || touched.is_empty() {
        return Ok(None);
    }
    let mut files = Vec::new();
    for path in touched {
        let brought = p.packet.entries.iter().find(|e| e.path == path).and_then(|e| Some((e.hash.as_ref()?, e.mode)));
        let (hash, mode) = match brought {
            Some((h, m)) => (id_val(h)?, Value::Text(m.as_str().into())),
            None => (Value::Null, Value::Null),
        };
        files.push(Value::List(vec![Value::Text(path), hash, mode]));
    }
    Ok(Some(Value::Map(data([("ref", Value::Text(p.packet.line.clone())), ("head", id_val(&head)?), ("files", Value::List(files))]))))
}

/// Takes a proposal back, or closes one in conflict once its conflict is solved on the line.
pub fn withdraw(store: &Store, signer: &KeySigner, id: &str, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = register_of(store)?;
    let who = sender(store, &register, &signer.key_id)?;
    let Some(p) = proposal_of(store, id)? else {
        return fail(ErrorCode::Unknown, format!("there is no proposal {id}"));
    };
    if p.state != "held" && p.state != "conflict" {
        return fail(ErrorCode::Stale, format!("the proposal is {}; there is nothing to take back", p.state));
    }
    let own = who.id == p.packet.author || (who.kind == "person" && register.person_of(&p.packet.author) == Some(who.person.as_str()));
    if !own && !who.roles.iter().any(|r| r == "admin") {
        return fail(ErrorCode::NotAllowed, "a proposal is taken back by its proposer or by an admin");
    }
    let solved = if p.state == "conflict" { solved_on_line(store, &register, &p)? } else { None };
    store.records.transaction(|tx| {
        event(store, id, "withdraw", now, Some(&who.id), solved.into_iter().map(|t| ("together".to_string(), t)).collect())?;
        tx.del(OPEN_MAP, id, None)?;
        if !own {
            log_act(store, "withdraw-by-admin", now, &[&who.id], &[("proposal", fact(id)), ("of", fact(&p.packet.author))], &["withdraw-by-admin"])?;
        }
        Ok(())
    })?;
    store.records.settle()?;
    let after = proposal_of(store, id)?.unwrap_or(p);
    Ok(Answer { alerts: if own { vec![] } else { vec!["withdraw-by-admin"] }, ..Answer::of(&after) })
}

/// Time passes: a round of voting that ran out opens a second one, and the second one ends
/// the proposal. Returns what changed.
pub fn tick(store: &mut Store, now: i64) -> Result<Vec<Answer>> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let mut out = Vec::new();
    for row in store.records.keys(OPEN_MAP, "", None)? {
        let settled = settle(store, &row.key, now)?;
        if settled.state != "held" {
            store.records.del(OPEN_MAP, &row.key, None)?;
            out.push(settled);
            continue;
        }
        if settled.deadline.is_none_or(|d| now < d) {
            continue;
        }
        if settled.round == Some(1) {
            let deadline = now + rule_num(&rules, "votes.deadline_ms");
            event(store, &row.key, "round", now, None, data([("round", Value::Int(2)), ("deadline", Value::Int(deadline))]))?;
        } else {
            close(store, &row.key, now, "vote-timeout: no decision in two rounds")?;
        }
        out.extend(proposal_of(store, &row.key)?.map(|p| Answer::of(&p)));
    }
    store.records.settle()?;
    Ok(out)
}

/// Another person looks at a change that landed without votes. Returns whether it is done.
pub fn review(store: &Store, signer: &KeySigner, change: &str, verdict: &str, note: Option<&str>, now: i64) -> Result<bool> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = register_of(store)?;
    let who = sender(store, &register, &signer.key_id)?;
    let Some(r) = review_of(store, &register, change)? else {
        return fail(ErrorCode::Unknown, format!("the change {change} is not on the review list"));
    };
    if !r.open {
        return fail(ErrorCode::Stale, "this change has been reviewed already");
    }
    if verdict != "ok" && verdict != "not-ok" {
        return fail(ErrorCode::Usage, "a review says \"ok\" or \"not-ok\"");
    }
    let note = note.unwrap_or("");
    if note.chars().count() > 500 {
        return fail(ErrorCode::Usage, "the note of a review is at most 500 characters");
    }
    if verdict == "not-ok" && note.trim().chars().count() < 3 {
        return fail(ErrorCode::NeedsReason, "a review that says \"not-ok\" needs a note: say what is wrong");
    }
    plain_words(note, "the note of the review")?;
    if who.kind != "person" {
        return fail(ErrorCode::NotAllowed, "a review is given by a person, signing with their own key");
    }
    let Some(c) = store.change(change)? else {
        return fail(ErrorCode::Unknown, format!("there is no change {change}"));
    };
    if register.person_of(&c.author) == Some(who.person.as_str()) {
        return fail(ErrorCode::NotAllowed, "you cannot review your own change, or the change of your own AI actor or machine; another person must");
    }
    if r.why == "break-glass" && landing_mode(store, &register) == Mode::SecondPerson && !register.holders(CODE_RIGHT).contains(&who.person) {
        return fail(ErrorCode::NotAllowed, "a break-glass change of the code store is reviewed by a person who holds the code right");
    }
    let mut row = data([("verdict", Value::Text(verdict.into())), ("note", Value::Text(note.into()))]);
    let mut payload = row.clone();
    payload.insert("change".into(), id_val(change)?);
    payload.insert("at".into(), Value::Int(now));
    let body = encode_request("review", &store.id, payload)?;
    row.insert("sig".into(), Value::Bytes(signer.sign(&body).to_vec()));
    row.insert("request".into(), Value::Bytes(body));
    store.records.transaction(|tx| {
        tx.append(REVIEWS_LOG, change, &encode_event("done", now, Some(&who.id), row)?)?;
        if verdict != "ok" {
            log_act(store, "review-not-ok", now, &[&who.id], &[("change", fact(change))], &["review-not-ok"])?;
        }
        Ok(())
    })?;
    store.records.settle()?;
    Ok(verdict == "ok")
}

/// Who moves a line back or forward: a person, on a line that is open to them.
fn mover<'a>(store: &Store, register: &'a Register, signer: &KeySigner, line: &str) -> Result<(&'a RegisteredKey, bool, Line, String)> {
    orchard_core::refs::check_ref_name(line)?;
    let who = sender(store, register, &signer.key_id)?;
    if who.kind != "person" {
        return fail(ErrorCode::NotAllowed, "a line is moved back or forward by a person, signing with their own key");
    }
    check_line_is_open(store, &who.id, line)?;
    let at = line_of(store, line)?;
    let Some(head) = at.head.clone() else {
        return fail(ErrorCode::Unknown, format!("there is no line named \"{line}\""));
    };
    Ok((who, who.id == register.owner, at, head))
}

/// The undos and redos of the last hour, on every line.
fn moved_lately(store: &Store, now: i64) -> Result<i64> {
    let (mut used, mut end) = (0, store.records.head("moves")?.seq);
    while end > 0 {
        let after = (end - 500).max(0);
        let mut older = false;
        for row in store.records.range("moves", after, end - after)? {
            let m = decode_move(&row.body)?;
            match m.time {
                Some(t) if t <= now - HOUR => older = true,
                Some(_) if m.kind == "undo" || m.kind == "redo" => used += 1,
                _ => {}
            }
        }
        if older {
            break;
        }
        end = after;
    }
    Ok(used)
}

/// Moves a line back one change. Returns where it was and where it is.
pub fn undo(store: &Store, signer: &KeySigner, line: &str, now: i64) -> Result<(String, String)> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let (who, owner, at, head) = mover(store, &register, signer, line)?;
    if !owner {
        write_gate_of(store, &register, &who.id, &rules)?;
        if is_guarded(&rules, line) {
            return fail(ErrorCode::NeverAutomatic, format!("\"{line}\" is a guarded line; moving it back needs the owner's signature"));
        }
        let most = rule_num(&rules, "undo.per_hour");
        if moved_lately(store, now)? >= most {
            return fail(ErrorCode::NeverAutomatic, format!("more than {most} undos and redos in one hour need the owner's signature"));
        }
    }
    let Some(c) = store.change(&head)? else {
        return fail(ErrorCode::Unknown, format!("there is no change {head}"));
    };
    let Some(to) = c.parents.first().cloned() else {
        return fail(ErrorCode::NotAllowed, "this is the first change of the line; there is nothing before it to go back to");
    };
    store.records.transaction(|tx| {
        move_line(store, line, &at, &to, "undo", Some((signer, now)))?;
        tx.set(UNDONE_MAP, &packet_id_of_change(&store.id, line, &c)?, &id_to_bytes(&head, Some(Domain::Change))?, None)?;
        log_act(store, "undo", now, &[&who.id], &[("ref", fact(line)), ("change", fact(&head))], &["undo"])
    })?;
    store.records.settle()?;
    Ok((head, to))
}

/// Brings back what the newest undo of a line took away.
pub fn redo(store: &Store, signer: &KeySigner, line: &str, now: i64) -> Result<(String, String)> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let (who, owner, at, head) = mover(store, &register, signer, line)?;
    if !owner {
        return fail(ErrorCode::NeverAutomatic, "a redo always needs the owner's signature");
    }
    if is_guarded(&rules, line) {
        return fail(ErrorCode::NotAllowed, format!("\"{line}\" is a guarded line and is never redone; offer the change again, so that it goes through the rules of the line"));
    }
    let moves: Vec<MoveRecord> = store.records.find("moves", line)?.iter().map(|row| decode_move(&row.body)).collect::<Result<_>>()?;
    let Some(to) = undone_heads(&moves).pop() else {
        return fail(ErrorCode::NotAllowed, "there is nothing to redo on this line: nothing was undone, or new work landed since");
    };
    let Some(c) = store.change(&to)? else {
        return fail(ErrorCode::Unknown, format!("there is no change {to}"));
    };
    store.records.transaction(|tx| {
        move_line(store, line, &at, &to, "redo", Some((signer, now)))?;
        tx.del(UNDONE_MAP, &packet_id_of_change(&store.id, line, &c)?, None)?;
        log_act(store, "redo", now, &[&who.id], &[("ref", fact(line)), ("change", fact(&to))], &["redo"])
    })?;
    store.records.settle()?;
    Ok((head, to))
}
