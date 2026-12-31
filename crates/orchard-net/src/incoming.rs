//! What a store takes in from outside: the rows of a sync, and the rows of a push to its server.
//!
//! The other side may hand over anything, and reading does not check signatures again. So every
//! row is looked at before it is written, and one bad row stops all the others of the same step.
//! A signature says who made a record. It does not say that this person was allowed to. So a
//! server that takes a push asks once more: whether its own door would have let a change land
//! (its paths, sizes, secrets and edit locks too), whether the signer may give rights, close
//! folders, share, change the people of the store and change a Playbook, and whether the sender
//! may name a file. Of every signed record it asks whether its key still signed at that time.
//! Beyond that, the records of the other logs are not judged again.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use orchard_core::change::{decode_change, ChangeEntry};
use orchard_core::content::state_of;
use orchard_core::enc::{decode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::{key_id_of, verify_signature};
use orchard_core::ledger::{
    decode_event, decode_ledger_row, now_ms, read_ledger, value_to_content_id, value_to_record_id, LedgerEntry,
};
use orchard_core::packs::ObjectState;
use orchard_core::records::LogRow;
use orchard_core::refs::{decode_move, decode_ref, encode_ref, MoveRecord, RefValue};
use orchard_core::registry::Register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::Store;
use orchard_governance::allowed::check_allowed;
use orchard_governance::hidden::load_gray;
use orchard_governance::invite::INVITES_LOG;
use orchard_governance::register_of;
use orchard_governance::signing::{auditors_since, stopped_keys};
use orchard_vcs::door::was_staged;
use orchard_vcs::proposals::{proposal_of, Packet, LANDED_MAP, OPEN_MAP, PROPOSALS_LOG};
use orchard_vcs::pushed::{check_landing, check_move, check_offer, line_acts, move_aim, moves_of};
use orchard_vcs::signed::{merge_problem, move_is_signed, signed_change, MergeLook, Offered};
use orchard_work::playbooks::{check_pushed, PLAYBOOKS_LOG};
use orchard_work::runs::{check_pushed_step, RUNS_LOG};

use crate::asker::Handout;

/// The logs in which every row is a signed record (the JavaScript edition has the same list).
const LEDGER_LOGS: [&str; 32] = [
    "approvals", "notices", "named", "lines", "imports", "handover", "rights", "people", "invites", "shares", "restricted",
    "items", "reviews2", "holds", "parts", "repair", "sync", "assets", "nodes", "schema", "actors", "register", "deny",
    "workspace", "offers", "models", "sessions", "stores", "cards", "playbooks", "runs", "persons",
];

/// The key register comes first: it names the keys that signed everything else. The moves come
/// last: a change lands with the votes, the rules and the records that stand before it.
pub(crate) fn keys_first(mut logs: Vec<String>) -> Vec<String> {
    logs.retain(|l| l != "genesis");
    logs.sort_by_key(|l| match l.as_str() {
        "keys" => 0,
        "rulebook" => 1,
        "moves" => 3,
        _ => 2,
    });
    logs
}

/// Whether a row is a signed record: `[format, request, signatures, time]`.
fn is_signed_record(body: &[u8]) -> bool {
    matches!(decode(body), Ok(Value::List(l)) if matches!(l.as_slice(), [Value::Int(_), Value::Bytes(_), Value::List(_), Value::Int(_)]))
}

/// The one record that comes from a key the register does not know is the request to join: it
/// names its new key, and the invite it answers names the other one.
fn join_keys(store: &Store, ev: &LedgerEntry) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut add = |v: Option<&Value>| -> Result<()> {
        if let Some(public) = v.and_then(Value::as_bytes).filter(|b| b.len() == 32) {
            out.push((key_id_of(public)?, public.to_vec()));
        }
        Ok(())
    };
    add(ev.payload.get("key"))?;
    if let Some(id) = ev.payload.get("invite").and_then(value_to_record_id) {
        if let Some(made) = read_ledger(store, INVITES_LOG)?.into_iter().find(|e| e.id == id) {
            add(made.payload.get("invite"))?;
        }
    }
    Ok(out)
}

const UNSIGNED: &str = "carries no signature of its author. A store that an early build made has none; make it new with this version";

fn bad<T>(log: &str, row: &LogRow, why: &str) -> Result<T> {
    fail(ErrorCode::BadSignature, format!("record {} of the log {log} {why}; nothing was taken", row.seq))
}

/// The signature is a good one, and its person may not do this.
fn forbidden<T>(log: &str, row: &LogRow, why: &str) -> Result<T> {
    fail(ErrorCode::NotAllowed, format!("record {} of the log {log} {why}; nothing was taken", row.seq))
}

/// The row is a good one, but it does not follow what this store holds.
fn stale<T>(row: &LogRow, log: &str, why: &str) -> Result<T> {
    fail(ErrorCode::Stale, format!("record {} of the log {log} {why}; nothing was taken. Fetch first, then try again", row.seq))
}

/// A signed record is taken only when it was made for this store and every signature under it
/// verifies with a key of the register.
fn check_record(store: &Store, register: &Register, log: &str, row: &LogRow) -> Result<()> {
    let ev = decode_ledger_row(row)?;
    if ev.store != store.id {
        return bad(log, row, "was made for another store");
    }
    let joining = if log == INVITES_LOG && ev.kind == "join-ask" { join_keys(store, &ev)? } else { vec![] };
    let public = |id: &str| {
        let known = register.get(id).map(|k| k.public_key.to_vec());
        known.or_else(|| joining.iter().find(|(k, _)| k == id).map(|(_, p)| p.clone()))
    };
    if ev.sigs.is_empty() || !ev.sigs.iter().all(|(id, sig)| public(id).is_some_and(|p| verify_signature(&p, &ev.body, sig))) {
        return bad(log, row, "has a signature that does not verify");
    }
    Ok(())
}

/// Votes, reviews, hides and the steps of a release are events that hold the signed request
/// they come from. The signature has to verify, and the request has to ask for what the row says.
fn check_event(store: &Store, register: &Register, log: &str, row: &LogRow) -> Result<()> {
    let ev = decode_event(&row.body)?;
    let kinds: &[&str] = match (log, ev.kind.as_str()) {
        ("proposals", "vote") => &["vote"],
        ("reviews", "done") => &["review"],
        // The packet of a proposal is signed by its author, as the change will be.
        ("proposals", "open" | "revise") => {
            let packet = ev.data.get("packet").and_then(Value::as_bytes).unwrap_or_default();
            let Some(offer) = Offered::of_event(&row.key, &ev) else { return bad(log, row, UNSIGNED) };
            let by = |who: &str| offer.is_by(&store.id, register, who, packet) && Packet::decode(packet).is_ok_and(|p| p.author == who);
            return if ev.who.as_deref().is_some_and(by) { Ok(()) } else { bad(log, row, "has a signature that does not verify") };
        }
        // What the store itself writes down about a proposal or a review is not signed.
        ("proposals" | "reviews", _) => return Ok(()),
        ("gray", "hide") => &["hide", "sweep"],
        ("gray", "ask") => &["purge-ask"],
        ("gray", "purge") => &["purge"],
        ("gray", "drop") => &["secret-drop"],
        ("publish", "release") => &["publish-release"],
        ("publish", "approve" | "third") => &["publish-approve"],
        ("publish", "withdraw") => &["publish-withdraw"],
        ("releases", "release") => &["release"],
        ("cleanup", "clean-up") => &["clean-up"],
        _ => return bad(log, row, "is of an unknown kind"),
    };
    let request = ev.data.get("request").and_then(Value::as_bytes).unwrap_or_default();
    let signed = |id: &str, sig: Option<&Value>| {
        let key = register.get(id).filter(|k| sig.and_then(Value::as_bytes).is_some_and(|s| verify_signature(&k.public_key, request, s)));
        key.map(|k| k.person.clone())
    };
    let ok = if ev.kind == "drop" {
        // A sealed secret is dropped by two persons.
        let pairs = ev.data.get("sigs").and_then(Value::as_list).unwrap_or_default();
        let who: Option<std::collections::BTreeSet<String>> = pairs
            .iter()
            .map(|p| p.as_list().and_then(|p| signed(p.first()?.as_str()?, p.get(1))))
            .collect();
        who.is_some_and(|w| w.len() >= 2)
    } else {
        ev.who.as_deref().is_some_and(|w| signed(w, ev.data.get("sig")).is_some())
    };
    if !ok {
        return bad(log, row, "has a signature that does not verify");
    }

    let Ok(Value::List(parts)) = decode(request) else { return bad(log, row, "holds a request that is not readable") };
    let [Value::Int(_), Value::Text(kind), Value::Bytes(made_for), Value::Map(asked)] = parts.as_slice() else {
        return bad(log, row, "holds a request that is not readable");
    };
    if !kinds.contains(&kind.as_str()) {
        return bad(log, row, "holds a signed request for something else");
    }
    if id_from_bytes(made_for, Some(Domain::Record)).ok().as_deref() != Some(store.id.as_str()) {
        return bad(log, row, "was made for another store");
    }
    let is_key = |v: &Value, domain: Domain| v.as_bytes().and_then(|b| id_from_bytes(b, Some(domain)).ok()).as_deref() == Some(row.key.as_str());
    let names = |field: &str, domain: Domain| asked.get(field).is_some_and(|v| is_key(v, domain));
    let own = match kind.as_str() {
        "vote" => names("proposal", Domain::Proposal),
        "review" => names("change", Domain::Change),
        "hide" | "purge-ask" | "purge" => names("content", Domain::Content),
        "secret-drop" => asked.get("seq").and_then(Value::as_i64).is_some_and(|n| row.key == format!("secret-{n}")),
        "publish-withdraw" => names("release", Domain::Record),
        "publish-approve" => asked.get("releases").and_then(Value::as_list).is_some_and(|l| l.iter().any(|v| is_key(v, Domain::Record))),
        "publish-release" | "clean-up" => id_of(Domain::Record, request) == row.key,
        "release" => asked.get("packet").and_then(Value::as_bytes).is_some_and(|p| id_of(Domain::Proposal, p) == row.key),
        // A sweep names a line and its days, and hides many contents.
        _ => true,
    };
    // What a reader takes from the row itself must be what was signed.
    let said: &[&str] = match kind.as_str() {
        "vote" => &["packet", "version", "round", "verdict"],
        "review" => &["verdict"],
        "purge" => &["ask"],
        _ => &[],
    };
    let also: &[&str] = if log == "publish" { &["ref", "path", "kind", "content", "batch", "not_before"] } else { &[] };
    let same = |f: &str, a: &Value, b: &Value| a == b || (f == "content" && value_to_content_id(a) == value_to_content_id(b));
    let true_to_it = said.iter().all(|f| asked.contains_key(*f) && asked.get(*f) == ev.data.get(*f))
        && also.iter().all(|f| match (asked.get(*f), ev.data.get(*f)) {
            (Some(a), Some(b)) => same(f, a, b),
            _ => true,
        });
    if !own || !true_to_it {
        return bad(log, row, "says something else than its signed request");
    }
    Ok(())
}

/// Who signed a row, and at what time. A change and a move are asked elsewhere, by the rules of
/// their line; what the program itself writes down has no signer.
fn signers_of(log: &str, row: &LogRow) -> Result<Vec<(String, i64)>> {
    if is_signed_record(&row.body) {
        let ev = decode_ledger_row(row)?;
        return Ok(ev.sigs.into_iter().map(|(id, _)| (id, ev.time.max(ev.at))).collect());
    }
    match log {
        "keys" => {
            let Ok(Value::List(l)) = decode(&row.body) else { return Ok(vec![]) };
            let [_, _, _, Value::List(sigs), Value::Int(time)] = l.as_slice() else { return Ok(vec![]) };
            let key = |s: &Value| id_from_bytes(s.as_list()?.first()?.as_bytes()?, Some(Domain::Key)).ok();
            Ok(sigs.iter().filter_map(key).map(|k| (k, *time)).collect())
        }
        "proposals" | "reviews" | "gray" | "publish" | "releases" | "cleanup" => {
            let ev = decode_event(&row.body)?;
            let pairs = ev.data.get("sigs").and_then(Value::as_list).unwrap_or_default();
            let two = pairs.iter().filter_map(|p| p.as_list()?.first()?.as_str().map(ToString::to_string));
            let one = ev.who.clone().filter(|_| ev.data.contains_key("sig"));
            Ok(two.chain(one).map(|k| (k, ev.time)).collect())
        }
        _ => Ok(vec![]),
    }
}

/// Takes rows in, one after the other, within one step of the records
/// (`store.records.transaction`): when one of them is refused, none was taken.
pub(crate) struct Taking<'a> {
    store: &'a Store,
    register: Option<Register>,
    /// This is a server that takes a push, and not a store that fetches from its server: what
    /// the sender is given, and their key.
    pushed: Option<(Arc<Handout>, Option<String>)>,
    /// The keys that sign nothing more, for a push: since when, and why.
    stopped: BTreeMap<String, (i64, String)>,
    /// The keys of the auditors, for a push: since when.
    auditors: BTreeMap<String, i64>,
    /// The moves of the lines met so far, and the changes that landed there.
    lines: HashMap<String, (Vec<MoveRecord>, HashSet<String>)>,
    /// The files of the proposals that their author, or the builder of an AI author, sends. The
    /// server remembers it: whoever votes has to know that the author had the file.
    pub(crate) sent: Vec<(String, String)>,
}

impl<'a> Taking<'a> {
    pub(crate) fn new(store: &'a Store) -> Self {
        Self { store, register: None, pushed: None, stopped: BTreeMap::new(), auditors: BTreeMap::new(), lines: HashMap::new(), sent: Vec::new() }
    }

    /// For a push to a server: every row is also asked what the server itself would have asked.
    pub(crate) fn pushed(store: &'a Store, given: Arc<Handout>, sender: Option<&str>) -> Result<Self> {
        Ok(Self { pushed: Some((given, sender.map(ToString::to_string))), stopped: stopped_keys(store)?, auditors: auditors_since(store)?, ..Self::new(store) })
    }

    /// A key that was taken back signs nothing more, nor does a key of a builder who was switched
    /// off, nor that of the auditor, who only takes the own key back. What they signed before that
    /// time still goes over with the push of somebody else.
    fn signed_in_time(&self, log: &str, row: &LogRow) -> Result<()> {
        for (key, time) in signers_of(log, row)? {
            if let Some((_, why)) = self.stopped.get(&key).filter(|(since, _)| time > *since) {
                return forbidden(log, row, &format!("was not allowed: {why}"));
            }
            if log != "keys" && self.auditors.get(&key).is_some_and(|since| time > *since) {
                return forbidden(log, row, "was not allowed: it is signed with the key of the auditor, who changes nothing");
            }
        }
        Ok(())
    }

    /// Nobody gets a closed file by naming its id at a place that they may read.
    fn may_name(&self, log: &str, row: &LogRow, entries: &[ChangeEntry]) -> Result<()> {
        let Some((given, sender)) = &self.pushed else { return Ok(()) };
        for e in entries {
            let Some(h) = e.hash.as_deref() else { continue };
            if !given.may_know(self.store, h)? && !sender.as_deref().map_or(Ok(false), |k| was_staged(self.store, k, h))? {
                return forbidden(log, row, &format!("names a content that you have not sent and may not read: \"{}\"", e.path));
            }
        }
        Ok(())
    }

    /// Looks at one row. The rows of the log `keys` come before all others.
    pub(crate) fn check(&mut self, log: &str, row: &LogRow) -> Result<()> {
        if matches!(log, "keys" | "rulebook") {
            return Ok(()); // looked at as a whole, in `done`
        }
        if self.register.is_none() {
            self.register = Some(register_of(self.store)?);
        }
        let Some(register) = &self.register else { return Ok(()) };
        if is_signed_record(&row.body) {
            return check_record(self.store, register, log, row);
        }
        match log {
            _ if LEDGER_LOGS.contains(&log) => bad(log, row, "is not a signed record"),
            "proposals" | "reviews" | "gray" | "publish" | "releases" | "cleanup" => check_event(self.store, register, log, row),
            "changes" => {
                let c = decode_change(&row.body)?;
                if c.id != row.key {
                    return bad(log, row, "does not hash to its id");
                }
                if !c.extra.contains_key("s") {
                    return bad(log, row, UNSIGNED);
                }
                signed_change(&self.store.id, register, &c).map_or_else(|why| bad(log, row, &format!("is the change {}, which {why}", c.id)), |_| Ok(()))
            }
            "moves" if decode_move(&row.body)?.ref_name != row.key => bad(log, row, "is filed under another line"),
            _ => Ok(()),
        }
    }

    pub(crate) fn take(&mut self, log: &str, seq: i64, key: &str, body: &[u8]) -> Result<()> {
        let row = LogRow { seq, key: key.to_string(), body: body.to_vec(), chain: Default::default() };
        self.check(log, &row)?;
        // A good record sent a second time would undo what came after it.
        if LEDGER_LOGS.contains(&log) && self.store.records.last(log, key)?.is_some() {
            return bad(log, &row, "stands in this log already");
        }
        if self.pushed.is_some() && is_signed_record(body) {
            let ev = decode_ledger_row(&row)?;
            let asked = match log {
                PLAYBOOKS_LOG => check_pushed(self.store, &ev),
                RUNS_LOG => check_pushed_step(self.store, &ev),
                _ => check_allowed(self.store, log, &ev),
            };
            asked.or_else(|e| match e.code {
                ErrorCode::NotAllowed => forbidden(log, &row, &format!("was not allowed: {}", e.message)),
                _ => Err(e),
            })?;
        }
        self.signed_in_time(log, &row)?;
        match log {
            "changes" => {
                self.fits_change(&row)?;
                self.may_name(log, &row, &decode_change(body)?.entries)?;
            }
            PROPOSALS_LOG => {
                let ev = decode_event(body)?;
                let offers = matches!(ev.kind.as_str(), "open" | "revise");
                let packet = ev.data.get("packet").filter(|_| offers).and_then(Value::as_bytes).map(Packet::decode).transpose()?;
                if let Some(p) = packet {
                    self.may_name(log, &row, &p.entries)?;
                    if self.pushed.is_some() {
                        check_offer(self.store, &p, ev.time, now_ms()).or_else(|e| match e.code {
                            ErrorCode::NotAllowed => forbidden(log, &row, &format!("is an offer that {}", e.message)),
                            _ => Err(e),
                        })?;
                    }
                    let person = |key: &str| self.register.as_ref().and_then(|r| r.person_of(key));
                    let sender = self.pushed.as_ref().and_then(|(_, key)| key.as_deref()).and_then(person);
                    if sender.is_some() && sender == person(&p.author) {
                        self.sent.extend(p.entries.into_iter().filter_map(|e| Some((p.author.clone(), e.hash?))));
                    }
                }
            }
            "moves" => {
                let m = decode_move(&row.body)?;
                if !self.lines.contains_key(key) {
                    let old = moves_of(self.store, key)?;
                    let landed = old.iter().filter(|m| m.kind == "land").filter_map(|m| m.to.clone()).collect();
                    self.lines.insert(key.to_string(), (old, landed));
                }
                // Somebody else was first with a landing: that is said before anything else.
                let at = self.fits_line(&row, &m);
                if m.kind != "land" || at.is_ok() {
                    self.may_move(&row, &m)?;
                }
                self.store.records.set("refs", key, &encode_ref(m.to.as_deref(), at? + 1)?, None)?;
                if let Some((old, landed)) = self.lines.get_mut(key) {
                    landed.extend(m.to.clone().filter(|_| m.kind == "land"));
                    old.push(m);
                }
            }
            _ => {}
        }
        self.store.records.append(log, key, body)?;
        if log == PROPOSALS_LOG {
            self.list_proposal(&row)?;
        }
        Ok(())
    }

    /// Keeps the lists of the proposals that wait and that landed, as the door does when it
    /// writes such a row itself.
    fn list_proposal(&self, row: &LogRow) -> Result<()> {
        let records = &self.store.records;
        let Some(p) = proposal_of(self.store, &row.key)? else { return Ok(()) };
        if p.state == "held" {
            if records.get(OPEN_MAP, &p.id)?.is_none() {
                records.set(OPEN_MAP, &p.id, &[], None)?;
            }
            return Ok(());
        }
        if records.get(OPEN_MAP, &p.id)?.is_some() {
            records.del(OPEN_MAP, &p.id, None)?;
        }
        if let Some(change) = p.change.filter(|c| p.state == "landed" && self.has_change(c).unwrap_or(false)) {
            if records.get(LANDED_MAP, &p.id)?.is_none() {
                records.set(LANDED_MAP, &p.id, &id_to_bytes(&change, Some(Domain::Change))?, Some(0))?;
            }
        }
        Ok(())
    }

    fn has_change(&self, id: &str) -> Result<bool> {
        Ok(self.store.records.last("changes", id)?.is_some())
    }

    /// A change is taken once, and only after the changes it is built on.
    fn fits_change(&self, row: &LogRow) -> Result<()> {
        if self.has_change(&row.key)? {
            return stale(row, "changes", "is in this store already");
        }
        for parent in &decode_change(&row.body)?.parents {
            if !self.has_change(parent)? {
                return stale(row, "changes", &format!("is built on {parent}, which this store does not have"));
            }
        }
        Ok(())
    }

    /// A change lands with its files. What was purged is in no store any more.
    fn has_files(&self, row: &LogRow, entries: &[ChangeEntry]) -> Result<()> {
        for e in entries {
            let Some(h) = e.hash.as_deref() else { continue };
            if state_of(&self.store.files, h)? == ObjectState::Absent && load_gray(self.store)?.get(h).is_none_or(|g| g.state != "purged") {
                return bad("moves", row, &format!("lands a change without its file \"{}\"", e.path));
            }
        }
        Ok(())
    }

    /// Whether the person that a move names may move this line: with their signature, to where
    /// such a move goes. A landing is asked about its change.
    fn may_move(&self, row: &LogRow, m: &MoveRecord) -> Result<()> {
        let store = self.store;
        let no = |why: &str| bad("moves", row, &format!("is a move of \"{}\" that {why}", row.key));
        let judged = |asked: Result<()>| match asked {
            Err(e) if !matches!(e.code, ErrorCode::Busy | ErrorCode::Fault | ErrorCode::Damaged) => no(&e.message),
            other => other,
        };
        let (Some(register), Some((before, landed))) = (&self.register, self.lines.get(&m.ref_name)) else {
            return fail(ErrorCode::Fault, "a move is looked at before its line was read");
        };
        let from = before.last().and_then(|m| m.to.as_deref());
        match m.kind.as_str() {
            "land" => {
                let Some(c) = m.to.as_deref().map(|to| store.change(to)).transpose()?.flatten() else {
                    return stale(row, "moves", "lands a change that this store does not have");
                };
                let signed = match signed_change(&store.id, register, &c) {
                    Ok(signed) if signed.packet.line == m.ref_name => signed,
                    Ok(_) => return no("lands a change signed for another line"),
                    Err(why) => return no(&format!("lands a change that {why}")),
                };
                if landed.contains(&c.id) {
                    return no("lands a change a second time");
                }
                let mut merged = false;
                if signed.rebased {
                    match merge_problem(store, &c, &signed.packet)? {
                        MergeLook::Good { merged: m } => merged = m,
                        MergeLook::Wrong(why) => return no(&format!("lands a change that {why}")),
                        MergeLook::NotHere if self.pushed.is_some() => return no("lands a merged text whose parts are not here"),
                        MergeLook::NotHere => {}
                    }
                }
                if self.pushed.is_some() {
                    self.has_files(row, &c.entries)?;
                    judged(check_landing(store, &m.ref_name, &c, &signed, merged, now_ms()))?;
                }
            }
            "undo" | "redo" => {
                if !move_is_signed(&store.id, register, m, from) {
                    return no("is not signed by the person it names");
                }
                let parent = from.map(|f| self.parent(f)).transpose()?.flatten();
                if move_aim(m, before, parent) != m.to {
                    return no("does not go where such a move goes");
                }
                if self.pushed.is_some() {
                    judged(check_move(store, m, from, now_ms()))?;
                }
            }
            "create" | "drop" => {
                let nth = before.iter().filter(|m| m.kind == "create" || m.kind == "drop").count();
                if !line_acts(store, &m.ref_name)?.get(nth).is_some_and(|a| a.is_of(m)) {
                    return no("has no signed record of the person it names");
                }
                if (m.kind == "create") != from.is_none() || (m.kind == "create") != m.to.is_some() {
                    return no("does not start or end the line");
                }
                if self.pushed.is_some() {
                    judged(check_move(store, m, from, now_ms()))?;
                }
            }
            kind => return no(&format!("is of the kind \"{kind}\", which nobody signs")),
        }
        Ok(())
    }

    /// The place of a line is never taken over from the other side. It follows from the moves
    /// this store holds, and each move has to fit the place the line has here.
    /// Gives how many moves the line had.
    fn fits_line(&self, row: &LogRow, m: &MoveRecord) -> Result<i64> {
        let at = match self.store.records.get("refs", &m.ref_name)? {
            Some((v, _)) => decode_ref(&v)?,
            None => RefValue { target: None, moves: 0 },
        };
        if let Some(to) = &m.to {
            if !self.has_change(to)? {
                return stale(row, "moves", &format!("moves a line to {to}, which this store does not have"));
            }
            if let Some(from) = &at.target {
                let fits = match m.kind.as_str() {
                    "land" | "import" => self.parent(to)?.as_ref() == Some(from),
                    "undo" => self.built_on(from, to)?,
                    "redo" | "forward" => self.built_on(to, from)?,
                    _ => true,
                };
                if !fits {
                    return stale(row, "moves", &format!("does not fit the line \"{}\" as it stands in this store", m.ref_name));
                }
            }
        }
        Ok(at.moves)
    }

    fn parent(&self, id: &str) -> Result<Option<String>> {
        Ok(self.store.change(id)?.and_then(|c| c.parents.into_iter().next()))
    }

    /// Whether `old` comes before `new` on the line of first parents.
    fn built_on(&self, new: &str, old: &str) -> Result<bool> {
        let mut at = self.parent(new)?;
        while let Some(id) = at {
            if id == old {
                return Ok(true);
            }
            at = self.parent(&id)?;
        }
        Ok(false)
    }

    /// The register and the rule book carry their own signatures, checked as a whole.
    pub(crate) fn done(self) -> Result<()> {
        load_checked_rules(&self.store.records, &self.store.id, &register_of(self.store)?).map(|_| ())
    }
}
