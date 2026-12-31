//! Making a change to offer: from the work on another line, or as the undo of one change.
//! Also here: what a person is shown of a proposal.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::change::{ChangeEntry, FileMode};
use orchard_core::content::put_bytes;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::get_text_content;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::secrets::{scan_and_mask_for, Accepted};
use orchard_core::store::{Store, StoreWriteLock};
use orchard_core::registry::Register;
use orchard_governance::gate::{read_gate, ReadGate, Told};
use orchard_governance::register_of;
use serde::Serialize;

use crate::checks::Files;
use crate::door::{check_line_is_open, count_votes, head_of, lands_as_revert, note_staged, propose_in, revise_in, Answer};
use crate::proposals::{all_proposals, open_proposals, proposal_of, Conflict, Offer, Packet, Proposal, Tally};
use crate::rebase::{first_parents, is_on_line};
use crate::reviews::{open_reviews, overdue_of, Owed};
use crate::work::{diff_of_offer, DiffFile};

/// Stores the reason of a change, without the secrets in it.
pub(crate) fn put_reason(store: &mut Store, text: &str, accepted: &Accepted) -> Result<String> {
    let text = text.trim();
    if text.is_empty() {
        return fail(ErrorCode::NoReason, "the change gives no reason");
    }
    put_bytes(&mut store.files, &scan_and_mask_for(text.as_bytes(), accepted).masked)
}

fn accepted_of(store: &Store) -> Result<Accepted> {
    let rules = load_checked_rules(&store.records, &store.id, &register_of(store)?)?;
    Ok(Accepted::of(&store.id, &rules))
}

/// The entries of a change that turns the files `from` into the files `to`.
fn entries_between(from: &Files, to: &Files) -> Vec<ChangeEntry> {
    let paths: BTreeSet<&String> = from.keys().chain(to.keys()).collect();
    let entry = |path: &String| {
        let (a, b) = (from.get(path), to.get(path));
        let same = a.map(|f| (&f.hash, f.mode)) == b.map(|f| (&f.hash, f.mode));
        (!same).then(|| ChangeEntry {
            path: path.clone(),
            hash: b.map(|f| f.hash.clone()),
            mode: b.and_then(|f| FileMode::from_u64(f.mode)).unwrap_or(FileMode::File),
        })
    };
    paths.into_iter().filter_map(entry).collect()
}

/// The files are in the store already. The key vouches for those that it may read.
fn vouch(store: &Store, signer: &KeySigner, entries: &[ChangeEntry], reason: &str) -> Result<()> {
    let gate = read_gate(store, Some(signer))?;
    let known = entries.iter().filter(|e| gate.may(&e.path)).filter_map(|e| e.hash.as_deref());
    note_staged(store, &signer.key_id, known.chain([reason]))
}

fn head_or_unknown(store: &Store, signer: &KeySigner, line: &str) -> Result<String> {
    orchard_core::refs::check_ref_name(line)?;
    check_line_is_open(store, &signer.key_id, line)?;
    match head_of(store, line)? {
        Some(h) => Ok(h),
        None => fail(ErrorCode::Unknown, format!("there is no line named \"{line}\"")),
    }
}

/// Offers the work of the line `from` for the line `to`. `emergency`: the typed reason of a
/// break-glass change.
pub fn offer_line(store: &mut Store, signer: &KeySigner, from: &str, to: &str, reason: &str, emergency: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    orchard_core::refs::check_ref_name(to)?;
    let from_head = head_or_unknown(store, signer, from)?;
    let to_head = head_of(store, to)?;
    let mut extra = BTreeMap::new();
    if emergency.is_some() {
        extra.insert("k".to_string(), Value::Text("break-glass".into()));
    }
    let base = match &to_head {
        // A line that is not there yet starts at the head of the line the work comes from.
        None => from_head.clone(),
        Some(head) if emergency.is_some() => head.clone(),
        Some(head) => {
            let on_source = first_parents(store, Some(&from_head)).map(|c| Ok(c?.id)).collect::<Result<BTreeSet<String>>>()?;
            let shared = first_parents(store, Some(head)).find_map(|c| c.map(|c| on_source.contains(&c.id).then_some(c.id)).transpose()).transpose()?;
            match shared {
                Some(b) => b,
                None => return fail(ErrorCode::Usage, format!("the lines \"{from}\" and \"{to}\" share no change, so the door could not put them together. Offer the work on \"{to}\" itself: check out \"{to}\", put your files in, and read them in with --line {to}")),
            }
        }
    };
    let entries = if to_head.is_none() { vec![] } else { entries_between(&store.files_at(Some(&base))?, &store.files_at(Some(&from_head))?) };
    if entries.is_empty() && to_head.is_some() {
        return fail(ErrorCode::NoChange, format!("\"{from}\" holds nothing that \"{to}\" does not have already"));
    }
    let accepted = accepted_of(store)?;
    let reason = put_reason(store, reason, &accepted)?;
    vouch(store, signer, &entries, &reason)?;
    let packet = Packet::new(&store.id, Offer { line: to, base: Some(&base), author: &signer.key_id, reason: &reason, entries, extra, scheduled: false })?;
    propose_in(store, signer, &packet, emergency, now)
}

/// Puts what a line holds now in the place of a proposal that waits.
pub fn revise_from_line(store: &mut Store, signer: &KeySigner, id: &str, from: &str, reason: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let Some(p) = proposal_of(store, id)? else {
        return fail(ErrorCode::Unknown, format!("there is no proposal {id}"));
    };
    let from_head = head_or_unknown(store, signer, from)?;
    let base = p.packet.base.clone();
    let entries = entries_between(&store.files_at(base.as_deref())?, &store.files_at(Some(&from_head))?);
    if entries.is_empty() {
        return fail(ErrorCode::NoChange, format!("\"{from}\" holds nothing that the proposal was built on does not have already"));
    }
    let reason = match reason {
        Some(r) => {
            let accepted = accepted_of(store)?;
            put_reason(store, r, &accepted)?
        }
        None => p.packet.reason.clone(),
    };
    vouch(store, signer, &entries, &reason)?;
    let mut extra = p.packet.extra.clone();
    extra.remove("k");
    let packet = Packet::new(&store.id, Offer { line: &p.packet.line, base: base.as_deref(), author: &signer.key_id, reason: &reason, entries, extra, scheduled: p.packet.scheduled })?;
    revise_in(store, signer, id, &packet, now)
}

/// Offers the undo of one change as a new change. It waits for votes like every other change.
/// One case lands at once: the owner listed `revert` in the setting `land.machine_checked`,
/// and the undo brings back exactly an earlier state of the line that another person looked
/// at. Then it is built on the head of the line and marked as a revert, and the door checks
/// by itself that the mark is true.
pub fn revert_change(store: &mut Store, signer: &KeySigner, change: &str, line: &str, reason: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let head = head_or_unknown(store, signer, line)?;
    let Some(c) = store.change(change)? else {
        return fail(ErrorCode::Unknown, format!("there is no change {change}"));
    };
    if !is_on_line(store, Some(&head), change)? {
        return fail(ErrorCode::Usage, format!("the change {change} is not in the history of \"{line}\" (its first parents); a revert undoes a change of the line it lands on"));
    }
    if c.parents.len() > 1 {
        return fail(ErrorCode::Usage, format!("the change {change} is a merge; undoing a merge is not offered (undo the changes it brought in one by one)"));
    }
    if c.entries.is_empty() {
        return fail(ErrorCode::NoChange, format!("the change {change} touches no file; there is nothing to undo"));
    }
    let before = store.files_at(c.parents.first().map(String::as_str))?;
    let was = |e: &ChangeEntry| {
        let f = before.get(&e.path);
        ChangeEntry { path: e.path.clone(), hash: f.map(|f| f.hash.clone()), mode: f.and_then(|f| FileMode::from_u64(f.mode)).unwrap_or(FileMode::File) }
    };
    let entries: Vec<ChangeEntry> = c.entries.iter().map(was).collect();
    let accepted = accepted_of(store)?;
    let words = reason.map(str::trim).filter(|r| !r.is_empty()).map_or_else(|| format!("Undo the change {change}"), ToString::to_string);
    let reason = put_reason(store, &words, &accepted)?;
    vouch(store, signer, &entries, &reason)?;
    // On the head of the line the undo is exact when nobody touched these files since.
    let now_there = store.files_at(Some(&head))?;
    let untouched = c.entries.iter().all(|e| now_there.get(&e.path).map(|f| (&f.hash, f.mode)) == e.hash.as_ref().map(|h| (h, e.mode as u64)));
    let checked = untouched && lands_as_revert(store, &signer.key_id, line, &head, &entries)?;
    let extra = if checked { BTreeMap::from([("k".to_string(), Value::Text("revert".into()))]) } else { BTreeMap::new() };
    let packet = Packet::new(&store.id, Offer { line, base: Some(if checked { &head } else { change }), author: &signer.key_id, reason: &reason, entries, extra, scheduled: false })?;
    propose_in(store, signer, &packet, None, now)
}

#[derive(Debug, Clone, Serialize)]
pub struct VoteView {
    pub by: String,
    pub key: String,
    pub verdict: String,
    pub version: i64,
    pub round: i64,
    pub note: String,
    pub time: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProposalView {
    pub proposal: String,
    pub state: String,
    pub line: String,
    pub by: String,
    /// The name of the AI actor that made it. `by` is then the person behind it.
    pub actor: Option<String>,
    pub reason: Option<String>,
    pub files: usize,
    pub version: i64,
    pub round: i64,
    pub deadline: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tally: Option<Tally>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
    pub change: Option<String>,
    pub why: Option<String>,
    #[serde(rename = "builtOn")]
    pub built_on: Option<String>,
    pub paths: Vec<String>,
    pub votes: Vec<VoteView>,
    /// The reason and the notes are not told, because the proposal also touches files that the
    /// reader may not read.
    #[serde(rename = "reasonClosed", skip_serializing_if = "std::ops::Not::not")]
    pub reason_closed: bool,
    /// The changed lines, when one proposal is shown.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<DiffFile>,
}

fn told(register: &Register, gate: &ReadGate, author: &str, entries: &[ChangeEntry]) -> Told {
    gate.told(author, register.person_of(author), entries.iter().map(|e| e.path.as_str()))
}

fn view(store: &Store, p: &Proposal, gate: &ReadGate) -> Result<ProposalView> {
    let register = register_of(store)?;
    let told = told(&register, gate, &p.packet.author, &p.packet.entries);
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let person = |key: &str| register.person_of(key).unwrap_or(key).to_string();
    let vote = |v: &crate::proposals::Vote| VoteView { by: person(&v.voter), key: v.voter.clone(), verdict: v.verdict.clone(), version: v.version, round: v.round, note: if told.all { v.note.clone() } else { String::new() }, time: v.time };
    Ok(ProposalView {
        proposal: p.id.clone(),
        state: p.state.clone(),
        line: p.packet.line.clone(),
        by: person(&p.packet.author),
        actor: register.actor_of(&p.packet.author).map(String::from),
        reason: get_text_content(store, &p.packet.reason).filter(|_| told.all),
        files: told.files,
        version: p.version,
        round: p.round,
        deadline: p.deadline.filter(|_| p.state == "held"),
        tally: (p.state == "held").then(|| count_votes(store, &register, &rules, p)),
        conflicts: if p.state == "conflict" { p.conflicts.iter().filter(|c| c.path.is_empty() || gate.may(&c.path)).cloned().collect() } else { vec![] },
        change: p.change.clone(),
        why: p.why.clone(),
        built_on: p.packet.base.clone(),
        paths: p.packet.entries.iter().map(|e| e.path.clone()).filter(|f| gate.may(f)).collect(),
        votes: p.votes.iter().map(vote).collect(),
        reason_closed: !told.all,
        diff: vec![],
    })
}

pub fn proposal_show(store: &Store, id: &str) -> Result<ProposalView> {
    proposal_show_for(store, id, &ReadGate::open())
}

/// One proposal with its changed lines, of the files that the reader may read.
pub fn proposal_show_for(store: &Store, id: &str, gate: &ReadGate) -> Result<ProposalView> {
    let Some(p) = proposal_of(store, id)? else {
        return fail(ErrorCode::Unknown, format!("there is no proposal {id}"));
    };
    if !told(&register_of(store)?, gate, &p.packet.author, &p.packet.entries).any {
        return fail(ErrorCode::NotAllowed, "your key may read none of the files this proposal touches");
    }
    let mut v = view(store, &p, gate)?;
    v.diff = diff_of_offer(store, p.packet.base.as_deref(), &p.packet.entries, gate)?;
    Ok(v)
}

#[derive(Debug, Clone, Serialize)]
pub struct OwedView {
    #[serde(flatten)]
    pub owed: Owed,
    pub overdue: bool,
}

/// What waits: proposals that wait for votes, those in conflict, and the reviews owed.
#[derive(Debug, Clone, Serialize)]
pub struct Waiting {
    pub proposals: Vec<ProposalView>,
    pub reviews: Vec<OwedView>,
}

pub fn proposal_list(store: &Store, now: i64) -> Result<Waiting> {
    proposal_list_for(store, now, &ReadGate::open())
}

/// What touches no file for the reader is not listed.
pub fn proposal_list_for(store: &Store, now: i64, gate: &ReadGate) -> Result<Waiting> {
    let register = register_of(store)?;
    let mut list = open_proposals(store)?;
    list.extend(all_proposals(store)?.into_iter().filter(|p| p.state == "conflict"));
    list.retain(|p| told(&register, gate, &p.packet.author, &p.packet.entries).any);
    let mut reviews = Vec::new();
    for owed in open_reviews(store, &register)? {
        if store.change(&owed.change)?.is_some_and(|c| !told(&register, gate, &c.author, &c.entries).any) {
            continue;
        }
        let overdue = overdue_of(store, &register, &owed.person, now)?.iter().any(|o| o.change == owed.change);
        reviews.push(OwedView { owed, overdue });
    }
    Ok(Waiting { proposals: list.iter().map(|p| view(store, p, gate)).collect::<Result<_>>()?, reviews })
}

/// One file of an offer that comes without a working folder. No content: it is deleted.
pub struct OfferedFile {
    pub path: String,
    pub content: Option<Vec<u8>>,
    pub exec: bool,
}

/// Offers files given one by one, as the tool of an AI actor does. `from`: the line or the
/// change that the work is built on; without it, where the line stands now.
pub fn offer_files(store: &mut Store, signer: &KeySigner, line: &str, files: Vec<OfferedFile>, reason: &str, from: Option<&str>, now: i64) -> Result<Answer> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    orchard_core::refs::check_ref_name(line)?;
    check_line_is_open(store, &signer.key_id, line)?;
    let base = match from {
        Some(v) => {
            check_line_is_open(store, &signer.key_id, v)?;
            Some(crate::work::resolve_version(store, v)?)
        }
        None => head_of(store, line)?,
    };
    let rules = load_checked_rules(&store.records, &store.id, &register_of(store)?)?;
    let accepted = Accepted::of(&store.id, &rules);
    let hold = matches!(rules.get("secrets.mode").and_then(Value::as_str), Some("hold" | "block"));
    let at_base = store.files_at(base.as_deref())?;
    let mut entries = Vec::new();
    for f in files {
        orchard_core::paths::split_path(&f.path)?;
        let mode = if f.exec { FileMode::Exec } else { FileMode::File };
        let Some(bytes) = f.content else {
            entries.push(ChangeEntry { path: f.path, hash: None, mode: FileMode::File });
            continue;
        };
        let scan = scan_and_mask_for(&bytes, &accepted);
        if hold && !scan.findings.is_empty() {
            return fail(ErrorCode::Secret, format!("a secret was found in \"{}\" (line {}); nothing was stored", f.path, scan.findings[0].line));
        }
        let id = orchard_core::content::content_id_of(&scan.masked)?;
        if store.records.last("gray", &id)?.is_some() {
            return fail(ErrorCode::HiddenContent, format!("the content of \"{}\" is hidden and is not taken in again", f.path));
        }
        if at_base.get(&f.path).is_some_and(|o| o.hash == id && o.mode == mode as u64) {
            continue;
        }
        put_bytes(&mut store.files, &scan.masked)?;
        entries.push(ChangeEntry { path: f.path, hash: Some(id), mode });
    }
    if entries.is_empty() {
        return fail(ErrorCode::NoChange, "the offer changes nothing of the files that it is built on");
    }
    let reason = put_reason(store, reason, &accepted)?;
    note_staged(store, &signer.key_id, entries.iter().filter_map(|e| e.hash.as_deref()).chain([reason.as_str()]))?;
    let packet = Packet::new(&store.id, Offer { line, base: base.as_deref(), author: &signer.key_id, reason: &reason, entries, extra: BTreeMap::new(), scheduled: false })?;
    propose_in(store, signer, &packet, None, now)
}
