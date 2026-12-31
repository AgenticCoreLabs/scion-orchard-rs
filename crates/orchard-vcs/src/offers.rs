//! What AI actors offer: a change of an actor waits for the signature of the builder behind
//! it, and an actor gets only so many offers for one piece of work. The rows are those of
//! `src/truth/offers.mjs` of the JavaScript version.

use std::collections::BTreeMap;

use orchard_core::enc::{encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{content_id_val, get_text_content, put_text_content, read_ledger, record_id_val, value_to_content_id, value_to_key_id, value_to_record_id};
use orchard_core::registry::Register;
use orchard_core::rulebook::{is_guarded, load_checked_rules, rule_num};
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::actors::{load_actors_state, ActorRecord, ActorsState};
use orchard_governance::gate::{caller, read_gate, ReadGate};
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use serde::Serialize;

use crate::door::{count_votes, settle, Answer};
use crate::proposals::{all_proposals, open_proposals, proposal_of, Proposal, Tally};
use crate::reviews::{landing_mode, Mode, CODE_RIGHT};
use crate::work::{diff_of_offer, DiffFile};

pub const OFFERS_LOG: &str = "offers";
const MIN_REASON: usize = 3;

/// The id under which one version of an actor's change is signed or refused.
fn approval_id(store: &Store, proposal: &str, version: i64) -> Result<String> {
    let v = Value::List(vec![Value::Text("orchard-actor-change".into()), Value::Text(store.id.clone()), Value::Text(proposal.into()), Value::Int(version)]);
    Ok(id_of(Domain::Record, &encode(&v)?))
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub approval: String,
    pub answer: String,
    pub by: String,
    pub at: i64,
    /// Given by a second person of a code store, not by the builder behind the actor.
    pub second: bool,
    pub record: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Default)]
struct OffersState {
    decisions: BTreeMap<String, Decision>,
    limits: BTreeMap<String, i64>,
    more: Vec<(String, String)>,
    notes: Vec<String>,
}

fn load(store: &Store, register: &Register) -> Result<OffersState> {
    let mut s = OffersState::default();
    for e in read_ledger(store, OFFERS_LOG)? {
        let record = |k: &str| e.payload.get(k).and_then(value_to_record_id);
        let actor = || e.payload.get("actor").and_then(value_to_key_id);
        match e.kind.as_str() {
            "approval-decide" | "offer-refuse" => {
                let Some(approval) = record("approval") else { continue };
                let second = e.kind == "offer-refuse";
                let yes = !second && e.payload.get("answer").and_then(Value::as_str) == Some("yes");
                // The first decision on a version stands.
                s.decisions.entry(approval.clone()).or_insert_with(|| Decision {
                    approval,
                    answer: if yes { "yes" } else { "no" }.into(),
                    by: register.person_of(&e.who).unwrap_or("").to_string(),
                    at: e.time,
                    second,
                    record: e.id.clone(),
                    text: e.payload.get("why").and_then(value_to_content_id).and_then(|c| get_text_content(store, &c)),
                });
            }
            "offer-limit" => {
                if let (Some(a), Some(n)) = (actor(), e.payload.get("limit").and_then(Value::as_i64).filter(|n| *n >= 1)) {
                    s.limits.insert(a, n);
                }
            }
            "offer-more" => s.more.extend(actor().zip(record("work"))),
            "offer-note" => s.notes.extend(record("refusal")),
            _ => {}
        }
    }
    Ok(s)
}

/// What the builder behind the actor said about the version of now: `None` while it waits.
pub fn signature_of(store: &Store, register: &Register, p: &Proposal) -> Result<Option<Decision>> {
    Ok(load(store, register)?.decisions.remove(&approval_id(store, &p.id, p.version)?))
}

/// The piece of work an actor was at: the item its grant names, or else the grant itself.
fn work_at(actors: &ActorsState, actor: &str, t: i64) -> Option<String> {
    let g = actors.grants.values().filter(|g| g.actor == actor && g.stood_at(t)).max_by_key(|g| g.at)?;
    Some(g.item.clone().unwrap_or_else(|| g.id.clone()))
}

#[derive(Debug, Clone, Serialize)]
pub struct Tries {
    pub actor: String,
    pub name: String,
    pub base: i64,
    pub lowered: Option<i64>,
    pub work: Option<String>,
    pub used: usize,
    pub limit: i64,
    pub more: usize,
    pub offers: Vec<OfferRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OfferRow {
    pub proposal: String,
    pub line: String,
    pub opened: i64,
    pub state: String,
    pub versions: i64,
}

fn tries_of(store: &Store, register: &Register, rules: &BTreeMap<String, Value>, actors: &ActorsState, actor: &ActorRecord, work: Option<&str>) -> Result<Tries> {
    let s = load(store, register)?;
    let mut offers = Vec::new();
    if work.is_some() {
        for p in all_proposals(store)? {
            if p.packet.author == actor.id && p.packet.line != actor.line && work_at(actors, &actor.id, p.opened).as_deref() == work {
                offers.push(OfferRow { proposal: p.id, line: p.packet.line, opened: p.opened, state: p.state, versions: p.version });
            }
        }
    }
    let base = rule_num(rules, "actors.offers");
    let lowered = s.limits.get(&actor.id).map(|n| *n.min(&base));
    let more = s.more.iter().filter(|(a, w)| *a == actor.id && Some(w.as_str()) == work).count();
    Ok(Tries {
        actor: actor.id.clone(),
        name: actor.name.clone(),
        base,
        lowered,
        work: work.map(ToString::to_string),
        used: offers.len(),
        limit: lowered.unwrap_or(base) + more as i64,
        more,
        offers,
    })
}

/// An AI actor changes something only while it is registered and on, its regular review is
/// not late or answered "remove", and it has a live grant. Returns its piece of work.
pub fn actor_gate(store: &Store, key_id: &str, now: i64) -> Result<(ActorsState, String)> {
    let actors = load_actors_state(store)?;
    let Some(a) = actors.actors.get(key_id) else {
        return fail(ErrorCode::NotAllowed, "this key is not in the actor register; the builder behind it registers it first (orchard actor add)");
    };
    if a.off {
        return fail(ErrorCode::NotAllowed, "this AI actor was switched off");
    }
    let standing = orchard_governance::cycles::actor_review_of(store, key_id, now)?;
    if standing.removed {
        return fail(ErrorCode::NotAllowed, "the review of the registration of this AI actor answered \"remove\"");
    }
    if standing.paused {
        return fail(ErrorCode::NotAllowed, format!("the registration of this AI actor is paused, not removed: its regular review is late. Its builder asks {} to keep it (orchard readers review)", standing.reviewer.as_deref().unwrap_or("the owner")));
    }
    let Some(work) = work_at(&actors, key_id, now) else {
        return fail(ErrorCode::NotAllowed, format!("the AI actor \"{}\" has no live grant; an AI actor has no access of its own. The builder behind it gives one (orchard grant give)", a.name));
    };
    Ok((actors, work))
}

/// The gate of an actor that offers a change: it stands, and the setting `actors.offers`
/// leaves it an offer. `Ok(None)`: the change is for its own side line, which lands at once.
pub fn offer_gate(store: &Store, register: &Register, rules: &BTreeMap<String, Value>, key_id: &str, line: &str, now: i64) -> Result<Option<Tries>> {
    let (actors, work) = actor_gate(store, key_id, now)?;
    let a = &actors.actors[key_id];
    if line == a.line && !is_guarded(rules, line) {
        return Ok(None);
    }
    let t = tries_of(store, register, rules, &actors, a, Some(&work))?;
    if t.used as i64 >= t.limit {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "the AI actor \"{}\" offered {} change{} for this piece of work, and {} is the limit. The builder behind it does the piece, changes the task, or allows one more offer with a reason (orchard sign tries {key_id} --more --work {work})",
                a.name,
                t.used,
                if t.used == 1 { "" } else { "s" },
                t.limit
            ),
        );
    }
    Ok(Some(t))
}

/// A change of an AI actor, as its builder looks at it.
#[derive(Debug, Clone, Serialize)]
pub struct SignOffer {
    pub proposal: String,
    pub approval: String,
    pub actor: String,
    pub name: String,
    pub builder: String,
    pub line: String,
    pub version: i64,
    pub asked: i64,
    pub state: String,
    /// `open`, `yes` or `no`; `stopped` when the change was closed before a decision.
    pub signature: String,
    pub reason: Option<String>,
    pub files: Vec<String>,
    pub change: Option<String>,
    pub why: Option<String>,
    pub decision: Option<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub votes: Option<Tally>,
    /// The reasons are not told, because the change also touches files that the reader may not read.
    #[serde(rename = "reasonClosed", skip_serializing_if = "std::ops::Not::not")]
    pub reason_closed: bool,
    /// The changed lines, when one change is shown.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<DiffFile>,
    #[serde(skip)]
    told: bool,
}

fn view(store: &Store, register: &Register, rules: &BTreeMap<String, Value>, p: &Proposal, gate: &ReadGate) -> Result<Option<SignOffer>> {
    let Some(key) = register.get(&p.packet.author).filter(|k| k.kind == "actor") else { return Ok(None) };
    let told = gate.told(&key.id, Some(&key.person), p.packet.entries.iter().map(|e| e.path.as_str()));
    let decision = signature_of(store, register, p)?;
    let signature = match &decision {
        Some(d) => d.answer.clone(),
        None if p.state == "held" => "open".into(),
        None => "stopped".into(),
    };
    Ok(Some(SignOffer {
        proposal: p.id.clone(),
        approval: approval_id(store, &p.id, p.version)?,
        actor: key.id.clone(),
        name: key.name.clone(),
        builder: key.person.clone(),
        line: p.packet.line.clone(),
        version: p.version,
        asked: p.offered.last().copied().unwrap_or(p.opened),
        state: p.state.clone(),
        signature,
        reason: get_text_content(store, &p.packet.reason).filter(|_| told.all),
        files: p.packet.entries.iter().map(|e| e.path.clone()).filter(|f| gate.may(f)).collect(),
        change: p.change.clone(),
        why: p.why.clone(),
        decision: decision.map(|d| Decision { text: d.text.filter(|_| told.all), ..d }),
        votes: if p.state == "held" { Some(count_votes(store, register, rules, p)) } else { None },
        reason_closed: !told.all,
        diff: vec![],
        told: told.any,
    }))
}

/// The changes of AI actors that wait for a signature. `person`: only those of their actors.
/// What touches no file for the reader is not listed.
pub fn sign_list(store: &Store, person: Option<&str>, gate: &ReadGate) -> Result<Vec<SignOffer>> {
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let mut out = Vec::new();
    for p in open_proposals(store)? {
        out.extend(view(store, &register, &rules, &p, gate)?.filter(|o| o.told && o.signature == "open" && person.is_none_or(|x| x == o.builder)));
    }
    out.sort_by_key(|o| o.asked);
    Ok(out)
}

fn offered(store: &Store, proposal: &str, gate: &ReadGate) -> Result<(Proposal, SignOffer)> {
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let unknown = || OrchardError::new(ErrorCode::Unknown, format!("there is no change {proposal} offered by an AI actor"));
    let p = proposal_of(store, proposal)?.ok_or_else(unknown)?;
    let o = view(store, &register, &rules, &p, gate)?.ok_or_else(unknown)?;
    Ok((p, o))
}

/// One change of an AI actor with its changed lines, of the files that the reader may read.
pub fn sign_show(store: &Store, proposal: &str, gate: &ReadGate) -> Result<SignOffer> {
    let (p, mut o) = offered(store, proposal, gate)?;
    if !o.told {
        return fail(ErrorCode::NotAllowed, "you see the change of an AI actor when you are the builder behind it, or when you may read a file it touches");
    }
    o.diff = diff_of_offer(store, p.packet.base.as_deref(), &p.packet.entries, gate)?;
    Ok(o)
}

/// What came of a signature or a refusal.
#[derive(Debug, Clone, Serialize)]
pub struct Signed {
    pub decided: String,
    pub answer: String,
    #[serde(flatten)]
    pub offer: SignOffer,
    /// Another person refused it: the reason goes to the builder behind the actor.
    #[serde(rename = "to", skip_serializing_if = "Option::is_none")]
    pub reason_to: Option<String>,
    pub passed: bool,
}

/// The builder behind the actor signs its change or refuses it. In a code store another
/// person may refuse it too; on a guarded line that person holds the code right.
pub fn sign_decide(store: &mut Store, signer: &KeySigner, proposal: &str, yes: bool, reason: Option<&str>, retry: bool, now: i64) -> Result<Signed> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let who = caller(store, signer)?;
    let (_, o) = offered(store, proposal, &ReadGate::open())?;
    if o.signature != "open" {
        return fail(
            ErrorCode::Stale,
            if o.signature == "stopped" { "this version of the change no longer stands; look at the change again".into() } else { format!("this was decided already ({})", o.signature) },
        );
    }
    let mine = who.person == o.builder;
    let register = register_of(store)?;
    if !mine {
        if yes {
            return fail(ErrorCode::NotAllowed, "the change of an AI actor is signed or refused by the builder behind that actor");
        }
        if retry {
            return fail(ErrorCode::NotAllowed, "another try is asked for by the builder behind the actor; only they pass a reason on");
        }
        if store.genesis.cls != "code" {
            return fail(ErrorCode::NotAllowed, "a second person refuses the change of an AI actor in a code store only; in this store the builder behind the actor decides alone");
        }
        let rules = load_checked_rules(&store.records, &store.id, &register)?;
        if landing_mode(store, &register) == Mode::SecondPerson && is_guarded(&rules, &o.line) && !register.holders(CODE_RIGHT).contains(&who.person) {
            return fail(ErrorCode::NotAllowed, format!("a change to the guarded line \"{}\" of this code store is refused by a person who holds the code right", o.line));
        }
    }
    let text = reason.map(str::trim).filter(|t| !t.is_empty());
    if !yes && text.is_none_or(|t| t.chars().count() < MIN_REASON) {
        return fail(ErrorCode::NeedsReason, "a refusal needs a written reason, in at least 3 characters");
    }
    let mut payload = BTreeMap::from([("approval".to_string(), record_id_val(&o.approval)?)]);
    if let Some(t) = text {
        payload.insert("why".into(), content_id_val(&put_text_content(store, t)?)?);
    }
    let kind = if mine {
        payload.insert("log".into(), Value::Text(OFFERS_LOG.into()));
        payload.insert("answer".into(), Value::Text(if yes { "yes" } else { "no" }.into()));
        "approval-decide"
    } else {
        "offer-refuse"
    };
    let done = append_ledger(store, OFFERS_LOG, kind, payload, &[signer], now)?;
    if retry && !yes {
        append_ledger(store, OFFERS_LOG, "offer-note", BTreeMap::from([("refusal".to_string(), record_id_val(&done.id)?)]), &[signer], now)?;
    }
    let _: Answer = settle(store, proposal, now)?;
    Ok(Signed {
        decided: done.id,
        answer: if yes { "yes" } else { "no" }.into(),
        offer: offered(store, proposal, &read_gate(store, Some(signer))?)?.1,
        reason_to: (!mine).then_some(o.builder),
        passed: retry && !yes,
    })
}

fn own_actor(store: &Store, signer: &KeySigner, actor: &str) -> Result<(ActorsState, ActorRecord)> {
    let who = caller(store, signer)?;
    let actors = load_actors_state(store)?;
    let found = actors.actors.values().find(|a| a.id == actor || (a.name == actor && a.person == who.person)).cloned();
    let Some(a) = found else {
        return fail(ErrorCode::Unknown, format!("there is no AI actor {actor} in the actor register (orchard actor list)"));
    };
    if a.person != who.person {
        return fail(ErrorCode::NotAllowed, "this is the AI actor of another builder; only the builder behind an actor does this");
    }
    Ok((actors, a))
}

/// How many offers an actor made for a piece of work, and how many it has.
pub fn sign_tries(store: &Store, signer: &KeySigner, actor: &str, work: Option<&str>, now: i64) -> Result<Tries> {
    let (actors, a) = own_actor(store, signer, actor)?;
    let register = register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    let work = work.map(ToString::to_string).or_else(|| work_at(&actors, &a.id, now));
    tries_of(store, &register, &rules, &actors, &a, work.as_deref())
}

/// The builder gives their actor fewer offers than the rule book does.
pub fn set_tries(store: &mut Store, signer: &KeySigner, actor: &str, limit: i64, reason: Option<&str>, now: i64) -> Result<Tries> {
    let seen = sign_tries(store, signer, actor, None, now)?;
    if limit < 1 || limit > seen.base {
        return fail(ErrorCode::Usage, format!("the number of offers of your AI actor is 1 to {} (the setting actors.offers of the rule book); to allow one more offer for one piece of work, use --more", seen.base));
    }
    let mut payload = BTreeMap::from([("actor".to_string(), key_val(&seen.actor)?), ("limit".to_string(), Value::Int(limit))]);
    if let Some(r) = reason {
        payload.insert("why".into(), content_id_val(&put_text_content(store, r)?)?);
    }
    append_ledger(store, OFFERS_LOG, "offer-limit", payload, &[signer], now)?;
    sign_tries(store, signer, actor, None, now)
}

/// One more offer for a piece of work whose offers are used up.
pub fn more_tries(store: &mut Store, signer: &KeySigner, actor: &str, work: Option<&str>, reason: Option<&str>, now: i64) -> Result<Tries> {
    let seen = sign_tries(store, signer, actor, work, now)?;
    let Some(work) = seen.work.clone() else {
        return fail(ErrorCode::Usage, "this actor has no live grant, so name the piece of work: --work ID (the id of the item, or of the grant)");
    };
    if seen.used == 0 {
        return fail(ErrorCode::Unknown, format!("the AI actor \"{}\" made no offer for the piece of work {work}", seen.name));
    }
    if (seen.used as i64) < seen.limit {
        return fail(ErrorCode::Usage, format!("the AI actor \"{}\" has {} of {} offers left for this piece of work; one more is allowed when they are used up, one at a time", seen.name, seen.limit - seen.used as i64, seen.limit));
    }
    let Some(r) = reason.filter(|r| r.trim().chars().count() >= MIN_REASON) else {
        return fail(ErrorCode::NeedsReason, "the reason for one more offer is needed, in at least 3 characters");
    };
    let why = content_id_val(&put_text_content(store, r)?)?;
    let payload = BTreeMap::from([("actor".to_string(), key_val(&seen.actor)?), ("work".to_string(), record_id_val(&work)?), ("why".to_string(), why)]);
    append_ledger(store, OFFERS_LOG, "offer-more", payload, &[signer], now)?;
    sign_tries(store, signer, actor, Some(&work), now)
}

/// The builder hands the reason of a refusal on to their actor.
pub fn pass_on(store: &Store, signer: &KeySigner, refusal: &str, now: i64) -> Result<String> {
    let who = caller(store, signer)?;
    let register = register_of(store)?;
    let s = load(store, &register)?;
    let Some(d) = s.decisions.values().find(|d| d.record == refusal && d.answer == "no") else {
        return fail(ErrorCode::Unknown, format!("there is no refusal {refusal} of a change of an AI actor"));
    };
    let mut builder = None;
    for p in all_proposals(store)? {
        for v in 1..=p.version {
            if approval_id(store, &p.id, v)? == d.approval {
                builder = register.person_of(&p.packet.author);
            }
        }
    }
    if builder != Some(who.person.as_str()) {
        return fail(ErrorCode::NotAllowed, "the reason of a refusal is passed on by the builder behind the actor, and by nobody else");
    }
    if s.notes.iter().any(|n| n == refusal) {
        return fail(ErrorCode::Stale, "the reason of this refusal was passed on already");
    }
    append_ledger(store, OFFERS_LOG, "offer-note", BTreeMap::from([("refusal".to_string(), record_id_val(refusal)?)]), &[signer], now)?;
    Ok(refusal.to_string())
}

fn key_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, Some(Domain::Key))?))
}
