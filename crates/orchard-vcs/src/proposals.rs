//! Changes that wait: the packet that is offered, the log of what happened to it, and how its
//! votes are counted. The bytes are those of `src/truth/proposals.mjs` of the JavaScript
//! version, so that either program can vote on, land or close what the other one offered.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::change::{ChangeEntry, ChangeRecord, FileMode};
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::ledger::decode_event;
use orchard_core::paths::{by_bytes, split_path};
use orchard_core::refs::check_ref_name;
use orchard_core::registry::Register;
use orchard_core::store::Store;
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

use crate::signed::Offered;

pub const PROPOSALS_LOG: &str = "proposals";
pub const OPEN_MAP: &str = "open";
pub const LANDED_MAP: &str = "landed";
pub const UNDONE_MAP: &str = "undone";
const PACKET_FORMAT: i64 = 1;
/// The parts of a change that a proposal may name beside its files.
pub(crate) const PACKET_EXTRA: [&str; 7] = ["t", "r", "l", "c", "g", "k", "m"];

/// One change as it is offered. `extra` is kept as it is written.
#[derive(Debug, Clone)]
pub struct Packet {
    pub id: String,
    pub bytes: Vec<u8>,
    pub store_id: String,
    pub line: String,
    pub base: Option<String>,
    pub author: String,
    pub reason: String,
    pub entries: Vec<ChangeEntry>,
    pub extra: BTreeMap<String, Value>,
    pub scheduled: bool,
}

/// What a packet is made of.
pub struct Offer<'a> {
    pub line: &'a str,
    pub base: Option<&'a str>,
    pub author: &'a str,
    pub reason: &'a str,
    pub entries: Vec<ChangeEntry>,
    pub extra: BTreeMap<String, Value>,
    pub scheduled: bool,
}

fn change_val(id: &str) -> Result<Value> {
    Ok(Value::Bytes(id_to_bytes(id, Some(Domain::Change))?))
}

impl Packet {
    pub fn new(store_id: &str, offer: Offer) -> Result<Self> {
        check_ref_name(offer.line)?;
        let mut entries = offer.entries;
        entries.sort_by(|a, b| by_bytes(&a.path, &b.path));
        let mut rows = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            split_path(&e.path)?;
            if i > 0 && entries[i - 1].path == e.path {
                return fail(ErrorCode::BadPath, format!("the path \"{}\" is in the change twice", e.path));
            }
            let mut row = vec![Value::Text(e.path.clone())];
            if let Some(h) = &e.hash {
                row.push(Value::Bytes(id_to_bytes(h, Some(Domain::Content))?));
                if e.mode != FileMode::File {
                    row.push(Value::Int(e.mode as i64));
                }
            }
            rows.push(Value::List(row));
        }
        if let Some(k) = offer.extra.keys().find(|k| !PACKET_EXTRA.contains(&k.as_str())) {
            return fail(ErrorCode::Usage, format!("a proposal cannot set \"{k}\""));
        }
        let mut flags = BTreeMap::new();
        if offer.scheduled {
            flags.insert("scheduled".to_string(), Value::Bool(true));
        }
        let bytes = encode(&Value::List(vec![
            Value::Int(PACKET_FORMAT),
            Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
            Value::Text(offer.line.to_string()),
            offer.base.map_or(Ok(Value::Null), change_val)?,
            Value::Bytes(id_to_bytes(offer.author, Some(Domain::Key))?),
            Value::Bytes(id_to_bytes(offer.reason, Some(Domain::Content))?),
            Value::List(rows),
            Value::Map(offer.extra.clone()),
            Value::Map(flags),
        ]))?;
        Ok(Self {
            id: id_of(Domain::Proposal, &bytes),
            bytes,
            store_id: store_id.to_string(),
            line: offer.line.to_string(),
            base: offer.base.map(ToString::to_string),
            author: offer.author.to_string(),
            reason: offer.reason.to_string(),
            entries,
            extra: offer.extra,
            scheduled: offer.scheduled,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = || OrchardError::new(ErrorCode::BadEncoding, "a proposal packet is not readable");
        let v = decode(bytes)?;
        let p = v.as_list().filter(|l| l.len() == 9).ok_or_else(bad)?;
        if p[0].as_i64() != Some(PACKET_FORMAT) {
            return fail(ErrorCode::BadFormat, format!("a proposal packet has format {:?}", p[0]));
        }
        let id = |v: &Value, d: Domain| id_from_bytes(v.as_bytes().ok_or_else(bad)?, Some(d));
        let mut entries = Vec::new();
        for row in p[6].as_list().ok_or_else(bad)? {
            let r = row.as_list().ok_or_else(bad)?;
            let mode = match r.get(2) {
                None => FileMode::File,
                Some(m) => m.as_u64().and_then(FileMode::from_u64).ok_or_else(bad)?,
            };
            entries.push(ChangeEntry {
                path: r.first().and_then(Value::as_str).ok_or_else(bad)?.to_string(),
                hash: r.get(1).map(|h| id(h, Domain::Content)).transpose()?,
                mode,
            });
        }
        let base = if p[3] == Value::Null { None } else { Some(id(&p[3], Domain::Change)?) };
        let (store_id, author, reason) = (id(&p[1], Domain::Record)?, id(&p[4], Domain::Key)?, id(&p[5], Domain::Content)?);
        let packet = Self::new(
            &store_id,
            Offer {
                line: p[2].as_str().ok_or_else(bad)?,
                base: base.as_deref(),
                author: &author,
                reason: &reason,
                entries,
                extra: p[7].as_map().ok_or_else(bad)?.clone(),
                scheduled: p[8].as_map().ok_or_else(bad)?.contains_key("scheduled"),
            },
        )?;
        if packet.bytes != bytes {
            return fail(ErrorCode::BadEncoding, "a proposal packet is not in its one strict form");
        }
        Ok(packet)
    }

    /// The kind of landing the packet asks for: `revert`, `break-glass`, or none.
    pub fn kind(&self) -> Option<&str> {
        self.extra.get("k").and_then(Value::as_str)
    }
}

/// The packet that a landed change is, when the change names no other one.
pub(crate) fn packet_of_change(store_id: &str, line: &str, c: &ChangeRecord) -> Result<Packet> {
    let extra = c.extra.iter().filter(|(k, _)| PACKET_EXTRA.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    let offer = Offer {
        line,
        base: c.parents.first().map(String::as_str),
        author: &c.author,
        reason: &c.reason,
        entries: c.entries.clone(),
        extra,
        scheduled: false,
    };
    Packet::new(store_id, offer)
}

/// The id of the packet a landed change came from.
pub fn packet_id_of_change(store_id: &str, line: &str, c: &ChangeRecord) -> Result<String> {
    if let Some(p) = c.extra.get("p").and_then(Value::as_bytes) {
        return id_from_bytes(p, Some(Domain::Proposal));
    }
    Ok(packet_of_change(store_id, line, c)?.id)
}

#[derive(Debug, Clone)]
pub struct Vote {
    pub id: String,
    pub voter: String,
    pub packet: String,
    pub version: i64,
    pub round: i64,
    pub verdict: String,
    pub note: String,
    pub time: i64,
}

/// One file that could not be put together with newer work of the line.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Conflict {
    pub path: String,
    pub kind: String,
    /// The three versions: where both began, the one of the line, the one of the proposal.
    pub base: Option<String>,
    pub ours: Option<String>,
    pub theirs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<JsonValue>,
}

fn to_json(v: &Value) -> JsonValue {
    match v {
        Value::Int(n) => json!(n),
        Value::Text(t) => json!(t),
        Value::List(l) => l.iter().map(to_json).collect(),
        Value::Map(m) => JsonValue::Object(m.iter().map(|(k, v)| (k.clone(), to_json(v))).collect()),
        _ => JsonValue::Null,
    }
}

fn from_json(v: &JsonValue) -> Value {
    match v {
        JsonValue::Number(n) => Value::Int(n.as_i64().unwrap_or_default()),
        JsonValue::String(t) => Value::Text(t.clone()),
        JsonValue::Array(l) => Value::List(l.iter().map(from_json).collect()),
        JsonValue::Object(m) => Value::Map(m.iter().map(|(k, v)| (k.clone(), from_json(v))).collect()),
        _ => Value::Null,
    }
}

impl Conflict {
    pub fn to_value(&self) -> Value {
        from_json(&serde_json::to_value(self).unwrap_or_default())
    }

    fn from_value(v: &Value) -> Option<Self> {
        let m = v.as_map()?;
        let text = |k: &str| m.get(k).and_then(Value::as_str).map(ToString::to_string);
        Some(Self {
            path: text("path")?,
            kind: text("kind")?,
            base: text("base"),
            ours: text("ours"),
            theirs: text("theirs"),
            why: text("why"),
            lines: m.get("lines").and_then(Value::as_list).unwrap_or(&[]).iter().map(to_json).collect(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Proposal {
    pub id: String,
    /// `held`, `landed`, `rejected`, `withdrawn` or `conflict`.
    pub state: String,
    pub packet: Packet,
    /// How the author signed the packet. An early build did not keep it.
    pub offer: Option<Offered>,
    pub version: i64,
    pub round: i64,
    pub deadline: Option<i64>,
    pub opened: i64,
    /// When each version was offered; the last one is the version of now.
    pub offered: Vec<i64>,
    pub votes: Vec<Vote>,
    pub change: Option<String>,
    pub why: Option<String>,
    pub conflicts: Vec<Conflict>,
    pub head: Option<String>,
}

pub fn proposal_of(store: &Store, id: &str) -> Result<Option<Proposal>> {
    let mut p: Option<Proposal> = None;
    for row in store.records.find(PROPOSALS_LOG, id)? {
        let ev = decode_event(&row.body)?;
        let int = |k: &str| ev.data.get(k).and_then(Value::as_i64);
        let text = |k: &str| ev.data.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let bytes = |k: &str| ev.data.get(k).and_then(Value::as_bytes);
        let damaged = || OrchardError::new(ErrorCode::Damaged, format!("the log of the proposal {id} is not readable"));
        if matches!(ev.kind.as_str(), "open" | "revise") {
            let packet = Packet::decode(bytes("packet").ok_or_else(damaged)?)?;
            let deadline = int("deadline").filter(|d| *d != 0);
            match &mut p {
                Some(p) => {
                    p.packet = packet;
                    p.offer = Offered::of_event(id, &ev);
                    p.version += 1;
                    p.offered.push(ev.time);
                    p.deadline = deadline.or(p.deadline);
                }
                None => {
                    p = Some(Proposal {
                        id: id.to_string(),
                        state: "held".into(),
                        packet,
                        offer: Offered::of_event(id, &ev),
                        version: 1,
                        round: 1,
                        deadline,
                        opened: ev.time,
                        offered: vec![ev.time],
                        votes: vec![],
                        change: None,
                        why: None,
                        conflicts: vec![],
                        head: None,
                    });
                }
            }
            continue;
        }
        let p = p.as_mut().ok_or_else(damaged)?;
        match ev.kind.as_str() {
            "vote" => p.votes.push(Vote {
                id: id_of(Domain::Record, &row.body),
                voter: ev.who.clone().ok_or_else(damaged)?,
                packet: id_from_bytes(bytes("packet").ok_or_else(damaged)?, Some(Domain::Proposal))?,
                version: int("version").unwrap_or_default(),
                round: int("round").unwrap_or_default(),
                verdict: text("verdict"),
                note: text("note"),
                time: ev.time,
            }),
            "round" => {
                p.round = int("round").unwrap_or(p.round);
                p.deadline = int("deadline");
            }
            "land" => {
                p.state = "landed".into();
                p.change = Some(id_from_bytes(bytes("change").ok_or_else(damaged)?, Some(Domain::Change))?);
            }
            "reject" => {
                p.state = "rejected".into();
                p.why = Some(text("why"));
            }
            "withdraw" => p.state = "withdrawn".into(),
            "conflict" => {
                p.state = "conflict".into();
                p.conflicts = ev.data.get("conflicts").and_then(Value::as_list).unwrap_or(&[]).iter().filter_map(Conflict::from_value).collect();
                p.head = bytes("head").map(|b| id_from_bytes(b, Some(Domain::Change))).transpose()?;
            }
            _ => {}
        }
    }
    Ok(p)
}

/// The proposals that wait for votes.
pub fn open_proposals(store: &Store) -> Result<Vec<Proposal>> {
    let rows = store.records.keys(OPEN_MAP, "", None)?;
    Ok(rows.iter().map(|r| proposal_of(store, &r.key)).collect::<Result<Vec<_>>>()?.into_iter().flatten().filter(|p| p.state == "held").collect())
}

/// Every proposal of the store, oldest first.
pub fn all_proposals(store: &Store) -> Result<Vec<Proposal>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for row in orchard_core::ledger::read_all_rows(store, PROPOSALS_LOG)? {
        if seen.insert(row.key.clone()) {
            out.extend(proposal_of(store, &row.key)?);
        }
    }
    Ok(out)
}

/// How the votes on a proposal stand.
#[derive(Debug, Clone, Serialize)]
pub struct Tally {
    pub state: &'static str,
    pub yes: Vec<String>,
    pub no: Vec<String>,
    /// Votes that do not count: of AI actors, and of persons who may not decide this one.
    pub advice: Vec<Advice>,
    pub needed: i64,
    #[serde(rename = "voteIds")]
    pub vote_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Advice {
    pub voter: String,
    pub name: String,
    pub verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// Counts the votes on the version and in the round of now. One person has one vote, whatever
/// key signs it, and nobody has one on their own change. `right`: only its holders decide.
pub fn tally(register: &Register, p: &Proposal, needed: i64, right: Option<&str>) -> Tally {
    let proposer = register.person_of(&p.packet.author);
    let registrars = register.registrars_of(&p.packet.author);
    let holders = right.map(|r| register.holders(r));
    let mut yes: BTreeMap<String, String> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut no: BTreeSet<String> = BTreeSet::new();
    let mut advice = Vec::new();
    for v in p.votes.iter().filter(|v| v.packet == p.packet.id && v.version == p.version && v.round == p.round) {
        let Some(key) = register.get(&v.voter).filter(|k| !k.revoked) else { continue };
        let mut advise = |why: Option<String>| advice.push(Advice { voter: v.voter.clone(), name: key.name.clone(), verdict: v.verdict.clone(), why });
        if key.kind == "actor" {
            advise(None);
            continue;
        }
        if key.kind != "person" || key.person.is_empty() || Some(key.person.as_str()) == proposer {
            continue;
        }
        if registrars.contains(&key.person) {
            advise(Some("registered the machine key that offered this change".into()));
            continue;
        }
        if holders.as_ref().is_some_and(|h| !h.contains(&key.person)) {
            advise(Some(format!("does not hold the {} right", right.unwrap_or_default())));
            continue;
        }
        if yes.contains_key(&key.person) || no.contains(&key.person) {
            continue;
        }
        if v.verdict == "yes" {
            yes.insert(key.person.clone(), v.id.clone());
            order.push(v.id.clone());
        } else {
            no.insert(key.person.clone());
        }
    }
    let needed = needed + i64::from(p.packet.scheduled); // nobody watched a scheduled run
    let state = if !no.is_empty() {
        "rejected"
    } else if yes.len() as i64 >= needed {
        "approved"
    } else {
        "waiting"
    };
    Tally { state, yes: yes.into_keys().collect(), no: no.into_iter().collect(), advice, needed, vote_ids: order }
}
