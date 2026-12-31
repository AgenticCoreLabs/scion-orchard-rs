//! The signature of a change, and of a move of a line. Whoever offers a change signs a request.
//! The signature is kept in the change itself (the part `s`), so it stands under the id of the
//! change and goes wherever the change goes:
//!
//! `s = [signature, line, kind, rest, packet or null]`
//!
//! `kind` is `propose`, or `revise` when a proposal was changed before it landed. `rest` is what
//! the request held beside the packet. `packet` is there only when the change does not give it
//! again, because it was put onto a newer head of its line. The same bytes as
//! `src/truth/signed.mjs` of the JavaScript version.
//!
//! What the door adds is not signed by the author: the time, and the approvals (each vote is
//! signed by its voter).

use std::collections::{BTreeMap, HashMap};

use orchard_core::change::{ChangeEntry, ChangeRecord, FileMode};
use orchard_core::content::{content_id_of, get_bytes};
use orchard_core::enc::Value;
use orchard_core::errors::Result;
use orchard_core::hash::{id_from_bytes, id_to_bytes, Domain};
use orchard_core::keys::{verify_signature, KeySigner};
use orchard_core::ledger::{decode_event, encode_request, read_all_rows, EventRecord};
use orchard_core::refs::MoveRecord;
use orchard_core::registry::Register;
use orchard_core::store::Store;
use orchard_core::tree::FlatFile;

use crate::merge3::{merge3, Merged};
use crate::proposals::{packet_of_change, Packet, PACKET_EXTRA, PROPOSALS_LOG};

type Data = BTreeMap<String, Value>;

/// How a packet was signed: the signature, the kind of the request, and what the request held
/// beside the packet.
#[derive(Debug, Clone)]
pub struct Offered {
    pub sig: Vec<u8>,
    pub kind: String,
    pub rest: Data,
}

fn signed_by(register: &Register, key: &str, bytes: &[u8], sig: &[u8]) -> bool {
    register.get(key).is_some_and(|k| verify_signature(&k.public_key, bytes, sig))
}

impl Offered {
    pub fn sign(signer: &KeySigner, kind: &str, rest: Data, packet: &Packet) -> Result<Self> {
        let mut made = Self { sig: vec![], kind: kind.to_string(), rest };
        made.sig = signer.sign(&made.request(&packet.store_id, &packet.bytes)?).to_vec();
        Ok(made)
    }

    fn request(&self, store_id: &str, packet: &[u8]) -> Result<Vec<u8>> {
        let mut payload = self.rest.clone();
        payload.insert("packet".into(), Value::Bytes(packet.to_vec()));
        encode_request(&self.kind, store_id, payload)
    }

    /// Did this key sign this packet in this way?
    pub fn is_by(&self, store_id: &str, register: &Register, key: &str, packet: &[u8]) -> bool {
        self.request(store_id, packet).is_ok_and(|bytes| signed_by(register, key, &bytes, &self.sig))
    }

    /// What an `open` or a `revise` event keeps beside its packet.
    pub fn event_data(&self) -> Data {
        let mut out: Data = self.rest.iter().filter(|(k, _)| *k != "proposal").map(|(k, v)| (k.clone(), v.clone())).collect();
        out.insert("sig".into(), Value::Bytes(self.sig.clone()));
        out
    }

    /// The other way round. `None` for an event without a signature.
    pub fn of_event(id: &str, ev: &EventRecord) -> Option<Self> {
        let sig = ev.data.get("sig").and_then(Value::as_bytes)?.to_vec();
        let kept = |field: &str| ev.data.get(field).map(|v| (field.to_string(), v.clone()));
        Some(match ev.kind.as_str() {
            "open" => Self { sig, kind: "propose".into(), rest: kept("why").into_iter().collect() },
            "revise" => {
                let proposal = Value::Bytes(id_to_bytes(id, Some(Domain::Proposal)).ok()?);
                Self { sig, kind: "revise".into(), rest: kept("at").into_iter().chain([("proposal".to_string(), proposal)]).collect() }
            }
            _ => return None,
        })
    }

    /// The part `s` of the change that lands.
    pub fn to_extra(&self, packet: &Packet, keep_packet: bool) -> Value {
        Value::List(vec![
            Value::Bytes(self.sig.clone()),
            Value::Text(packet.line.clone()),
            Value::Text(self.kind.clone()),
            Value::Map(self.rest.clone()),
            if keep_packet { Value::Bytes(packet.bytes.clone()) } else { Value::Null },
        ])
    }

    fn from_extra(s: &Value) -> Option<(Self, &str, Option<&[u8]>)> {
        let [Value::Bytes(sig), Value::Text(line), Value::Text(kind), Value::Map(rest), packet] = s.as_list()? else { return None };
        let fits = |(k, v): (&String, &Value)| match (kind.as_str(), k.as_str()) {
            ("propose", "why") => v.as_str().is_some_and(|t| !t.is_empty()),
            ("revise", "proposal") => v.as_bytes().is_some_and(|b| b.len() == 33),
            ("revise", "at") => v.as_i64().is_some(),
            _ => false,
        };
        if !matches!(kind.as_str(), "propose" | "revise") || !rest.iter().all(fits) || !matches!(packet, Value::Null | Value::Bytes(_)) {
            return None;
        }
        Some((Self { sig: sig.clone(), kind: kind.clone(), rest: rest.clone() }, line, packet.as_bytes()))
    }

    /// The proposal this packet belonged to.
    pub fn proposal_of(&self, packet: &Packet) -> Option<String> {
        match self.rest.get("proposal").and_then(Value::as_bytes) {
            Some(b) => id_from_bytes(b, Some(Domain::Proposal)).ok(),
            None => Some(packet.id.clone()),
        }
    }
}

/// The request of a person who moves a line back or forward.
pub fn move_request(store_id: &str, line: &str, kind: &str, from: Option<&str>, at: Option<i64>) -> Result<Vec<u8>> {
    let expect = from.map(|id| id_to_bytes(id, Some(Domain::Change)).map(Value::Bytes)).transpose()?.unwrap_or(Value::Null);
    let mut payload = Data::from([("ref".to_string(), Value::Text(line.to_string())), ("expect".to_string(), expect)]);
    if let Some(at) = at {
        payload.insert("at".into(), Value::Int(at));
    }
    encode_request(kind, store_id, payload)
}

/// Did the person that an undo or a redo names sign it? `from`: where the line was.
pub fn move_is_signed(store_id: &str, register: &Register, m: &MoveRecord, from: Option<&str>) -> bool {
    let (Some(who), Some(sig)) = (&m.who, &m.sig) else { return false };
    move_request(store_id, &m.ref_name, &m.kind, from, m.at).is_ok_and(|bytes| signed_by(register, who, &bytes, sig))
}

/// The line that a change says it was signed for.
pub fn line_of_change(c: &ChangeRecord) -> Option<&str> {
    c.extra.get("s")?.as_list()?.get(1)?.as_str()
}

/// A change with a good signature.
pub struct SignedChange {
    pub packet: Packet,
    pub offer: Offered,
    /// It was put onto a newer head than the one it was made on.
    pub rebased: bool,
}

/// Reads who signed a change, and compares what was signed with what the change does. The words
/// of a refusal follow "the change c_...". A change that was put onto a newer head needs a
/// second look: `merge_problem`.
pub fn signed_change(store_id: &str, register: &Register, c: &ChangeRecord) -> std::result::Result<SignedChange, String> {
    let Some(s) = c.extra.get("s") else { return Err("carries no signature of its author".into()) };
    let Some((offer, line, kept)) = Offered::from_extra(s) else { return Err("holds a signature that is not in its form".into()) };
    if let Some(k) = c.extra.keys().find(|k| !matches!(k.as_str(), "p" | "a" | "s" | "o") && (k.as_str() == "m" || !PACKET_EXTRA.contains(&k.as_str()))) {
        return Err(format!("holds the part \"{k}\", which no change has"));
    }
    if kept.is_some() != c.extra.contains_key("p") || (kept.is_none() && c.extra.contains_key("o")) {
        return Err("does not hold its signed packet in the one form".into());
    }
    let read = match kept {
        Some(bytes) => Packet::decode(bytes),
        None => packet_of_change(store_id, line, c),
    };
    let packet = read.map_err(|e| format!("holds a signed packet that is not readable: {}", e.message))?;
    if !offer.is_by(store_id, register, &c.author, &packet.bytes) {
        return Err("is not signed by the key it names as its author".into());
    }
    if kept.is_none() {
        return Ok(SignedChange { packet, offer, rebased: false });
    }

    // What was signed and what landed, part by part.
    let id = |field: &str, domain: Domain| c.extra.get(field).and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(domain)).ok());
    if id("p", Domain::Proposal).as_ref() != Some(&packet.id) || packet.store_id != store_id || packet.line != line || packet.author != c.author || packet.reason != c.reason {
        return Err("is another change than the one its author signed".into());
    }
    let said = c.extra.iter().filter(|(k, _)| !matches!(k.as_str(), "p" | "a" | "s" | "o"));
    if !said.eq(packet.extra.iter().filter(|(k, _)| *k != "m")) {
        return Err("says other things of itself than its author signed".into());
    }
    let more: Vec<String> = packet.extra.get("m").and_then(Value::as_list).unwrap_or(&[]).iter().filter_map(|p| id_from_bytes(p.as_bytes()?, Some(Domain::Change)).ok()).collect();
    let parents: Vec<String> = packet.base.iter().cloned().chain(more.iter().cloned()).collect();
    if !c.extra.contains_key("o") && c.parents == parents {
        if c.entries != packet.entries {
            return Err("changes other files than its author signed".into());
        }
        return Ok(SignedChange { packet, offer, rebased: false });
    }
    if id("o", Domain::Change) != packet.base || c.parents.len() != 1 || !more.is_empty() || packet.extra.contains_key("g") || packet.kind().is_some() {
        return Err("stands on another change than its author signed".into());
    }
    Ok(SignedChange { packet, offer, rebased: true })
}

/// What a second look at a change on a newer head found.
#[derive(Debug, PartialEq, Eq)]
pub enum MergeLook {
    /// Whether a file was put together from both sides.
    Good { merged: bool },
    Wrong(String),
    /// A content that the merge was made of is not here, so it could not be made again.
    NotHere,
}

/// A change that was put onto a newer head holds what its author signed, and nothing else: a
/// file that only the author changed is the author's, and a file that both sides changed is the
/// clean merge of the two. A file that is left out keeps the version of the line: the door does
/// that when the line has the work already.
pub fn merge_problem(store: &Store, c: &ChangeRecord, packet: &Packet) -> Result<MergeLook> {
    type Side = Option<(String, FileMode)>;
    let side = |e: &ChangeEntry| -> Side { e.hash.clone().map(|h| (h, e.mode)) };
    let base = store.files_at(packet.base.as_deref())?;
    let head = store.files_at(c.parents.first().map(String::as_str))?;
    type Files = BTreeMap<String, FlatFile>;
    let mut landed: HashMap<&str, Side> = c.entries.iter().map(|e| (e.path.as_str(), side(e))).collect();
    let (mut merged, mut not_here) = (false, false);
    for e in &packet.entries {
        let t = side(e);
        let of = |files: &Files| -> Side { files.get(&e.path).and_then(|f| Some((f.hash.clone(), FileMode::from_u64(f.mode)?))) };
        let (b, o) = (of(&base), of(&head));
        let Some(got) = landed.remove(e.path.as_str()) else {
            if o == b && t != o && !was_solved(store, &packet.line, &e.path)? {
                return Ok(MergeLook::Wrong(format!("leaves out \"{}\", which its author signed", e.path)));
            }
            continue;
        };
        if o == b && got == t {
            continue;
        }
        let other = Ok(MergeLook::Wrong(format!("holds another version of \"{}\" than its author signed", e.path)));
        let (false, Some(got), Some(t), Some(o)) = (o == b, got, t, o) else { return other };
        let mode = if b.as_ref().is_some_and(|b| b.1 == t.1) { o.1 } else { t.1 };
        if got.1 != mode {
            return other;
        }
        if t.0 == o.0 {
            if got.0 != o.0 {
                return other;
            }
            continue;
        }
        let mut read = |id: &str| -> Result<Option<Vec<u8>>> {
            let bytes = get_bytes(&store.files, id)?;
            if bytes.is_none() {
                not_here = true;
            }
            Ok(bytes)
        };
        let bb = b.as_ref().map(|b| read(&b.0)).transpose()?;
        let (Some(ob), Some(tb), false) = (read(&o.0)?, read(&t.0)?, matches!(bb, Some(None))) else { continue };
        merged = true;
        let same = match merge3(bb.flatten().as_deref(), &ob, &tb) {
            Merged::Clean(bytes) => content_id_of(&bytes)? == got.0,
            Merged::Conflict(..) => false,
        };
        if !same {
            return other;
        }
    }
    if let Some(path) = landed.keys().next() {
        return Ok(MergeLook::Wrong(format!("changes \"{path}\", which its author did not sign")));
    }
    Ok(if not_here { MergeLook::NotHere } else { MergeLook::Good { merged } })
}

/// Was a conflict in this file solved on the line before? Then the line keeps its version.
fn was_solved(store: &Store, line: &str, path: &str) -> Result<bool> {
    for row in read_all_rows(store, PROPOSALS_LOG)? {
        let ev = decode_event(&row.body)?;
        let Some(t) = ev.data.get("together").and_then(Value::as_map).filter(|_| ev.kind == "withdraw") else { continue };
        let files = t.get("files").and_then(Value::as_list).unwrap_or(&[]);
        let named = files.iter().any(|f| f.as_list().and_then(|f| f.first()).and_then(Value::as_str) == Some(path));
        if named && t.get("ref").and_then(Value::as_str) == Some(line) {
            return Ok(true);
        }
    }
    Ok(false)
}
