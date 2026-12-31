//! Who asks a server, and what is handed to them.
//!
//! A shared password or a login lets a caller in. It does not say which key of the store is
//! asking. So every request of a clone, a fetch or a push is signed with the key of the
//! person. While a store limits nobody, the signature is not needed to read. From the first
//! right or restricted mark on, the server hands the records only to a key that may read the
//! whole store, and of the files only those that this key may read.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use orchard_core::change::decode_change;
use orchard_core::content::{decode_manifest, manifest_id, state_of};
use orchard_core::enc::{decode, Value};
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{id_from_bytes, is_id, parse_id, Domain};
use orchard_core::keys::{verify_signature, KeySigner};
use orchard_core::ledger::{decode_event, decode_ledger_row, now_ms, read_all_rows};
use orchard_core::packs::ObjectState;
use orchard_core::store::Store;
use orchard_governance::gate::{limits_readers, read_gate_of};
use orchard_governance::hidden::load_gray;
use orchard_governance::people::load_people_state;
use orchard_governance::register_of;
use orchard_vcs::proposals::{open_proposals, Packet, PROPOSALS_LOG};
use sha2::{Digest, Sha256};

/// What a store writes down about its own use. Every copy has its own, so they may differ.
pub(crate) const OWN_LOGS: [&str; 5] = ["sync", "access", "tools", "admin", "outbound"];

/// How far the clocks of the two computers may be apart.
const WINDOW_MS: i64 = 5 * 60_000;

const KEY: &str = "X-Orchard-Key";
const TIME: &str = "X-Orchard-Time";
const NONCE: &str = "X-Orchard-Nonce";
const BODY: &str = "X-Orchard-Body";
const SIGN: &str = "X-Orchard-Sign";

/// The headers of one signed request, as they came in.
#[derive(Default)]
pub(crate) struct Signed {
    key: String,
    time: String,
    nonce: String,
    body: String,
    sign: String,
}

fn digest(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// The text that is signed. Its first line is of no other signed thing of a store, so the
/// signature of a request is never one of a record.
fn request_text(store: &str, method: &str, target: &str, s: &Signed) -> String {
    format!("orchard-request/1\n{store}\n{method}\n{target}\n{}\n{}\n{}", s.time, s.nonce, s.body)
}

/// The headers that say who asks. `target`: the path with its query, after the address of the server.
pub(crate) fn sign_request(signer: &KeySigner, store: &str, method: &str, target: &str, body: &[u8]) -> Vec<(&'static str, String)> {
    let mut s = Signed { key: signer.key_id.clone(), time: now_ms().to_string(), nonce: format!("{:032x}", rand::random::<u128>()), body: digest(body), sign: String::new() };
    s.sign = hex::encode(signer.sign(request_text(store, method, target, &s).as_bytes()));
    vec![(KEY, s.key), (TIME, s.time), (NONCE, s.nonce), (BODY, s.body), (SIGN, s.sign)]
}

/// The requests that were answered lately: a request is good for one time.
static SEEN: Mutex<Option<HashMap<String, i64>>> = Mutex::new(None);

impl Signed {
    pub(crate) fn take(&mut self, name: &str, value: &str) {
        for (known, at) in [(KEY, &mut self.key), (TIME, &mut self.time), (NONCE, &mut self.nonce), (BODY, &mut self.body), (SIGN, &mut self.sign)] {
            if name.eq_ignore_ascii_case(known) {
                *at = value.to_string();
            }
        }
    }

    pub(crate) fn is_there(&self) -> bool {
        !self.key.is_empty()
    }

    pub(crate) fn body_is(&self, body: &[u8]) -> bool {
        digest(body) == self.body
    }

    /// The key that made this request: a live one, of a person who is not switched off.
    pub(crate) fn check(&self, store: &Store, method: &str, target: &str) -> Result<String> {
        let no = |why: &str| fail(ErrorCode::NotAllowed, format!("the server does not take this request: {why}"));
        let now = now_ms();
        let Ok(time) = self.time.parse::<i64>() else { return no("it does not say when it was signed") };
        if (now - time).abs() > WINDOW_MS {
            return no("the clock of your computer and the clock of the server are more than 5 minutes apart; set your clock");
        }
        let register = register_of(store)?;
        let Some(k) = register.get(&self.key).filter(|k| !k.revoked) else {
            return no("your key is not a live key of this store");
        };
        let text = request_text(&store.id, method, target, self);
        if !hex::decode(&self.sign).is_ok_and(|sig| verify_signature(&k.public_key, text.as_bytes(), &sig)) {
            return no("its signature does not verify");
        }
        if load_people_state(store)?.builders.get(&k.person).is_some_and(|b| b.off) {
            return no("this builder is switched off");
        }
        let mut seen = SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let seen = seen.get_or_insert_with(HashMap::new);
        if seen.len() > 10_000 {
            seen.retain(|_, t| (now - *t).abs() <= WINDOW_MS);
        }
        if seen.insert(self.sign.clone(), time).is_some() {
            return no("it was sent before");
        }
        Ok(k.id.clone())
    }
}

/// What one asker is given.
#[derive(Default)]
pub(crate) struct Handout {
    /// The contents that are kept back, with their pieces.
    kept: BTreeSet<String>,
    /// All contents that were looked at. `None`: the store limits nobody. A file can arrive before
    /// the record that says where it stands, so what was not looked at is not given yet.
    seen: Option<Arc<BTreeSet<String>>>,
    /// Whether the logs about the use of the store are kept back too.
    own_logs_kept: bool,
}

impl Handout {
    pub(crate) fn gives(&self, id: &str) -> bool {
        !self.kept.contains(id) && self.seen.as_ref().is_none_or(|s| s.contains(id))
    }

    /// Whether the asker may know of this content. A record may also speak of one that is in the
    /// store no more, such as a purged one; there is nothing of it to give.
    pub(crate) fn may_know(&self, store: &Store, id: &str) -> Result<bool> {
        Ok(self.gives(id) || (!self.kept.contains(id) && state_of(&store.files, id)? != ObjectState::Present))
    }

    pub(crate) fn keeps_log(&self, log: &str) -> bool {
        self.own_logs_kept && OWN_LOGS.contains(&log)
    }
}

/// All rows of the store and the minute: while they are the same, so is the answer.
type Stamp = Vec<(String, [u8; 32])>;
type Known = HashMap<(PathBuf, String), (Stamp, i64, Arc<Handout>)>;
static HANDOUTS: Mutex<Option<Known>> = Mutex::new(None);
const MOST_KNOWN: usize = 256;

/// What the server gives to this key. `None`: the request was not signed.
pub(crate) fn handout(store: &Store, asker: Option<&str>) -> Result<Arc<Handout>> {
    if !limits_readers(store)? {
        return Ok(Arc::default());
    }
    let Some(key) = asker else {
        return fail(
            ErrorCode::NotAllowed,
            "this store limits who may read what, so its server answers only to a person who signs with their own key. Name your key (--key or ORCHARD_KEY)",
        );
    };
    let mut stamp = Stamp::new();
    for log in store.records.logs()? {
        let head = store.records.head(&log)?;
        stamp.push((log, head.chain));
    }
    let minute = now_ms() / 60_000;
    let place = (store.dir.clone(), key.to_string());
    let known = |f: &mut dyn FnMut(&mut Known)| f(HANDOUTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_or_insert_with(HashMap::new));
    let mut had = None;
    known(&mut |k| had = k.get(&place).filter(|h| h.0 == stamp && h.1 == minute).map(|h| Arc::clone(&h.2)));
    if let Some(h) = had {
        return Ok(h);
    }
    let mut made = work_out(store, key)?;
    known(&mut |k| {
        // An answer of an earlier minute is never used again. Two askers who were answered from
        // the same files share one list of them.
        k.retain(|_, h| h.1 == minute);
        let same = k.iter().filter(|(p, _)| p.0 == place.0).find_map(|(_, h)| h.2.seen.clone().filter(|s| Some(s) == made.seen.as_ref()));
        if same.is_some() {
            made.seen = same;
        }
    });
    let made = Arc::new(made);
    known(&mut |k| {
        if k.len() >= MOST_KNOWN {
            k.clear();
        }
        k.insert(place.clone(), (stamp.clone(), minute, Arc::clone(&made)));
    });
    Ok(made)
}

fn work_out(store: &Store, key: &str) -> Result<Handout> {
    let register = register_of(store)?;
    let gate = read_gate_of(store, key)?;
    let k = register.get(key).filter(|k| k.kind == "person");
    let looks_after = k.is_some_and(|k| k.id == register.owner || k.roles.iter().any(|r| r == "admin" || r == "auditor"));
    if !looks_after && !gate.reads_whole() {
        let name = register.get(key).map_or("", |k| k.name.as_str());
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "the key \"{name}\" may read a part of this store, not the whole, and a clone holds the records of the whole store. \
                 Work on the computer where the store is, or ask the owner for a right to read the whole store (orchard access set read --person NAME). What is restricted stays closed also then"
            ),
        );
    }
    let hidden = load_gray(store)?;
    let (at, named) = places_of(store)?;
    let mut kept = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut lists = Vec::new();
    for (id, _) in store.files.list()? {
        seen.insert(id.clone());
        if is_id(&id, Some(Domain::Content)) {
            if !may(&gate, &at, &named, &hidden, &id) {
                kept.insert(id);
            }
        } else if is_id(&id, Some(Domain::Manifest)) {
            lists.push(id);
        }
    }
    // A large file is kept as pieces under a list of them.
    let mut pieces: BTreeMap<String, bool> = BTreeMap::new();
    for list in lists {
        let id = orchard_core::hash::id_from_raw(Domain::Content, &parse_id(&list, None)?.1)?;
        let yes = may(&gate, &at, &named, &hidden, &id);
        for p in store.files.get(&list)?.map(|b| decode_manifest(&b)).transpose()?.into_iter().flat_map(|m| m.pieces) {
            *pieces.entry(orchard_core::content::chunk_id(&p.raw)?).or_default() |= yes;
        }
        if !yes {
            kept.insert(manifest_id(&id)?);
            kept.insert(id.clone());
        }
        seen.insert(id);
    }
    kept.extend(pieces.into_iter().filter(|(_, yes)| !yes).map(|(id, _)| id));
    Ok(Handout { kept, seen: Some(Arc::new(seen)), own_logs_kept: !looks_after })
}

type Places = BTreeMap<String, BTreeSet<String>>;

/// A file is given when this key may read one of the places where it stands or stood. A text
/// that only a record names is given with the records. What nothing names is not.
fn may<T>(gate: &orchard_governance::gate::ReadGate, at: &Places, named: &BTreeSet<String>, hidden: &BTreeMap<String, T>, id: &str) -> bool {
    !hidden.contains_key(id) && at.get(id).map_or_else(|| named.contains(id), |paths| paths.iter().any(|p| gate.may(p)))
}

/// Where each file stands or stood, also in the changes that wait, and what the other records name.
fn places_of(store: &Store) -> Result<(Places, BTreeSet<String>)> {
    let mut at = Places::new();
    let mut named = BTreeSet::new();
    let mut put = |entries: &[orchard_core::change::ChangeEntry]| {
        for e in entries {
            if let Some(h) = &e.hash {
                at.entry(h.clone()).or_default().insert(e.path.clone());
            }
        }
    };
    for log in store.records.logs()? {
        for row in read_all_rows(store, &log)? {
            if log == "changes" {
                let c = decode_change(&row.body)?;
                put(&c.entries);
                named.insert(c.reason);
                continue;
            }
            if log == PROPOSALS_LOG {
                let packet = decode_event(&row.body)?.data.get("packet").and_then(Value::as_bytes).and_then(|b| Packet::decode(b).ok());
                if let Some(p) = packet {
                    put(&p.entries);
                    named.insert(p.reason);
                }
                continue;
            }
            if let Ok(v) = decode(&row.body) {
                name_contents(&v, &mut named);
            }
            if let Ok(ev) = decode_ledger_row(&row) {
                ev.payload.values().for_each(|v| name_contents(v, &mut named));
            }
        }
    }
    Ok((at, named))
}

fn name_contents(v: &Value, named: &mut BTreeSet<String>) {
    match v {
        Value::List(l) => l.iter().for_each(|v| name_contents(v, named)),
        Value::Map(m) => m.values().for_each(|v| name_contents(v, named)),
        Value::Bytes(b) if b.len() == 33 => named.extend(id_from_bytes(b, Some(Domain::Content)).ok()),
        Value::Text(t) if is_id(t, Some(Domain::Content)) => drop(named.insert(t.clone())),
        _ => {}
    }
}

/// The contents of the changes that wait which their author is known to have sent, each with
/// the key of that author. Whoever votes on another computer needs to know it there too.
pub(crate) fn sent_by_author(store: &Store) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for p in open_proposals(store)? {
        for h in p.packet.entries.iter().filter_map(|e| e.hash.as_ref()) {
            if orchard_vcs::door::was_staged(store, &p.packet.author, h)? {
                out.push((p.packet.author.clone(), h.clone()));
            }
        }
    }
    Ok(out)
}
