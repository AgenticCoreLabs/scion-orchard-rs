//! The other store of a clone, a fetch or a push: a folder on this computer, or a server.
//!
//! Two stores may both have gone on since they were last the same. Which rows go over is
//! worked out here, before anything is written. A row is never left out in silence: either
//! the new rows of both sides fit together, or nothing at all is taken.

use std::collections::{BTreeMap, BTreeSet};

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::hash::{chain_next, id_from_raw, id_of, parse_id, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::read_all_rows;
use orchard_core::records::LogRow;
use orchard_core::store::Store;
use serde_json::Value as Json;

use crate::asker::{sent_by_author, sign_request, OWN_LOGS};
use crate::server::{ask_server, take_answer};

/// The logs in which only the rows under one key belong together: a change, the moves of one
/// line, the steps of one proposal, the reviews of one change. New rows of both sides fit
/// together as long as they are not about the same one.
const LOGS_BY_KEY: [&str; 4] = ["changes", "moves", "proposals", "reviews"];

pub(crate) enum Other {
    Folder(Box<Store>),
    Server(Box<Remote>),
}

/// A server, and how this side makes itself known to it.
pub(crate) struct Remote {
    base: String,
    token: Option<String>,
    /// The id of its store: a signature is good for one store only.
    store: String,
    signer: Option<KeySigner>,
}

impl Remote {
    /// One request, signed with the key of the person when there is one.
    fn send(&self, method: &str, target: &str, content_type: Option<&str>, body: Option<&[u8]>) -> Result<(u16, Vec<u8>)> {
        let signed = self.signer.as_ref().map(|k| sign_request(k, &self.store, method, target, body.unwrap_or_default())).unwrap_or_default();
        let headers: Vec<(&str, &str)> = signed.iter().map(|(n, v)| (*n, v.as_str())).collect();
        ask_server(method, &format!("{}{target}", self.base), self.token.as_deref(), content_type, body, &headers)
    }

    fn get(&self, target: &str) -> Result<Vec<u8>> {
        let (status, body) = self.send("GET", target, None, None)?;
        take_answer("GET", &format!("{}{target}", self.base), status, body)
    }

    pub(crate) fn post_json(&self, target: &str, payload: &Json) -> Result<()> {
        self.post(target, "application/json", payload.to_string().as_bytes())
    }

    pub(crate) fn post(&self, target: &str, content_type: &str, body: &[u8]) -> Result<()> {
        let (status, answer) = self.send("POST", target, Some(content_type), Some(body))?;
        take_answer("POST", &format!("{}{target}", self.base), status, answer).map(|_| ())
    }
}

/// Rows of a log after a place, and the last row of that log with its chain. An
/// early server does not say the last one.
struct Page {
    rows: Vec<LogRow>,
    head: Option<(i64, [u8; 32])>,
}

/// One log of two stores, from the first row on that is not the same in both.
pub(crate) struct Apart {
    pub ours: Vec<LogRow>,
    pub theirs: Vec<LogRow>,
    pub their_head: i64,
}

pub(crate) fn is_server(place: &str) -> bool {
    place.starts_with("http://") || place.starts_with("https://")
}

/// The ids of whole contents, out of all that a file store keeps. Of a large one it keeps
/// pieces and a list of them; the content goes over as one.
fn whole_contents(ids: Vec<String>) -> Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for id in ids {
        match parse_id(&id, None)? {
            (Domain::Content, _) => drop(out.insert(id)),
            (Domain::Manifest, raw) => drop(out.insert(id_from_raw(Domain::Content, &raw)?)),
            _ => {}
        }
    }
    Ok(out.into_iter().collect())
}

pub(crate) fn contents_in(store: &Store) -> Result<Vec<String>> {
    whole_contents(store.files.list()?.into_iter().map(|(id, _)| id).collect())
}

fn not_readable<T>(what: &str) -> Result<T> {
    fail(ErrorCode::Damaged, format!("the answer of the server is not readable: {what}"))
}

impl Other {
    pub(crate) fn open(place: &str, token: Option<&str>, signer: Option<&KeySigner>) -> Result<Self> {
        if is_server(place) {
            let mut there = Remote { base: place.trim_end_matches('/').to_string(), token: token.map(String::from), store: String::new(), signer: None };
            let said: Json = serde_json::from_slice(&there.get("/status")?).or_else(|e| not_readable(&format!("/status: {e}")))?;
            let Some(id) = said["store_id"].as_str().or_else(|| said["id"].as_str()) else { return not_readable("/status names no store") };
            there.store = id.to_string();
            there.signer = signer.cloned();
            return Ok(Self::Server(Box::new(there)));
        }
        Ok(Self::Folder(Box::new(Store::open(std::path::Path::new(place), true)?)))
    }

    fn ask(&self, path: &str) -> Result<Json> {
        let Self::Server(there) = self else { return Ok(Json::Null) };
        let bytes = there.get(path)?;
        serde_json::from_slice(&bytes).or_else(|e| not_readable(&format!("{path}: {e}")))
    }

    fn names(&self, path: &str, field: &str) -> Result<Vec<String>> {
        let said = self.ask(path)?;
        let Some(list) = said[field].as_array() else { return not_readable(path) };
        Ok(list.iter().filter_map(|v| v.as_str().map(String::from)).collect())
    }

    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Folder(s) => &s.id,
            Self::Server(there) => &there.store,
        }
    }

    /// The logs that the other store has and keeps to itself.
    pub(crate) fn kept_logs(&self) -> Result<Vec<String>> {
        let Self::Server(_) = self else { return Ok(vec![]) };
        let said = self.ask("/logs")?;
        Ok(said["kept"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect())
    }

    /// The contents of the changes that wait which their author is known to have sent. An
    /// early server does not say it.
    pub(crate) fn sent(&self) -> Result<Vec<(String, String)>> {
        if let Self::Folder(s) = self {
            return sent_by_author(s);
        }
        let Self::Server(there) = self else { return Ok(vec![]) };
        let (status, body) = there.send("GET", "/sent", None, None)?;
        if status == 404 {
            return Ok(vec![]);
        }
        let body = take_answer("GET", "/sent", status, body)?;
        let said: Json = serde_json::from_slice(&body).or_else(|e| not_readable(&format!("/sent: {e}")))?;
        let pair = |v: &Json| Some((v[0].as_str()?.to_string(), v[1].as_str()?.to_string()));
        Ok(said["sent"].as_array().into_iter().flatten().filter_map(pair).collect())
    }

    /// Nothing goes over between two stores that are not copies of one another.
    pub(crate) fn must_be(&self, store: &Store) -> Result<()> {
        let id = self.id();
        if id != store.id {
            return fail(ErrorCode::Usage, format!("remote store {id} does not match local store {}", store.id));
        }
        Ok(())
    }

    pub(crate) fn logs(&self) -> Result<Vec<String>> {
        match self {
            Self::Folder(s) => s.records.logs(),
            Self::Server(_) => self.names("/logs", "logs"),
        }
    }

    pub(crate) fn contents(&self) -> Result<Vec<String>> {
        match self {
            Self::Folder(s) => contents_in(s),
            Self::Server(_) => whole_contents(self.names("/objects", "objects")?),
        }
    }

    /// The bytes of a content, `None` when the other store has them no more.
    pub(crate) fn content(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let Self::Server(there) = self else {
            let Self::Folder(s) = self else { return Ok(None) };
            return content::get_bytes(&s.files, id);
        };
        let bytes = there.get(&format!("/content/{id}"))?;
        if id_of(Domain::Content, &bytes) != id {
            return fail(ErrorCode::Damaged, format!("remote object {id} failed hash verification"));
        }
        Ok(Some(bytes))
    }

    fn rows_after(&self, log: &str, after: i64) -> Result<Page> {
        if let Self::Folder(s) = self {
            // The last row first: what is written meanwhile is left for the next time.
            let head = s.records.head(log)?;
            let mut rows = Vec::new();
            let mut at = after;
            while at < head.seq {
                let next = s.records.range(log, at, 500)?;
                let Some(last) = next.last() else { break };
                at = last.seq;
                rows.extend(next.into_iter().filter(|r| r.seq <= head.seq));
            }
            return Ok(Page { rows, head: Some((head.seq, head.chain)) });
        }
        let mut page = Page { rows: Vec::new(), head: None };
        let mut at = after;
        for _ in 0..10_000 {
            let said = self.ask(&format!("/log/{log}?after={at}"))?;
            let Some(rows) = said["rows"].as_array() else { return not_readable(log) };
            for r in rows {
                let (Some(seq), Some(key), Some(body)) = (r["seq"].as_i64(), r["key"].as_str(), r["body_hex"].as_str()) else {
                    return not_readable(&format!("a row of the log {log}"));
                };
                if seq != at + 1 {
                    return fail(ErrorCode::Damaged, format!("row {seq} follows row {at} in remote log {log}"));
                }
                let Ok(body) = hex::decode(body) else { return not_readable(&format!("row {seq} of the log {log}")) };
                page.rows.push(LogRow { seq, key: key.to_string(), body, chain: Default::default() });
                at = seq;
            }
            let chain = said["head_chain"].as_str().and_then(|c| hex::decode(c).ok()).and_then(|c| c.try_into().ok());
            page.head = said["head"].as_i64().zip(chain);
            if rows.is_empty() || !said["has_more"].as_bool().unwrap_or(false) {
                return Ok(page);
            }
        }
        fail(ErrorCode::TooBig, format!("remote log {log} exceeded max pagination depth"))
    }

    /// Where a log of the two stores comes apart. The chain of a log says in one step whether
    /// one is the start of the other; only when it is not are all rows looked at.
    pub(crate) fn apart(&self, store: &Store, log: &str) -> Result<Apart> {
        let mine = store.records.head(log)?;
        let page = self.rows_after(log, mine.seq)?;
        if let Some((seq, chain)) = page.head {
            if seq >= mine.seq {
                let end = page.rows.iter().fold(mine.chain, |c, r| chain_next(&c, log, r.seq, &r.key, &r.body));
                if end == chain {
                    return Ok(Apart { ours: vec![], theirs: page.rows, their_head: seq });
                }
            } else if seq == 0 || store.records.at(log, seq)?.is_some_and(|r| r.chain == chain) {
                let ours = read_all_rows(store, log)?.into_iter().filter(|r| r.seq > seq).collect();
                return Ok(Apart { ours, theirs: vec![], their_head: seq });
            }
        }
        let mut ours = read_all_rows(store, log)?;
        let mut theirs = self.rows_after(log, 0)?.rows;
        let their_head = theirs.last().map_or(0, |r| r.seq);
        let same = ours.iter().zip(&theirs).take_while(|(a, b)| a.key == b.key && a.body == b.body).count();
        Ok(Apart { ours: ours.split_off(same), theirs: theirs.split_off(same), their_head })
    }

    /// The whole of the first record: it is the store.
    pub(crate) fn genesis(&self) -> Result<LogRow> {
        match self.rows_after("genesis", 0)?.rows.pop() {
            Some(first) if first.seq == 1 => Ok(first),
            _ => fail(ErrorCode::Damaged, "the server gives no first record of its store"),
        }
    }
}

/// The rows of `from` that `to` has not, in their order. Both are the rows of one log from the
/// place on where the two stores come apart. `doing` is what was asked for, in the words of a
/// message ("taken from \"origin\"").
pub(crate) fn missing(log: &str, to: &[LogRow], from: Vec<LogRow>, doing: &str) -> Result<Vec<LogRow>> {
    if to.is_empty() || from.is_empty() {
        return Ok(from);
    }
    if OWN_LOGS.contains(&log) {
        return Ok(vec![]);
    }
    if !LOGS_BY_KEY.contains(&log) {
        return fail(
            ErrorCode::Stale,
            format!(
                "both stores have new records in \"{log}\", and their order counts. Nothing was {doing}. \
                 Clone again into a new folder, and do there again what was new in this store."
            ),
        );
    }
    let mut had: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::new();
    for r in to {
        had.entry(&r.key).or_default().push(&r.body);
    }
    let mut met: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for r in from {
        let n = met.entry(r.key.clone()).or_default();
        *n += 1;
        match had.get(r.key.as_str()).and_then(|rows| rows.get(*n - 1)) {
            Some(body) if *body == r.body.as_slice() => {}
            Some(_) => return both_sides(log, &r.key, doing),
            None => out.push(r),
        }
    }
    Ok(out)
}

fn both_sides<T>(log: &str, key: &str, doing: &str) -> Result<T> {
    let why = match log {
        "moves" => format!(
            "the line \"{key}\" has new changes in both stores. Nothing was {doing}. Keep your files, clone again \
             into a new folder, and read your files there on a line of their own (orchard read --line NAME)"
        ),
        "proposals" => format!("both stores went on with the proposal {key}. Nothing was {doing}. Clone again into a new folder"),
        _ => format!("both stores went on with {key} in \"{log}\". Nothing was {doing}. Clone again into a new folder"),
    };
    fail(ErrorCode::Stale, why)
}
