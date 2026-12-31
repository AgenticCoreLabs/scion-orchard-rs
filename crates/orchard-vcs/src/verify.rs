use orchard_core::change::{contents_of, decode_change};
use orchard_core::content::state_of;
use orchard_core::enc::Value;
use orchard_core::errors::Result;
use orchard_core::hash::{id_from_bytes, id_of, Domain};
use orchard_core::keys::verify_signature;
use orchard_core::ledger::{decode_event, read_all_rows};
use orchard_core::packs::ObjectState;
use orchard_core::refs::{decode_move, decode_ref, MoveRecord, MOVE_KINDS};
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::{decode_genesis, Store};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::proposals::PROPOSALS_LOG;
use crate::pushed::{line_acts, move_aim, LineAct};
use crate::signed::{merge_problem, move_is_signed, signed_change, MergeLook, Offered};

#[derive(Debug, Clone, Serialize)]
pub struct VerifyCounts {
    pub changes: usize,
    pub moves: usize,
    pub refs: usize,
    pub contents: usize,
    /// Of these, the ones that the server did not give to this copy.
    pub kept_back: usize,
    /// Changes that were put together with newer work, whose parts are not all here.
    pub merges_not_read: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub problems: Vec<String>,
    pub counts: VerifyCounts,
}

impl VerifyReport {
    /// In a clone: a sentence about the contents that the server did not give to it.
    pub fn not_given(&self) -> String {
        match self.counts.kept_back {
            0 => String::new(),
            n => format!(" {n} of the contents are not in this copy: its server did not give them."),
        }
    }
}

fn on_line(parent_of: &HashMap<String, Option<String>>, start: &str, ancestor: &str) -> bool {
    let mut cur = Some(start);
    let mut visited = HashSet::new();
    while let Some(c) = cur {
        if c == ancestor {
            return true;
        }
        if !visited.insert(c) {
            return false;
        }
        cur = parent_of.get(c).and_then(|p| p.as_deref());
    }
    false
}

pub fn verify_store(store: &Store, deep: bool) -> Result<VerifyReport> {
    let mut report = verify_files(store, deep)?;
    signature_problems(store, &mut report)?;
    report.ok = report.problems.is_empty();
    Ok(report)
}

/// The same without who signed the changes and the moves. A backup asks this: a missing
/// signature is no damage of the files.
pub fn verify_files(store: &Store, deep: bool) -> Result<VerifyReport> {
    let mut problems: Vec<String> = Vec::new();
    let mut say = |text: String| put(&mut problems, text);
    let mut counts = VerifyCounts {
        changes: 0,
        moves: 0,
        refs: 0,
        contents: 0,
        kept_back: 0,
        merges_not_read: 0,
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut parent_of: HashMap<String, Option<String>> = HashMap::new();
    let mut contents: HashSet<String> = HashSet::new();

    store.records.snapshot(|records| {
        // 1. Genesis record
        let head = records.head("genesis")?;
        let first = records.at("genesis", 1)?;
        match first {
            Some(ref row) if head.seq == 1 => {
                if row.key != store.id || id_of(Domain::Record, &row.body) != store.id {
                    say("the first record does not hash to the id of the store".to_string());
                }
                if let Err(e) = decode_genesis(&row.body) {
                    say(format!("the first record is not readable: {}", e.message));
                }
            }
            _ => say("the store must have exactly one first record".to_string()),
        }

        // 2. Every log's hash chain
        for log in records.logs()? {
            let v = records.verify_log(&log)?;
            if !v.ok {
                say(format!(
                    "the log \"{log}\" is broken at row {}",
                    v.bad_seq.unwrap_or(0)
                ));
            }
        }

        // 3. Every change record
        let mut after = 0i64;
        loop {
            let rows = records.range("changes", after, 500)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                after = row.seq;
                counts.changes += 1;
                let c = match decode_change(&row.body) {
                    Ok(c) => c,
                    Err(e) => {
                        say(format!("change row {} is not readable: {}", row.seq, e.message));
                        continue;
                    }
                };
                if c.id != row.key {
                    say(format!("change row {} does not hash to its id", row.seq));
                }
                if seen.contains(&c.id) {
                    say(format!("change {} is stored twice", c.id));
                }
                for p in &c.parents {
                    if !seen.contains(p) {
                        say(format!(
                            "change {} is built on {p}, which is not stored before it",
                            c.id
                        ));
                    }
                }
                parent_of.insert(c.id.clone(), c.parents.first().cloned());
                seen.insert(c.id.clone());
                for cid in contents_of(&c) {
                    contents.insert(cid);
                }
            }
        }

        // 4. Moves replayed against refs
        let mut replayed: HashMap<String, (Option<String>, i64)> = HashMap::new();
        let mut after_m = 0i64;
        loop {
            let rows = records.range("moves", after_m, 500)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                after_m = row.seq;
                counts.moves += 1;
                let m = match decode_move(&row.body) {
                    Ok(m) => m,
                    Err(e) => {
                        say(format!("move row {} is not readable: {}", row.seq, e.message));
                        continue;
                    }
                };
                if m.ref_name != row.key {
                    say(format!("move row {} is filed under another line", row.seq));
                }
                let state = replayed
                    .get(&m.ref_name)
                    .cloned()
                    .unwrap_or((None, 0));
                if let Some(ref to) = m.to {
                    if !seen.contains(to) {
                        say(format!(
                            "move row {} of \"{}\" points to {to}, which is not stored",
                            row.seq, m.ref_name
                        ));
                    }
                }
                if !MOVE_KINDS.contains(&m.kind.as_str()) {
                    say(format!(
                        "move row {} of \"{}\" is of the unknown kind \"{}\"",
                        row.seq, m.ref_name, m.kind
                    ));
                } else {
                    let landing = m.kind == "land" || m.kind == "import";
                    if landing {
                        if m.who.is_some() || m.time.is_some() {
                            say(format!(
                                "move row {} of \"{}\" is a landing that names its own who or when",
                                row.seq, m.ref_name
                            ));
                        }
                        if let (Some(ref from), Some(ref to)) = (&state.0, &m.to) {
                            if parent_of.get(to).and_then(|p| p.as_deref()) != Some(from.as_str()) {
                                say(format!(
                                    "move row {} of \"{}\" is a landing of {to}, which is not built on the old head {from}",
                                    row.seq, m.ref_name
                                ));
                            }
                        }
                    } else if m.kind == "undo" {
                        if let (Some(ref from), Some(ref to)) = (&state.0, &m.to) {
                            if from == to || !on_line(&parent_of, from, to) {
                                say(format!(
                                    "move row {} of \"{}\" is an undo to {to}, which is not in the history of the old head",
                                    row.seq, m.ref_name
                                ));
                            }
                        }
                    } else if m.kind == "redo" || m.kind == "forward" {
                        if let (Some(ref from), Some(ref to)) = (&state.0, &m.to) {
                            if from == to || !on_line(&parent_of, to, from) {
                                say(format!(
                                    "move row {} of \"{}\" moves forward to {to}, which is not built on the old head",
                                    row.seq, m.ref_name
                                ));
                            }
                        }
                    }
                }
                replayed.insert(m.ref_name, (m.to, state.1 + 1));
            }
        }

        let mut refs_map = HashMap::new();
        for row in records.keys("refs", "", None)? {
            counts.refs += 1;
            match decode_ref(&row.value) {
                Ok(rv) => {
                    refs_map.insert(row.key, rv);
                }
                Err(e) => say(format!("the ref \"{}\" is not readable: {}", row.key, e.message)),
            }
        }
        for (name, rv) in &refs_map {
            match replayed.get(name) {
                None => say(format!("the ref \"{name}\" has no move in the log")),
                Some((want_to, want_moves)) => {
                    if *want_to != rv.target || *want_moves != rv.moves {
                        say(format!(
                            "the ref \"{name}\" points to {:?} after {} moves, but its log says {:?} after {want_moves}",
                            rv.target, rv.moves, want_to
                        ));
                    }
                }
            }
        }
        for name in replayed.keys() {
            if !refs_map.contains_key(name) {
                say(format!("the log moves the line \"{name}\", but there is no such ref"));
            }
        }

        // 5. Landed proposals
        for row in records.keys("landed", "", None)? {
            let ok = id_from_bytes(&row.value, Some(Domain::Change))
                .ok()
                .is_some_and(|cid| seen.contains(&cid));
            if !ok {
                say(format!(
                    "the landed proposal {} names a change that is not stored",
                    row.key
                ));
            }
        }

        // 6. Key register and rulebook
        match load_checked_register(records, &store.id, &store.genesis.owner) {
            Ok(reg) => {
                if let Err(e) = load_checked_rules(records, &store.id, &reg) {
                    say(format!("the rule book does not check: {}", e.message));
                }
            }
            Err(e) => say(format!("the key register does not check: {}", e.message)),
        }

        Ok(())
    })?;

    // 7. Contents presence & optional deep pack verification
    counts.contents = contents.len();
    for cid in &contents {
        match state_of(&store.files, cid) {
            Ok(ObjectState::Present) => {}
            Ok(ObjectState::Removed) => {}
            Ok(ObjectState::Absent) if store.derived.get(KEPT_BACK_MAP, cid)?.is_some() => counts.kept_back += 1,
            Ok(ObjectState::Absent) => say(format!("the content {cid} is missing from the file store")),
            Err(e) => say(format!("content {cid} check failed: {}", e.message)),
        }
    }
    if deep {
        let pv = store.files.verify()?;
        if !pv.ok {
            for bad_id in pv.bad {
                say(format!("stored object {bad_id} failed its integrity check"));
            }
        }
    }

    Ok(VerifyReport {
        ok: problems.is_empty(),
        problems,
        counts,
    })
}

fn put(problems: &mut Vec<String>, text: String) {
    if problems.len() < 200 {
        problems.push(text);
    }
}

/// Every change carries the signature of its author, for exactly what it changes on the line
/// it says; every approval it names is a yes to that very change; it landed on that line, once.
/// Every undo and redo carries the signature of who moved the line, and a line that was made or
/// ended by hand has its signed record.
fn signature_problems(store: &Store, report: &mut VerifyReport) -> Result<()> {
    let Ok(register) = load_checked_register(&store.records, &store.id, &store.genesis.owner) else { return Ok(()) };
    let mut say = |text: String| put(&mut report.problems, text);
    let good = |key: Option<&str>, text: Option<&[u8]>, sig: Option<&[u8]>| {
        key.and_then(|k| register.get(k)).is_some_and(|k| matches!((text, sig), (Some(t), Some(s)) if verify_signature(&k.public_key, t, s)))
    };
    let mut yes: HashMap<String, String> = HashMap::new(); // a vote, and the packet it says yes to
    let mut unsigned_offers = 0usize;
    for row in read_all_rows(store, PROPOSALS_LOG)? {
        let Ok(ev) = decode_event(&row.body) else {
            say(format!("proposal row {} is not readable", row.seq));
            continue;
        };
        let bytes = |field: &str| ev.data.get(field).and_then(Value::as_bytes);
        match ev.kind.as_str() {
            "open" | "revise" => match Offered::of_event(&row.key, &ev) {
                None => unsigned_offers += 1,
                Some(offer) if ev.who.as_deref().is_some_and(|who| offer.is_by(&store.id, &register, who, bytes("packet").unwrap_or_default())) => {}
                Some(_) => say(format!("the change offered in proposal row {} is not signed by its author", row.seq)),
            },
            "vote" => {
                if !good(ev.who.as_deref(), bytes("request"), bytes("sig")) {
                    say(format!("the vote in proposal row {} is not signed by its voter", row.seq));
                }
                let packet = bytes("packet").and_then(|b| id_from_bytes(b, Some(Domain::Proposal)).ok());
                if let Some(packet) = packet.filter(|_| ev.data.get("verdict").and_then(Value::as_str) == Some("yes")) {
                    yes.insert(id_of(Domain::Record, &row.body), packet);
                }
            }
            _ => {}
        }
    }

    let mut unsigned: Vec<String> = Vec::new();
    let mut line_of: HashMap<String, String> = HashMap::new();
    let mut parent_of: HashMap<String, Option<String>> = HashMap::new();
    let mut not_read = 0usize;
    for row in read_all_rows(store, "changes")? {
        let Ok(c) = decode_change(&row.body) else { continue }; // said before
        parent_of.insert(c.id.clone(), c.parents.first().cloned());
        if !c.extra.contains_key("s") {
            unsigned.push(c.id);
            continue;
        }
        let signed = match signed_change(&store.id, &register, &c) {
            Ok(signed) => signed,
            Err(why) => {
                say(format!("the change {} {why}", c.id));
                continue;
            }
        };
        for vote in c.extra.get("a").and_then(Value::as_list).unwrap_or(&[]) {
            let id = vote.as_bytes().and_then(|b| id_from_bytes(b, Some(Domain::Record)).ok()).unwrap_or_default();
            if yes.get(&id) != Some(&signed.packet.id) {
                say(format!("the change {} names an approval that is no yes to it", c.id));
            }
        }
        if signed.rebased && c.parents.iter().chain(&signed.packet.base).all(|p| parent_of.contains_key(p)) {
            match merge_problem(store, &c, &signed.packet)? {
                MergeLook::Good { .. } => {}
                MergeLook::NotHere => not_read += 1,
                MergeLook::Wrong(why) => say(format!("the change {} {why}", c.id)),
            }
        }
        line_of.insert(c.id, signed.packet.line);
    }
    let early = "A store that an early build made has none; make the store new with this version";
    if let Some(first) = unsigned.first() {
        let n = unsigned.len();
        say(format!("{n} change{} no signature of the author, the first is {first}. {early}", if n == 1 { " carries" } else { "s carry" }));
    }
    if unsigned_offers > 0 {
        say(format!("{unsigned_offers} proposal{} no signature of the author. {early}", if unsigned_offers == 1 { " carries" } else { "s carry" }));
    }

    let mut lines: BTreeMap<String, (Vec<MoveRecord>, usize)> = BTreeMap::new();
    let mut acts: HashMap<String, Vec<LineAct>> = HashMap::new();
    let mut landed: HashSet<(String, String)> = HashSet::new();
    for row in read_all_rows(store, "moves")? {
        let Ok(m) = decode_move(&row.body) else { continue }; // said before
        let (before, by_hand) = lines.entry(m.ref_name.clone()).or_default();
        let from = before.last().and_then(|m| m.to.clone());
        let mut say = |why: String| say(format!("move row {} of \"{}\" {why}", row.seq, m.ref_name));
        match m.kind.as_str() {
            "land" => {
                let to = m.to.as_deref().unwrap_or_default();
                if let Some(line) = line_of.get(to).filter(|l| **l != m.ref_name) {
                    say(format!("lands the change {to}, which its author signed for the line \"{line}\""));
                }
                if !landed.insert((m.ref_name.clone(), to.to_string())) {
                    say(format!("lands the change {to} a second time"));
                }
            }
            "undo" | "redo" => {
                let word = if m.kind == "undo" { "an undo" } else { "a redo" };
                if !move_is_signed(&store.id, &register, &m, from.as_deref()) {
                    say(format!("is {word} that is not signed by the person it names"));
                }
                if move_aim(&m, before, from.as_ref().and_then(|f| parent_of.get(f)).cloned().flatten()) != m.to {
                    say(format!("does not go where {word} goes"));
                }
                if m.at.is_some() && before.iter().any(|old| old.sig == m.sig) {
                    say("repeats a signature that was used before".into());
                }
            }
            "create" | "drop" => {
                if !acts.contains_key(&m.ref_name) {
                    acts.insert(m.ref_name.clone(), line_acts(store, &m.ref_name)?);
                }
                if !acts[&m.ref_name].get(*by_hand).is_some_and(|a| a.is_of(&m)) {
                    say("has no signed record of the person it names".into());
                }
                *by_hand += 1;
            }
            kind => say(format!("is a \"{kind}\", which nobody signed")),
        }
        before.push(m);
    }
    report.counts.merges_not_read = not_read;
    Ok(())
}

/// In a clone: the contents that the server named and did not give, because they are not for
/// the person of this clone, or were taken away for good.
const KEPT_BACK_MAP: &str = "kept-back";

/// Notes which contents of these changes did not come with them.
pub fn note_kept_back<'a>(store: &Store, changes: impl Iterator<Item = &'a [u8]>) -> Result<usize> {
    let mut absent = HashSet::new();
    for body in changes {
        for id in contents_of(&decode_change(body)?) {
            if state_of(&store.files, &id)? == ObjectState::Absent {
                absent.insert(id);
            }
        }
    }
    store.derived.transaction(|d| {
        for id in &absent {
            if d.get(KEPT_BACK_MAP, id)?.is_none() {
                d.set(KEPT_BACK_MAP, id, &[1], None)?;
            }
        }
        Ok(())
    })?;
    Ok(absent.len())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct AnchorEntry {
    pub seq: i64,
    pub chain: String,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct AnchorSnapshot {
    pub store_id: String,
    pub exported_at: i64,
    pub logs: std::collections::BTreeMap<String, AnchorEntry>,
}

/// Exports a signed-chain anchor snapshot of every log head for offline witness storage.
pub fn export_anchors(store: &Store) -> Result<AnchorSnapshot> {
    let mut logs = std::collections::BTreeMap::new();
    for log_name in store.records.logs()? {
        let head = store.records.head(&log_name)?;
        if head.seq > 0 {
            logs.insert(
                log_name,
                AnchorEntry {
                    seq: head.seq,
                    chain: bytes_to_hex(&head.chain),
                },
            );
        }
    }
    let exported_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    Ok(AnchorSnapshot {
        store_id: store.id.clone(),
        exported_at,
        logs,
    })
}

/// Verifies that the live store still matches an external witness anchor snapshot
/// (detects full-disk history rewrites / split-view equivocation).
pub fn verify_against_anchors(store: &Store, anchors: &AnchorSnapshot) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    if anchors.store_id != store.id {
        problems.push(format!(
            "external anchor store_id {} does not match live store {}",
            anchors.store_id, store.id
        ));
        return Ok(problems);
    }
    for (log_name, anchor) in &anchors.logs {
        match store.records.at(log_name, anchor.seq)? {
            None => problems.push(format!(
                "external anchor violation: log '{log_name}' is missing anchored row {}",
                anchor.seq
            )),
            Some(row) => {
                let live_chain = bytes_to_hex(&row.chain);
                if live_chain != anchor.chain {
                    problems.push(format!(
                        "external anchor violation: log '{log_name}' row {} chain {} != anchored {}",
                        anchor.seq, live_chain, anchor.chain
                    ));
                }
            }
        }
    }
    Ok(problems)
}

/// Replicates external witness anchors atomically to `mirror_path` outside `store.dir`.
/// Enforces strict monotonicity: if a prior anchor snapshot exists at `mirror_path`,
/// refuses to overwrite it if the store ID changed, any log sequence regressed, or any
/// previously anchored row's chain hash diverged (anti-rollback / anti-equivocation gate).
pub fn replicate_anchors_to_path(store: &Store, mirror_path: &std::path::Path) -> Result<AnchorSnapshot> {
    let store_canon = std::fs::canonicalize(&store.dir).unwrap_or_else(|_| store.dir.clone());
    if let Some(parent) = mirror_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                orchard_core::errors::OrchardError::new(
                    orchard_core::errors::ErrorCode::Fault,
                    format!("cannot create anchor mirror parent: {e}"),
                )
            })?;
        }
        let parent_canon = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        if parent_canon.starts_with(&store_canon) {
            return orchard_core::errors::fail(
                orchard_core::errors::ErrorCode::NotAllowed,
                "witness anchor mirror path must be outside the store directory",
            );
        }
    }
    if mirror_path.exists() {
        let existing_raw = std::fs::read_to_string(mirror_path).map_err(|e| {
            orchard_core::errors::OrchardError::new(
                orchard_core::errors::ErrorCode::Fault,
                format!("cannot read existing anchor mirror: {e}"),
            )
        })?;
        let prev: AnchorSnapshot = serde_json::from_str(&existing_raw).map_err(|e| {
            orchard_core::errors::OrchardError::new(
                orchard_core::errors::ErrorCode::Damaged,
                format!("corrupt existing anchor mirror: {e}"),
            )
        })?;
        let problems = verify_against_anchors(store, &prev)?;
        if !problems.is_empty() {
            return orchard_core::errors::fail(
                orchard_core::errors::ErrorCode::Damaged,
                format!("refusing non-monotonic anchor mirror update: {}", problems.join("; ")),
            );
        }
    }
    let snap = export_anchors(store)?;
    let encoded = serde_json::to_string_pretty(&snap).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor serialize failed: {e}"),
        )
    })?;
    let tmp = mirror_path.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{encoded}\n")).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor mirror write failed: {e}"),
        )
    })?;
    std::fs::rename(&tmp, mirror_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        orchard_core::errors::OrchardError::new(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor mirror rename failed: {e}"),
        )
    })?;
    Ok(snap)
}

/// Automatically mirrors witness anchors when `ORCHARD_ANCHOR_MIRROR_PATH` is set.
pub fn replicate_anchors_from_env(store: &Store) -> Result<Option<AnchorSnapshot>> {
    match std::env::var("ORCHARD_ANCHOR_MIRROR_PATH") {
        Ok(raw) if !raw.trim().is_empty() => {
            let snap = replicate_anchors_to_path(store, std::path::Path::new(raw.trim()))?;
            Ok(Some(snap))
        }
        _ => Ok(None),
    }
}

/// Pipes a verified `AnchorSnapshot` JSON to an external witness executable on stdin
/// without shell interpolation (e.g., an S3 Object Lock, GCS, or remote witness uploader).
pub fn push_anchors_via_hook(executable: &str, snap: &AnchorSnapshot) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    if executable.trim().is_empty()
        || executable.contains('\n')
        || executable.contains('\r')
        || executable.contains('\0')
    {
        return orchard_core::errors::fail(
            orchard_core::errors::ErrorCode::Usage,
            "invalid ORCHARD_ANCHOR_HOOK_CMD executable",
        );
    }
    let payload = serde_json::to_vec_pretty(snap).map_err(|e| {
        orchard_core::errors::OrchardError::new(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor hook serialize failed: {e}"),
        )
    })?;
    let mut child = Command::new(executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            orchard_core::errors::OrchardError::new(
                orchard_core::errors::ErrorCode::Fault,
                format!("anchor hook '{executable}' failed to spawn: {e}"),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload).map_err(|e| {
            orchard_core::errors::OrchardError::new(
                orchard_core::errors::ErrorCode::Fault,
                format!("anchor hook stdin write failed: {e}"),
            )
        })?;
    }
    let status = child.wait().map_err(|e| {
        orchard_core::errors::OrchardError::new(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor hook wait failed: {e}"),
        )
    })?;
    if !status.success() {
        return orchard_core::errors::fail(
            orchard_core::errors::ErrorCode::Fault,
            format!("anchor witness hook '{executable}' exited with non-zero status"),
        );
    }
    Ok(())
}

/// Runs monotonic witness mirroring (`ORCHARD_ANCHOR_MIRROR_PATH`) and/or external witness push
/// (`ORCHARD_ANCHOR_HOOK_CMD`) from environment variables.
pub fn replicate_and_push_anchors_from_env(store: &Store) -> Result<Option<AnchorSnapshot>> {
    let mirrored = replicate_anchors_from_env(store)?;
    let hook = std::env::var("ORCHARD_ANCHOR_HOOK_CMD")
        .ok()
        .filter(|v| !v.trim().is_empty());
    if let Some(cmd) = hook {
        let snap = match mirrored {
            Some(s) => s,
            None => export_anchors(store)?,
        };
        push_anchors_via_hook(cmd.trim(), &snap)?;
        return Ok(Some(snap));
    }
    Ok(mirrored)
}
