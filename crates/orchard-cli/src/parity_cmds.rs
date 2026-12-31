use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::adminlog::alert_rows;
use orchard_core::enc::Value as EncValue;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{now_ms, read_ledger};
use orchard_core::registry::{Register, RegisteredKey};
use orchard_core::rulebook::load_checked_rules;
use orchard_core::secrets::MASK;
use orchard_core::store::Store;
use orchard_governance::hidden::{hold_list, load_gray};
use orchard_governance::register_of;
use orchard_governance::rights::restricted_list;
use orchard_governance::signing::{append_key_event, append_ledger, live_key};
use orchard_net::ci::outbound_log;
use orchard_net::util::head_files;
use orchard_governance::publish::releases;
use orchard_vcs::proposals::open_proposals;
use orchard_vcs::verify::{export_anchors, verify_against_anchors, verify_store, AnchorSnapshot};
use orchard_vcs::door::local_reader;
use orchard_vcs::work::checkout_for;
use serde_json::{json, Value as JsonValue};

pub const HANDOVER_LOG: &str = "handover";

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

pub fn require_active_person<'a>(
    store: &Store,
    reg: &'a Register,
    signer: &KeySigner,
    allowed_roles: &[&str],
    action: &str,
) -> Result<&'a RegisteredKey> {
    let Some(k) = reg.get(&signer.key_id) else {
        return fail(
            ErrorCode::NotAllowed,
            "signing key is not registered in this store",
        );
    };
    if k.revoked || k.kind == "actor" {
        return fail(
            ErrorCode::NotAllowed,
            format!("{action} requires an active person key"),
        );
    }
    live_key(store, &signer.key_id)?;
    let is_owner = k.id == reg.owner || k.roles.iter().any(|r| r == "owner");
    let has_role = (is_owner && allowed_roles.contains(&"owner"))
        || k.roles
            .iter()
            .any(|r| allowed_roles.contains(&r.as_str()));
    if !has_role {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "{action} requires one of these roles: {}",
                allowed_roles.join(", ")
            ),
        );
    }
    Ok(k)
}

#[derive(Debug, Clone)]
pub struct HandoverState {
    pub id: String,
    pub target: String,
    pub owner: String,
    pub why: String,
    pub state: String,
    pub started_at: i64,
    pub updated_at: i64,
}

pub fn load_handovers(store: &Store) -> Result<Vec<HandoverState>> {
    let entries = read_ledger(store, HANDOVER_LOG)?;
    let mut map: BTreeMap<String, HandoverState> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "handover-start" => {
                let target = ev
                    .payload
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let why = ev
                    .payload
                    .get("why")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                map.insert(
                    ev.id.clone(),
                    HandoverState {
                        id: ev.id,
                        target,
                        owner: ev.who,
                        why,
                        state: "open".to_string(),
                        started_at: ev.at,
                        updated_at: ev.at,
                    },
                );
            }
            "handover-stop" => {
                if let Some(hid) = ev.payload.get("handover").and_then(|v| v.as_str()) {
                    if let Some(h) = map.get_mut(hid) {
                        h.state = "stopped".to_string();
                        h.updated_at = ev.at;
                    }
                }
            }
            "handover-accept" => {
                if let Some(hid) = ev.payload.get("handover").and_then(|v| v.as_str()) {
                    if let Some(h) = map.get_mut(hid) {
                        h.state = "accepted".to_string();
                        h.updated_at = ev.at;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(map.into_values().collect())
}

pub fn start_handover(
    store: &Store,
    owner: &KeySigner,
    target_id: &str,
    why: &str,
) -> Result<(JsonValue, String)> {
    let reg = register_of(store)?;
    require_active_person(store, &reg, owner, &["owner"], "key handover")?;
    let Some(target_key) = reg.get(target_id) else {
        return fail(ErrorCode::Unknown, format!("unknown target key {target_id}"));
    };
    if target_key.revoked || target_key.kind == "actor" {
        return fail(
            ErrorCode::NotAllowed,
            "handover target must be an active person key",
        );
    }
    if target_id == reg.owner {
        return fail(ErrorCode::Usage, "target key is already the store owner");
    }
    if target_key.roles.iter().any(|r| r == "auditor") {
        return fail(ErrorCode::NotAllowed, "the key of the auditor never becomes the owner key");
    }
    let existing = load_handovers(store)?;
    if let Some(open) = existing.iter().find(|h| h.state == "open") {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "an open handover already exists ({}); stop it first with `handover stop {}`",
                open.id, open.id
            ),
        );
    }

    // Grant handover-target right so the target key can sign the final "owner" event on `key take`.
    let mut new_rights = target_key.rights.clone();
    if !new_rights.iter().any(|r| r == "handover-target") {
        new_rights.push("handover-target".to_string());
        new_rights.sort();
        new_rights.dedup();
    }
    let mut set_body = BTreeMap::new();
    set_body.insert(
        "id".to_string(),
        EncValue::Bytes(id_to_bytes(target_id, Some(Domain::Key))?),
    );
    set_body.insert(
        "roles".to_string(),
        EncValue::List(
            target_key
                .roles
                .iter()
                .map(|r| EncValue::Text(r.clone()))
                .collect(),
        ),
    );
    set_body.insert(
        "rights".to_string(),
        EncValue::List(new_rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
    );
    append_key_event(store, owner, "set", set_body, now_ms())?;

    let mut payload = BTreeMap::new();
    payload.insert("target".to_string(), EncValue::Text(target_id.to_string()));
    payload.insert("why".to_string(), EncValue::Text(why.to_string()));
    let ev = append_ledger(store, HANDOVER_LOG, "handover-start", payload, &[owner], now_ms())?;
    store.records.settle()?;

    let j = json!({
        "id": ev.id,
        "target": target_id,
        "owner": owner.key_id,
        "why": why,
        "state": "open",
    });
    let t = format!("Started owner handover {} to key {target_id}.", ev.id);
    Ok((j, t))
}

pub fn take_handover(
    store: &Store,
    taker: &KeySigner,
    handover_id: Option<&str>,
) -> Result<(JsonValue, String)> {
    let reg = register_of(store)?;
    let Some(k) = reg.get(&taker.key_id) else {
        return fail(
            ErrorCode::NotAllowed,
            "signing key is not registered in this store",
        );
    };
    if k.revoked || k.kind == "actor" {
        return fail(
            ErrorCode::NotAllowed,
            "key take requires an active person key",
        );
    }
    let all = load_handovers(store)?;
    let target_handover = if let Some(hid) = handover_id {
        all.into_iter()
            .find(|h| h.id == hid && h.state == "open")
            .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("no open handover {hid}")))?
    } else {
        all.into_iter()
            .find(|h| h.state == "open" && h.target == taker.key_id)
            .ok_or_else(|| {
                OrchardError::new(
                    ErrorCode::NotAllowed,
                    "no open owner handover is addressed to your key",
                )
            })?
    };

    if target_handover.target != taker.key_id {
        return fail(
            ErrorCode::NotAllowed,
            format!(
                "handover {} is addressed to {}, not {}",
                target_handover.id, target_handover.target, taker.key_id
            ),
        );
    }

    let mut owner_body = BTreeMap::new();
    owner_body.insert(
        "key".to_string(),
        EncValue::Bytes(id_to_bytes(&taker.key_id, Some(Domain::Key))?),
    );
    let seq = append_key_event(store, taker, "owner", owner_body, now_ms())?;

    let mut payload = BTreeMap::new();
    payload.insert(
        "handover".to_string(),
        EncValue::Text(target_handover.id.clone()),
    );
    payload.insert("new_owner".to_string(), EncValue::Text(taker.key_id.clone()));
    append_ledger(store, HANDOVER_LOG, "handover-accept", payload, &[taker], now_ms())?;
    store.records.settle()?;

    let j = json!({
        "handover": target_handover.id,
        "seq": seq,
        "owner": taker.key_id,
        "previous_owner": target_handover.owner,
        "state": "accepted",
    });
    let t = format!(
        "Accepted handover {}: key {} is now the store owner.",
        target_handover.id, taker.key_id
    );
    Ok((j, t))
}

pub fn handle_parity<F>(
    sdir: &Path,
    fdir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_primary: F,
) -> Result<(JsonValue, String, u8)>
where
    F: Fn() -> Result<KeySigner>,
{
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(String::as_str).unwrap_or("");

    match cmd {
        "handover" => match sub {
            "stop" => {
                let store = Store::open(sdir, false)?;
                let signer = load_primary()?;
                let reg = register_of(&store)?;
                require_active_person(&store, &reg, &signer, &["owner", "admin"], "handover stop")?;
                let all = load_handovers(&store)?;
                let target_id = pos.get(2).map(String::as_str);
                let open = if let Some(hid) = target_id {
                    all.into_iter()
                        .find(|h| h.id == hid && h.state == "open")
                        .ok_or_else(|| {
                            OrchardError::new(ErrorCode::Unknown, format!("no open handover {hid}"))
                        })?
                } else {
                    all.into_iter()
                        .find(|h| h.state == "open")
                        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, "no open handover to stop"))?
                };
                let why = opt_one(opts, "reason")
                    .or_else(|| opt_one(opts, "why"))
                    .unwrap_or("stopped");
                let mut payload = BTreeMap::new();
                payload.insert("handover".to_string(), EncValue::Text(open.id.clone()));
                payload.insert("why".to_string(), EncValue::Text(why.to_string()));
                append_ledger(&store, HANDOVER_LOG, "handover-stop", payload, &[&signer], now_ms())?;

                // If the caller is the owner, also strip the temporary handover-target right.
                let is_owner = signer.key_id == reg.owner
                    || reg
                        .get(&signer.key_id)
                        .is_some_and(|k| k.roles.iter().any(|r| r == "owner"));
                if is_owner {
                    if let Some(tk) = reg.get(&open.target) {
                        let filtered_rights: Vec<EncValue> = tk
                            .rights
                            .iter()
                            .filter(|r| r.as_str() != "handover-target")
                            .map(|r| EncValue::Text(r.clone()))
                            .collect();
                        let mut set_body = BTreeMap::new();
                        set_body.insert(
                            "id".to_string(),
                            EncValue::Bytes(id_to_bytes(&open.target, Some(Domain::Key))?),
                        );
                        set_body.insert(
                            "roles".to_string(),
                            EncValue::List(
                                tk.roles.iter().map(|r| EncValue::Text(r.clone())).collect(),
                            ),
                        );
                        set_body.insert("rights".to_string(), EncValue::List(filtered_rights));
                        let _ = append_key_event(&store, &signer, "set", set_body, now_ms());
                    }
                }
                store.records.settle()?;
                let j = json!({ "id": open.id, "target": open.target, "state": "stopped", "why": why });
                let t = format!("Stopped handover {}.", open.id);
                Ok((j, t, 0))
            }
            "" | "list" => {
                let store = Store::open(sdir, true)?;
                let signer = load_primary()?;
                let reg = register_of(&store)?;
                require_active_person(&store, &reg, &signer, &["owner", "admin", "auditor"], "handover list")?;
                let list = load_handovers(&store)?;
                let items: Vec<JsonValue> = list
                    .iter()
                    .map(|h| {
                        json!({
                            "id": h.id,
                            "target": h.target,
                            "owner": h.owner,
                            "why": h.why,
                            "state": h.state,
                            "started_at": h.started_at,
                            "updated_at": h.updated_at,
                        })
                    })
                    .collect();
                let t = if items.is_empty() {
                    "No handovers recorded.".to_string()
                } else {
                    list.iter()
                        .map(|h| format!("  {}  {} -> {}  [{}]", h.id, h.owner, h.target, h.state))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "handovers": items }), t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown handover subcommand \"{other}\" (use stop, list)"),
            ),
        },

        "folder" => match sub {
            "add" => {
                let line = opt_one(opts, "line").unwrap_or("main");
                let target_dir = pos.get(2).map(Path::new).unwrap_or(fdir);
                let store = Store::open(sdir, true)?;
                let reg = register_of(&store)?;
                let rules = load_checked_rules(&store.records, &store.id, &reg)?;
                if orchard_core::rulebook::is_guarded(&rules, line) {
                    let signer = load_primary()?;
                    require_active_person(
                        &store,
                        &reg,
                        &signer,
                        &["owner", "admin", "maintainer"],
                        "folder add on a guarded line",
                    )?;
                }
                let gate = local_reader(&store, "folder add", &[line], &load_primary)?;
                std::fs::create_dir_all(target_dir).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot create folder: {e}"))
                })?;
                let force = opt_flag(opts, "force");
                // If line exists in store, check it out; otherwise initialize empty folder cleanly.
                let checked = match checkout_for(&store, target_dir, line, force, &gate) {
                    Ok(res) => Some(res),
                    Err(e) if e.code == ErrorCode::Unknown => None,
                    Err(e) => return Err(e),
                };
                let (change_id, written) = checked
                    .as_ref()
                    .map(|r| (r.change.as_str(), r.written))
                    .unwrap_or(("", 0));
                let j = json!({
                    "folder": target_dir.display().to_string(),
                    "line": line,
                    "change": change_id,
                    "written": written,
                    "notWritten": checked.as_ref().map(|r| r.not_written.as_slice()).unwrap_or_default(),
                });
                let t = format!(
                    "Initialized working folder {} on line \"{line}\" ({written} files).{}",
                    target_dir.display(),
                    checked.as_ref().map(crate::not_written).unwrap_or_default()
                );
                Ok((j, t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown folder subcommand \"{other}\" (use add)"),
            ),
        },

        "audit" => match sub {
            "anchor" => {
                let store = Store::open(sdir, true)?;
                let snap = export_anchors(&store)?;
                if let Some(out_path) = opt_one(opts, "out").or_else(|| pos.get(2).map(String::as_str)) {
                    let body = serde_json::to_string_pretty(&snap)
                        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                    if let Some(parent) = Path::new(out_path).parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                        }
                    }
                    std::fs::write(out_path, body)
                        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write anchor: {e}")))?;
                }
                let j = serde_json::to_value(&snap)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                let t = format!(
                    "Exported audit anchor for store {} ({} logs).",
                    snap.store_id,
                    snap.logs.len()
                );
                Ok((j, t, 0))
            }
            "check" => {
                let store = Store::open(sdir, true)?;
                let mut report = verify_store(&store, true)?;
                if let Some(anchor_path) = opt_one(opts, "anchors")
                    .or_else(|| opt_one(opts, "copy"))
                    .or_else(|| pos.get(2).map(String::as_str))
                {
                    let raw = std::fs::read_to_string(anchor_path).map_err(|e| {
                        OrchardError::new(
                            ErrorCode::BadPath,
                            format!("cannot read anchors file {anchor_path}: {e}"),
                        )
                    })?;
                    let snap: AnchorSnapshot = serde_json::from_str(&raw).map_err(|e| {
                        OrchardError::new(ErrorCode::Damaged, format!("invalid anchors JSON: {e}"))
                    })?;
                    let probs = verify_against_anchors(&store, &snap)?;
                    if !probs.is_empty() {
                        report.problems.extend(probs);
                        report.ok = false;
                    }
                }
                let j = serde_json::to_value(&report)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                let t = if report.ok {
                    format!(
                        "Audit OK: {} changes, {} moves, {} refs, {} contents verified.{}",
                        report.counts.changes,
                        report.counts.moves,
                        report.counts.refs,
                        report.counts.contents,
                    report.not_given()
                    )
                } else {
                    format!("Audit FAILED:\n{}", report.problems.join("\n"))
                };
                if !report.ok {
                    return Err(OrchardError::with_detail(ErrorCode::Damaged, t, j));
                }
                Ok((j, t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown audit subcommand \"{other}\" (use anchor, check)"),
            ),
        },

        "admin" => match sub {
            "" | "summary" => {
                let store = Store::open(sdir, true)?;
                let signer = load_primary()?;
                let reg = register_of(&store)?;
                require_active_person(&store, &reg, &signer, &["owner", "admin", "auditor"], "admin summary")?;
                let active_keys = reg.keys.values().filter(|k| !k.revoked).count();
                let revoked_keys = reg.keys.values().filter(|k| k.revoked).count();
                let holds = hold_list(&store, false)?;
                let gray = load_gray(&store)?;
                let restricted = restricted_list(&store, false)?;
                let proposals = open_proposals(&store)?;
                let handovers = load_handovers(&store)?;
                let open_handovers = handovers.iter().filter(|h| h.state == "open").count();
                let publishes = releases(&store, now_ms())?;
                let pending_publishes = publishes.iter().filter(|p| p.state == "released" || p.state == "waits-third").count();
                let outbound = outbound_log(&store)?;
                let refused_outbound = outbound.iter().filter(|o| o.status == "refused").count();

                let j = json!({
                    "store": store.id,
                    "class": store.genesis.cls,
                    "owner": reg.owner,
                    "keys": { "active": active_keys, "revoked": revoked_keys },
                    "active_holds": holds.len(),
                    "hidden_or_purged": gray.len(),
                    "restricted_marks": restricted.len(),
                    "open_proposals": proposals.len(),
                    "open_handovers": open_handovers,
                    "pending_publishes": pending_publishes,
                    "outbound_events": outbound.len(),
                    "outbound_refusals": refused_outbound,
                });
                let t = format!(
                    "Admin summary ({}, class {}): {} active keys ({} revoked), {} active holds, {} hidden/purged, {} restricted, {} open proposals, {} open handovers, {} pending publishes, {} outbound refusals.",
                    store.id,
                    store.genesis.cls,
                    active_keys,
                    revoked_keys,
                    holds.len(),
                    gray.len(),
                    restricted.len(),
                    proposals.len(),
                    open_handovers,
                    pending_publishes,
                    refused_outbound,
                );
                Ok((j, t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown admin subcommand \"{other}\" (use summary)"),
            ),
        },

        "secret" => match sub {
            "" | "list" => {
                let store = Store::open(sdir, true)?;
                let signer = load_primary()?;
                let reg = register_of(&store)?;
                require_active_person(&store, &reg, &signer, &["owner", "admin", "auditor"], "secret list")?;
                let refs = store.records.keys("refs", "", None)?;
                let mut findings: Vec<JsonValue> = Vec::new();
                for row in refs {
                    let line = row.key.as_str();
                    if let Ok((head_id, files)) = head_files(&store, line) {
                        for (rel, entry) in files {
                            if let Ok(Some(bytes)) =
                                orchard_core::content::get_bytes(&store.files, &entry.hash)
                            {
                                if let Ok(text) = std::str::from_utf8(&bytes) {
                                    let count = text.matches(MASK).count();
                                    if count > 0 {
                                        findings.push(json!({
                                            "line": line,
                                            "change": head_id,
                                            "path": rel,
                                            "id": entry.hash,
                                            "masked_count": count,
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
                let t = if findings.is_empty() {
                    "No masked secrets found.".to_string()
                } else {
                    findings
                        .iter()
                        .map(|f| {
                            format!(
                                "  {}  {}  ({} masked)",
                                f["line"].as_str().unwrap_or(""),
                                f["path"].as_str().unwrap_or(""),
                                f["masked_count"].as_u64().unwrap_or(0)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "count": findings.len(), "secrets": findings }), t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown secret subcommand \"{other}\" (use list)"),
            ),
        },

        "outbound" => match sub {
            "" | "log" => {
                let store = Store::open(sdir, true)?;
                let signer = load_primary()?;
                let reg = register_of(&store)?;
                require_active_person(&store, &reg, &signer, &["owner", "admin", "auditor"], "outbound log")?;
                let entries = outbound_log(&store)?;
                let t = if entries.is_empty() {
                    "No outbound events recorded.".to_string()
                } else {
                    entries
                        .iter()
                        .map(|e| {
                            format!(
                                "  {}  {}  {}  [{}]  files={} withheld={}",
                                e.id, e.door, e.line, e.status, e.files, e.withheld
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "count": entries.len(), "events": entries }), t, 0))
            }
            other => fail(
                ErrorCode::Usage,
                format!("unknown outbound subcommand \"{other}\" (use log)"),
            ),
        },

        "alerts" => {
            let store = Store::open(sdir, true)?;
            let signer = load_primary()?;
            let reg = register_of(&store)?;
            let me = require_active_person(&store, &reg, &signer, &["owner", "admin", "auditor"], "alerts")?;
            let mut list: Vec<JsonValue> = Vec::new();
            // The acts that the admin log tells this person about, such as an emergency repair.
            // The roles are those of the person, through any live key of their own.
            let holds = |role: &str| reg.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == me.person && k.roles.iter().any(|r| r == role));
            let mut roles = Vec::new();
            if reg.person_of(&reg.owner) == Some(me.person.as_str()) {
                roles.push("owner");
            }
            roles.extend([("auditor", "auditor"), ("admin", "admins")].iter().filter(|(role, _)| holds(role)).map(|(_, told)| *told));
            for a in alert_rows(&store, &roles)? {
                let by = a.by.iter().map(|k| reg.person_of(k).unwrap_or(k)).collect::<Vec<_>>().join(", ");
                list.push(json!({
                    "kind": a.alerts.join(", "),
                    "id": a.about.clone().unwrap_or_default(),
                    "detail": format!("{} by {by}, {}", a.act, crate::format_time(a.time)),
                    "seq": a.seq,
                    "time": a.time,
                    "by": by,
                }));
            }
            for h in hold_list(&store, false)? {
                list.push(json!({
                    "kind": "hold",
                    "id": h.id,
                    "detail": format!("active legal hold on {} \"{}\"", h.on, h.name),
                }));
            }
            for (cid, g) in load_gray(&store)? {
                list.push(json!({
                    "kind": if g.state == "purged" { "purge" } else { "hide" },
                    "id": cid,
                    "detail": format!("content {} is {}", cid, g.state),
                }));
            }
            for k in reg.keys.values().filter(|k| k.revoked) {
                list.push(json!({
                    "kind": "key-revoked",
                    "id": k.id,
                    "detail": format!("key {} ({}) is revoked", k.id, k.name),
                }));
            }
            for h in load_handovers(&store)?.into_iter().filter(|h| h.state == "open") {
                list.push(json!({
                    "kind": "handover-open",
                    "id": h.id,
                    "detail": format!("open owner handover to {}", h.target),
                }));
            }
            for o in outbound_log(&store)?
                .into_iter()
                .filter(|o| o.status == "refused")
            {
                list.push(json!({
                    "kind": "outbound-refused",
                    "id": o.id,
                    "detail": format!("{} export on {} refused: {}", o.door, o.line, o.reason),
                }));
            }
            let t = if list.is_empty() {
                "No active governance alerts.".to_string()
            } else {
                list.iter()
                    .map(|a| {
                        format!(
                            "  [{}]  {}  — {}",
                            a["kind"].as_str().unwrap_or(""),
                            a["id"].as_str().unwrap_or(""),
                            a["detail"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok((json!({ "count": list.len(), "alerts": list }), t, 0))
        }

        _ => fail(ErrorCode::Usage, format!("unknown command \"{cmd}\"")),
    }
}
