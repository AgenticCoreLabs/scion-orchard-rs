use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain, ZERO_CHAIN};
use crate::keys::{verify_signature, KeySigner};
use crate::records::SqliteRecords;
use crate::registry::Register;
use std::collections::BTreeMap;

pub const RULEBOOK_FORMAT: u64 = 1;

pub fn default_rules() -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    m.insert("votes.required".into(), Value::Int(2));
    m.insert("votes.deadline_ms".into(), Value::Int(86_400_000));
    m.insert(
        "lines.guarded".into(),
        Value::List(vec![Value::Text("main".into())]),
    );
    m.insert("trusted".into(), Value::List(vec![]));
    m.insert("reason.min_chars".into(), Value::Int(8));
    m.insert("paths.portable".into(), Value::Bool(true));
    m.insert("paths.deny".into(), Value::List(vec![]));
    m.insert("policy".into(), Value::List(vec![]));
    m.insert("limits.entries".into(), Value::Int(100_000));
    m.insert("limits.file_bytes".into(), Value::Int(2_147_483_648));
    m.insert("limits.reason_bytes".into(), Value::Int(65_536));
    m.insert("secrets.mode".into(), Value::Text("mask".into()));
    m.insert("code.require_review".into(), Value::Bool(false));
    m.insert("secrets.accepted".into(), Value::List(vec![]));
    m.insert("guard.shrink_percent".into(), Value::Int(50));
    m.insert("undo.per_hour".into(), Value::Int(5));
    m.insert("code.approvals".into(), Value::Int(1));
    m.insert("login.issuer".into(), Value::Text(String::new()));
    m.insert("login.audience".into(), Value::Text(String::new()));
    m.insert("land.machine_checked".into(), Value::List(vec![]));
    m.insert("review.window_days".into(), Value::Int(5));
    m.insert("breakglass.min_chars".into(), Value::Int(20));
    m.insert("release.min_chars".into(), Value::Int(20));
    m.insert("publish.on".into(), Value::Bool(false));
    m.insert("publish.third_for".into(), Value::List(vec![]));
    m.insert(
        "doors.on".into(),
        Value::List(vec![Value::Text("ci".into()), Value::Text("git".into())]),
    );
    m.insert("cache.hidden_list_max_age_minutes".into(), Value::Int(10));
    m.insert("graph.max_file_bytes".into(), Value::Int(2_097_152));
    m.insert("actors.grant_minutes".into(), Value::Int(60));
    m.insert("actors.own_tools".into(), Value::List(vec![]));
    m.insert("actors.offers".into(), Value::Int(3));
    m.insert("register.reviewers_min".into(), Value::Int(3));
    m.insert("register.review_days".into(), Value::Int(5));
    m.insert("register.fix_days".into(), Value::Int(1));
    m.insert("register.admins_give".into(), Value::Bool(false));
    m.insert("playbooks.needs_checked".into(), Value::Bool(false));
    m.insert("assets.lock_minutes".into(), Value::Int(480));
    m.insert("shares.grace_days".into(), Value::Int(30));
    m.insert("keep.days".into(), Value::Int(90));
    m.insert("reviews.months".into(), Value::Int(6));
    m.insert("reviews.powerful_months".into(), Value::Int(3));
    m.insert("reviews.window_days".into(), Value::Int(14));
    m.insert("reviews.pause_day".into(), Value::Int(28));
    m.insert("reviews.named".into(), Value::List(vec![]));
    m.insert("items.cross_team_ask".into(), Value::Text("off".into()));
    m.insert("auditor.second".into(), Value::Text(String::new()));
    m
}

/// The value of a setting that is a number, a yes or no, or a list of words. A rule book that
/// was loaded holds every setting, so the empty value is never seen.
pub fn rule_num(rules: &BTreeMap<String, Value>, name: &str) -> i64 {
    rules.get(name).and_then(Value::as_i64).unwrap_or_default()
}

pub fn rule_on(rules: &BTreeMap<String, Value>, name: &str) -> bool {
    rules.get(name).and_then(Value::as_bool).unwrap_or_default()
}

pub fn rule_words<'a>(rules: &'a BTreeMap<String, Value>, name: &str) -> Vec<&'a str> {
    rules.get(name).and_then(Value::as_list).unwrap_or(&[]).iter().filter_map(Value::as_str).collect()
}

/// Is this line guarded? "release/*" covers "release/1.2", and letter case does not count.
pub fn is_guarded(rules: &BTreeMap<String, Value>, line: &str) -> bool {
    let name = line.to_lowercase();
    let guarded = rules.get("lines.guarded").and_then(Value::as_list).unwrap_or(&[]);
    guarded.iter().filter_map(Value::as_str).map(str::to_lowercase).any(|g| match g.strip_suffix('*') {
        Some(group) if group.ends_with('/') => name.starts_with(group),
        _ => g == name,
    })
}

fn word_of(text: &str, max: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let b = text.as_bytes();
    !b.is_empty() && b.len() <= max && first(b[0]) && b[1..].iter().all(|c| rest(*c))
}

const fn low(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn handle(text: &str) -> bool {
    word_of(text, 40, low, |c| low(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// A path start that can match a stored path: no "/" in front, no empty part, no ".".
fn path_start(text: &str) -> bool {
    (1..=400).contains(&text.chars().count()) && !text.contains('\0') && text.strip_suffix('/').unwrap_or(text).split('/').all(|p| !matches!(p, "" | "." | ".."))
}

fn words(v: &Value, max: usize, good: impl Fn(&str) -> bool) -> bool {
    let Some(list) = v.as_list() else { return false };
    let texts: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
    texts.len() == list.len() && list.len() <= max && texts.iter().all(|t| good(t)) && texts.iter().collect::<std::collections::BTreeSet<_>>().len() == list.len()
}

fn policy(v: &Value) -> bool {
    let entry = |e: &Value| {
        let Some(m) = e.as_map() else { return false };
        m.keys().all(|k| matches!(k.as_str(), "who" | "allow" | "deny"))
            && m.get("who").and_then(Value::as_str).is_some_and(|w| w == "*" || handle(w))
            && m.get("allow").is_none_or(|l| words(l, 200, |p| p.is_empty() || path_start(p)))
            && m.get("deny").is_none_or(|l| words(l, 200, path_start))
    };
    v.as_list().is_some_and(|l| l.len() <= 500 && l.iter().all(entry))
}

fn sorted(v: Value) -> Value {
    match v {
        Value::List(mut l) => {
            l.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            Value::List(l)
        }
        other => other,
    }
}

/// Checks one setting and gives its one form (sorted lists). The ranges are those of the
/// JavaScript version (truth/rulebook.mjs): a store one version wrote, the other reads.
pub fn clean_rule(name: &str, v: Value) -> Result<Value> {
    const DAY: i64 = 86_400_000;
    let whole = |min: i64, max: i64| v.as_i64().is_some_and(|n| (min..=max).contains(&n));
    let text = |good: &dyn Fn(&str) -> bool| v.as_str().is_some_and(good);
    let good = match name {
        "votes.required" | "code.approvals" | "actors.offers" => whole(1, 20),
        "votes.deadline_ms" => whole(60_000, 90 * DAY),
        "lines.guarded" => words(&v, 50, |t| word_of(t, 200, |c| c.is_ascii_alphanumeric(), |c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'*' | b'-'))),
        "trusted" => words(&v, 200, handle),
        "reason.min_chars" => whole(1, 1000),
        "paths.portable" | "code.require_review" | "publish.on" | "register.admins_give" | "playbooks.needs_checked" => v.as_bool().is_some(),
        "paths.deny" => words(&v, 200, path_start),
        "policy" => policy(&v),
        "limits.entries" => whole(1, 10_000_000),
        "limits.file_bytes" => whole(1, 1_099_511_627_776),
        "limits.reason_bytes" => whole(100, 1_048_576),
        "secrets.mode" => text(&|t| matches!(t, "mask" | "hold")),
        "secrets.accepted" => words(&v, 5000, |t| t.len() == 64 && t.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))),
        "guard.shrink_percent" => whole(0, 100),
        "undo.per_hour" => whole(0, 1000),
        "land.machine_checked" => words(&v, 20, |t| t == "revert"),
        "review.window_days" => whole(1, 5),
        "breakglass.min_chars" | "release.min_chars" => whole(8, 1000),
        "publish.third_for" => words(&v, 50, |t| word_of(t, 30, |c| c.is_ascii_lowercase(), |c| low(c) || c == b'-')),
        "doors.on" => words(&v, 10, |t| matches!(t, "ai" | "ci" | "git")),
        "cache.hidden_list_max_age_minutes" => whole(1, 1440),
        "graph.max_file_bytes" => whole(1024, 1_073_741_824),
        "actors.grant_minutes" => whole(5, 1440),
        "register.reviewers_min" => whole(2, 50),
        "register.review_days" => whole(1, 90),
        "register.fix_days" => whole(1, 30),
        "actors.own_tools" => words(&v, 200, |t| word_of(t, 64, low, |c| low(c) || matches!(c, b'.' | b'_' | b'-'))),
        "assets.lock_minutes" => whole(5, 10_080),
        "shares.grace_days" => whole(7, 60),
        "keep.days" => whole(30, 180),
        "reviews.months" => whole(1, 12),
        "reviews.powerful_months" => whole(1, 6),
        "reviews.window_days" => whole(7, 30),
        "reviews.pause_day" => whole(15, 60),
        "reviews.named" => {
            let kind = |t: &str| t.split_once('=').map(|(k, _)| k.to_string());
            let kinds: Vec<_> = v.as_list().unwrap_or(&[]).iter().filter_map(Value::as_str).filter_map(kind).collect();
            words(&v, 4, |t| t.split_once('=').is_some_and(|(k, p)| matches!(k, "readers" | "trusted" | "public" | "holds") && handle(p)))
                && kinds.iter().collect::<std::collections::BTreeSet<_>>().len() == kinds.len()
        }
        "items.cross_team_ask" => text(&|t| matches!(t, "off" | "directors" | "all")),
        "auditor.second" => text(&|t| t.is_empty() || handle(t)),
        "login.issuer" | "login.audience" => text(&|t| t.len() <= 300 && t.bytes().all(|c| c.is_ascii_graphic())),
        _ => return fail(ErrorCode::Usage, format!("the rule book has no setting \"{name}\"")),
    };
    if !good {
        return fail(ErrorCode::Usage, format!("the value of \"{name}\" is not allowed (orchard rules show gives the settings as they are)"));
    }
    if name != "policy" {
        return Ok(sorted(v));
    }
    let Value::List(entries) = v else { return Ok(v) };
    let entry = |e: Value| match e {
        Value::Map(mut m) => {
            let mut list = |n: &str| (n.to_string(), sorted(m.remove(n).unwrap_or(Value::List(vec![]))));
            let (allow, deny) = (list("allow"), list("deny"));
            m.extend([allow, deny]);
            Value::Map(m)
        }
        other => other,
    };
    Ok(Value::List(entries.into_iter().map(entry).collect()))
}

pub fn load_checked_rules(
    records: &SqliteRecords,
    store_id: &str,
    register: &Register,
) -> Result<BTreeMap<String, Value>> {
    load_rules_at(records, store_id, register, i64::MAX)
}

/// The rules as they were at this time.
pub fn load_rules_at(records: &SqliteRecords, store_id: &str, register: &Register, until: i64) -> Result<BTreeMap<String, Value>> {
    let mut current = default_rules();
    let mut prev_chain = ZERO_CHAIN;
    let mut after = 0i64;
    loop {
        let rows = records.range("rulebook", after, 500)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.seq;
            let v = decode(&row.body)?;
            let parts = v.as_list().filter(|l| l.len() == 5).ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook row is not readable")
            })?;
            let fmt = parts[0].as_u64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook row has no format")
            })?;
            if fmt > RULEBOOK_FORMAT {
                return fail(
                    ErrorCode::BadFormat,
                    format!("rulebook has format {fmt}"),
                );
            }
            let rules_map = parts[1].as_map().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook rules must be a map")
            })?;
            let time = parts[2].as_i64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook time invalid")
            })?;
            if time > until {
                return Ok(current);
            }
            let sigs = parts[3].as_list().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook sigs invalid")
            })?;
            let keys_seq = parts[4].as_i64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "rulebook keysSeq invalid")
            })?;

            let sign_payload = encode(&Value::List(vec![
                Value::Text("rulebook".to_string()),
                Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
                Value::Bytes(prev_chain.to_vec()),
                Value::Int(keys_seq),
                Value::Map(rules_map.clone()),
                Value::Int(time),
            ]))?;

            let mut owner_signed = false;
            for sig_item in sigs {
                let pair = sig_item.as_list().filter(|p| p.len() == 2).ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "rulebook signature pair invalid")
                })?;
                let signer_id = id_from_bytes(
                    pair[0].as_bytes().ok_or_else(|| {
                        OrchardError::new(ErrorCode::Damaged, "bad signer key id")
                    })?,
                    Some(Domain::Key),
                )?;
                let sig_bytes = pair[1].as_bytes().ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "bad signature bytes")
                })?;
                if let Some(k) = register.get(&signer_id) {
                    let was_or_is_owner = k.roles.iter().any(|r| r == "owner")
                        || register.owner == signer_id
                        || register.past_owners.iter().any(|o| o == &signer_id);
                    if verify_signature(&k.public_key, &sign_payload, sig_bytes)
                        && was_or_is_owner
                    {
                        owner_signed = true;
                    }
                }
            }
            if !owner_signed {
                return fail(
                    ErrorCode::Damaged,
                    format!("rulebook row {} is not signed by the owner", row.seq),
                );
            }
            // A version holds the settings it changed; what earlier versions set stands.
            for (k, val) in rules_map {
                current.insert(k.clone(), val.clone());
            }
            prev_chain = row.chain;
        }
    }
    Ok(current)
}

/// Since when each person stands in the setting `trusted`.
pub fn trusted_since(records: &SqliteRecords) -> Result<BTreeMap<String, i64>> {
    let mut since: BTreeMap<String, i64> = BTreeMap::new();
    let mut after = 0i64;
    loop {
        let rows = records.range("rulebook", after, 500)?;
        let Some(last) = rows.last() else { return Ok(since) };
        after = last.seq;
        for row in &rows {
            let v = decode(&row.body)?;
            let Some([_, rules, time, ..]) = v.as_list() else { continue };
            let (Some(rules), Some(time)) = (rules.as_map(), time.as_i64()) else { continue };
            if rules.contains_key("trusted") {
                let now = rule_words(rules, "trusted");
                since.retain(|p, _| now.contains(&p.as_str()));
                for p in now {
                    since.entry(p.to_string()).or_insert(time);
                }
            }
        }
    }
}

pub fn set_rules(
    records: &SqliteRecords,
    store_id: &str,
    register: &Register,
    signer: &KeySigner,
    updates: BTreeMap<String, Value>,
    time: i64,
) -> Result<BTreeMap<String, Value>> {
    if !register.keys.get(&signer.key_id).is_some_and(|k| !k.revoked) {
        return fail(ErrorCode::NotAllowed, "this key is not in the register of this store, or it was revoked");
    }
    if !register.is_owner(&signer.key_id) {
        return fail(
            ErrorCode::NeverAutomatic,
            "the rule book changes only with the owner's signature",
        );
    }
    let defaults = default_rules();
    let mut merged = load_checked_rules(records, store_id, register)?;
    let mut diff = BTreeMap::new();
    for (k, v) in updates {
        if k == "store.class" || k == "class" {
            return fail(
                ErrorCode::NotAllowed,
                "the class of a store (code, internal or notes) is set when the store is made and is never changed",
            );
        }
        if !defaults.contains_key(&k) {
            return fail(
                ErrorCode::Usage,
                format!("the rule book has no setting \"{k}\""),
            );
        }
        let v = clean_rule(&k, v)?;
        merged.insert(k.clone(), v.clone());
        diff.insert(k, v);
    }

    let names = diff.keys().map(|k| Value::Text(k.clone())).collect();
    let head = records.head("rulebook")?;
    let keys_seq = records.head("keys")?.seq;
    let sign_payload = encode(&Value::List(vec![
        Value::Text("rulebook".to_string()),
        Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
        Value::Bytes(head.chain.to_vec()),
        Value::Int(keys_seq),
        Value::Map(diff.clone()),
        Value::Int(time),
    ]))?;
    let sig = signer.sign(&sign_payload);
    let body = encode(&Value::List(vec![
        Value::Int(RULEBOOK_FORMAT as i64),
        Value::Map(diff),
        Value::Int(time),
        Value::List(vec![Value::List(vec![
            Value::Bytes(id_to_bytes(&signer.key_id, Some(Domain::Key))?),
            Value::Bytes(sig.to_vec()),
        ])]),
        Value::Int(keys_seq),
    ]))?;
    let next_seq = head.seq + 1;
    records.append("rulebook", &next_seq.to_string(), &body)?;
    // (The owner and the auditor are told of each change of the rules.)
    crate::adminlog::log_row(records, "rulebook", time, &[&signer.key_id], &[("settings", Value::List(names))], &["rulebook"])?;
    Ok(merged)
}
