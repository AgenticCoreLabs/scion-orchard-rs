use std::collections::BTreeMap;
use std::time::Duration;

use orchard_core::content;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{now_ms, read_ledger};
use orchard_core::registry::load_checked_register;
use orchard_core::secrets::scan_and_mask_for;
use orchard_core::store::Store;
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

use orchard_governance::signing::append_ledger;

use crate::ci::{Outbound, is_outbound_withheld, record_outbound_event};
use crate::server::http_request_waiting;
use crate::util::head_files;

pub const MODELS_LOG: &str = "models";
pub const MODEL_DOOR: &str = "ai";
pub const MODEL_SET: &str = "model-set";
pub const NAME_MAX: usize = 40;
pub const ADDRESS_MAX: usize = 300;
pub const QUESTION_MAX: usize = 4000;
pub const DEFAULT_BUDGET_TOKENS: usize = 2000;
pub const TOKEN_BYTES: usize = 4;
/// A model on a small computer needs much longer for an answer than a server of ours does.
pub const MODEL_WAIT: Duration = Duration::from_secs(120);

const MODEL_AWAY: &str = "See that the program of the model runs and that its address is right (\"orchard model list\"). A long question takes longer: send less with --budget, such as --budget 500. Then try again.";

#[derive(Debug, Clone, Serialize)]
pub struct ModelEntry {
    pub name: String,
    pub kind: String,
    pub address: String,
    pub by: String,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HeldItem {
    pub what: String,
    pub path: Option<String>,
    pub guard: String,
    pub why: String,
}

#[derive(Debug, Clone, Default)]
pub struct AskOptions {
    pub question: String,
    pub line: String,
    pub model: Option<String>,
    pub sources: Vec<String>,
    pub budget_tokens: Option<usize>,
    pub provider: Option<String>,
    pub api_key: Option<String>,
    pub dry_run: bool,
    /// How long the model may take. Without it: `MODEL_WAIT`.
    pub wait: Option<Duration>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AskResult {
    pub answered: bool,
    pub dry_run: bool,
    pub model: Option<String>,
    pub kind: Option<String>,
    pub provider: Option<String>,
    pub answer: Option<String>,
    pub sources: Vec<String>,
    pub context_bytes: usize,
    pub context_tokens: usize,
    pub budget_tokens: usize,
    pub held_back: Vec<HeldItem>,
    pub why: Option<String>,
}

/// The name goes to the model as it is, so the real names must fit: `qwen2.5:1.5b`,
/// `team/llama3.1:8b`.
pub fn is_valid_model_name(name: &str) -> bool {
    name.len() <= NAME_MAX
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b))
}

pub fn is_local_address(addr: &str) -> bool {
    let rest = addr
        .strip_prefix("http://")
        .or_else(|| addr.strip_prefix("https://"))
        .unwrap_or("");
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(h) = host_port.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

pub fn validate_model_address(addr: &str) -> Result<()> {
    if addr.is_empty() || addr.len() > ADDRESS_MAX {
        return fail(
            ErrorCode::Usage,
            format!("model address must be 1..={ADDRESS_MAX} characters"),
        );
    }
    if addr.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return fail(ErrorCode::Usage, "model address must not contain whitespace or control characters");
    }
    if !addr.starts_with("http://") && !addr.starts_with("https://") {
        return fail(ErrorCode::Usage, "model address must start with http:// or https://");
    }
    if addr.contains('@') {
        return fail(
            ErrorCode::Usage,
            "model address must not embed credentials (it is stored in the clear in the ledger)",
        );
    }
    if addr.contains('?') || addr.contains('#') {
        return fail(
            ErrorCode::Usage,
            "model address must not include query strings or fragments (use env vars for API keys)",
        );
    }
    if !is_local_address(addr) && !addr.starts_with("https://") {
        return fail(
            ErrorCode::NotAllowed,
            format!("remote model address '{addr}' requires https:// (plain http:// is allowed on localhost only)"),
        );
    }
    Ok(())
}

/// Registers, updates, or disables (`kind = "off"`) an LLM in the signed `models` ledger log.
/// Requires an active `owner` key.
pub fn model_set(
    store: &Store,
    signer: &KeySigner,
    name: &str,
    kind: &str,
    address: &str,
    reason: &str,
) -> Result<ModelEntry> {
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    match reg.get(&signer.key_id) {
        Some(k) if !k.revoked && (k.id == reg.owner || k.roles.iter().any(|r| r == "owner")) => {}
        _ => {
            return fail(
                ErrorCode::NotAllowed,
                "only an active owner key may add or remove registered models",
            );
        }
    }
    if !is_valid_model_name(name) {
        return fail(
            ErrorCode::Usage,
            format!("'{name}' cannot be the name of a model: it is a letter or a digit, then letters, digits or - _ . : / (at most {NAME_MAX} in all), such as local-llm or qwen2.5:1.5b"),
        );
    }
    if kind != "inside" && kind != "outside" && kind != "off" {
        return fail(ErrorCode::Usage, "model kind must be 'inside', 'outside', or 'off'");
    }
    if kind != "off" {
        validate_model_address(address)?;
    }
    if kind == "outside" && store.genesis.cls == "internal" {
        return fail(
            ErrorCode::StaysInside,
            "cannot register an outside cloud model on an internal-class store",
        );
    }

    let at = now_ms();
    let mut payload = BTreeMap::new();
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert(
        "address".to_string(),
        Value::Text(if kind == "off" { String::new() } else { address.to_string() }),
    );
    payload.insert("why".to_string(), Value::Text(reason.to_string()));
    append_ledger(store, MODELS_LOG, MODEL_SET, payload, &[signer], at)?;

    Ok(ModelEntry {
        name: name.to_string(),
        kind: kind.to_string(),
        address: if kind == "off" { String::new() } else { address.to_string() },
        by: signer.key_id.clone(),
        at,
    })
}

/// Lists all currently active registered models sorted by name.
pub fn list_models(store: &Store) -> Result<Vec<ModelEntry>> {
    let entries = read_ledger(store, MODELS_LOG)?;
    let mut map: BTreeMap<String, ModelEntry> = BTreeMap::new();
    for e in entries {
        if e.kind != MODEL_SET {
            continue;
        }
        let Some(Value::Text(name)) = e.payload.get("name") else {
            continue;
        };
        let Some(Value::Text(kind)) = e.payload.get("kind") else {
            continue;
        };
        if kind == "off" {
            map.remove(name);
            continue;
        }
        let addr = match e.payload.get("address") {
            Some(Value::Text(a)) => a.clone(),
            _ => continue,
        };
        map.insert(
            name.clone(),
            ModelEntry {
                name: name.clone(),
                kind: kind.clone(),
                address: addr,
                by: e.who,
                at: e.at,
            },
        );
    }
    Ok(map.into_values().collect())
}

pub fn pick_model(store: &Store, name: Option<&str>) -> Result<(Option<ModelEntry>, Option<&'static str>)> {
    let all = list_models(store)?;
    if all.is_empty() {
        return Ok((None, Some("none")));
    }
    if let Some(n) = name.filter(|s| !s.is_empty()) {
        if let Some(m) = all.into_iter().find(|m| m.name == n) {
            return Ok((Some(m), None));
        }
        return Ok((None, Some("unknown")));
    }
    if all.len() > 1 {
        return Ok((None, Some("several")));
    }
    Ok((all.into_iter().next(), None))
}

/// The one host of each provider, and the settings that hold a key for it.
const PROVIDER_HOSTS: [(&str, &str, &[&str]); 3] = [
    ("api.openai.com", "openai", &["OPENAI_API_KEY"]),
    ("generativelanguage.googleapis.com", "gemini", &["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
    ("api.anthropic.com", "anthropic", &["ANTHROPIC_API_KEY"]),
];

/// An address in three parts: whether it is https, "host" or "host:port", and the path. All
/// in small letters.
fn parts_of(address: &str) -> Option<(bool, String, String)> {
    let low = address.trim().to_ascii_lowercase();
    let (secure, rest) = match low.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, low.strip_prefix("http://")?),
    };
    let at = rest.find('/').unwrap_or(rest.len());
    Some((secure, rest[..at].to_string(), rest[at..].to_string()))
}

/// The SHAPE a model speaks. Many servers of other companies speak the shape of a known
/// provider, so the shape says nothing about whose server it is: no key follows from it.
pub fn detect_provider(address: &str, explicit: Option<&str>) -> &'static str {
    let env_forced = std::env::var("ORCHARD_LLM_PROVIDER").ok();
    let forced = explicit
        .filter(|s| !s.trim().is_empty())
        .or(env_forced.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match forced.as_str() {
        "openai" => return "openai",
        "gemini" => return "gemini",
        "anthropic" => return "anthropic",
        "ollama" => return "ollama",
        "orchard" => return "orchard",
        _ => {}
    }
    let Some((_, host, path)) = parts_of(address) else { return "orchard" };
    if let Some(known) = PROVIDER_HOSTS.iter().find(|p| p.0 == host) {
        return known.1;
    }
    if path.contains(":generatecontent") {
        "gemini"
    } else if path.contains("/v1/messages") {
        "anthropic"
    } else if path.contains("/api/chat") || path.contains("/api/generate") || host.ends_with(":11434") {
        "ollama"
    } else if path.contains("/chat/completions") {
        "openai"
    } else {
        "orchard"
    }
}

/// The key for one address. A KEY GOES ONLY TO THE HOST IT BELONGS TO:
///   - `explicit`: the key the caller names for this one call (`--api-key`);
///   - `ORCHARD_LLM_API_KEY`: only to the host that `ORCHARD_LLM_API_KEY_HOST` names
///     ("models.example.com", or with its port "127.0.0.1:8080");
///   - `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `ANTHROPIC_API_KEY`: only to the
///     host of that provider, over https.
///
/// Hosts are compared whole, never by a part of their text. `var` reads one setting.
pub fn key_for(address: &str, explicit: Option<&str>, var: &dyn Fn(&str) -> Option<String>) -> Result<Option<String>> {
    if let Some(key) = explicit.filter(|k| !k.is_empty()) {
        return Ok(Some(key.to_string()));
    }
    let set = |name: &str| var(name).filter(|v| !v.trim().is_empty());
    let Some((secure, host, _)) = parts_of(address) else { return Ok(None) };
    if let Some(key) = set("ORCHARD_LLM_API_KEY") {
        let Some(home) = set("ORCHARD_LLM_API_KEY_HOST") else {
            return fail(ErrorCode::Usage, "ORCHARD_LLM_API_KEY is set, and nothing says which server the key belongs to: set ORCHARD_LLM_API_KEY_HOST to the host of that model, such as models.example.com. Nothing was sent");
        };
        let home = home.trim().to_ascii_lowercase();
        // ("host" fits any port of that host; "host:port" fits that port only.)
        let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host.as_str(), |(name, _)| name);
        if home == host || home == name {
            return Ok(Some(key));
        }
    }
    let owner = PROVIDER_HOSTS.iter().find(|p| secure && p.0 == host);
    Ok(owner.and_then(|p| p.2.iter().find_map(|name| set(name))))
}

/// The headers of one call: the key for this address, in the form its provider wants.
pub fn provider_headers(provider: &str, key: Option<String>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if provider == "anthropic" {
        out.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
    }
    if let Some(k) = key {
        out.push(match provider {
            "gemini" => ("x-goog-api-key".to_string(), k),
            "anthropic" => ("x-api-key".to_string(), k),
            _ => ("Authorization".to_string(), format!("Bearer {k}")),
        });
    }
    out
}

pub fn build_wire_payload(
    provider: &str,
    model_name: &str,
    context: &str,
    question: &str,
    address: &str,
) -> JsonValue {
    match provider {
        "openai" => json!({
            "model": model_name,
            "messages": [
                { "role": "system", "content": format!("You are answering using only the governed Orchard context below.\n\n{context}") },
                { "role": "user", "content": question }
            ]
        }),
        "gemini" => json!({
            "system_instruction": {
                "parts": [{ "text": format!("You are answering using only the governed Orchard context below.\n\n{context}") }]
            },
            "contents": [
                { "role": "user", "parts": [{ "text": question }] }
            ]
        }),
        "anthropic" => json!({
            "model": model_name,
            "max_tokens": 4096,
            "system": format!("You are answering using only the governed Orchard context below.\n\n{context}"),
            "messages": [
                { "role": "user", "content": question }
            ]
        }),
        "ollama" => {
            if address.to_ascii_lowercase().contains("/api/generate") {
                json!({
                    "model": model_name,
                    "stream": false,
                    "prompt": format!("{context}\n\nQuestion: {question}")
                })
            } else {
                json!({
                    "model": model_name,
                    "stream": false,
                    "messages": [
                        { "role": "system", "content": context },
                        { "role": "user", "content": question }
                    ]
                })
            }
        }
        _ => json!({
            "model": model_name,
            "context": context,
            "question": question
        }),
    }
}

fn sanitize_answer(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            let u = c as u32;
            c == '\n' || c == '\t' || (u >= 0x20 && u != 0x7f && !(0x80..=0x9f).contains(&u))
        })
        .collect()
}

pub fn parse_provider_answer(bytes: &[u8], provider: &str) -> Result<String> {
    let data: JsonValue = serde_json::from_slice(bytes).map_err(|_| {
        OrchardError::new(
            ErrorCode::Offline,
            format!("model ({provider}) did not return valid JSON"),
        )
    })?;
    let raw = if let Some(s) = data.get("answer").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        Some(s.to_string())
    } else if let Some(s) = data
        .get("choices")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
    {
        Some(s.to_string())
    } else if let Some(parts) = data
        .get("candidates")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|v| v.as_array())
    {
        let joined: String = parts
            .iter()
            .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
            .collect();
        if joined.trim().is_empty() { None } else { Some(joined) }
    } else if let Some(blocks) = data.get("content").and_then(|v| v.as_array()) {
        let joined: String = blocks
            .iter()
            .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
            .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
            .collect();
        if joined.trim().is_empty() { None } else { Some(joined) }
    } else if let Some(s) = data
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
    {
        Some(s.to_string())
    } else {
        data.get("response").and_then(|v| v.as_str()).map(String::from)
    };

    match raw.filter(|s| !s.trim().is_empty()) {
        Some(ans) => Ok(sanitize_answer(&ans)),
        None => fail(
            ErrorCode::Offline,
            format!("model ({provider}) did not return a readable answer"),
        ),
    }
}

/// Runs a governed direct-LLM question through access-set filtering, hidden/restricted withholding,
/// secret scanning (for `outside` models), outbound audit logging, and real provider adapters.
pub fn ask_model(store: &Store, signer: &KeySigner, opts: &AskOptions) -> Result<AskResult> {
    let question = opts.question.trim();
    if question.is_empty() || question.len() > QUESTION_MAX {
        return fail(
            ErrorCode::Usage,
            format!("question must be 1..={QUESTION_MAX} characters"),
        );
    }
    let line = if opts.line.is_empty() { "main" } else { opts.line.as_str() };
    let budget_tokens = opts.budget_tokens.unwrap_or(DEFAULT_BUDGET_TOKENS).max(64);
    let budget_bytes = budget_tokens * TOKEN_BYTES;

    let (picked, why) = pick_model(store, opts.model.as_deref())?;
    let Some(model) = picked else {
        return Ok(AskResult {
            answered: false,
            dry_run: opts.dry_run,
            model: None,
            kind: None,
            provider: None,
            answer: None,
            sources: Vec::new(),
            context_bytes: 0,
            context_tokens: 0,
            budget_tokens,
            held_back: Vec::new(),
            why: why.map(String::from),
        });
    };

    // Enforce transport safety before reading anything
    validate_model_address(&model.address)?;
    let outside = model.kind == "outside";
    if outside && store.genesis.cls == "internal" {
        record_outbound_event(store, signer, MODEL_DOOR, line, (0, 0), Outbound::Refused("class", ErrorCode::NotAllowed))?;
        return fail(
            ErrorCode::StaysInside,
            "outside AI models are blocked on internal-class stores",
        );
    }
    if outside {
        if let Err(e) = crate::ci::may_leave(store, MODEL_DOOR, line) {
            record_outbound_event(store, signer, MODEL_DOOR, line, (0, 0), Outbound::Refused(crate::ci::guard_of(&e), e.code))?;
            return Err(e);
        }
    }

    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let caller = reg.get(&signer.key_id).ok_or_else(|| {
        OrchardError::new(ErrorCode::NotAllowed, "caller key is not in store registry")
    })?;
    if caller.revoked {
        return fail(ErrorCode::NotAllowed, "caller key is not active");
    }
    let gate = orchard_governance::gate::read_gate_of(store, &signer.key_id)?;
    if gate.is_shut() {
        return fail(ErrorCode::NotAllowed, "this AI actor has no live grant from the builder behind it, so it asks no model (orchard grant give)");
    }
    if outside && opts.sources.is_empty() {
        return Ok(AskResult {
            answered: false,
            dry_run: opts.dry_run,
            model: Some(model.name),
            kind: Some(model.kind),
            provider: Some(detect_provider(&model.address, opts.provider.as_deref()).to_string()),
            answer: None,
            sources: Vec::new(),
            context_bytes: 0,
            context_tokens: 0,
            budget_tokens,
            held_back: Vec::new(),
            why: Some("empty".to_string()),
        });
    }

    let (_head_id, files) = head_files(store, line)?;
    let gray = orchard_governance::hidden::load_gray(store)?;
    let restricted = orchard_governance::rights::restricted_list(store, false)?;

    let mut held_back: Vec<HeldItem> = Vec::new();
    let mut included_sources: Vec<String> = Vec::new();
    let mut context_buf = String::new();

    // For outside models, scan the question itself for unmasked secrets first
    let rules = orchard_core::rulebook::load_checked_rules(&store.records, &store.id, &reg)?;
    let accepted = orchard_core::secrets::Accepted::of(&store.id, &rules);
    if outside {
        let q_scan = scan_and_mask_for(question.as_bytes(), &accepted);
        if !q_scan.findings.is_empty() {
            held_back.push(HeldItem {
                what: "question".to_string(),
                path: None,
                guard: "secrets".to_string(),
                why: format!("question contains {} unmasked secret(s)", q_scan.findings.len()),
            });
        }
    }

    let wanted_prefixes: Vec<String> = opts
        .sources
        .iter()
        .map(|s| s.replace('\\', "/").trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();

    for (rel, entry) in &files {
        if !wanted_prefixes.is_empty()
            && !wanted_prefixes
                .iter()
                .any(|p| rel == p || rel.starts_with(&format!("{p}/")))
        {
            continue;
        }
        // Hidden / restricted withholding first (matches ci.rs outbound order)
        if is_outbound_withheld(rel, &entry.hash, &gray, &restricted) {
            held_back.push(HeldItem {
                what: "file".to_string(),
                path: Some(rel.clone()),
                guard: "restricted".to_string(),
                why: "file is hidden or marked restricted".to_string(),
            });
            continue;
        }
        // Only what this key may read: the rights of the person, and for an AI also its grant.
        if !gate.may(rel) {
            held_back.push(HeldItem {
                what: "file".to_string(),
                path: Some(rel.clone()),
                guard: "access".to_string(),
                why: "caller does not have read access to this path".to_string(),
            });
            continue;
        }
        let Some(raw_bytes) = content::get_bytes(&store.files, &entry.hash)? else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&raw_bytes) else {
            continue;
        };
        if outside {
            let scan = scan_and_mask_for(&raw_bytes, &accepted);
            if !scan.findings.is_empty() {
                held_back.push(HeldItem {
                    what: "file".to_string(),
                    path: Some(rel.clone()),
                    guard: "secrets".to_string(),
                    why: format!("contains {} unmasked secret(s)", scan.findings.len()),
                });
                continue;
            }
        }
        let chunk = format!("--- FILE: {rel} ---\n{text}\n");
        if context_buf.len() + chunk.len() > budget_bytes && !included_sources.is_empty() {
            continue;
        }
        context_buf.push_str(&chunk);
        included_sources.push(rel.clone());
    }

    let provider = detect_provider(&model.address, opts.provider.as_deref());
    let ctx_bytes = context_buf.len();
    let ctx_tokens = ctx_bytes.div_ceil(TOKEN_BYTES);

    // For outside models, any secret finding blocks the entire send (fail-closed)
    let secret_blocked = outside && held_back.iter().any(|h| h.guard == "secrets");
    if opts.dry_run {
        return Ok(AskResult {
            answered: false,
            dry_run: true,
            model: Some(model.name),
            kind: Some(model.kind),
            provider: Some(provider.to_string()),
            answer: None,
            sources: included_sources,
            context_bytes: ctx_bytes,
            context_tokens: ctx_tokens,
            budget_tokens,
            held_back,
            why: if secret_blocked { Some("secrets".to_string()) } else { None },
        });
    }

    if secret_blocked {
        record_outbound_event(
            store,
            signer,
            MODEL_DOOR,
            line,
            (0, held_back.len()),
            Outbound::Refused("secrets", ErrorCode::NotAllowed),
        )?;
        return fail(
            ErrorCode::NotAllowed,
            "outbound AI firewall blocked send: unmasked secret detected in file or question",
        );
    }

    if included_sources.is_empty() {
        return Ok(AskResult {
            answered: false,
            dry_run: false,
            model: Some(model.name),
            kind: Some(model.kind),
            provider: Some(provider.to_string()),
            answer: None,
            sources: Vec::new(),
            context_bytes: 0,
            context_tokens: 0,
            budget_tokens,
            held_back,
            why: Some("empty".to_string()),
        });
    }

    // (Before the row of the outbound log: a key with no known home stops the call.)
    let headers = provider_headers(provider, key_for(&model.address, opts.api_key.as_deref(), &|name| std::env::var(name).ok())?);
    let payload = build_wire_payload(provider, &model.name, &context_buf, question, &model.address);
    let body = serde_json::to_vec(&payload)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    if outside {
        let counts = (included_sources.len(), held_back.len());
        record_outbound_event(store, signer, MODEL_DOOR, line, counts, Outbound::Sent(&body, Some(&model.name)))?;
    }
    let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    let away = |why: String| OrchardError::new(ErrorCode::Offline, format!("the model \"{}\" gave no answer: {why}", model.name)).with_next(MODEL_AWAY);
    let (status, resp_bytes) = http_request_waiting(
        "POST",
        &model.address,
        None,
        Some("application/json"),
        Some(&body),
        &hdr_refs,
        opts.wait.unwrap_or(MODEL_WAIT),
    )
    .map_err(|e| if e.code == ErrorCode::Offline { away(e.message) } else { e })?;
    if status == 401 || status == 403 {
        return fail(ErrorCode::NotAllowed, format!("model '{}' ({provider}) returned HTTP {status}", model.name));
    }
    if status != 200 {
        return Err(away(format!("{} returned HTTP {status}", model.address)));
    }
    let answer = parse_provider_answer(&resp_bytes, provider).map_err(|e| if e.code == ErrorCode::Offline { away(e.message) } else { e })?;
    Ok(AskResult {
        answered: true,
        dry_run: false,
        model: Some(model.name),
        kind: Some(model.kind),
        provider: Some(provider.to_string()),
        answer: Some(answer),
        sources: included_sources,
        context_bytes: ctx_bytes,
        context_tokens: ctx_tokens,
        budget_tokens,
        held_back,
        why: None,
    })
}
