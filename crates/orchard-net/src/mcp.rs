use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use crate::util::list_all_refs;
use orchard_core::rulebook::load_checked_rules;
use orchard_core::store::Store;
use orchard_governance::gate::read_gate;
use orchard_governance::register::{append_tool_log, check_orchard_tool};
use orchard_graph::alerts::{affected_by, impact_of_change};
use orchard_graph::ask::{explain_node, search_nodes, trace_from, SearchOpts};
use orchard_graph::build::ensure_graph;
use orchard_graph::context::build_context;
use orchard_graph::notes::{note_links, note_stale};
use orchard_graph::schema::{meanings_of_change, schema_list, schema_show};
use orchard_graph::terms::{term_list, term_show, terms_of_change};
use orchard_graph::types::GraphSnapshot;
use orchard_vcs::door::{check_open_without_key, withdraw};
use orchard_vcs::offer::{offer_files, proposal_list, OfferedFile};
use orchard_vcs::work::{diff_for, history_for, resolve_version};
use orchard_work::runs::load_runs_state;
use orchard_work::sessions::load_sessions;
use orchard_work::workspace::workspace_save;
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Clone, Serialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub writes: bool,
    #[serde(rename = "inputSchema")]
    pub input_schema: JsonValue,
}

/// Returns all 22 Scion-Orchard MCP tool specifications matching `src/front/tools.mjs`.
pub fn tool_list(can_write: bool) -> Vec<McpToolSpec> {
    let all = vec![
        McpToolSpec {
            name: "orchard_lines",
            description: "List all lines (refs) in the Orchard store.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_history",
            description: "Show recent change history for a line.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_files",
            description: "List files in a line or change version.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "version": { "type": "string" },
                    "prefix": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_file",
            description: "Read the text contents of a file at a line or change version.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "version": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        McpToolSpec {
            name: "orchard_changed",
            description: "Diff two versions (lines or change IDs) in the store.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "from": { "type": "string" },
                    "to": { "type": "string" }
                },
                "required": ["from", "to"]
            }),
        },
        McpToolSpec {
            name: "orchard_versions",
            description: "List recent change versions touching a file or line.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_waiting",
            description: "List the changes that wait for the votes of other persons, or for the signature of a builder.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_rules",
            description: "Show the active rulebook of the store.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_session",
            description: "Show open and recent AI actor sessions.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_board",
            description: "Show open runs and work pieces.",
            writes: false,
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        McpToolSpec {
            name: "orchard_search",
            description: "Search the knowledge graph for symbols, files, or notes.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "line": { "type": "string" },
                    "kind": { "type": "string" },
                    "under": { "type": "string" },
                    "tag": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["query"]
            }),
        },
        McpToolSpec {
            name: "orchard_explain",
            description: "Explain a code piece or file and its incoming/outgoing graph links.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_trace",
            description: "Trace graph links outward or inward from a piece.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "steps": { "type": "integer" },
                    "inward": { "type": "boolean" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_context",
            description: "Build a token-budgeted context packet around a piece. For a database table it says what the table means, and CHECKED, NOT CHECKED or OUT OF DATE; ask a person before you rely on a meaning that is not checked.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "budget": { "type": "integer" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_affected",
            description: "Find pieces affected if a given file or piece changes.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "piece": { "type": "string" },
                    "line": { "type": "string" },
                    "steps": { "type": "integer" }
                },
                "required": ["piece"]
            }),
        },
        McpToolSpec {
            name: "orchard_impact",
            description: "Compute impact alerts for a change ID or line head. It also says which meanings of database tables and which business words the change touched, whose check it made out of date, and what uses those tables.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "change": { "type": "string" },
                    "line": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_schema",
            description: "Without a table: every database table you may read, with its business meaning, whether it holds personal data, and whether a person has checked it; and every business word of the company (\"terms\", such as \"active customer\"), with its meaning, its owner and its check. With a term: that word, and the tables and code it names. With a table: its columns, their meanings, the tables it points to, its metrics and the code that uses it. Read it before you write SQL, change a table, or use a business word in a rule. A relation \"by its name\" is a guess; a table that is not checked, or whose check is out of date, may be described wrongly: say so. It reads the files of the project, not a live database.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "table": { "type": "string" },
                    "term": { "type": "string" },
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_note_links",
            description: "Inspect links inside a note file.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "line": { "type": "string" }
                },
                "required": ["path"]
            }),
        },
        McpToolSpec {
            name: "orchard_note_stale",
            description: "List companion notes that are stale relative to their target files.",
            writes: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        McpToolSpec {
            name: "orchard_offer",
            description: "Offer a change (files and a reason) through the door, as this AI actor. On a guarded line it waits for the signature of your builder and the votes of other persons.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "line": { "type": "string" },
                    "reason": { "type": "string" },
                    "files": {
                        "type": "array",
                        "description": "each file gives exactly one of: text, base64, or delete: true",
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "text": { "type": "string" },
                                "base64": { "type": "string" },
                                "mode": { "type": "string", "enum": ["file", "exec"] },
                                "delete": { "type": "boolean" }
                            },
                            "required": ["path"]
                        }
                    },
                    "from": { "type": "string", "description": "the line or change that the work is built on; default: where the line stands now" }
                },
                "required": ["line", "reason", "files"]
            }),
        },
        McpToolSpec {
            name: "orchard_take_back",
            description: "Take back a change that this AI actor offered and that still waits. It then never lands.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": { "proposal": { "type": "string" } },
                "required": ["proposal"]
            }),
        },
        McpToolSpec {
            name: "orchard_keep",
            description: "Save a note or memory entry into the user's Orchard workspace.",
            writes: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "text": { "type": "string" },
                    "kind": { "type": "string" }
                },
                "required": ["text"]
            }),
        },
    ];
    if can_write {
        all
    } else {
        all.into_iter().filter(|t| !t.writes).collect()
    }
}

/// One line per tool, as the definition of a Connector (CONNECTOR.md) lists it.
pub fn tool_marks() -> Vec<String> {
    tool_list(true).iter().map(|t| format!("  - {}: {}", t.name, if t.writes { "changes" } else { "reads" })).collect()
}

fn is_actor(store: &Store, key: &str) -> Result<bool> {
    Ok(orchard_governance::register_of(store)?.get(key).is_some_and(|k| k.kind == "actor"))
}

/// The tool server acts for an AI actor and for nobody else: with the key of a person, the AI
/// tool would sign as that person.
pub fn needs_actor(store_dir: &Path, signer: Option<&KeySigner>) -> Result<()> {
    match signer {
        Some(s) if is_actor(&Store::open(store_dir, true)?, &s.key_id)? => Ok(()),
        _ => fail(ErrorCode::NotAllowed, "a tool runs only with the key of an AI actor, never with the key of a person: start the server with orchard tools serve --inside --actor NAME"),
    }
}

fn store_person(store: &Store, key: &str) -> Option<String> {
    orchard_governance::register_of(store).ok()?.person_of(key).map(ToString::to_string)
}

pub fn call_tool(
    store_dir: &Path,
    name: &str,
    args: &JsonValue,
    signer: Option<&KeySigner>,
) -> Result<JsonValue> {
    if let Ok(root) = std::env::var("ORCHARD_MCP_SANDBOX_ROOT") {
        if !root.trim().is_empty() {
            let canon_root = std::fs::canonicalize(root.trim()).map_err(|_| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::NotAllowed,
                    "MCP sandbox root does not exist",
                )
            })?;
            let canon_store = std::fs::canonicalize(store_dir).map_err(|_| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::NotAllowed,
                    "store directory is outside MCP sandbox",
                )
            })?;
            if !canon_store.starts_with(&canon_root) {
                return fail(
                    ErrorCode::NotAllowed,
                    "store directory is outside ORCHARD_MCP_SANDBOX_ROOT",
                );
            }
        }
    }
    for key in ["path", "under"] {
        if let Some(pval) = args.get(key).and_then(|v| v.as_str()) {
            if !pval.is_empty() {
                orchard_core::paths::split_path(pval)?;
            }
        }
    }
    // Live read-only Playbook phase gate: block changes-marked MCP tools while an active run
    // has an open piece in a `read-only: true` Playbook phase.
    if matches!(name, "orchard_offer" | "orchard_take_back" | "orchard_keep") {
        if let Ok(ro_store) = Store::open(store_dir, true) {
            if let (Ok(runs_st), Ok(pb_st)) = (
                orchard_work::runs::load_runs_state(&ro_store),
                orchard_work::playbooks::load_playbooks_state(&ro_store),
            ) {
                for piece in runs_st.pieces.values() {
                    if matches!(piece.state.as_str(), "done" | "accepted" | "closed" | "dropped") {
                        continue;
                    }
                    let Some(run) = runs_st.runs.get(&piece.run) else {
                        continue;
                    };
                    if run.state == "closed" || run.state == "dropped" {
                        continue;
                    }
                    let phase_name = piece.name.split('/').next().unwrap_or(&piece.name);
                    if let Some(pb) = pb_st.playbooks.get(&run.playbook) {
                        if let Some(spec) = pb.phase_specs.iter().find(|ps| ps.name == phase_name && ps.read_only) {
                            return fail(
                                ErrorCode::NotAllowed,
                                format!(
                                    "read-only-phase: tool '{name}' (changes) is blocked during read-only phase '{}'",
                                    spec.name
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
    let line = args.get("line").and_then(|v| v.as_str()).unwrap_or("main");
    // Every tool answers only with what this key may read (an AI actor: inside its grant).
    let gate = read_gate(&Store::open(store_dir, true)?, signer)?;
    if gate.is_shut() {
        return fail(ErrorCode::NotAllowed, "this AI actor has no live grant; its builder gives one (orchard grant give)");
    }
    // The private work of another person is not there, by the name of its line and by the id of
    // its change. (What a tool that writes does to a line, the door judges.)
    if !matches!(name, "orchard_offer" | "orchard_take_back" | "orchard_keep") {
        let store = Store::open(store_dir, true)?;
        for arg in ["line", "version", "from", "to", "change"] {
            if let Some(word) = args.get(arg).and_then(|v| v.as_str()) {
                check_open_without_key(&store, signer, word)?;
            }
        }
    }
    // The key of an AI actor calls only what the register lists for it.
    if let Some(s) = signer {
        let store = Store::open(store_dir, false)?;
        if is_actor(&store, &s.key_id)? {
            let Some(tool) = tool_list(true).into_iter().find(|t| t.name == name) else {
                return fail(ErrorCode::Unknown, format!("unknown MCP tool '{name}'"));
            };
            let person = store_person(&store, &s.key_id).unwrap_or_default();
            if let Err(e) = check_orchard_tool(&store, &person, name, tool.writes) {
                append_tool_log(&store, &s.key_id, name, false, &e.message)?;
                return Err(e);
            }
        }
    }
    let graph = |store: &Store| -> Result<GraphSnapshot> {
        let mut snap = ensure_graph(store, line)?;
        snap.keep_paths(&|p| gate.may(p));
        Ok(snap)
    };
    let res = match name {
        "orchard_lines" => {
            let store = Store::open(store_dir, true)?;
            let refs = list_all_refs(&store.records)?;
            json!({ "lines": refs })
        }
        "orchard_history" | "orchard_versions" => {
            let store = Store::open(store_dir, true)?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let hist = history_for(&store, line, limit, &gate)?;
            json!({ "line": line, "history": hist })
        }
        "orchard_files" => {
            let store = Store::open(store_dir, true)?;
            let ver = args.get("version").and_then(|v| v.as_str()).unwrap_or(line);
            let prefix = args.get("prefix").and_then(|v| v.as_str()).unwrap_or("");
            let cid = resolve_version(&store, ver)?;
            let files: Vec<_> = store
                .files_at(Some(&cid))?
                .into_iter()
                .filter(|(p, _)| (prefix.is_empty() || p.starts_with(prefix)) && gate.may(p))
                .map(|(p, e)| json!({ "path": p, "content": e.hash, "mode": e.mode }))
                .collect();
            json!({ "version": cid, "files": files })
        }
        "orchard_file" => {
            let store = Store::open(store_dir, true)?;
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "path is required"))?;
            let ver = args.get("version").and_then(|v| v.as_str()).unwrap_or(line);
            let cid = resolve_version(&store, ver)?;
            let found = store.files_at(Some(&cid))?.remove(path).filter(|_| gate.may(path)).ok_or_else(|| {
                orchard_core::errors::OrchardError::new(
                    ErrorCode::Unknown,
                    format!("file '{path}' not found"),
                )
            })?;
            let bytes = content::get_bytes(&store.files, &found.hash)?.unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes).to_string();
            json!({ "path": path, "version": cid, "content": found.hash, "text": text })
        }
        "orchard_changed" => {
            let store = Store::open(store_dir, true)?;
            let from = args.get("from").and_then(|v| v.as_str()).unwrap_or("main");
            let to = args.get("to").and_then(|v| v.as_str()).unwrap_or("main");
            json!(diff_for(&store, Some(from), to, &gate)?)
        }
        "orchard_waiting" => {
            let store = Store::open(store_dir, true)?;
            let mut waiting = proposal_list(&store, now_ms())?.proposals;
            let me = signer.and_then(|s| store_person(&store, &s.key_id));
            // Shown when the key may read a file of it, or made it. Only readable paths are named.
            waiting.retain_mut(|p| {
                let all = p.paths.len();
                p.paths.retain(|f| gate.may(f));
                if p.paths.len() < all {
                    p.reason = None;
                }
                p.votes.iter_mut().for_each(|v| v.note.clear());
                !p.paths.is_empty() || (me.is_some() && me.as_deref() == Some(p.by.as_str()))
            });
            json!({ "waiting": waiting })
        }
        "orchard_rules" => {
            let store = Store::open(store_dir, true)?;
            let reg = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
            let rules = load_checked_rules(&store.records, &store.id, &reg)?;
            json!({ "rules": format!("{rules:?}") })
        }
        "orchard_session" => {
            let store = Store::open(store_dir, true)?;
            let sessions = load_sessions(&store)?;
            json!({ "sessions": sessions })
        }
        "orchard_board" => {
            let store = Store::open(store_dir, true)?;
            let st = load_runs_state(&store)?;
            let runs: Vec<_> = st.runs.into_values().collect();
            let pieces: Vec<_> = st.pieces.into_values().collect();
            json!({ "runs": runs, "pieces": pieces })
        }
        "orchard_search" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let tags = args.get("tag").and_then(|v| v.as_str()).map(|t| vec![t.to_string()]).unwrap_or_default();
            let opts = SearchOpts {
                q: query.to_string(),
                tags,
                under: args.get("under").and_then(|v| v.as_str()).map(|s| s.to_string()),
                not_under: Vec::new(),
                limit: args.get("limit").and_then(|v| v.as_u64()).map(|n| (n as usize).min(1000)),
                loose: false,
            };
            let res = search_nodes(&store, &snap, &opts)?;
            json!(res)
        }
        "orchard_explain" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            json!(explain_node(&snap, piece)?)
        }
        "orchard_trace" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let steps = (args.get("steps").and_then(|v| v.as_u64()).unwrap_or(2) as usize).min(32);
            let inward = args.get("inward").and_then(|v| v.as_bool()).unwrap_or(false);
            json!(trace_from(&snap, piece, inward, &[], Some(steps), None)?)
        }
        "orchard_context" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let budget = args.get("budget").and_then(|v| v.as_u64()).map(|n| (n as usize).min(1_000_000));
            json!(build_context(&store, &snap, &[piece.to_string()], budget)?)
        }
        "orchard_affected" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let piece = args.get("piece").and_then(|v| v.as_str()).unwrap_or("");
            let steps = (args.get("steps").and_then(|v| v.as_u64()).unwrap_or(3) as usize).min(32);
            json!(affected_by(&snap, piece, Some(steps), None, None, &[], false)?)
        }
        "orchard_impact" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let ch = args.get("change").and_then(|v| v.as_str()).or(snap.head.as_deref()).unwrap_or("");
            let mut impact = impact_of_change(&store, &snap, ch, None)?;
            impact.touched.retain(|t| gate.may(&t.path));
            let mut out = json!(impact);
            out["meanings"] = json!(meanings_of_change(&store, &snap, ch, &|p| gate.may(p))?);
            out["terms"] = json!(terms_of_change(&store, &snap.line, ch, &|p| gate.may(p))?);
            out
        }
        "orchard_schema" => {
            let store = Store::open(store_dir, false)?;
            let register = orchard_governance::register_of(&store)?;
            let snap = graph(&store)?;
            let named = |key: &str| args.get(key).and_then(|v| v.as_str()).filter(|t| !t.is_empty());
            let may = |p: &str| gate.may(p);
            match (named("table"), named("term")) {
                (Some(_), Some(_)) => return fail(ErrorCode::Usage, "name a table or a business word, not both"),
                (Some(table), None) => schema_show(&store, &register, &snap, table)?,
                (None, Some(term)) => term_show(&store, &snap.line, term, &may)?,
                (None, None) => {
                    let mut out = schema_list(&store, &register, &snap, Some(args.get("limit").and_then(|v| v.as_u64()).map_or(100, |n| (n as usize).clamp(1, 500))))?;
                    out["terms"] = term_list(&store, &snap.line, &may)?["terms"].take();
                    out
                }
            }
        }
        "orchard_note_links" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            json!(note_links(&snap, path, None, &[])?)
        }
        "orchard_note_stale" => {
            let store = Store::open(store_dir, false)?;
            let snap = graph(&store)?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).map(|n| n as usize);
            json!(note_stale(&store, &snap, limit)?)
        }
        "orchard_offer" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let text = |v: &JsonValue, k: &str| v.get(k).and_then(|v| v.as_str()).map(ToString::to_string);
            let usage = |what: &str| orchard_core::errors::OrchardError::new(ErrorCode::Usage, what.to_string());
            let on = text(args, "line").filter(|l| !l.is_empty()).ok_or_else(|| usage("line is required"))?;
            let given = args.get("files").and_then(|v| v.as_array()).filter(|f| !f.is_empty()).ok_or_else(|| usage("files is required: the files the change adds, changes or deletes"))?;
            let mut files = Vec::new();
            for f in given {
                let path = text(f, "path").ok_or_else(|| usage("each file needs a path"))?;
                let deleted = f.get("delete").and_then(|v| v.as_bool()).unwrap_or(false);
                let content = match (text(f, "text"), text(f, "base64"), deleted) {
                    (Some(t), None, false) => Some(t.into_bytes()),
                    (None, Some(b), false) => Some(base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b).map_err(|_| usage("\"base64\" is not base64 text"))?),
                    (None, None, true) => None,
                    _ => return Err(usage("each file gives exactly one of: text, base64, or delete: true")),
                };
                files.push(OfferedFile { path, content, exec: text(f, "mode").as_deref() == Some("exec") });
            }
            let mut store = Store::open(store_dir, false)?;
            json!(offer_files(&mut store, s, &on, files, &text(args, "reason").unwrap_or_default(), text(args, "from").as_deref(), now_ms())?)
        }
        "orchard_take_back" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let prop = args.get("proposal").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "proposal argument is required"))?;
            let store = Store::open(store_dir, false)?;
            json!(withdraw(&store, s, prop, now_ms())?)
        }
        "orchard_keep" => {
            let s = signer.ok_or_else(|| {
                orchard_core::errors::OrchardError::new(ErrorCode::NotAllowed, "write tool requires a key")
            })?;
            let title = args.get("title").and_then(|v| v.as_str()).unwrap_or("memory");
            let text = args.get("text").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).ok_or_else(|| orchard_core::errors::OrchardError::new(ErrorCode::Usage, "text argument is required"))?;
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("memory");
            let mut store = Store::open(store_dir, false)?;
            json!(workspace_save(&mut store, s, kind, title, text)?)
        }
        _ => return fail(ErrorCode::Unknown, format!("unknown MCP tool '{name}'")),
    };

    if let Some(s) = signer {
        if let Ok(store) = Store::open(store_dir, false) {
            let _ = append_tool_log(&store, &s.key_id, name, true, &format!("at={}", now_ms()));
        }
    }

    Ok(res)
}

/// Runs the JSON-RPC 2.0 stdio MCP server loop until EOF.
/// Supports both newline-delimited JSON-RPC (standard MCP stdio) and Content-Length framing.
pub fn serve_stdio(store_dir: &Path, signer: Option<&KeySigner>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    while let Some((msg_str, use_headers)) = read_mcp_message(&mut reader)? {
        if msg_str.trim().is_empty() {
            continue;
        }
        let req: JsonValue = match serde_json::from_str(&msg_str) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": JsonValue::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                write_mcp_message(&mut writer, &err, use_headers)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no id -> no response
        if id.is_none() {
            continue;
        }
        let id_val = id.unwrap_or(JsonValue::Null);

        let resp = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "scion-orchard", "version": "0.1.0" }
                }
            }),
            "ping" => json!({ "jsonrpc": "2.0", "id": id_val, "result": {} }),
            "tools/list" => {
                let tools = tool_list(signer.is_some());
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": { "tools": tools }
                })
            }
            "tools/call" => {
                let tname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let targs = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match needs_actor(store_dir, signer).and_then(|()| call_tool(store_dir, tname, &targs, signer)) {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                            }],
                            "structuredContent": val,
                            "isError": false
                        }
                    }),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": format!("{} ({})", e.message, e.code.info().code)
                            }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }),
        };

        if std::env::var("ORCHARD_DEBUG").as_deref() == Ok("1") {
            eprintln!("{}", json!({"component": "orchard-mcp", "method": method, "has_error": resp.get("error").is_some()}));
        }
        write_mcp_message(&mut writer, &resp, use_headers)?;
    }

    Ok(())
}

fn read_mcp_message<R: BufRead>(reader: &mut R) -> Result<Option<(String, bool)>> {
    let mut first = String::new();
    let n = reader
        .read_line(&mut first)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = first.trim();
    if trimmed.is_empty() {
        return Ok(Some((String::new(), false)));
    }
    if trimmed.to_ascii_lowercase().starts_with("content-length:") {
        let len: usize = trimmed
            .split(':')
            .nth(1)
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        // consume remaining header lines until empty line
        loop {
            let mut hdr = String::new();
            let r = reader.read_line(&mut hdr).map_err(|e| {
                orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string())
            })?;
            if r == 0 || hdr.trim().is_empty() {
                break;
            }
        }
        const MAX_MCP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
        if len > MAX_MCP_MESSAGE_BYTES {
            return fail(ErrorCode::TooBig, format!("MCP message length {len} exceeds 16 MiB limit"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let s = String::from_utf8_lossy(&buf).to_string();
        Ok(Some((s, true)))
    } else {
        Ok(Some((trimmed.to_string(), false)))
    }
}

fn write_mcp_message<W: Write>(writer: &mut W, msg: &JsonValue, use_headers: bool) -> Result<()> {
    let body = serde_json::to_string(msg)
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    if use_headers {
        write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    } else {
        writeln!(writer, "{body}")
            .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    }
    writer
        .flush()
        .map_err(|e| orchard_core::errors::OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(())
}
