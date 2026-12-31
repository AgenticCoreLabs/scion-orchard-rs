use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::store::Store;
use orchard_governance::{register_of, rights::access_view};
use orchard_graph::ended_checks;
use orchard_graph::terms::ended_term_checks;
use orchard_work::items::{
    board_for, cycles_report, goal_close, goal_replace, goal_set, item_add, item_agree, item_ask,
    item_chain, item_give, item_transition, load_items,
};
use serde_json::{json, Value as JsonValue};

use crate::schema_cmds::day;

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

pub fn handle_items_cmd<F>(
    store_dir: &Path,
    cmd: &str,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    load_signer: F,
) -> Result<(JsonValue, String)>
where
    F: Fn() -> Result<KeySigner>,
{
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "goal" => match sub {
            "set" => {
                let text = pos
                    .get(2)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "text"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "goal set <text>"))?;
                let title = opt_one(opts, "title");
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let g = goal_set(&mut store, &signer, title, text)?;
                Ok((
                    json!(g),
                    format!("Goal set: {} — {} ({})", g.id, g.title, g.state),
                ))
            }
            "close" => {
                let gid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "goal close <id> --how met|dropped"))?;
                let how = opt_one(opts, "how")
                    .or_else(|| if opts.contains_key("dropped") { Some("dropped") } else { None })
                    .or_else(|| if opts.contains_key("met") { Some("met") } else { None })
                    .unwrap_or("met");
                let why = opt_one(opts, "reason").or_else(|| opt_one(opts, "why"));
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let g = goal_close(&mut store, &signer, gid, how, why)?;
                Ok((json!(g), format!("Goal {} closed ({}).", g.id, g.state)))
            }
            "replace" => {
                let gid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "goal replace <id> <new-text>"))?;
                let text = pos
                    .get(3)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "text"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "goal replace requires new text"))?;
                let title = opt_one(opts, "title");
                let why = opt_one(opts, "reason").or_else(|| opt_one(opts, "why"));
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let g = goal_replace(&mut store, &signer, gid, title, text, why)?;
                Ok((
                    json!(g),
                    format!("Goal {} replaced by {} ({}).", gid, g.id, g.title),
                ))
            }
            "list" | "" => {
                let store = Store::open(store_dir, true)?;
                let items = load_items(&store)?;
                let goals: Vec<_> = items.into_values().filter(|i| i.kind == "goal").collect();
                let text = if goals.is_empty() {
                    "No goals set.".to_string()
                } else {
                    goals
                        .iter()
                        .map(|g| format!("{} [{}] {} (by {})", g.id, g.state, g.title, g.giver))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "goals": goals }), text))
            }
            _ => fail(
                ErrorCode::Usage,
                "goal subcommands: set, close, replace, list",
            ),
        },
        "item" => match sub {
            "add" => {
                let text = pos
                    .get(2)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "text"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item add <text> [--above ID]"))?;
                let title = opt_one(opts, "title");
                let above = opt_one(opts, "above");
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let it = item_add(&mut store, &signer, title, text, above)?;
                Ok((json!(it), format!("Added item {}: {}", it.id, it.title)))
            }
            "give" => {
                let to = pos
                    .get(2)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "to"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item give <person> <text> [--above ID]"))?;
                let text = pos
                    .get(3)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "text"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item give requires text"))?;
                let title = opt_one(opts, "title");
                let above = opt_one(opts, "above");
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let it = item_give(&mut store, &signer, to, title, text, above)?;
                Ok((
                    json!(it),
                    format!("Gave item {} to {}: {}", it.id, it.receiver, it.title),
                ))
            }
            "ask" => {
                let to = pos
                    .get(2)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "to"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item ask <person> <text> [--above ID]"))?;
                let text = pos
                    .get(3)
                    .map(String::as_str)
                    .or_else(|| opt_one(opts, "text"))
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item ask requires text"))?;
                let title = opt_one(opts, "title");
                let above = opt_one(opts, "above");
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let it = item_ask(&mut store, &signer, to, title, text, above)?;
                Ok((
                    json!(it),
                    format!("Asked {} on item {} (state: {}).", it.receiver, it.id, it.state),
                ))
            }
            "agree" => {
                let iid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item agree <id> yes|no"))?;
                let ans = pos
                    .get(3)
                    .map(String::as_str)
                    .or_else(|| if opts.contains_key("yes") { Some("yes") } else { None })
                    .or_else(|| if opts.contains_key("no") { Some("no") } else { None })
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item agree requires yes or no"))?;
                let store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let it = item_agree(&store, &signer, iid, ans)?;
                Ok((json!(it), format!("Item {} -> {}", it.id, it.state)))
            }
            "plan" | "start" | "hand" | "accept" | "return" | "decline" | "end" => {
                let iid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, format!("item {sub} <id>")))?;
                let note = opt_one(opts, "result")
                    .or_else(|| opt_one(opts, "reason"))
                    .or_else(|| opt_one(opts, "changes"))
                    .or_else(|| pos.get(3).map(String::as_str));
                let mut store = Store::open(store_dir, false)?;
                let signer = load_signer()?;
                let it = item_transition(&mut store, &signer, iid, sub, note)?;
                Ok((json!(it), format!("Item {} -> {}", it.id, it.state)))
            }
            "show" => {
                let iid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item show <id>"))?;
                let store = Store::open(store_dir, true)?;
                let items = load_items(&store)?;
                let it = items.get(iid).ok_or_else(|| {
                    OrchardError::new(ErrorCode::Unknown, format!("unknown item '{iid}'"))
                })?;
                Ok((
                    json!(it),
                    format!(
                        "{} [{}] {}\nGiver: {}  Receiver: {}\n{}",
                        it.id, it.state, it.title, it.giver, it.receiver, it.text
                    ),
                ))
            }
            "chain" => {
                let iid = pos
                    .get(2)
                    .map(String::as_str)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "item chain <id>"))?;
                let store = Store::open(store_dir, true)?;
                let chain = item_chain(&store, iid)?;
                let text = chain
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| format!("L{}: {} [{}] {} ({} -> {})", idx, c.id, c.state, c.title, c.giver, c.receiver))
                    .collect::<Vec<_>>()
                    .join("\n");
                Ok((json!({ "chain": chain }), text))
            }
            "list" | "" => {
                let store = Store::open(store_dir, true)?;
                let filter = opt_one(opts, "person");
                let items: Vec<_> = load_items(&store)?
                    .into_values()
                    .filter(|it| {
                        filter.is_none_or(|p| it.receiver == p || it.giver == p)
                    })
                    .collect();
                let text = if items.is_empty() {
                    "No items.".to_string()
                } else {
                    items
                        .iter()
                        .map(|it| format!("{} [{}] {} ({} -> {})", it.id, it.state, it.title, it.giver, it.receiver))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((json!({ "items": items }), text))
            }
            _ => fail(
                ErrorCode::Usage,
                "item subcommands: add, give, ask, agree, plan, start, hand, accept, return, decline, end, show, chain, list",
            ),
        },
        "board" => {
            let store = Store::open(store_dir, true)?;
            let person = if let Some(p) = opt_one(opts, "person").or_else(|| pos.get(1).map(String::as_str)) {
                p.to_string()
            } else {
                let signer = load_signer()?;
                let reg = orchard_core::registry::load_checked_register(
                    &store.records,
                    &store.id,
                    &store.genesis.owner,
                )?;
                reg.person_of(&signer.key_id)
                    .unwrap_or(&signer.key_id)
                    .to_string()
            };
            let b = board_for(&store, &person)?;
            // To know: a table or a business word this person checked was changed since (graph/schema.rs, graph/terms.rs).
            let view = access_view(&store, &register_of(&store)?, &person)?;
            // The graph may have to be brought up to date first, so the store is opened to write.
            // No graph, no notice: the board is shown without it.
            let told = Store::open(store_dir, false)
                .and_then(|s| {
                    let may = |p: &str| view.check(p).read;
                    let mut told = ended_checks(&s, &person, now_ms(), &may)?;
                    told.extend(ended_term_checks(&s, &person, now_ms(), &may)?);
                    told.sort_by(|a, b| a.date.cmp(&b.date).then_with(|| a.name.cmp(&b.name)));
                    Ok(told)
                })
                .unwrap_or_default();
            let mut text = format!(
                "Board for {}:\n  Backlog: {}\n  Planned: {}\n  In Progress: {}\n  In Review: {}\n  Done: {}",
                b.person,
                b.backlog.len(),
                b.planned.len(),
                b.in_progress.len(),
                b.in_review.len(),
                b.done.len()
            );
            if !told.is_empty() {
                text.push_str(&format!("\nTo know ({})", told.len()));
            }
            for n in &told {
                let change = n.name.split_once('@').map_or("", |x| x.1);
                let ask = if n.ask.is_empty() { "-".to_string() } else { n.ask.join(", ") };
                text.push_str(&format!(
                    "\n  {}  {}  {}  {}  ask: {ask}\n    Something you checked was changed since. See what changed: orchard impact {change}",
                    n.kind, n.what, n.name, day(n.date)
                ));
            }
            let mut out = json!(b);
            out["toKnow"] = json!(told);
            Ok((out, text))
        }
        "cycles" => {
            let store = Store::open(store_dir, true)?;
            let rep = cycles_report(&store)?;
            let text = format!(
                "Cycles: goals open={} closed={} | items open={} done={} asked={} handed={} | events={}",
                rep.goals_open,
                rep.goals_closed,
                rep.items_open,
                rep.items_done,
                rep.items_asked,
                rep.items_handed,
                rep.total_events
            );
            Ok((json!(rep), text))
        }
        _ => fail(ErrorCode::Usage, format!("unknown command '{cmd}'")),
    }
}
