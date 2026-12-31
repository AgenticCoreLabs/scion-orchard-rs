//! `builder`, `team`, `tree`, `hr` and `approval`: who works here, who reports to whom, and
//! who says yes to a change of that. The rules are in `orchard_governance::people`.

use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_governance::gate::{caller, read_gate, Caller};
use orchard_governance::people::{
    approval_decide, approvals, builder_add_full, builder_switch, hr_fact_full, load_people_state, put_card,
    team_add_why, team_member_full, tree_gaps, tree_propose, tree_set_top, Approval, Builder, Done, NewBuilder, Parts,
    PeopleState,
};
use orchard_governance::register_of;
use serde_json::{json, Value as JsonValue};

type Opts = BTreeMap<String, Vec<String>>;
type Out = Result<(JsonValue, String, u8)>;

fn one<'a>(opts: &'a Opts, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.last()).map(String::as_str)
}

fn need<'a>(pos: &'a [String], i: usize, usage: &str) -> Result<&'a str> {
    pos.get(i).map(String::as_str).filter(|s| !s.is_empty()).ok_or_else(|| OrchardError::new(ErrorCode::Usage, usage))
}

pub fn parts_in(opts: &Opts) -> Parts {
    let mut teams: Vec<String> = opts.get("team").cloned().unwrap_or_default();
    teams.sort();
    teams.dedup();
    Parts {
        manager: one(opts, "manager").map(ToString::to_string),
        teams,
        fn_name: one(opts, "function").or_else(|| one(opts, "fn")).map(ToString::to_string),
    }
}

fn dash(list: &[String]) -> String {
    if list.is_empty() {
        "-".to_string()
    } else {
        list.join(", ")
    }
}

/// The name, the e-mail address and the handle are shown to the person, to the owner, to a
/// holder of the right hr, and to those above them in the tree. To nobody else.
fn shown(st: &PeopleState, who: Option<&Caller>, mut b: Builder) -> Builder {
    let may = who.is_some_and(|w| w.person == b.person || w.owner || w.hr || st.is_above(&w.person, &b.person));
    if !may {
        (b.name, b.email, b.handle) = (None, None, None);
    }
    b
}

fn row(st: &PeopleState, b: &Builder) -> Result<JsonValue> {
    let mut v = serde_json::to_value(b).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    v["word"] = json!(st.word_of(&b.person));
    v["reportsTo"] = json!(st.manager_of(&b.person));
    Ok(v)
}

fn with_change(d: &Done) -> Result<JsonValue> {
    let mut v = serde_json::to_value(&d.builder).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    v["applied"] = json!(d.change.is_none());
    v["change"] = json!(d.change);
    v["deciders"] = json!(d.deciders);
    Ok(v)
}

fn waits(d: &Done) -> Option<String> {
    d.change.as_ref().map(|c| format!("It waits for an approval ({c}). May decide: {}. They run: orchard approval decide {c} yes", dash(&d.deciders)))
}

/// What the asker is, for a read. Refuses a key that may not read a guarded store at all.
fn asker(store: &Store, signer: Result<KeySigner>) -> Result<Option<Caller>> {
    let signer = signer.ok();
    read_gate(store, signer.as_ref())?;
    Ok(signer.and_then(|s| caller(store, &s).ok()))
}

pub fn handle_people<F, G>(store_dir: &Path, pos: &[String], opts: &Opts, primary: F, extra: G) -> Out
where
    F: Fn() -> Result<KeySigner>,
    G: Fn(&str) -> Result<KeySigner>,
{
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let reason = one(opts, "reason");
    match (pos[0].as_str(), sub) {
        ("builder", "add") => {
            let key = need(pos, 2, "builder add <key-id>")?;
            let mut store = Store::open(store_dir, false)?;
            let signer = primary()?;
            orchard_governance::gate::owner_or_admin(&store, &signer, "adding a builder")?;
            let card = put_card(&mut store, one(opts, "name"), one(opts, "email"), one(opts, "handle"))?;
            let register = register_of(&store)?;
            let d = builder_add_full(&mut store, &register, &signer, NewBuilder { key, card, parts: parts_in(opts) }, reason)?;
            let text = format!("Added builder {} ({}).", d.builder.person, d.builder.name.as_deref().unwrap_or("-"));
            Ok((with_change(&d)?, [Some(text), waits(&d)].into_iter().flatten().collect::<Vec<_>>().join("\n"), 0))
        }
        ("builder", "list" | "") => {
            let store = Store::open(store_dir, true)?;
            let who = asker(&store, primary())?;
            let st = load_people_state(&store)?;
            let list: Vec<Builder> = st.builders.values().map(|b| shown(&st, who.as_ref(), b.clone())).collect();
            let rows = list.iter().map(|b| row(&st, b)).collect::<Result<Vec<_>>>()?;
            let line = |b: &Builder| {
                format!("{}  {}  {}  teams={}  off={}", b.person, b.name.as_deref().unwrap_or("-"), st.word_of(&b.person), if b.teams.is_empty() { "-".to_string() } else { b.teams.join(",") }, b.off)
            };
            let text = if list.is_empty() { "No builders registered.".to_string() } else { list.iter().map(line).collect::<Vec<_>>().join("\n") };
            Ok((json!({ "builders": rows }), text, 0))
        }
        ("builder", "show") => {
            let person = need(pos, 2, "builder show <person>")?;
            let store = Store::open(store_dir, true)?;
            let who = asker(&store, primary())?;
            let st = load_people_state(&store)?;
            let Some(b) = st.builders.get(person).cloned() else {
                return fail(ErrorCode::Unknown, format!("unknown builder {person}"));
            };
            let b = shown(&st, who.as_ref(), b);
            let mut v = row(&st, &b)?;
            v["line"] = json!(st.line_of(person).0);
            v["reports"] = json!(st.reports_of(person));
            let text = format!(
                "{}  name={}  {}  function={}  teams={}  manager={}  off={}",
                b.person,
                b.name.as_deref().unwrap_or("-"),
                st.word_of(person),
                b.fn_name.as_deref().unwrap_or("-"),
                b.teams.join(","),
                st.manager_of(person).unwrap_or("-"),
                b.off
            );
            Ok((v, text, 0))
        }
        ("builder", "off" | "on") => {
            let person = need(pos, 2, "builder off|on <person>")?;
            let mut store = Store::open(store_dir, false)?;
            let mut signers = vec![primary()?];
            for name in opts.get("also").into_iter().flatten() {
                signers.push(extra(name)?);
            }
            let refs: Vec<&KeySigner> = signers.iter().collect();
            let b = builder_switch(&mut store, &refs, person, sub == "off", reason)?;
            Ok((json!(b), format!("Builder {} switched {}.", b.person, if b.off { "off" } else { "on" }), 0))
        }
        ("team", "add") => {
            let team = need(pos, 2, "team add <team>")?;
            let mut store = Store::open(store_dir, false)?;
            let t = team_add_why(&mut store, &primary()?, team, reason)?;
            Ok((json!(t), format!("Added team {}.", t.team), 0))
        }
        ("team", "list" | "") => {
            let store = Store::open(store_dir, true)?;
            asker(&store, primary())?;
            let teams: Vec<_> = load_people_state(&store)?.teams.into_values().collect();
            let lines: Vec<String> = teams.iter().map(|t| format!("{}  members={}", t.team, t.members.join(","))).collect();
            Ok((json!({ "teams": teams }), if lines.is_empty() { "No teams.".to_string() } else { lines.join("\n") }, 0))
        }
        ("team", "member") => {
            let usage = "team member <person> <team> in|out";
            let (person, team) = (need(pos, 2, usage)?, need(pos, 3, usage)?);
            let put = match pos.get(4).map(String::as_str).unwrap_or("in") {
                "in" => true,
                "out" => false,
                _ => return fail(ErrorCode::Usage, "say \"in\" or \"out\""),
            };
            let mut store = Store::open(store_dir, false)?;
            let d = team_member_full(&mut store, &primary()?, person, team, put, reason)?;
            let members = load_people_state(&store)?.teams.get(team).map(|t| t.members.clone()).unwrap_or_default();
            let mut v = with_change(&d)?;
            v["team"] = json!(team);
            v["members"] = json!(members);
            let text = waits(&d).map_or_else(|| format!("Updated team {team} members: {}", members.join(", ")), |w| format!("Proposed to put {person} into {team}.\n{w}"));
            Ok((v, text, 0))
        }
        ("tree", "show" | "") => {
            let store = Store::open(store_dir, true)?;
            let who = asker(&store, primary())?;
            let st = load_people_state(&store)?;
            let list: Vec<Builder> = st.builders.values().map(|b| shown(&st, who.as_ref(), b.clone())).collect();
            let rows = list.iter().map(|b| row(&st, b)).collect::<Result<Vec<_>>>()?;
            let mut lines = vec![format!("top: {}", st.top_person())];
            lines.extend(list.iter().filter(|b| !b.off).map(|b| format!("{} -> {}", b.person, st.manager_of(&b.person).unwrap_or("(top)"))));
            Ok((json!({ "top": st.top_person(), "owner": st.owner, "builders": rows }), lines.join("\n"), 0))
        }
        ("tree", "propose") => {
            let person = need(pos, 2, "tree propose <person> [--manager P] [--team T] [--function F]")?;
            let mut parts = parts_in(opts);
            parts.manager = parts.manager.or_else(|| pos.get(3).cloned());
            let mut store = Store::open(store_dir, false)?;
            let d = tree_propose(&mut store, &primary()?, person, parts, reason)?;
            let b = &d.builder;
            let text = waits(&d).map_or_else(
                || format!("{person} now: manager {}, teams {}, function {}.", b.manager.as_deref().unwrap_or("(top)"), dash(&b.teams), b.fn_name.as_deref().unwrap_or("-")),
                |w| format!("Proposed a change of {person}. Nothing changes until it is approved.\n{w}"),
            );
            Ok((with_change(&d)?, text, 0))
        }
        ("tree", "gaps") => {
            let store = Store::open(store_dir, true)?;
            asker(&store, primary())?;
            let gaps = tree_gaps(&store)?;
            Ok((json!({ "gaps": gaps }), if gaps.is_empty() { "No reporting-line gaps.".to_string() } else { gaps.join("\n") }, 0))
        }
        ("tree", "top") => {
            let person = need(pos, 2, "tree top <person>")?;
            let store = Store::open(store_dir, false)?;
            let top = tree_set_top(&store, &primary()?, person)?;
            Ok((json!({ "top": top }), format!("Set the top of the tree to {top}."), 0))
        }
        ("hr", "fact") => {
            let usage = "hr fact <person> <fact>";
            let (person, fact) = (need(pos, 2, usage)?, need(pos, 3, usage)?);
            let mut store = Store::open(store_dir, false)?;
            let f = hr_fact_full(&mut store, &primary()?, person, fact, parts_in(opts), reason)?;
            let what = match f.effect.as_str() {
                "applied" => "It applied at once.",
                "review" => "It changes nothing by itself; it opened a review (orchard approval list).",
                "waits" => "They hold the admin role or are the auditor, so it switches nobody off: the owner does that (orchard builder off).",
                _ => "It is a note and changes nothing.",
            };
            Ok((json!(f), format!("Recorded HR fact {} for {}. {what}", f.id, f.person), 0))
        }
        ("hr", "view" | "") => {
            let store = Store::open(store_dir, true)?;
            let who = caller(&store, &primary()?)?;
            let st = load_people_state(&store)?;
            let whole = who.owner || who.hr;
            if !whole && st.reports_of(&who.person).is_empty() {
                return fail(ErrorCode::NotAllowed, "the HR view is for a key with the right hr, the owner, and each manager for their own line");
            }
            let person = one(opts, "person");
            let mine = |p: &str| person.is_none_or(|x| x == p) && (whole || st.is_above(&who.person, p));
            let facts: Vec<_> = st.hr_facts.iter().filter(|f| mine(&f.person)).collect();
            let text = if facts.is_empty() {
                "No HR facts.".to_string()
            } else {
                facts.iter().map(|f| format!("{}  {}  {}  {}", f.id, f.person, f.fact, f.effect)).collect::<Vec<_>>().join("\n")
            };
            Ok((json!({ "facts": facts }), text, 0))
        }
        ("approval", "list" | "") => {
            let store = Store::open(store_dir, true)?;
            let who = caller(&store, &primary()?)?;
            let list: Vec<Approval> = approvals(&store)?.into_iter().filter(|a| a.state == "open" && a.deciders.contains(&who.person)).collect();
            let text = if list.is_empty() {
                "No approval waits for your decision.".to_string()
            } else {
                list.iter().map(|a| format!("{}  {}  about {}  asked by {}", a.id, a.title, a.about, a.by.as_deref().unwrap_or("-"))).collect::<Vec<_>>().join("\n")
            };
            Ok((json!({ "approvals": list }), text, 0))
        }
        ("approval", "show") => {
            let id = need(pos, 2, "approval show <id>")?;
            let store = Store::open(store_dir, true)?;
            let who = caller(&store, &primary()?)?;
            let Some(a) = approvals(&store)?.into_iter().find(|a| a.id == id) else {
                return fail(ErrorCode::Unknown, format!("there is no approval {id} in this store"));
            };
            let may = a.deciders.contains(&who.person);
            if !may && !who.top() && !who.auditor && a.by.as_deref() != Some(who.person.as_str()) && a.about != who.person {
                return fail(ErrorCode::NotAllowed, "this approval belongs to others");
            }
            let mut v = serde_json::to_value(&a).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            v["mayDecide"] = json!(may);
            let c = &a.change;
            let text = format!(
                "{}  {}  {}\n  about {}: manager {}, teams {}, function {}\n  asked by {}; may decide: {}",
                a.id,
                a.title,
                a.state,
                a.about,
                c.manager.as_deref().unwrap_or("-"),
                dash(&c.teams),
                c.fn_name.as_deref().unwrap_or("-"),
                a.by.as_deref().unwrap_or("-"),
                dash(&a.deciders)
            );
            Ok((v, text, 0))
        }
        ("approval", "decide") => {
            let usage = "approval decide <id> yes|no [--reason TEXT]";
            let id = need(pos, 2, usage)?;
            let yes = match need(pos, 3, usage)? {
                "yes" => true,
                "no" => false,
                _ => return fail(ErrorCode::Usage, "the answer is \"yes\" or \"no\""),
            };
            let mut store = Store::open(store_dir, false)?;
            let a = approval_decide(&mut store, &primary()?, id, yes, reason)?;
            Ok((json!({ "approval": a.id, "kind": a.kind, "answer": a.state }), format!("Decided {} on {} ({}).", a.state, a.id, a.title), 0))
        }
        (cmd, other) => fail(ErrorCode::Usage, format!("unknown {cmd} subcommand '{other}'")),
    }
}
