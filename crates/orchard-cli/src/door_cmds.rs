//! The commands of the door: proposals, votes, reviews, conflicts, the signature under the
//! work of an AI actor, the public release path, and the regular reviews.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use orchard_core::content::get_bytes;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::rulebook::{load_checked_rules, rule_on};
use orchard_core::store::Store;
use orchard_governance::assets::{asset_lock, asset_unlock, locks_now};
use orchard_governance::cycles::{answer_review, open_reviews, review_places, tell_late, Say};
use orchard_governance::gate::caller;
use orchard_governance::publish::{self, NewRelease};
use orchard_governance::register_of;
use orchard_vcs::door::{local_reader, review, tick, vote, withdraw, Answer};
use orchard_vcs::offer::{offer_line, proposal_list_for, proposal_show_for, revert_change, revise_from_line};
use orchard_vcs::offers::{more_tries, pass_on, set_tries, sign_decide, sign_list, sign_show, sign_tries};
use orchard_vcs::proposals::{proposal_of, Conflict, Proposal};
use orchard_vcs::work::{made_by, REASON_CLOSED};
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

use crate::schema_cmds::{day, table};

type Opts = BTreeMap<String, Vec<String>>;
type Out = Result<(JsonValue, String, u8)>;

const SENT_FOR_GOOD: &str = "What is sent out of the company cannot be called back.";
const SIDES: [&str; 3] = [".line", ".proposal", ".base"];

fn one<'a>(opts: &'a Opts, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn need<'a>(pos: &'a [String], i: usize, what: &str) -> Result<&'a str> {
    match pos.get(i) {
        Some(p) => Ok(p),
        None => fail(ErrorCode::Usage, format!("{what} is needed")),
    }
}

fn to_json(v: &impl Serialize) -> Result<JsonValue> {
    serde_json::to_value(v).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))
}

fn count(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn first_line(text: Option<&str>) -> &str {
    text.unwrap_or("").lines().next().unwrap_or("")
}

/// A date such as 2027-01-31 (its last second, UTC) or a full time with its zone.
pub fn time_of(text: &str, what: &str) -> Result<i64> {
    let full = if text.len() == 10 { format!("{text}T23:59:59Z") } else { text.to_string() };
    match chrono::DateTime::parse_from_rfc3339(&full) {
        Ok(t) => Ok(t.timestamp_millis()),
        Err(_) => fail(ErrorCode::Usage, format!("{what} is a date such as 2026-12-31")),
    }
}

/// What the door answered, in words.
pub fn answer_lines(a: &Answer) -> Vec<String> {
    let mut out = Vec::new();
    match a.state.as_str() {
        "landed" => {
            out.push(if a.already { "Everything of this change is on the line already: nothing new landed.".into() } else { format!("Landed as change {} on \"{}\".", a.change.as_deref().unwrap_or("-"), a.line) });
            if a.replay {
                out.push("(The same change was sent before; it landed then.)".into());
            }
            if let Some(at) = &a.starts_at {
                out.push(format!("The line \"{}\" starts with this change, on top of {at} and the whole history behind it.", a.line));
            }
            if !a.merged.is_empty() {
                out.push(format!("Put together with newer work of the line: {}.", a.merged.join(", ")));
            }
            if let Some(r) = &a.review {
                out.push(if a.alone.is_some() {
                    "It is on the list for a review by a second person. You are the only person in this store, so it stays on that list until a second person is registered; nothing waits for it meanwhile.".into()
                } else {
                    format!("Another person must review it by {} ({}).", day(r.due), r.why)
                });
            }
        }
        "held" => {
            if a.again {
                out.push(format!("This is the same change as proposal {}, offered before; it still waits as it did then.", a.proposal));
            }
            let needs = match a.needed {
                Some(n) => format!("It needs {} of other persons{}", count(n.max(0) as usize, "yes vote"), a.right.map(|r| format!(" who hold the right \"{r}\"")).unwrap_or_default()),
                None => "It waits for the votes of other persons".into(),
            };
            out.push(format!("Held for votes as proposal {} on the line \"{}\". {needs}{}.", a.proposal, a.line, a.deadline.map(|d| format!(", by {}", day(d))).unwrap_or_default()));
            if let Some(b) = &a.signature {
                out.push(format!("{b}, the builder behind this AI actor, signs it first: orchard sign {}", a.proposal));
            }
            if let Some(why) = &a.lost_right {
                out.push(format!("Why it waits: {why}."));
            }
            if let (Some(me), true) = (&a.alone, a.not_trusted.is_some() || a.again) {
                out.push("You are the only person in this store, so nobody can vote on it. Do one of these:".into());
                out.push("  work on a side line, where your changes land at once (such as: orchard read --line work --reason \"...\");".into());
                out.push(format!("  or, if this store is yours alone, let your own changes land on the guarded lines: orchard rules set trusted={me} (each such change is listed for a review by a second person later; it does not lift the rule of a store where two persons hold the code right)."));
                out.push(format!("To take this proposal back: orchard proposal withdraw {}", a.proposal));
            } else if a.not_trusted.is_some() {
                out.push("It waits because you are not on the list of trusted persons of this store (the rule \"trusted\"), whose changes land at once and are reviewed afterwards.".into());
            }
        }
        "conflict" => {
            out.push(format!("It could not be put together with newer work of the line: proposal {} is in conflict ({}).", a.proposal, count(a.conflicts.len(), "file")));
            out.push(format!("See the files: orchard conflict show {}", a.proposal));
        }
        "undone" => out.push(format!("This change landed before and was undone: {}.", a.why.as_deref().unwrap_or("-"))),
        "rejected" | "withdrawn" => {
            let was = if a.state == "rejected" { "rejected" } else { "taken back" };
            out.push(format!("This exact change was {was} before (proposal {}{}). The door gives its old answer to the same change.", a.proposal, a.why.as_ref().map(|w| format!(": {w}")).unwrap_or_default()));
            out.push("To offer it again, offer it with another reason text (--reason).".into());
        }
        other => out.push(format!("Proposal {}: {other}.", a.proposal)),
    }
    for kind in &a.alerts {
        out.push(format!("Alert \"{kind}\" goes to owner and auditor."));
    }
    out
}

fn said(a: &Answer) -> Out {
    Ok((to_json(a)?, answer_lines(a).join("\n"), if a.state == "conflict" { 2 } else { 0 }))
}

fn reason_line(reason: Option<&str>, closed: bool) -> String {
    if closed { REASON_CLOSED.into() } else { first_line(reason).into() }
}

/// `propose`, `proposal ...`, `vote`, `review` and `revert`.
pub fn handle_door(sdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let sub = pos.get(1).map_or("", String::as_str);
    let now = now_ms();
    let reason = one(opts, "reason");
    match (pos[0].as_str(), sub) {
        ("propose", "list") | ("proposal", "" | "list") => {
            let store = Store::open(sdir, true)?;
            let gate = local_reader(&store, "proposal list", &[], &key)?;
            let d = proposal_list_for(&store, now, &gate)?;
            let mut text = vec![if d.proposals.is_empty() { "No proposal waits.".to_string() } else { "Proposals that wait:".into() }];
            for p in &d.proposals {
                let votes = p.tally.as_ref().map(|t| format!("  yes {} of {}", t.yes.len(), t.needed)).unwrap_or_default();
                let until = p.deadline.map(|t| format!("  until {}", day(t))).unwrap_or_default();
                text.push(format!("  {}  {}  on \"{}\" by {}  {}{votes}{until}\n    {}", p.proposal, p.state, p.line, made_by(&p.by, p.actor.as_deref()), count(p.files, "file"), reason_line(p.reason.as_deref(), p.reason_closed)));
                if p.state == "conflict" {
                    text.push(format!("    Next: orchard conflict show {0}; when it is solved: orchard proposal withdraw {0}", p.proposal));
                }
            }
            text.push(if d.reviews.is_empty() { "No review is owed.".into() } else { "Changes that wait for a review by another person:".into() });
            text.extend(d.reviews.iter().map(|r| format!("  {}  {}  by {}  due {}{}", r.owed.change, r.owed.why, r.owed.person, day(r.owed.due), if r.overdue { "  OVERDUE" } else { "" })));
            Ok((to_json(&d)?, text.join("\n"), 0))
        }
        ("propose", _) => {
            let Some(from) = one(opts, "from") else {
                return fail(ErrorCode::Usage, "propose needs --from LINE: the line that holds the work (orchard read --line LINE puts it there)");
            };
            let to = one(opts, "to").or_else(|| one(opts, "line")).unwrap_or("main");
            let mut store = Store::open(sdir, false)?;
            said(&offer_line(&mut store, &key()?, from, to, reason.unwrap_or(""), one(opts, "break-glass"), now)?)
        }
        ("proposal", "show") => {
            let store = Store::open(sdir, true)?;
            let gate = local_reader(&store, "proposal show", &[], &key)?;
            let p = proposal_show_for(&store, need(pos, 2, "the proposal id (p_...)")?, &gate)?;
            let mut text = vec![format!("Proposal {} is {}: \"{}\" by {}, version {}, round {}.", p.proposal, p.state, p.line, made_by(&p.by, p.actor.as_deref()), p.version, p.round)];
            text.push(format!("  {}", reason_line(p.reason.as_deref(), p.reason_closed)));
            text.extend(p.paths.iter().map(|f| format!("  {f}")));
            text.extend(p.votes.iter().map(|v| format!("  {} voted {} on version {}{}", v.by, v.verdict, v.version, if v.note.is_empty() { String::new() } else { format!(": {}", v.note) })));
            if let Some(t) = &p.tally {
                text.push(format!("Yes: {} of {}{}.", t.yes.len(), t.needed, p.deadline.map(|d| format!(", until {}", day(d))).unwrap_or_default()));
            }
            text.extend(p.change.iter().map(|c| format!("It landed as change {c}.")));
            text.extend(p.why.iter().map(|w| format!("Why: {w}")));
            text.extend(p.diff.iter().map(|d| format!("\n{}", d.patch.trim_end())));
            Ok((to_json(&p)?, text.join("\n"), 0))
        }
        ("proposal", "change") => {
            let Some(from) = one(opts, "from") else {
                return fail(ErrorCode::Usage, "proposal change needs --from LINE: the line that holds the new version of the work");
            };
            let mut store = Store::open(sdir, false)?;
            let d = revise_from_line(&mut store, &key()?, need(pos, 2, "the proposal id (p_...)")?, from, reason, now)?;
            let gone = d.votes_removed.filter(|n| *n > 0).map(|n| format!("; {} of the version before no longer count", count(n, "vote"))).unwrap_or_default();
            Ok((to_json(&d)?, format!("Proposal {} is at version {} now{gone}.", d.proposal, d.version.unwrap_or(1)), 0))
        }
        ("proposal", "withdraw") => {
            let store = Store::open(sdir, false)?;
            let d = withdraw(&store, &key()?, need(pos, 2, "the proposal id (p_...)")?, now)?;
            Ok((to_json(&d)?, format!("Took back the proposal {}. It never lands.", d.proposal), 0))
        }
        ("proposal", "tick") => {
            let mut store = Store::open(sdir, false)?;
            let changed = tick(&mut store, now)?;
            let text: Vec<String> = changed.iter().map(|c| format!("Proposal {}: {}{}.", c.proposal, c.state, c.round.filter(|_| c.state == "held").map(|r| format!(" (round {r})")).unwrap_or_default())).collect();
            Ok((json!({ "changed": changed }), if text.is_empty() { "Nothing ran out.".into() } else { text.join("\n") }, 0))
        }
        ("vote", id) => {
            if id.is_empty() {
                return fail(ErrorCode::Usage, "vote needs a proposal id, and yes or no");
            }
            let verdict = match pos.get(2).map(String::as_str) {
                Some(v) => v,
                None if opts.contains_key("yes") => "yes",
                None if opts.contains_key("no") => "no",
                None => return fail(ErrorCode::Usage, "a vote is \"yes\" or \"no\": orchard vote PROPOSAL yes"),
            };
            let mut store = Store::open(sdir, false)?;
            let signer = key()?;
            let d = vote(&mut store, &signer, id, verdict, one(opts, "note").or(reason), now)?;
            let mut out = to_json(&d)?;
            let mut text = vec![format!("Proposal {} is {} now.", d.proposal, d.state)];
            if register_of(&store)?.actor_of(&signer.key_id).is_some() {
                out["counts"] = json!(false);
                text.push("The vote of an AI is kept as advice and does not count.".into());
            }
            if let Some(t) = &d.tally {
                let names = |l: &Vec<String>| if l.is_empty() { "(none)".to_string() } else { l.join(", ") };
                text.push(format!("Yes: {}; no: {}; needed: {}.", names(&t.yes), names(&t.no), t.needed));
            }
            text.extend(d.change.iter().map(|c| format!("It landed as change {c}.")));
            text.extend(d.why.iter().map(|w| format!("Why: {w}")));
            Ok((out, text.join("\n"), 0))
        }
        ("review", _) => {
            let change = need(pos, 1, "the change id (c_...)")?;
            let verdict = need(pos, 2, "ok or not-ok")?;
            let store = Store::open(sdir, false)?;
            let done = review(&store, &key()?, change, verdict, one(opts, "note").or(reason), now)?;
            let text = if done { format!("The review of {change} is done.") } else { format!("Your review of {change} is written down; the review is still owed.") };
            Ok((json!({ "change": change, "verdict": verdict, "state": if done { "done" } else { "open" } }), text, 0))
        }
        ("revert", _) => {
            let mut store = Store::open(sdir, false)?;
            said(&revert_change(&mut store, &key()?, need(pos, 1, "the change id (c_...)")?, one(opts, "line").unwrap_or("main"), reason, now)?)
        }
        (cmd, other) => fail(ErrorCode::Usage, format!("unknown {cmd} subcommand \"{other}\"")),
    }
}

fn in_conflict(store: &Store, id: &str, closed_too: bool) -> Result<Proposal> {
    match proposal_of(store, id)? {
        None => fail(ErrorCode::Unknown, format!("there is no proposal {id}")),
        Some(p) if p.state == "conflict" || (closed_too && !p.conflicts.is_empty()) => Ok(p),
        Some(p) => fail(ErrorCode::Stale, format!("the proposal {id} is {}, not in conflict", p.state)),
    }
}

/// A file that `conflict write` makes: its name, its place on the disk and its bytes.
struct SideFile {
    path: String,
    target: PathBuf,
    bytes: Vec<u8>,
}

impl SideFile {
    /// `None`: nothing is there. `Some(true)`: the very file that this command wrote.
    fn there(&self) -> Option<bool> {
        let meta = std::fs::symlink_metadata(&self.target).ok()?;
        Some(meta.is_file() && std::fs::read(&self.target).is_ok_and(|b| b == self.bytes))
    }
}

fn side_files(store: &Store, conflicts: &[&Conflict], root: &Path) -> Result<(Vec<SideFile>, Vec<JsonValue>)> {
    let (mut plan, mut left_out) = (Vec::new(), Vec::new());
    for c in conflicts.iter().filter(|c| !c.path.is_empty()) {
        orchard_core::paths::split_path(&c.path)?;
        let file = c.path.split('/').fold(root.to_path_buf(), |p, part| p.join(part));
        let dir = file.parent().and_then(|d| std::fs::canonicalize(d).ok());
        // (Only into a folder that is really inside the working folder.)
        let Some(dir) = dir.filter(|d| d.starts_with(root)) else {
            left_out.push(json!({ "path": c.path, "why": "its folder is not in the working folder, or leads out of it" }));
            continue;
        };
        let gone = ["the line deleted this file", "the proposal deletes this file", "there was no common start: both sides added the file"];
        for ((end, id), why) in SIDES.iter().zip([&c.ours, &c.theirs, &c.base]).zip(gone) {
            let path = format!("{}{end}", c.path);
            let hidden = match id {
                Some(id) => store.records.last("gray", id)?.is_some(),
                None => false,
            };
            let bytes = match id {
                Some(id) if !hidden => get_bytes(&store.files, id)?.ok_or("its content is not in this store"),
                Some(_) => Err("its content is hidden"),
                None => Err(why),
            };
            match bytes {
                Ok(bytes) => {
                    let name = format!("{}{end}", file.file_name().unwrap_or_default().to_string_lossy());
                    plan.push(SideFile { path, target: dir.join(name), bytes });
                }
                Err(why) => left_out.push(json!({ "path": path, "why": why })),
            }
        }
    }
    Ok((plan, left_out))
}

fn conflict_words(c: &Conflict) -> &str {
    match (c.kind.as_str(), &c.ours) {
        ("lines", _) => "both sides changed the same lines",
        ("add-add", _) => "both sides added this file, with different contents",
        ("delete-modify", Some(_)) => "the proposal deletes this file, and the line changed it",
        ("delete-modify", None) => "the line deleted this file, and the proposal changed it",
        ("binary", _) => "both sides changed this file, and it is not text, so it cannot be put together by lines",
        ("too-large", _) => "both sides changed this file, and it is too large to be put together by lines",
        ("structural", _) => "the files of both sides cannot stand together",
        (other, _) => other,
    }
}

/// `conflict show` and `conflict write`.
pub fn handle_conflict(sdir: &Path, fdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let store = Store::open(sdir, true)?;
    let id = need(pos, 2, "the proposal id (p_...)")?;
    let gate = local_reader(&store, "conflict", &[], &key)?;
    match pos.get(1).map_or("", String::as_str) {
        "show" => {
            let p = in_conflict(&store, id, false)?;
            let files: Vec<&Conflict> = p.conflicts.iter().filter(|c| c.path.is_empty() || gate.may(&c.path)).collect();
            let lines_of = |id: &Option<String>| -> Vec<String> {
                let bytes = id.as_ref().filter(|i| matches!(store.records.last("gray", i), Ok(None))).and_then(|i| get_bytes(&store.files, i).ok().flatten());
                bytes.and_then(|b| String::from_utf8(b).ok()).map(|t| t.lines().map(ToString::to_string).collect()).unwrap_or_default()
            };
            let mut text = vec![format!("Proposal {id} could not be put together with the line \"{}\" (at change {}): {} in conflict.", p.packet.line, p.head.as_deref().unwrap_or("(none)"), count(files.len(), "file"))];
            for c in files.iter().take(20) {
                let name = if c.path.is_empty() { "(the whole change)" } else { &c.path };
                text.push(format!("\n{name}: {}{}.", conflict_words(c), c.why.as_ref().map(|w| format!(" ({w})")).unwrap_or_default()));
                let sides = [("ours", "the line", lines_of(&c.ours)), ("theirs", "the proposal", lines_of(&c.theirs)), ("base", "the common start", lines_of(&c.base))];
                for (i, place) in c.lines.iter().take(10).enumerate() {
                    text.push(format!("  Place {}:", i + 1));
                    for (key, title, all) in &sides {
                        let at = |n: &str| place[key][n].as_u64().unwrap_or(0) as usize;
                        let (start, many) = (at("start"), at("count"));
                        text.push(format!("    {title}, {}:", if many == 0 { "has no lines here".to_string() } else { format!("from line {start}, {}", count(many, "line")) }));
                        text.extend(all.iter().enumerate().skip(start.saturating_sub(1)).take(many.min(12)).map(|(n, l)| format!("      {:>5} | {l}", n + 1)));
                    }
                }
            }
            text.push(format!("\nTo solve it: orchard conflict write {id}  (it writes the three sides next to your file and says the next steps)"));
            let j = json!({ "proposal": id, "line": p.packet.line, "head": p.head, "builtOn": p.packet.base, "conflicts": files });
            Ok((j, text.join("\n"), 0))
        }
        "write" => {
            let remove = opts.contains_key("remove");
            let p = in_conflict(&store, id, remove)?;
            let files: Vec<&Conflict> = p.conflicts.iter().filter(|c| gate.may(&c.path)).collect();
            let root = std::fs::canonicalize(fdir).map_err(|e| OrchardError::new(ErrorCode::BadPath, format!("cannot open the folder: {e}")))?;
            let (plan, left_out) = side_files(&store, &files, &root)?;
            let named = |want: bool| plan.iter().filter(|f| f.there() == Some(want)).map(|f| f.path.clone()).collect::<Vec<_>>();
            let (ours, others) = (named(true), named(false));
            if remove {
                for f in plan.iter().filter(|f| ours.contains(&f.path)) {
                    std::fs::remove_file(&f.target).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot remove {}: {e}", f.path)))?;
                }
                let mut text = format!("Took away {} of proposal {id}.", count(ours.len(), "side file"));
                if !others.is_empty() {
                    text.push_str(&format!("\nLeft in place, because they were changed since they were written: {}.", others.join(", ")));
                }
                return Ok((json!({ "proposal": id, "removedSides": ours, "keptSides": others }), text, 0));
            }
            if !others.is_empty() {
                return fail(ErrorCode::Exists, format!("nothing was written: these names are taken by other files: {}", others.join(", ")));
            }
            for f in plan.iter().filter(|f| !ours.contains(&f.path)) {
                std::fs::write(&f.target, &f.bytes).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write {}: {e}", f.path)))?;
            }
            let written: Vec<&str> = plan.iter().map(|f| f.path.as_str()).collect();
            let mut text: Vec<String> = written.iter().map(|w| format!("Wrote {w}")).collect();
            text.extend(left_out.iter().map(|n| format!("Not written: {} ({}).", n["path"].as_str().unwrap_or(""), n["why"].as_str().unwrap_or(""))));
            text.push("Your own files are not changed. What to do next:".into());
            text.push("  1. Keep your version of the file in another place, and make the version you want from the three files.".into());
            text.push(format!("  2. Take the three files away: orchard conflict write {id} --remove"));
            text.push(format!("  3. Bring the folder to the line: orchard checkout {} --force. Then put your version in.", p.packet.line));
            text.push(format!("  4. Read it in: orchard read --line {} --reason \"...\"", p.packet.line));
            text.push(format!("  5. Close the conflict: orchard proposal withdraw {id}"));
            Ok((json!({ "proposal": id, "line": p.packet.line, "written": written, "notWritten": left_out }), text.join("\n"), 0))
        }
        other => fail(ErrorCode::Usage, format!("unknown conflict subcommand \"{other}\" (use show, write)")),
    }
}

/// `sign ...`: the signature of a builder under the work of their AI actor.
pub fn handle_sign(sdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let sub = pos.get(1).map_or("", String::as_str);
    let now = now_ms();
    let reason = one(opts, "reason");
    match sub {
        "" | "list" => {
            let store = Store::open(sdir, true)?;
            // With a key at hand the list holds the changes of the own actors.
            let me = key().and_then(|k| caller(&store, &k)).ok().map(|c| c.person);
            let gate = local_reader(&store, "sign list", &[], &key)?;
            let list = sign_list(&store, me.as_deref(), &gate)?;
            let rows: Vec<Vec<String>> = list.iter().map(|o| vec![o.proposal.clone(), o.name.clone(), o.line.clone(), o.version.to_string(), day(o.asked)]).collect();
            let text = if rows.is_empty() { "No change of an AI actor waits for your signature.".to_string() } else { table(&["change", "actor", "line", "version", "since"], &rows).join("\n") };
            Ok((json!({ "changes": list }), text, 0))
        }
        "show" => {
            let store = Store::open(sdir, true)?;
            let gate = local_reader(&store, "sign show", &[], &key)?;
            let o = sign_show(&store, need(pos, 2, "the id of a change (p_...)")?, &gate)?;
            let mut text = vec![format!("{} is {}: offered by the AI actor \"{}\" of {} on \"{}\", version {}. Signature: {}.", o.proposal, o.state, o.name, o.builder, o.line, o.version, o.signature)];
            text.push(format!("  {}", reason_line(o.reason.as_deref(), o.reason_closed)));
            text.extend(o.files.iter().map(|f| format!("  {f}")));
            text.extend(o.diff.iter().map(|d| format!("\n{}", d.patch.trim_end())));
            Ok((to_json(&o)?, text.join("\n"), 0))
        }
        "refuse" => {
            let mut store = Store::open(sdir, false)?;
            let d = sign_decide(&mut store, &key()?, need(pos, 2, "the id of a change (p_...)")?, false, reason, opts.contains_key("retry"), now)?;
            let j = to_json(&d)?;
            Ok((j.clone(), format!("Refused. The change {} is {}; it stays readable: orchard sign show {0}", j["proposal"].as_str().unwrap_or(""), j["state"].as_str().unwrap_or("")), 0))
        }
        "tries" => {
            let actor = need(pos, 2, "the AI actor")?;
            let mut store = Store::open(sdir, false)?;
            let signer = key()?;
            let work = one(opts, "work");
            if let Some(refusal) = one(opts, "pass-on") {
                let id = pass_on(&store, &signer, refusal, now)?;
                return Ok((json!({ "did": "note", "id": id, "refusal": refusal }), format!("The reason of the refusal {refusal} is handed to the actor at the start of its next session, as a note to read."), 0));
            }
            let (did, t) = match one(opts, "tries") {
                Some(n) => {
                    let n = n.parse().map_err(|_| OrchardError::new(ErrorCode::Usage, "--tries is a whole number"))?;
                    ("limit", set_tries(&mut store, &signer, actor, n, reason, now)?)
                }
                None if opts.contains_key("more") => ("more", more_tries(&mut store, &signer, actor, work, reason, now)?),
                None => ("show", sign_tries(&store, &signer, actor, work, now)?),
            };
            let mut j = to_json(&t)?;
            j["did"] = json!(did);
            Ok((j, format!("The AI actor \"{}\" used {} of {} offers for one piece of work (the rule book says {}).", t.name, t.used, t.limit, t.base), 0))
        }
        id => {
            let mut store = Store::open(sdir, false)?;
            let d = sign_decide(&mut store, &key()?, id, true, reason, false, now)?;
            let j = to_json(&d)?;
            let text = match j["state"].as_str() {
                Some("landed") => format!("Signed. The change landed as {}.", j["change"].as_str().unwrap_or("")),
                Some("held") => format!("Signed. The change still waits for another person: orchard vote {id} yes"),
                other => format!("Signed. The change is {}.", other.unwrap_or("closed")),
            };
            Ok((j, text, 0))
        }
    }
}

/// `publish ...`: the public release path.
pub fn handle_publish(sdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let now = now_ms();
    let why = one(opts, "why").or_else(|| one(opts, "reason"));
    match pos.get(1).map_or("", String::as_str) {
        "release" => {
            let Some(kind) = one(opts, "item") else {
                return fail(ErrorCode::Usage, "publish release needs --item WORD: what kind of item it is (such as promo, press, logo)");
            };
            let store = Store::open(sdir, false)?;
            let new = NewRelease { line: one(opts, "line").unwrap_or("main"), path: need(pos, 2, "the path of the file")?, kind, batch: one(opts, "batch"), why };
            let r = publish::release(&store, &key()?, &new, now)?;
            Ok((to_json(&r)?, format!("Released for publishing: {0}.\nAnother person who holds the right \"publish\" approves it with: orchard publish approve {0}\n{SENT_FOR_GOOD}", r.release), 0))
        }
        "approve" => {
            need(pos, 2, "the release id (r_...)")?;
            let not_before = one(opts, "not-before").map_or(Ok(0), |t| time_of(t, "--not-before"))?;
            let store = Store::open(sdir, false)?;
            let list = publish::approve(&store, &key()?, &pos[2..], one(opts, "batch"), not_before, now)?;
            let mut text: Vec<String> = list.iter().map(|r| format!("{}: approved; now {}.", r.release, r.state)).collect();
            text.push(SENT_FOR_GOOD.into());
            Ok((json!({ "approved": list }), text.join("\n"), 0))
        }
        "withdraw" => {
            let store = Store::open(sdir, false)?;
            let r = publish::withdraw(&store, &key()?, need(pos, 2, "the release id (r_...)")?, why, now)?;
            Ok((to_json(&r)?, format!("Withdrew {}. What was sent before cannot be called back.", r.release), 0))
        }
        "" | "list" => {
            let store = Store::open(sdir, true)?;
            let register = register_of(&store)?;
            let on = rule_on(&load_checked_rules(&store.records, &store.id, &register)?, "publish.on");
            let gate = local_reader(&store, "publish list", &[], &key)?;
            let list: Vec<_> = publish::releases(&store, now)?.into_iter().filter(|r| gate.may(&r.path)).collect();
            let person = |k: &str| register.person_of(k).unwrap_or(k).to_string();
            let mut text = vec![format!("The public release path is {}.", if on { "ON" } else { "off (nothing is sent; \"publish.on\" in the rule book)" })];
            text.extend(list.iter().map(|r| format!("{}  {}  {}  {} on \"{}\"  by {}{}", r.release, r.state, r.kind, r.path, r.line, person(&r.by), r.approved.as_ref().map(|a| format!(", approved by {}", person(&a.by))).unwrap_or_default())));
            Ok((json!({ "on": on, "releases": list }), text.join("\n"), 0))
        }
        other => fail(ErrorCode::Usage, format!("unknown publish subcommand \"{other}\" (use release, approve, withdraw, list)")),
    }
}

/// `asset lock|unlock|locks`: the edit locks of design files.
pub fn handle_asset(sdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let now = now_ms();
    let path = pos.get(2).map_or("", String::as_str);
    match pos.get(1).map_or("", String::as_str) {
        "" | "locks" => {
            let store = Store::open(sdir, true)?;
            let gate = local_reader(&store, "asset locks", &[], &key)?;
            let list: Vec<_> = locks_now(&store, now)?.into_iter().filter(|l| gate.may(&l.path)).collect();
            let rows: Vec<Vec<String>> = list.iter().map(|l| vec![l.path.clone(), l.holder.clone(), format!("{} minutes", (l.until - now + 59_999) / 60_000)]).collect();
            let text = if list.is_empty() { "No edit lock stands now.".into() } else { table(&["path", "held by", "for another"], &rows).join("\n") };
            Ok((json!({ "locks": list }), text, 0))
        }
        "lock" => {
            let minutes = match one(opts, "minutes") {
                Some(m) => Some(m.parse::<i64>().map_err(|_| OrchardError::new(ErrorCode::Usage, "--minutes takes a whole number"))?),
                None => None,
            };
            let mut store = Store::open(sdir, false)?;
            let l = asset_lock(&mut store, &key()?, path, minutes, one(opts, "reason"), now)?;
            Ok((json!(l), format!("You hold the edit lock of \"{}\" for {} minutes.", l.path, (l.until - now) / 60_000), 0))
        }
        "unlock" => {
            let mut store = Store::open(sdir, false)?;
            let l = asset_unlock(&mut store, &key()?, path, one(opts, "reason"), now)?;
            Ok((json!(l), format!("Released the edit lock of \"{}\" held by {}.", l.path, l.holder), 0))
        }
        other => fail(ErrorCode::Usage, format!("unknown asset subcommand \"{other}\" (use lock, unlock, locks)")),
    }
}

/// `readers ...`: the regular reviews of who can read, of the trusted persons and of the
/// AI actors.
pub fn handle_readers(sdir: &Path, pos: &[String], opts: &Opts, key: impl Fn() -> Result<KeySigner>) -> Out {
    let now = now_ms();
    let mut store = Store::open(sdir, false)?;
    let signer = key()?;
    let me = caller(&store, &signer)?;
    let register = register_of(&store)?;
    let sees_all = register.is_owner(&signer.key_id) || register.get(&signer.key_id).is_some_and(|k| k.roles.iter().any(|r| r == "admin" || r == "auditor"));
    match (pos.get(1).map_or("", String::as_str), pos.get(2)) {
        ("" | "list", _) => {
            let list: Vec<_> = review_places(&store, now)?.into_iter().filter(|p| sees_all || p.reviewer == me.person).collect();
            let rows: Vec<Vec<String>> = list.iter().map(|p| vec![p.place.clone(), p.kind.to_string(), p.reviewer.clone(), day(p.due), if p.open { "open".into() } else { "-".into() }]).collect();
            let text = if list.is_empty() { "No regular review is yours.".into() } else { table(&["place", "kind", "reviewer", "due", "review"], &rows).join("\n") };
            Ok((json!({ "places": list }), text, 0))
        }
        ("review", None) => {
            let all = opts.contains_key("all");
            if all && !sees_all {
                return fail(ErrorCode::NotAllowed, "--all is for the owner, an admin or the auditor");
            }
            let list: Vec<_> = open_reviews(&store, now)?.into_iter().filter(|r| all || r.reviewer == me.person || r.deciders.contains(&me.person)).collect();
            // The first command that sees a late review tells the owner and the auditor, once.
            let told = if list.iter().any(|r| r.late && !r.late_told) { tell_late(&store, &signer, now).unwrap_or(0) } else { 0 };
            let rows: Vec<Vec<String>> = list.iter().map(|r| vec![r.id.clone(), r.place.clone(), r.reviewer.clone(), day(r.due), if r.paused { "paused".into() } else if r.late { "late".into() } else { "open".into() }]).collect();
            let text = if list.is_empty() { "No regular review waits for you.".into() } else { table(&["review", "place", "reviewer", "due", "state"], &rows).join("\n") };
            Ok((json!({ "reviews": list, "told": told }), text, 0))
        }
        ("review", Some(id)) => {
            let say = if opts.contains_key("remove") {
                Say::Remove { reader: one(opts, "reader"), way: one(opts, "way"), reference: one(opts, "ref") }
            } else {
                Say::Keep { until: one(opts, "until").map(|t| time_of(t, "the \"kept until\" date")).transpose()? }
            };
            let d = answer_review(&mut store, &signer, id, &say, one(opts, "reason"), now)?;
            let text = match d.until {
                Some(t) => format!("Kept until {}.", day(t)),
                None => format!("Answered \"{}\". It takes effect at once.", d.answer),
            };
            Ok((to_json(&d)?, text, 0))
        }
        (other, _) => fail(ErrorCode::Usage, format!("unknown readers subcommand \"{other}\" (use list, review)")),
    }
}
