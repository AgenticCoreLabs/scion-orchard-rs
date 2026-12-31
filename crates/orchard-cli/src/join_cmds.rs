//! `invite`, `join` and `offboard`: how a person gets in and how a leaver gets out. The rules
//! are in `orchard_governance::invite`; names, answers and texts are those of the JavaScript
//! version (front/commands/invites.mjs).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::store::Store;
use orchard_governance::hidden::hide_content;
use orchard_governance::invite::{decode_token, invite_approve, invite_create, invite_end, invite_list, join_ask, join_request, offboard, CardWords, Invite, Left};
use orchard_governance::people::load_people_state;
use orchard_governance::register_of;
use orchard_net::server::http_request_with_body;
use serde_json::{json, Value as JsonValue};

use crate::people_cmds::parts_in;

type Opts = BTreeMap<String, Vec<String>>;
type Out = Result<(JsonValue, String, u8)>;

fn one<'a>(opts: &'a Opts, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.last()).map(String::as_str)
}

fn need<'a>(pos: &'a [String], i: usize, usage: &str) -> Result<&'a str> {
    pos.get(i).map(String::as_str).filter(|s| !s.is_empty()).ok_or_else(|| OrchardError::new(ErrorCode::Usage, usage))
}

fn dash(list: &[String]) -> String {
    if list.is_empty() { "-".into() } else { list.join(", ") }
}

/// What two people read to each other to know that they mean the same key.
fn check_code(key: &str) -> String {
    let c: Vec<char> = key.chars().skip(2).take(12).collect();
    c.chunks(4).map(|p| p.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

fn until(ms: i64) -> String {
    let minutes = ms.div_euclid(60_000).rem_euclid(1440);
    format!("{} {:02}:{:02} UTC", crate::schema_cmds::day(ms), minutes / 60, minutes % 60)
}

fn length_of(text: Option<&str>) -> Result<i64> {
    let text = text.unwrap_or("24h");
    let bad = || OrchardError::new(ErrorCode::Usage, "the time of an invite is a number with m, h or d, such as 30m, 24h or 7d");
    let unit = match text.chars().last() {
        Some('m') => 60_000,
        Some('h') => 3_600_000,
        Some('d') => 86_400_000,
        _ => return Err(bad()),
    };
    let digits = &text[..text.len() - 1];
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    Ok(digits.parse::<i64>().map_err(|_| bad())? * unit)
}

pub fn handle_invite<F, G>(store_dir: &Path, pos: &[String], opts: &Opts, primary: F, extra: G) -> Out
where
    F: Fn() -> Result<KeySigner>,
    G: Fn(&str) -> Result<KeySigner>,
{
    let reason = one(opts, "reason");
    match pos.get(1).map(String::as_str).unwrap_or("") {
        "create" => {
            let mut parts = parts_in(opts);
            parts.teams = parts.teams.iter().flat_map(|t| t.split(',')).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
            parts.teams.sort();
            parts.teams.dedup();
            let ttl = length_of(one(opts, "ttl"))?;
            let mut store = Store::open(store_dir, false)?;
            let (i, token) = invite_create(&mut store, &primary()?, parts, ttl, reason)?;
            let text = format!(
                "Made the invite {}. It is good until {}, once.\nSend this to the new person, and to nobody else. It is shown only now:\n  orchard join {token}\nIt gives no access. When they have asked to join, say yes with:\n  orchard invite approve {} --name \"their name\"",
                i.invite,
                until(i.until),
                i.invite
            );
            Ok((json!({ "id": i.invite, "invite": i.invite, "until": i.until, "fn": i.fn_name, "teams": i.teams, "manager": i.manager, "token": token }), text, 0))
        }
        "list" | "" => {
            let store = Store::open(store_dir, true)?;
            let list = invite_list(&store, &primary()?, opts.contains_key("all"))?;
            let line = |i: &Invite| {
                format!("{}  {}  good until {}  function {}  teams {}  manager {}  check code {}", i.invite, i.state, until(i.until), i.fn_name.as_deref().unwrap_or("-"), dash(&i.teams), i.manager.as_deref().unwrap_or("-"), i.key.as_deref().map_or("-".to_string(), check_code))
            };
            let text = if list.is_empty() { "No invite stands.".to_string() } else { list.iter().map(line).collect::<Vec<_>>().join("\n") };
            Ok((json!({ "invites": list }), text, 0))
        }
        "approve" => {
            let id = need(pos, 2, "invite approve <invite-id> [--name NAME] [--join-request TEXT] [--also KEY]")?;
            let mut store = Store::open(store_dir, false)?;
            let mut signers = vec![primary()?];
            for name in opts.get("also").into_iter().flatten() {
                signers.push(extra(name)?);
            }
            orchard_governance::gate::owner_or_admin(&store, &signers[0], "letting a new person in")?;
            if let Some(text) = one(opts, "join-request") {
                join_ask(&store, text)?;
            }
            let refs: Vec<&KeySigner> = signers.iter().collect();
            let card = CardWords { name: one(opts, "name"), email: one(opts, "email"), handle: one(opts, "handle") };
            let (i, d) = invite_approve(&mut store, &refs, id, &card, reason)?;
            let (b, key) = (&d.builder, i.key.clone().unwrap_or_default());
            let first = format!("{} is in{}. Check code of their key: {}.", b.person, if b.name.is_some() { ", with a person card" } else { "" }, check_code(&key));
            let second = match &d.change {
                Some(c) => format!("The function, team and manager wait for an approval ({c}); may decide: {}.", dash(&d.deciders)),
                None => format!("Function: {}; teams: {}; manager: {}.", b.fn_name.as_deref().unwrap_or("-"), dash(&b.teams), b.manager.as_deref().unwrap_or("the top of the tree")),
            };
            let out = json!({ "invite": i.invite, "key": key, "person": b.person, "applied": d.change.is_none(), "change": d.change, "deciders": d.deciders, "fn": i.fn_name, "teams": i.teams, "manager": i.manager });
            Ok((out, format!("{first}\n{second}"), 0))
        }
        "end" => {
            let id = need(pos, 2, "invite end <invite-id>")?;
            let mut store = Store::open(store_dir, false)?;
            let i = invite_end(&mut store, &primary()?, id, reason)?;
            Ok((json!({ "invite": i.invite }), format!("The invite {} was taken back.", i.invite), 0))
        }
        other => fail(ErrorCode::Usage, format!("unknown invite subcommand '{other}' (use create, list, approve, end)")),
    }
}

/// `join TOKEN`: the new person's own key is made here and stays here.
/// `own_key(name)` gives the key, its file, and whether it was made now.
pub fn handle_join<F>(pos: &[String], opts: &Opts, own_key: F) -> Out
where
    F: Fn(&str) -> Result<(KeySigner, PathBuf, bool)>,
{
    let token = decode_token(need(pos, 1, "join <orchard-invite-…> [--as KEY-NAME] [--server URL]")?)?;
    if now_ms() >= token.until {
        return fail(ErrorCode::Stale, "the time of this invite is over; ask for a new one");
    }
    let (signer, file, made) = own_key(one(opts, "as").unwrap_or("me"))?;
    let request = join_request(&token, &signer, now_ms())?;
    let server = one(opts, "server");
    if let Some(url) = server {
        let bearer = std::env::var("ORCHARD_SERVER_TOKEN").ok();
        let (status, body) = http_request_with_body("POST", &format!("{}/join", url.trim_end_matches('/')), bearer.as_deref(), Some("text/plain"), Some(request.as_bytes()))?;
        if status != 200 {
            let v: JsonValue = serde_json::from_slice(&body).unwrap_or_default();
            let code = v["code"].as_str().and_then(ErrorCode::from_code_str).unwrap_or(ErrorCode::NotAllowed);
            let odd = || format!("the server answered with status {status}; the JavaScript and the Rust version each join only at a server of their own kind (without --server, the request goes by hand to either)");
            return fail(code, v["error"].as_str().map_or_else(odd, ToString::to_string));
        }
    }
    let locked = std::env::var("ORCHARD_KEY_PASSPHRASE").is_ok_and(|p| !p.is_empty());
    let mut text = vec![format!("{}: {}. It stays on this computer; never send it to anybody.", if made { "Made your key" } else { "Used your key" }, file.display())];
    if made && !locked {
        text.push("It is not locked with a passphrase. To lock a key, set ORCHARD_KEY_PASSPHRASE before you make it.".into());
    }
    text.push(match server {
        Some(_) => "Your request to join was sent. You can work as soon as an admin has said yes.".to_string(),
        None => format!("Send this request to the person who invited you. It holds no secret:\n  {request}"),
    });
    text.push(format!("Your check code: {}. The person who lets you in sees the same code.", check_code(&signer.key_id)));
    let out = json!({ "store": token.store, "invite": token.invite, "key": signer.key_id, "file": file.display().to_string(), "made": made, "locked": made.then_some(locked), "sent": server.is_some(), "request": server.is_none().then_some(request) });
    Ok((out, text.join("\n"), 0))
}

/// One line added to the list of logins that are refused; the server reads it again as soon
/// as it changed.
fn refuse_login(file: &Path, subject: &str) -> Result<()> {
    if subject.is_empty() || subject.contains(['\r', '\n']) || subject.chars().count() > 400 {
        return fail(ErrorCode::Usage, "the login name is one line");
    }
    let io = |e: std::io::Error| OrchardError::new(ErrorCode::Fault, format!("the file {} cannot be used: {e}", file.display()));
    let line = format!("sub:{subject}");
    let before = if file.exists() { std::fs::read_to_string(file).map_err(io)? } else { String::new() };
    let after = if before.trim_start().starts_with(['[', '{']) {
        let bad = || OrchardError::new(ErrorCode::Usage, format!("the file {} is not a list of refused logins", file.display()));
        let mut v: JsonValue = serde_json::from_str(&before).map_err(|_| bad())?;
        if v.is_object() && v.get("revoked").is_none() {
            v["revoked"] = json!([]);
        }
        let rows = if v.is_array() { v.as_array_mut() } else { v["revoked"].as_array_mut() }.ok_or_else(bad)?;
        if !rows.contains(&json!(line)) {
            rows.push(json!(line));
        }
        format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default())
    } else if before.lines().any(|l| l.trim() == line) {
        before
    } else {
        format!("{before}{}{line}\n", if before.is_empty() || before.ends_with('\n') { "" } else { "\n" })
    };
    std::fs::write(file, after).map_err(io)
}

pub fn handle_offboard<F, G>(store_dir: &Path, pos: &[String], opts: &Opts, primary: F, extra: G) -> Out
where
    F: Fn() -> Result<KeySigner>,
    G: Fn(&str) -> Result<KeySigner>,
{
    let person = need(pos, 1, "offboard <person> --reason TEXT [--login SUBJECT --denylist FILE] [--redact-card] [--also KEY]")?;
    let denylist = one(opts, "denylist").map(ToString::to_string).or_else(|| std::env::var("ORCHARD_JTI_DENYLIST_FILE").ok()).filter(|f| !f.is_empty());
    let login = one(opts, "login");
    if login.is_some() && denylist.is_none() {
        return fail(ErrorCode::Usage, "say where the refused logins are kept: --denylist FILE (or set ORCHARD_JTI_DENYLIST_FILE)");
    }
    let mut store = Store::open(store_dir, false)?;
    let mut signers = vec![primary()?];
    for name in opts.get("also").into_iter().flatten() {
        signers.push(extra(name)?);
    }
    let refs: Vec<&KeySigner> = signers.iter().collect();
    let mut d = offboard(&mut store, &refs, person, one(opts, "reason").unwrap_or(""))?;
    if let (Some(subject), Some(file)) = (login, &denylist) {
        refuse_login(Path::new(file), subject)?;
        d.login = Some("refused".into());
    }
    if opts.contains_key("redact-card") {
        let card = load_people_state(&store)?.builders.get(person).and_then(|b| b.card.clone());
        if let Some(card) = card {
            let register = register_of(&store)?;
            match hide_content(&mut store, &register, refs[0], &card, "the person left the company") {
                Ok(_) => d.card = "hidden".into(),
                Err(e) if e.code == ErrorCode::Exists => d.card = "hidden".into(),
                Err(e) if e.code == ErrorCode::Fault => return Err(e),
                Err(e) => d.left.push(Left { what: "card".into(), id: card.clone(), code: e.code.info().code.to_string(), next: format!("an admin: orchard hide {card} --reason \"the person left the company\"") }),
            }
        }
    }
    d.complete = d.left.is_empty();
    let mut text = vec![if d.off { format!("{person} {}: every key of theirs is refused.", if d.already_off { "was switched off already" } else { "is switched off" }) } else { format!("{person} is no builder; their keys are looked at.") }];
    text.push(format!("Keys revoked: {}. Grants of AI actors ended: {}.{}{}", d.keys.len(), d.grants.len(), if d.login.is_some() { " Their login is refused." } else { "" }, if d.card == "hidden" { " Their person card is hidden." } else { "" }));
    if !d.left.is_empty() {
        text.push("Still to do:".into());
        text.extend(d.left.iter().map(|x| format!("  {} {} ({}): {}", x.what, x.id, x.code, x.next)));
    }
    Ok((serde_json::to_value(&d).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?, text.join("\n"), 0))
}
