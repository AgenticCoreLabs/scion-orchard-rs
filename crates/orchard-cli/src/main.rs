use chrono::{DateTime, Utc};
use orchard_core::enc::Value as EncValue;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::{key_file_of, load_key_file, save_key_file, KeySigner};
use orchard_core::rulebook::{default_rules, load_checked_rules};
use orchard_core::store::{Store, CLASSES};
use orchard_governance::gate::read_gate;
use orchard_governance::register_of;
use orchard_governance::signing::{append_checked_key_event, set_rules};
mod company_cmds;
mod join_cmds;
mod people_cmds;
mod schema_cmds;
mod term_cmds;
mod door_cmds;
mod gov_cmds;
mod items_cmds;
mod graph_cmds;
mod net_cmds;
mod options;
mod parity_cmds;
mod vcs_cmds;
mod work_cmds;
use orchard_vcs::ignore::Follow;
use orchard_vcs::backup::{backup_store, restore_store};
use orchard_vcs::verify::{export_anchors, verify_against_anchors, verify_store, AnchorSnapshot};
use orchard_vcs::door::local_reader;
use orchard_vcs::work::{
    checkout_for, diff_for, folder_status_for, history_for, made_by, read_folder_as, redo_line, ReadOptions,
    undo_line, CHANGE_CLOSED, REASON_CLOSED,
};
use serde_json::{json, Value as JsonValue};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

struct GlobalOpts {
    store: Option<PathBuf>,
    folder: Option<PathBuf>,
    keys: Option<PathBuf>,
    key: Option<String>,
    json: bool,
    help: bool,
    version: bool,
    debug: bool,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return "-".to_string();
    }
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map_or_else(|| "-".to_string(), |dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
}

/// The files of a version that a checkout did not write, one a line.
pub(crate) fn not_written(res: &orchard_vcs::work::CheckoutResult) -> String {
    let mut text: String = res.not_written.iter().take(10).map(|n| format!("\nNot written: {}.", n.why)).collect();
    if res.not_written.len() > 10 {
        text.push_str(&format!("\nNot written: {} more.", res.not_written.len() - 10));
    }
    text
}

// The first names of a list, and how many more there are.
fn some_of(names: &[String]) -> String {
    let shown = names.iter().take(10).map(String::as_str).collect::<Vec<_>>().join(", ");
    if names.len() > 10 {
        format!("{shown} and {} more", names.len() - 10)
    } else {
        shown
    }
}

fn default_keys_dir() -> PathBuf {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".orchard").join("keys")
}

fn resolve_store_dir(g: &GlobalOpts) -> Result<PathBuf> {
    if let Some(ref p) = g.store {
        return Ok(p.clone());
    }
    if let Ok(v) = env::var("ORCHARD_STORE") {
        if !v.is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    fail(
        ErrorCode::Usage,
        "a store folder is needed (--store or ORCHARD_STORE)",
    )
}

fn resolve_folder_dir(g: &GlobalOpts) -> PathBuf {
    if let Some(ref p) = g.folder {
        return p.clone();
    }
    if let Ok(v) = env::var("ORCHARD_FOLDER") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn resolve_keys_dir(g: &GlobalOpts) -> PathBuf {
    if let Some(ref p) = g.keys {
        return p.clone();
    }
    if let Ok(v) = env::var("ORCHARD_KEYS") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    default_keys_dir()
}

fn resolve_key_name(g: &GlobalOpts) -> Result<String> {
    if let Some(ref k) = g.key {
        return Ok(k.clone());
    }
    if let Ok(v) = env::var("ORCHARD_KEY") {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    fail(
        ErrorCode::Usage,
        "a key name is needed (--key or ORCHARD_KEY)",
    )
}

fn load_named_signer(g: &GlobalOpts, key_name: &str, not_inside: &[&Path]) -> Result<KeySigner> {
    let keys_dir = resolve_keys_dir(g);
    let key_path = if key_name.ends_with(".pem") && Path::new(key_name).exists() {
        PathBuf::from(key_name)
    } else {
        key_file_of(&keys_dir, key_name)?
    };
    let pass = passphrase();
    load_key_file(&key_path, pass.as_deref(), not_inside)
}

fn load_signer(g: &GlobalOpts, not_inside: &[&Path]) -> Result<KeySigner> {
    let keys_dir = resolve_keys_dir(g);
    let key_name = resolve_key_name(g)?;
    let key_path = if key_name.ends_with(".pem") && Path::new(&key_name).exists() {
        PathBuf::from(&key_name)
    } else {
        key_file_of(&keys_dir, &key_name)?
    };
    let pass = passphrase();
    load_key_file(&key_path, pass.as_deref(), not_inside)
}

/// The further keys that sign as well: `--also NAME`, once for each. (`--second-key` is the
/// older name of it.)
fn further_signers(g: &GlobalOpts, opts: &BTreeMap<String, Vec<String>>, store_dir: &Path) -> Result<Vec<KeySigner>> {
    let names = ["also", "second-key"].into_iter().filter_map(|n| opts.get(n)).flatten();
    names.map(|n| load_named_signer(g, n, &[store_dir])).collect()
}

/// The key of the user, when one is named and opens. A read of a store that limits nobody
/// needs none; the read gate says so when one is needed.
fn maybe_signer(g: &GlobalOpts, store_dir: &Path) -> Option<KeySigner> {
    load_signer(g, &[store_dir, &resolve_folder_dir(g)]).ok()
}

/// Commands that only read, and answer out of the records of the store: who asks is checked here,
/// before they start. `verify`, `rules show` and `key list` stay open, for anybody who checks a store.
const READS: &[(&str, &[&str])] = &[
    ("access", &["", "show", "history", "log"]),
    ("actor", &["", "list", "show"]),
    ("artifact", &["", "list", "show"]),
    ("board", &[]),
    ("cycles", &[]),
    ("decision", &["", "list"]),
    ("goal", &["", "list"]),
    ("grant", &["", "list"]),
    ("graph", &["status"]),
    ("hold", &["", "list"]),
    ("item", &["", "list", "show", "chain"]),
    ("lesson", &["", "list"]),
    ("memory", &["", "list", "show"]),
    ("model", &["", "list"]),
    ("persona", &["", "list", "show"]),
    ("piece", &["", "list", "show"]),
    ("playbook", &["", "list", "show", "reviewers", "score"]),
    ("register", &["", "waiting", "list", "show", "check", "denied", "picks", "reviewers"]),
    ("restricted", &["", "list"]),
    ("run", &["", "list", "show", "brief"]),
    ("session", &["", "list", "show"]),
    ("share", &["", "list", "inbox"]),
    ("teamplace", &["", "list", "empty"]),
    ("tool", &["", "log"]),
    ("workspace", &["", "list", "show"]),
];

/// Refuses a reading command to a key that was taken back, to a person who was switched off, to
/// an AI without a live grant, and, once the store limits who reads what, to somebody who names
/// no key. The same check as for `search`. Gives the key back, so that it is opened only once.
fn check_reader(g: &GlobalOpts, pos: &[String]) -> Result<Option<KeySigner>> {
    let sub = pos.get(1).map_or("", String::as_str);
    if !READS.iter().any(|(cmd, subs)| *cmd == pos[0] && (subs.is_empty() || subs.contains(&sub))) {
        return Ok(None);
    }
    // Without a store the command itself says what is missing.
    let Some((sdir, store)) = resolve_store_dir(g).ok().and_then(|d| Store::open(&d, true).ok().map(|s| (d, s))) else {
        return Ok(None);
    };
    let signer = maybe_signer(g, &sdir);
    if read_gate(&store, signer.as_ref())?.is_shut() {
        return fail(ErrorCode::NotAllowed, "this AI actor has no live grant from the builder behind it, so its key reads nothing (orchard grant give)");
    }
    Ok(signer)
}

/// The passphrase of the key files. An empty one is none, as in the JavaScript version.
fn passphrase() -> Option<String> {
    env::var("ORCHARD_KEY_PASSPHRASE").ok().filter(|p| !p.is_empty())
}

fn enc_to_json(v: &EncValue) -> JsonValue {
    match v {
        EncValue::Null => JsonValue::Null,
        EncValue::Bool(b) => JsonValue::Bool(*b),
        EncValue::Int(n) => json!(n),
        EncValue::Bytes(b) => json!(hex::encode(b)),
        EncValue::Text(s) => json!(s),
        EncValue::List(l) => JsonValue::Array(l.iter().map(enc_to_json).collect()),
        EncValue::Map(m) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in m {
                obj.insert(k.clone(), enc_to_json(val));
            }
            JsonValue::Object(obj)
        }
    }
}

fn parse_rule_value(key: &str, raw: &str) -> Result<EncValue> {
    let defaults = default_rules();
    match defaults.get(key) {
        Some(EncValue::Bool(_)) => match raw {
            "true" | "yes" | "1" => Ok(EncValue::Bool(true)),
            "false" | "no" | "0" => Ok(EncValue::Bool(false)),
            _ => fail(ErrorCode::Usage, format!("{key} takes true or false")),
        },
        Some(EncValue::Int(_)) => raw
            .parse::<i64>()
            .map(EncValue::Int)
            .map_err(|_| OrchardError::new(ErrorCode::Usage, format!("{key} takes a whole number"))),
        Some(EncValue::List(_)) => {
            if raw.trim_start().starts_with('[') {
                let v: JsonValue = serde_json::from_str(raw).map_err(|_| OrchardError::new(ErrorCode::Usage, format!("the value of {key} is not a list that can be read")))?;
                orchard_net::company::value_from_json(key, &v)
            } else if raw.is_empty() {
                Ok(EncValue::List(vec![]))
            } else {
                let mut items: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                items.sort();
                items.dedup();
                Ok(EncValue::List(items.into_iter().map(EncValue::Text).collect()))
            }
        }
        Some(EncValue::Text(_)) => Ok(EncValue::Text(raw.to_string())),
        _ => fail(ErrorCode::Usage, format!("the rule book has no setting \"{key}\"")),
    }
}

type ParsedCli = (GlobalOpts, Vec<String>, BTreeMap<String, Vec<String>>);

fn parse_cli(raw_args: &[String]) -> Result<ParsedCli> {
    let mut g = GlobalOpts {
        store: None,
        folder: None,
        keys: None,
        key: None,
        json: false,
        help: false,
        version: false,
        debug: env::var("ORCHARD_DEBUG").is_ok_and(|v| v == "1"),
    };
    let mut positional: Vec<String> = Vec::new();
    let mut opts: BTreeMap<String, Vec<String>> = BTreeMap::new();

    let mut i = 0usize;
    while i < raw_args.len() {
        let arg = &raw_args[i];
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, inline_val) = match rest.find('=') {
                Some(idx) => (&rest[..idx], Some(rest[idx + 1..].to_string())),
                None => (rest, None),
            };
            match name {
                "json" => g.json = true,
                "help" => g.help = true,
                // (`register add` and `run open` take the version of a thing.)
                "version" if inline_val.is_none() && (positional.is_empty() || raw_args.get(i + 1).is_none_or(|v| v.starts_with("--"))) => g.version = true,
                "debug" => g.debug = true,
                "store" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.store = Some(PathBuf::from(val));
                }
                "folder" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.folder = Some(PathBuf::from(val));
                }
                "keys" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.keys = Some(PathBuf::from(val));
                }
                "key" => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    g.key = Some(val);
                }
                "deep" | "quick" | "force" | "redact-card" | "with-vault" | "inside" | "outside" | "dry-run" | "loose" | "inward"
                | "everyone" | "all" | "ended" | "ask" | "no" | "yes" | "worked"
                | "changed" | "obstacle" | "open" | "dropped" | "met" | "not-met"
                | "off" | "back" | "seal" | "fix" | "retry" | "remove" | "more" | "replace" | "no-gitignore" | "no-text" | "latest" | "history" => {
                    opts.entry(name.to_string())
                        .or_default()
                        .push("true".to_string());
                }
                // A switch of `share give`.
                "pass" if positional.first().is_some_and(|c| c == "share") => {
                    opts.entry(name.to_string()).or_default().push("true".to_string());
                }
                // A switch of `graph status`; the words of an event in `session event`.
                "detail" if positional.first().is_none_or(|c| c != "session") => {
                    opts.entry(name.to_string()).or_default().push("true".to_string());
                }
                _ => {
                    let val = take_val(name, inline_val, raw_args, &mut i)?;
                    opts.entry(name.to_string()).or_default().push(val);
                }
            }
        } else if arg == "-h" {
            g.help = true;
        } else if arg == "-V" {
            g.version = true;
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    Ok((g, positional, opts))
}

fn take_val(
    name: &str,
    inline: Option<String>,
    args: &[String],
    i: &mut usize,
) -> Result<String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    if *i + 1 >= args.len() {
        return fail(ErrorCode::Usage, format!("--{name} needs a value"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

fn opt_flag(opts: &BTreeMap<String, Vec<String>>, name: &str) -> bool {
    opts.contains_key(name)
}

fn print_help() -> (JsonValue, String) {
    let text = [
        "scion-orchard (native Rust) — one store for files, full history, governance, and knowledge graph",
        "",
        "Core & Working Folder:",
        "  init --name NAME --class code|internal|notes",
        "  key make|show|list|add|change|revoke|spare|handover|take | handover stop|list",
        "  rules show | rules set KEY=VALUE ...",
        "  read [--line L] --reason TEXT [--replace] [--no-gitignore]",
        "  checkout [VERSION] [--folder F] [--force]",
        "  status | history | diff | undo | redo",
        "  blame <path> | shelf save|list|apply|drop | bisect start|good|bad|status|reset",
        "  folder add [--line L] | propose --from LINE [--to L] --reason TEXT [--break-glass TEXT]",
        "  proposal list|show|change|withdraw|tick | vote <proposal> yes|no | review <change> ok|not-ok [--note TEXT]",
        "  conflict show|write <proposal> | revert <change> [--line L]",
        "  readers list | readers review [<id>] [--until DATE] [--remove] [--reason TEXT] [--all]   (the regular reviews)",
        "  asset lock <path> [--minutes N] --reason TEXT | asset unlock <path> --reason TEXT | asset locks   (edit locks of design files)",
        "  publish release PATH --item WORD --why TEXT | publish approve|withdraw|list | audit anchor|check | verify | backup | restore | repair plan|lines",
        "  admin summary | secret list | outbound log | alerts",
        "",
        "Knowledge Graph, Notes & Search:",
        "  graph build|rebuild|status|measure",
        "  search <query> | explain <piece> | trace <piece> | affected <piece> | impact <change> | context <piece>",
        "  schema list|show|certify|uncertify [<table>]   (the database tables and what they mean)",
        "  term list|show|certify|uncertify [<term>]   (the business words: a page each under terms/, checked by its owner)",
        "  note links|stale|search | tag add|list|find | file words <path>",
        "",
        "Governance, Access & AI Actors:",
        "  access show|set|check|history|log | restricted add|remove|list | builder add|list|show|off|on",
        "  team add|list|member | tree show|propose|gaps|top | hr fact|view | persona list|show|set   (who belongs where)",
        "  hidden list | hidden read <content-id> --out NEW-FILE   (an admin with a vault key: key make NAME --with-vault)",
        "  invite create [--team T --function F --manager P --ttl 24h] | list | approve <id> --name NAME [--also KEY] | end <id>",
        "  join <token> [--as KEY-NAME] [--server URL]   (a new person makes their own key and asks to be let in)",
        "  company setup FILE [--yes] | company show   (fit this store to your company from one file)",
        "  offboard <person> --reason TEXT [--login SUBJECT --denylist FILE] [--redact-card]   (a leaver loses everything)",
        "  approval list | show <id> | decide <id> yes|no --reason TEXT",
        "  share give PERSON PATH [--until DATE] [--pass] [--reason TEXT] | share list|inbox|pass|ask|confirm|end",
        "  hide <id> | purge <id> [--ask] | hold set|narrow|end|list",
        "  actor define|add|show|off|list | grant give|end|check|list | tool log",
        "  register add|review|waiting|list|show|check|allow|take|picks|deny|undeny|denied|remove | register reviewers|reviewer-give|reviewer-take",
        "  sign <proposal> | sign list|show|refuse|tries",
        "",
        "Work, Goals & Fractal Items:",
        "  goal set|close|replace|list | item add|give|ask|agree|plan|start|hand|accept|return|decline|end|show|chain|list",
        "  board [--person P] | cycles",
        "",
        "Playbooks, Runs & Workspace:",
        "  playbook check|publish|list|show|derive|score|retire|owner-set | playbook reviewers|reviewer-add|reviewer-remove",
        "  teamplace list|fill|clear|empty | run open|list|show|brief|notes|stop|resume|close",
        "  piece open|list|show|note|give|check|return | judge <piece> [--yes|--no] --reason TEXT | artifact save|list|show",
        "  decision add|list | lesson add|list",
        "  session event|list|show | workspace save|list|show|edit|delete|restore|pin|use|expire|handover | memory save|edit|delete",
        "",
        "MCP, Network Sync, Git, CI, Brain & MyFiles:",
        "  tools list|serve | server start [--jwks FILE] [--denylist FILE]|status|limits | remote add|list|remove",
        "  clone <folder-or-address> <into> | fetch | push | sync [status] | cache add|list|remove | seed make|list|use|remove",
        "  git import|compare|commit|map|bundle | ci changes|export|fetch|record|results",
        "  brain explain|context | store links | myfiles [open|add] | model add|list|remove | ask <question> [--dry-run]",
        "",
        "Global Options:",
        "  --store DIR   --folder DIR   --keys DIR   --key NAME   --json   --debug   --help   --version",
    ]
    .join("\n");
    (json!({ "ok": true, "help": text }), text)
}

fn print_subcommand_help(cmd: &str) -> (JsonValue, String) {
    let text = match cmd {
        "key" => "Usage: orchard key make|show|list|add|change|revoke|spare|handover|take\n  key add <pub|name> [--role R] [--right R] [--also ADMIN2]  (owner or two active admins)\n  key revoke <key-id> --reason TEXT [--also ADMIN2]",
        "company" => "Usage: orchard company setup FILE [--yes] [--reason TEXT] | company show\n  FILE is JSON: rules, login, teams, AI models, restricted folders. Without --yes it only shows the changes.",
        "rules" => "Usage: orchard rules show | rules set KEY=VALUE ...\n  Examples: orchard rules set reason.min_chars=12 items.cross_team_ask=directors",
        "share" => "Usage: orchard share give PERSON PATH [--until DATE] [--pass] [--reason TEXT] | share list|inbox | share pass <id> PERSON PATH [--reason TEXT] | share ask PATH --reason TEXT | share confirm <id> yes|no | share end <id>\n  A share opens the file or folder to that person, also when it is restricted, for as long as you reach it yourself. --pass: they may pass it on.\n  Example: orchard share give ben docs/plan.md --until 2027-06-01 --reason \"to look at\"",
        "goal" => "Usage: orchard goal set <text> [--title T] | goal close <id> --how met|dropped | goal replace <id> <text> | goal list",
        "item" => "Usage: orchard item add|give|ask|agree|plan|start|hand|accept|return|decline|end|show|chain|list\n  Fractal recursion: orchard item give <person> <text> --above <parent-id> && orchard item chain <id>",
        "board" => "Usage: orchard board [--person PERSON]",
        "cycles" => "Usage: orchard cycles",
        "playbook" => "Usage: orchard playbook check <folder> | publish <name> [--path DIR] [--change ID] | owner-set | reviewers | reviewer-add | reviewer-remove | retire | show | list | derive | score",
        "register" => "Usage: orchard register add <folder> --type skill|connector|plugin [--version V] [--fix] [--wrote PERSON]... | review ENTRY [--no] | reviewers | reviewer-give KEY [--also NAME] | reviewer-take KEY --reason TEXT | waiting | list | show | check | allow | take | picks | deny | undeny | denied | remove",
        "piece" => "Usage: orchard piece open <run> <phase/piece> [--item ID] | note | give | check | return | show | list",
        _ => return print_help(),
    };
    (json!({ "ok": true, "command": cmd, "help": text }), text.to_string())
}

fn dispatch(
    g: &GlobalOpts,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String)> {
    if g.version || pos.first().map(String::as_str) == Some("version") {
        let v = env!("CARGO_PKG_VERSION");
        return Ok((json!({ "ok": true, "version": v }), format!("orchard {v}")));
    }
    if g.help {
        if let Some(cmd) = pos.first() {
            return Ok(print_subcommand_help(cmd));
        }
        return Ok(print_help());
    }
    if pos.is_empty() {
        return Ok(print_help());
    }
    if pos[0] == "help" {
        if let Some(cmd) = pos.get(1) {
            return Ok(print_subcommand_help(cmd));
        }
        return Ok(print_help());
    }

    match pos[0].as_str() {
        "init" => {
            let store_dir = resolve_store_dir(g)?;
            let name = opt_one(opts, "name")
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "--name is required"))?;
            let cls = opt_one(opts, "class")
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "--class is required"))?;
            if !CLASSES.contains(&cls) {
                return fail(
                    ErrorCode::Usage,
                    format!("--class is one of: {}", CLASSES.join(", ")),
                );
            }
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::init(&store_dir, name, cls, &signer.public_key, now_ms())?;
            let json_out = json!({
                "store": store_dir.display().to_string(),
                "id": store.id,
                "name": name,
                "class": cls,
                "owner": signer.key_id,
            });
            let text_out = format!(
                "Made the store \"{name}\" (class {cls}) in {}.\nIts id: {}\nIts owner is your key {}.",
                store_dir.display(),
                store.id,
                signer.key_id
            );
            Ok((json_out, text_out))
        }
        "key" => {
            let sub = pos.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "make" => {
                    let name = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key make needs NAME"))?;
                    let keys_dir = resolve_keys_dir(g);
                    let signer = KeySigner::generate();
                    let pass = passphrase();
                    if name.ends_with(".vault") {
                        return fail(ErrorCode::Usage, "a key name may not end in \".vault\"; that ending is for the vault key that \"--with-vault\" makes");
                    }
                    let vault_name = format!("{name}.vault");
                    let with_vault = opts.contains_key("with-vault");
                    if with_vault && key_file_of(&keys_dir, &vault_name)?.exists() {
                        return fail(ErrorCode::Exists, format!("the key file {vault_name}.pem exists already; a key is never overwritten"));
                    }
                    let file = save_key_file(&keys_dir, name, &signer, pass.as_deref())?;
                    let mut json_out = json!({
                        "name": name,
                        "id": signer.key_id,
                        "publicKey": hex::encode(signer.public_key),
                        "file": file.display().to_string(),
                    });
                    let mut text_out = format!(
                        "Made key \"{name}\" ({}) in {}.",
                        signer.key_id,
                        file.display()
                    );
                    if with_vault {
                        let (private, public) = orchard_core::seal::generate_vault_key();
                        let vault_file = orchard_core::keys::save_vault_file(&keys_dir, &vault_name, &private, pass.as_deref())?;
                        json_out["vault"] = json!(hex::encode(public));
                        json_out["vaultFile"] = json!(vault_file.display().to_string());
                        text_out.push_str(&format!(
                            "\nIts vault key (public half): {}\nThe private half of the vault key is in {}.\nThe owner registers both: orchard key add {} --vault {} --name \"your name\" --person YOUR-HANDLE",
                            hex::encode(public),
                            vault_file.display(),
                            hex::encode(signer.public_key),
                            hex::encode(public)
                        ));
                    }
                    Ok((json_out, text_out))
                }
                "show" => {
                    let keys_dir = resolve_keys_dir(g);
                    let name = match pos.get(2) {
                        Some(n) => n.clone(),
                        None => resolve_key_name(g)?,
                    };
                    let file = key_file_of(&keys_dir, &name)?;
                    let pass = passphrase();
                    let signer = load_key_file(&file, pass.as_deref(), &[])?;
                    let json_out = json!({
                        "name": name,
                        "id": signer.key_id,
                        "publicKey": hex::encode(signer.public_key),
                        "file": file.display().to_string(),
                    });
                    let text_out = format!(
                        "Key \"{name}\": {}\nPublic key: {}\nFile: {}",
                        signer.key_id,
                        hex::encode(signer.public_key),
                        file.display()
                    );
                    Ok((json_out, text_out))
                }
                "list" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, true)?;
                    let reg = register_of(&store)?;
                    let mut list = Vec::new();
                    let mut lines = Vec::new();
                    for k in reg.keys.values() {
                        list.push(json!({
                            "id": k.id,
                            "name": k.name,
                            "kind": k.kind,
                            "person": k.person,
                            "roles": k.roles,
                            "rights": k.rights,
                            "revoked": k.revoked,
                        }));
                        lines.push(format!(
                            "{}  {} ({}, person: {}, roles: [{}])",
                            k.id,
                            k.name,
                            k.kind,
                            k.person,
                            k.roles.join(", ")
                        ));
                    }
                    Ok((json!({ "keys": list }), lines.join("\n")))
                }
                "add" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key add needs KEY_NAME_OR_ID"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let keys_dir = resolve_keys_dir(g);
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    // Resolve target public key bytes from hex or key file in keys_dir
                    let pub_bytes: Vec<u8> = if target.len() == 64 && target.chars().all(|c| c.is_ascii_hexdigit()) {
                        hex::decode(target).map_err(|e| OrchardError::new(ErrorCode::Usage, e.to_string()))?
                    } else if let Ok(kfile) = key_file_of(&keys_dir, target) {
                        if kfile.exists() {
                            let pass = passphrase();
                            load_key_file(&kfile, pass.as_deref(), &[])?.public_key.to_vec()
                        } else {
                            // Search keys_dir for matching y_... key id
                            let mut found = None;
                            if let Ok(rd) = std::fs::read_dir(&keys_dir) {
                                let pass = passphrase();
                                for ent in rd.flatten() {
                                    if ent.path().extension().and_then(|x| x.to_str()) == Some("pem") {
                                        if let Ok(ks) = load_key_file(&ent.path(), pass.as_deref(), &[]) {
                                            if ks.key_id == *target {
                                                found = Some(ks.public_key.to_vec());
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            found.ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("cannot find key {target} in {}", keys_dir.display())))?
                        }
                    } else {
                        return fail(ErrorCode::Unknown, format!("cannot resolve key {target}"));
                    };
                    let key_id = orchard_core::keys::key_id_of(&pub_bytes)?;
                    let label = opt_one(opts, "name").unwrap_or("key").to_string();
                    let person = opt_one(opts, "person")
                        .map(|x| x.to_string())
                        .unwrap_or_else(|| orchard_governance::people::person_word_of(&key_id));
                    let kind = opt_one(opts, "kind").unwrap_or("person").to_string();
                    let mut roles: Vec<String> = opts.get("role").cloned().unwrap_or_default();
                    roles.sort();
                    roles.dedup();
                    let mut rights: Vec<String> = opts.get("right").cloned().unwrap_or_default();
                    rights.sort();
                    rights.dedup();
                    // The vault key: named in hex, or the one that lies beside the key file.
                    let vault = match opt_one(opts, "vault") {
                        Some(h) => {
                            let bytes = hex::decode(h).ok().filter(|b| b.len() == 32);
                            EncValue::Bytes(bytes.ok_or_else(|| OrchardError::new(ErrorCode::Usage, "the vault key is 64 hex letters"))?)
                        }
                        None => match key_file_of(&keys_dir, &format!("{target}.vault")) {
                            Ok(f) if f.exists() => {
                                let pass = passphrase();
                                let private = orchard_core::keys::load_vault_file(&f, pass.as_deref(), &[&store_dir])?;
                                EncValue::Bytes(orchard_core::seal::vault_public_of(&private).to_vec())
                            }
                            _ => EncValue::Null,
                        },
                    };
                    let reg = register_of(&store)?;
                    let Some(caller) = reg.get(&owner.key_id) else {
                        return fail(ErrorCode::NotAllowed, "signing key is not registered in this store");
                    };
                    if caller.revoked {
                        return fail(ErrorCode::NotAllowed, "this key was revoked");
                    }
                    let more = further_signers(g, opts, &store_dir)?;
                    let signers: Vec<&KeySigner> = std::iter::once(&owner).chain(&more).collect();
                    let seq = if reg.get(&key_id).is_some() {
                        let mut body = BTreeMap::new();
                        body.insert(
                            "id".to_string(),
                            EncValue::Bytes(orchard_core::hash::id_to_bytes(
                                &key_id,
                                Some(orchard_core::hash::Domain::Key),
                            )?),
                        );
                        body.insert(
                            "roles".to_string(),
                            EncValue::List(roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert(
                            "rights".to_string(),
                            EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        append_checked_key_event(
                            &store,
                            &signers,
                            "set",
                            body,
                            now_ms(),
                        )?
                    } else {
                        let mut body = BTreeMap::new();
                        body.insert("key".to_string(), EncValue::Bytes(pub_bytes));
                        body.insert("name".to_string(), EncValue::Text(label.clone()));
                        body.insert("person".to_string(), EncValue::Text(person.clone()));
                        body.insert("kind".to_string(), EncValue::Text(kind.clone()));
                        body.insert(
                            "roles".to_string(),
                            EncValue::List(roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert(
                            "rights".to_string(),
                            EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert("vault".to_string(), vault);
                        append_checked_key_event(
                            &store,
                            &signers,
                            "add",
                            body,
                            now_ms(),
                        )?
                    };
                    store.records.settle()?;
                    let json_out = json!({
                        "seq": seq,
                        "id": key_id,
                        "name": label,
                        "person": person,
                        "kind": kind,
                        "roles": roles,
                    });
                    let text_out = format!("Added key {key_id} ({label}, person {person}, kind {kind}).");
                    Ok((json_out, text_out))
                }
                "revoke" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key revoke needs KEY_ID"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    let reg = register_of(&store)?;
                    let Some(caller) = reg.get(&owner.key_id) else {
                        return fail(ErrorCode::NotAllowed, "signing key is not registered in this store");
                    };
                    if caller.revoked {
                        return fail(ErrorCode::NotAllowed, "this key was revoked");
                    }
                    let more = further_signers(g, opts, &store_dir)?;
                    let signers: Vec<&KeySigner> = std::iter::once(&owner).chain(&more).collect();
                    let why = opt_one(opts, "reason").map(str::trim).unwrap_or("no reason was given");
                    if !(3..=200).contains(&why.chars().count()) {
                        return fail(ErrorCode::Usage, "revoking a key needs a short reason, of 3 to 200 characters");
                    }
                    if reg.get(target).is_none() {
                        return fail(ErrorCode::Unknown, format!("unknown key {target}"));
                    }
                    if target == &reg.owner {
                        return fail(ErrorCode::NotAllowed, "cannot revoke the active store owner key");
                    }
                    let mut body = BTreeMap::new();
                    body.insert(
                        "id".to_string(),
                        EncValue::Bytes(orchard_core::hash::id_to_bytes(
                            target,
                            Some(orchard_core::hash::Domain::Key),
                        )?),
                    );
                    body.insert("why".to_string(), EncValue::Text(why.to_string()));
                    let seq = append_checked_key_event(
                        &store,
                        &signers,
                        "revoke",
                        body,
                        now_ms(),
                    )?;
                    store.records.settle()?;
                    let json_out = json!({ "seq": seq, "id": target, "revoked": true });
                    let text_out = format!("Revoked key {target}.");
                    Ok((json_out, text_out))
                }
                "spare" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key spare needs KEY_NAME_OR_HEX"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let keys_dir = resolve_keys_dir(g);
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    let reg = register_of(&store)?;
                    parity_cmds::require_active_person(&store, &reg, &owner, &["owner"], "key spare")?;
                    let pub_bytes: Vec<u8> = if target.len() == 64 && target.chars().all(|c| c.is_ascii_hexdigit()) {
                        hex::decode(target).map_err(|e| OrchardError::new(ErrorCode::Usage, e.to_string()))?
                    } else if let Ok(kfile) = key_file_of(&keys_dir, target) {
                        if kfile.exists() {
                            let pass = passphrase();
                            load_key_file(&kfile, pass.as_deref(), &[])?.public_key.to_vec()
                        } else {
                            let mut found = None;
                            if let Ok(rd) = std::fs::read_dir(&keys_dir) {
                                let pass = passphrase();
                                for ent in rd.flatten() {
                                    if ent.path().extension().and_then(|x| x.to_str()) == Some("pem") {
                                        if let Ok(ks) = load_key_file(&ent.path(), pass.as_deref(), &[]) {
                                            if ks.key_id == *target {
                                                found = Some(ks.public_key.to_vec());
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            found.ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("cannot find spare key {target} in {}", keys_dir.display())))?
                        }
                    } else {
                        return fail(ErrorCode::Unknown, format!("cannot resolve spare key {target}"));
                    };
                    let key_id = orchard_core::keys::key_id_of(&pub_bytes)?;
                    if key_id == reg.owner {
                        return fail(ErrorCode::Usage, "spare key must be different from the active owner key");
                    }
                    let label = opt_one(opts, "name").unwrap_or("spare-owner").to_string();
                    // The spare is a key of the owner: it stands in the owner's person word.
                    let person = reg.person_of(&reg.owner).unwrap_or("owner").to_string();
                    let seq = if let Some(existing) = reg.get(&key_id) {
                        let mut rights = existing.rights.clone();
                        if !rights.iter().any(|r| r == "spare-owner") {
                            rights.push("spare-owner".to_string());
                            rights.sort();
                        }
                        let mut body = BTreeMap::new();
                        body.insert(
                            "id".to_string(),
                            EncValue::Bytes(orchard_core::hash::id_to_bytes(
                                &key_id,
                                Some(orchard_core::hash::Domain::Key),
                            )?),
                        );
                        body.insert(
                            "roles".to_string(),
                            EncValue::List(existing.roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        body.insert(
                            "rights".to_string(),
                            EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                        );
                        append_checked_key_event(
                            &store,
                            &[&owner],
                            "set",
                            body,
                            now_ms(),
                        )?
                    } else {
                        let mut body = BTreeMap::new();
                        body.insert("key".to_string(), EncValue::Bytes(pub_bytes));
                        body.insert("name".to_string(), EncValue::Text(label.clone()));
                        body.insert("person".to_string(), EncValue::Text(person.clone()));
                        body.insert("kind".to_string(), EncValue::Text("person".to_string()));
                        body.insert("roles".to_string(), EncValue::List(vec![]));
                        body.insert("rights".to_string(), EncValue::List(vec![EncValue::Text("spare-owner".to_string())]));
                        body.insert("vault".to_string(), EncValue::Null);
                        append_checked_key_event(
                            &store,
                            &[&owner],
                            "add",
                            body,
                            now_ms(),
                        )?
                    };
                    store.records.settle()?;
                    let json_out = json!({
                        "seq": seq,
                        "id": key_id,
                        "name": label,
                        "spare": true,
                        "rights": ["spare-owner"],
                    });
                    let text_out = format!("Registered spare owner key {key_id} ({label}).");
                    Ok((json_out, text_out))
                }
                "change" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key change needs KEY_ID"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    let reg = register_of(&store)?;
                    parity_cmds::require_active_person(&store, &reg, &owner, &["owner"], "key change")?;
                    let Some(existing) = reg.get(target) else {
                        return fail(ErrorCode::Unknown, format!("unknown key {target}"));
                    };
                    let mut roles: Vec<String> = if let Some(r) = opts.get("role") {
                        r.clone()
                    } else {
                        existing.roles.clone()
                    };
                    if let Some(add_r) = opts.get("give-role") {
                        roles.extend(add_r.iter().cloned());
                    }
                    if let Some(rem_r) = opts.get("take-role") {
                        roles.retain(|x| !rem_r.contains(x));
                    }
                    roles.sort();
                    roles.dedup();
                    let mut rights: Vec<String> = if let Some(r) = opts.get("right") {
                        r.clone()
                    } else {
                        existing.rights.clone()
                    };
                    if let Some(add_r) = opts.get("give-right") {
                        rights.extend(add_r.iter().cloned());
                    }
                    if let Some(rem_r) = opts.get("take-right") {
                        rights.retain(|x| !rem_r.contains(x));
                    }
                    rights.sort();
                    rights.dedup();
                    let mut body = BTreeMap::new();
                    body.insert(
                        "id".to_string(),
                        EncValue::Bytes(orchard_core::hash::id_to_bytes(
                            target,
                            Some(orchard_core::hash::Domain::Key),
                        )?),
                    );
                    body.insert(
                        "roles".to_string(),
                        EncValue::List(roles.iter().map(|r| EncValue::Text(r.clone())).collect()),
                    );
                    body.insert(
                        "rights".to_string(),
                        EncValue::List(rights.iter().map(|r| EncValue::Text(r.clone())).collect()),
                    );
                    let seq = append_checked_key_event(
                        &store,
                        &[&owner],
                        "set",
                        body,
                        now_ms(),
                    )?;
                    store.records.settle()?;
                    let json_out = json!({
                        "seq": seq,
                        "id": target,
                        "roles": roles,
                        "rights": rights,
                    });
                    let text_out = format!("Updated key {target} (roles: [{}]).", roles.join(", "));
                    Ok((json_out, text_out))
                }
                "handover" => {
                    let target = pos
                        .get(2)
                        .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "key handover needs TARGET_KEY_ID"))?;
                    let store_dir = resolve_store_dir(g)?;
                    let owner = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    let why = opt_one(opts, "reason")
                        .or_else(|| opt_one(opts, "why"))
                        .unwrap_or("owner handover");
                    parity_cmds::start_handover(&store, &owner, target, why)
                }
                "take" => {
                    let store_dir = resolve_store_dir(g)?;
                    let taker = load_signer(g, &[&store_dir])?;
                    let store = Store::open(&store_dir, false)?;
                    let hid = pos.get(2).map(String::as_str);
                    parity_cmds::take_handover(&store, &taker, hid)
                }
                _ => fail(ErrorCode::Usage, "unknown key subcommand (use make, show, list, add, change, revoke, spare, handover, take)"),
            }
        }
        "rules" => {
            let sub = pos.get(1).map(String::as_str).unwrap_or("");
            match sub {
                "show" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, true)?;
                    let reg = register_of(&store)?;
                    let rules = load_checked_rules(&store.records, &store.id, &reg)?;
                    let mut obj = serde_json::Map::new();
                    let mut lines = Vec::new();
                    obj.insert("store.class".into(), json!(store.genesis.cls));
                    lines.push(format!("store.class: {}", store.genesis.cls));
                    for (k, v) in &rules {
                        let jv = enc_to_json(v);
                        lines.push(format!("{k}: {jv}"));
                        obj.insert(k.clone(), jv);
                    }
                    Ok((JsonValue::Object(obj), lines.join("\n")))
                }
                "set" => {
                    let store_dir = resolve_store_dir(g)?;
                    let store = Store::open(&store_dir, false)?;
                    let signer = load_signer(g, &[store_dir.as_path()])?;
                    let mut updates = BTreeMap::new();
                    for item in &pos[2..] {
                        let Some(eq) = item.find('=') else {
                            return fail(ErrorCode::Usage, format!("expected KEY=VALUE, got \"{item}\""));
                        };
                        let k = item[..eq].to_string();
                        let v = parse_rule_value(&k, &item[eq + 1..])?;
                        updates.insert(k, v);
                    }
                    if updates.is_empty() {
                        return fail(ErrorCode::Usage, "rules set needs at least one KEY=VALUE");
                    }
                    let merged =
                        set_rules(&store, &signer, updates, now_ms())?;
                    let mut obj = serde_json::Map::new();
                    for (k, v) in &merged {
                        obj.insert(k.clone(), enc_to_json(v));
                    }
                    Ok((
                        json!({ "ok": true, "rules": obj }),
                        "Updated the rule book.".to_string(),
                    ))
                }
                _ => fail(ErrorCode::Usage, "unknown rules subcommand (use show, set)"),
            }
        }
        "read" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let reason = opt_one(opts, "reason")
                .ok_or_else(|| OrchardError::new(ErrorCode::NoReason, "the change gives no reason"))?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path(), folder.as_path()])?;
            let mut store = Store::open(&store_dir, false)?;
            let options = ReadOptions {
                replace: opt_flag(opts, "replace"),
                follow: if opt_flag(opts, "no-gitignore") { Follow::OrchardOnly } else { Follow::All },
                ..ReadOptions::default()
            };
            let res = read_folder_as(&mut store, &folder, line, reason, &signer, &options, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let mut text = format!("{}\n(+{} ~{} -{})", door_cmds::answer_lines(&res.answer).join("\n"), res.added, res.changed, res.deleted);
            if res.state == "conflict" {
                text.push_str(&format!(
                    "\nNothing landed, and your files are as they were. To go on with them on top of the newest version of \"{}\":\n  1. Move the files you changed out of the folder.\n  2. orchard checkout {}\n  3. Put your files back, look at them, and read them in again.",
                    res.line, res.line
                ));
            }
            if !res.masked.is_empty() {
                text.push_str(&format!("\nMasked secrets in: {}", res.masked.join(", ")));
            }
            if !res.ignored.is_empty() {
                text.push_str(&format!("\nLeft out by ignore rules: {}", some_of(&res.ignored)));
            }
            if !res.now_ignored.is_empty() {
                text.push_str(&format!("\nIgnored now, and kept in the store as before: {}", some_of(&res.now_ignored)));
            }
            for why in &res.skipped {
                text.push_str(&format!("\nNot taken: {why}. Rename the file, or ask the owner to set \"paths.portable\" to false."));
            }
            Ok((json_out, text))
        }
        "checkout" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let target = pos
                .get(1)
                .map(String::as_str)
                .or_else(|| opt_one(opts, "line"))
                .unwrap_or("main");
            let force = opt_flag(opts, "force");
            let store = Store::open(&store_dir, true)?;
            let gate = local_reader(&store, "checkout", &[target], || load_signer(g, &[&store_dir, &folder]))?;
            let res = checkout_for(&store, &folder, target, force, &gate)?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Checked out {} ({}) into {}: {} written, {} removed.",
                res.line,
                res.change,
                folder.display(),
                res.written,
                res.removed
            );
            let text = if res.kept.is_empty() { text } else { format!("{text}\nLeft as it is, with the real value that the store keeps masked: {}", some_of(&res.kept)) };
            Ok((json_out, text + &not_written(&res)))
        }
        "status" => {
            let store_dir = resolve_store_dir(g)?;
            let folder = resolve_folder_dir(g);
            let line = opt_one(opts, "line");
            let store = Store::open(&store_dir, true)?;
            let (rights_set, _, _) = orchard_governance::rights::rights_state(&store)?;
            let restricted = orchard_governance::rights::restricted_list(&store, false)?;
            let guarded = rights_set || !restricted.is_empty();
            let signer_opt = load_signer(g, &[&store_dir, &folder]).ok();
            if guarded && signer_opt.is_none() {
                return fail(
                    ErrorCode::NotAllowed,
                    "this store has access rules; status requires an active registered key",
                );
            }
            if let Some(ref signer) = signer_opt {
                let reg = register_of(&store)?;
                let people = orchard_governance::people::load_people_state(&store)?;
                if let Some(k) = reg.get(&signer.key_id) {
                    if guarded && k.revoked {
                        return fail(ErrorCode::NotAllowed, "revoked key cannot inspect a guarded store");
                    }
                    if people.builders.get(&k.person).is_some_and(|b| b.off) {
                        return fail(
                            ErrorCode::NotAllowed,
                            format!("builder \"{}\" is switched off and cannot inspect this store", k.person),
                        );
                    }
                } else if guarded {
                    return fail(
                        ErrorCode::NotAllowed,
                        "signing key is not registered in this guarded store",
                    );
                }
            }
            let gate = local_reader(&store, "status", line.as_slice(), || load_signer(g, &[&store_dir, &folder]))?;
            let res = folder_status_for(&store, &folder, line, &gate)?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = if res.clean {
                "Clean: no uncommitted changes.".to_string()
            } else {
                let mut lines = Vec::new();
                for p in &res.added {
                    lines.push(format!("A  {p}"));
                }
                for p in &res.changed {
                    lines.push(format!("M  {p}"));
                }
                for p in &res.deleted {
                    lines.push(format!("D  {p}"));
                }
                lines.join("\n")
            };
            let text = if res.ignored.is_empty() { text } else { format!("{text}\nLeft out by ignore rules: {}", some_of(&res.ignored)) };
            Ok((json_out, text))
        }
        "history" => {
            let store_dir = resolve_store_dir(g)?;
            let target = opt_one(opts, "at")
                .or_else(|| opt_one(opts, "line"))
                .unwrap_or("main");
            let limit = opt_one(opts, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let store = Store::open(&store_dir, true)?;
            let gate = local_reader(&store, "history", &[target], || load_signer(g, &[&store_dir]))?;
            let entries = history_for(&store, target, limit, &gate)?;
            let json_out = json!({ "changes": entries });
            let lines: Vec<String> = entries
                .iter()
                .map(|e| {
                    let (change, time) = (&e.change, format_time(e.time));
                    if !e.readable {
                        return format!("{change}  {time}  {CHANGE_CLOSED}");
                    }
                    let reason = if e.reason_closed { REASON_CLOSED } else { e.reason.lines().next().unwrap_or("") };
                    format!("{change}  {time}  {}  {reason}", made_by(&e.person, e.actor.as_deref()))
                })
                .collect();
            Ok((json_out, lines.join("\n")))
        }
        "diff" => {
            let store_dir = resolve_store_dir(g)?;
            let from_ref = opt_one(opts, "from");
            let to_ref = opt_one(opts, "to").unwrap_or("main");
            let store = Store::open(&store_dir, true)?;
            let names: Vec<&str> = from_ref.into_iter().chain([to_ref]).collect();
            let gate = local_reader(&store, "diff", &names, || load_signer(g, &[&store_dir]))?;
            let diffs = diff_for(&store, from_ref, to_ref, &gate)?;
            let json_out = json!({ "files": diffs });
            let text = diffs
                .iter()
                .map(|d| d.patch.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            Ok((json_out, text))
        }
        "undo" => {
            let store_dir = resolve_store_dir(g)?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::open(&store_dir, false)?;
            let res = undo_line(&store, line, &signer, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!("Undid \"{}\" from {} to {}.", res.line, res.from, res.to);
            Ok((json_out, text))
        }
        "redo" => {
            let store_dir = resolve_store_dir(g)?;
            let line = opt_one(opts, "line").unwrap_or("main");
            let signer = load_signer(g, &[store_dir.as_path()])?;
            let store = Store::open(&store_dir, false)?;
            let res = redo_line(&store, line, &signer, now_ms())?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!("Redid \"{}\" from {} to {}.", res.line, res.from, res.to);
            Ok((json_out, text))
        }
        "verify" => {
            let store_dir = resolve_store_dir(g)?;
            let deep = !opt_flag(opts, "quick");
            let store = Store::open(&store_dir, true)?;
            let mut report = verify_store(&store, deep)?;
            if let Some(anchor_path) = opt_one(opts, "anchors").or_else(|| opt_one(opts, "copy")) {
                let raw = std::fs::read_to_string(anchor_path).map_err(|e| {
                    OrchardError::new(ErrorCode::BadPath, format!("cannot read anchors file {anchor_path}: {e}"))
                })?;
                let snap: AnchorSnapshot = serde_json::from_str(&raw).map_err(|e| {
                    OrchardError::new(ErrorCode::Damaged, format!("invalid anchors JSON: {e}"))
                })?;
                let aprobs = verify_against_anchors(&store, &snap)?;
                if !aprobs.is_empty() {
                    report.problems.extend(aprobs);
                    report.ok = false;
                }
            }
            if let Some(export_path) = opt_one(opts, "export-anchors") {
                let snap = export_anchors(&store)?;
                let body = serde_json::to_string_pretty(&snap)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
                std::fs::write(export_path, body).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot write anchors file {export_path}: {e}"))
                })?;
            }
            let json_out = serde_json::to_value(&report)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = if report.ok {
                format!(
                    "OK: {} changes, {} moves, {} refs, {} contents verified.{}",
                    report.counts.changes,
                    report.counts.moves,
                    report.counts.refs,
                    report.counts.contents,
                    report.not_given()
                )
            } else {
                format!("DAMAGED:\n{}", report.problems.join("\n"))
            };
            if !report.ok {
                return Err(OrchardError::with_detail(
                    ErrorCode::Damaged,
                    text,
                    json_out,
                ));
            }
            Ok((json_out, text))
        }
        "backup" => {
            let store_dir = resolve_store_dir(g)?;
            let dest = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "backup needs DEST folder"))?;
            let store = Store::open(&store_dir, false)?;
            let res = backup_store(&store, Path::new(dest))?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Backed up store {} to {} ({} files, {} bytes).",
                res.store, res.dest, res.files, res.bytes
            );
            Ok((json_out, text))
        }
        "restore" => {
            let src = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "restore needs SRC DEST"))?;
            let dest = pos
                .get(2)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "restore needs SRC DEST"))?;
            let res = restore_store(Path::new(src), Path::new(dest))?;
            let json_out = serde_json::to_value(&res)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
            let text = format!(
                "Restored and verified store {} into {} ({} files, {} bytes).",
                res.store, res.dest, res.files, res.bytes
            );
            Ok((json_out, text))
        }
        other => fail(ErrorCode::Usage, format!("unknown command \"{other}\"")),
    }
}

fn dispatch_with_exit(
    g: &GlobalOpts,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<(JsonValue, String, u8)> {
    if !g.help && !g.version && !pos.is_empty() {
        options::check(pos, opts)?;
        let reader = check_reader(g, pos)?;
        match pos[0].as_str() {
            "graph" => {
                let sdir = resolve_store_dir(g).ok();
                return graph_cmds::handle_graph(sdir.as_deref(), pos, opts);
            }
            "search" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_search(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "explain" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_explain(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "trace" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_trace(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "affected" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_affected(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "impact" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_impact(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "context" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_context(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "note" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_note(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "tag" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let signer_fn = || load_signer(g, &[&sdir, &fdir]);
                return graph_cmds::handle_tag(&sdir, &fdir, pos, opts, signer_fn, now_ms());
            }
            "file" => {
                let sdir = resolve_store_dir(g)?;
                return graph_cmds::handle_file(&sdir, pos, opts, maybe_signer(g, &sdir).as_ref());
            }
            "schema" => {
                let sdir = resolve_store_dir(g)?;
                let signer = load_signer(g, &[&sdir, &resolve_folder_dir(g)])?;
                return schema_cmds::handle_schema(&sdir, pos, opts, &signer);
            }
            "term" => {
                let sdir = resolve_store_dir(g)?;
                let signer = load_signer(g, &[&sdir, &resolve_folder_dir(g)])?;
                return term_cmds::handle_term(&sdir, pos, opts, &signer);
            }
            "builder" | "team" | "tree" | "hr" | "approval" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                let extra = |name: &str| load_named_signer(g, name, &[&sdir, &fdir]);
                return people_cmds::handle_people(&sdir, pos, opts, primary, extra);
            }
            "hidden" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let admin = load_signer(g, &[&sdir, &fdir])?;
                let vault_key = |name: Option<&str>| {
                    let name = name.map_or_else(|| resolve_key_name(g).map(|n| format!("{n}.vault")), |n| Ok(n.to_string()))?;
                    let pass = passphrase();
                    orchard_core::keys::load_vault_file(&key_file_of(&resolve_keys_dir(g), &name)?, pass.as_deref(), &[&sdir, &fdir])
                };
                return gov_cmds::handle_hidden(&sdir, pos, opts, &admin, vault_key);
            }
            "company" => {
                let sdir = resolve_store_dir(g)?;
                let signer = load_signer(g, &[&sdir, &resolve_folder_dir(g)])?;
                return company_cmds::handle_company(&sdir, pos, opts, &signer);
            }
            "invite" | "offboard" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                let extra = |name: &str| load_named_signer(g, name, &[&sdir, &fdir]);
                if pos[0] == "invite" {
                    return join_cmds::handle_invite(&sdir, pos, opts, primary, extra);
                }
                return join_cmds::handle_offboard(&sdir, pos, opts, primary, extra);
            }
            "join" => {
                let own_key = |name: &str| {
                    let dir = resolve_keys_dir(g);
                    let file = key_file_of(&dir, name)?;
                    if file.exists() {
                        return Ok((load_named_signer(g, name, &[])?, file, false));
                    }
                    let signer = KeySigner::generate();
                    let pass = passphrase();
                    Ok((signer.clone(), save_key_file(&dir, name, &signer, pass.as_deref())?, true))
                };
                return join_cmds::handle_join(pos, opts, own_key);
            }
            "access" | "restricted" | "persona"
            | "share" | "hide" | "purge" | "hold" | "actor" | "grant"
            | "register" | "tool" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                let extra = |name: &str| load_named_signer(g, name, &[&sdir, &fdir]);
                return gov_cmds::handle_gov(&sdir, pos, opts, primary, extra);
            }
            "propose" | "proposal" | "vote" | "review" | "revert" | "conflict" | "sign" | "publish" | "readers" | "asset" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let key = || load_signer(g, &[&sdir, &fdir]);
                return match pos[0].as_str() {
                    "conflict" => door_cmds::handle_conflict(&sdir, &fdir, pos, opts, key),
                    "sign" => door_cmds::handle_sign(&sdir, pos, opts, key),
                    "publish" => door_cmds::handle_publish(&sdir, pos, opts, key),
                    "readers" => door_cmds::handle_readers(&sdir, pos, opts, key),
                    "asset" => door_cmds::handle_asset(&sdir, pos, opts, key),
                    _ => door_cmds::handle_door(&sdir, pos, opts, key),
                };
            }
            "goal" | "item" | "board" | "cycles" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || reader.clone().map_or_else(|| load_signer(g, &[&sdir, &fdir]), Ok);
                let (j, t) = items_cmds::handle_items_cmd(&sdir, pos[0].as_str(), pos, opts, primary)?;
                return Ok((j, t, 0));
            }
            "playbook" | "teamplace" | "run" | "decision" | "lesson" | "piece"
            | "judge" | "artifact" | "session" | "workspace" | "memory" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                let primary = || reader.clone().map_or_else(|| load_signer(g, &[&sdir, &fdir]), Ok);
                return work_cmds::handle_work(&sdir, &fdir, pos, opts, primary);
            }
            "blame" | "shelf" | "bisect" | "repair" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                return vcs_cmds::handle_vcs_advanced(&sdir, &fdir, pos, opts, || load_signer(g, &[&sdir, &fdir]));
            }
            "handover" | "folder" | "audit" | "admin" | "secret" | "outbound"
            | "alerts" => {
                let sdir = resolve_store_dir(g)?;
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                return parity_cmds::handle_parity(&sdir, &fdir, pos, opts, primary);
            }
            "tools" | "server" | "remote" | "clone" | "fetch" | "push" | "sync"
            | "cache" | "seed" | "git" | "ci" | "brain" | "store" | "myfiles" | "model"
            | "ask" => {
                let sdir = resolve_store_dir(g).unwrap_or_else(|_| PathBuf::from("."));
                let fdir = resolve_folder_dir(g);
                let primary = || load_signer(g, &[&sdir, &fdir]);
                let named = |name: &str| load_named_signer(g, name, &[&sdir, &fdir]);
                return net_cmds::handle_net(&sdir, pos, opts, primary, named);
            }
            _ => {}
        }
    }
    let (j, t) = dispatch(g, pos, opts)?;
    // A change that could not be put together with the line: exit code 2, as `propose` gives.
    let conflict = pos.first().is_some_and(|c| c == "read") && j["state"] == "conflict";
    Ok((j, t, if conflict { 2 } else { 0 }))
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (g, pos, opts) = match parse_cli(&raw_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e.to_cli_text());
            return ExitCode::from(e.exit_code() as u8);
        }
    };

    if g.debug {
        env::set_var("ORCHARD_DEBUG", "1");
    }
    let write_stdout = |s: &str| {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        if let Err(err) = writeln!(out, "{s}") {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                let _ = writeln!(std::io::stderr().lock(), "stdout write error: {err}");
            }
        }
    };

    match dispatch_with_exit(&g, &pos, &opts) {
        Ok((json_val, text_val, exit_code)) => {
            if g.json {
                let s = serde_json::to_string_pretty(&json_val).unwrap_or_else(|_| "{}".to_string());
                write_stdout(&s);
            } else if !text_val.is_empty() {
                write_stdout(&text_val);
            }
            ExitCode::from(exit_code)
        }
        Err(e) => {
            if g.json {
                let s = serde_json::to_string_pretty(&e.to_json())
                    .unwrap_or_else(|_| "{}".to_string());
                write_stdout(&s);
            } else {
                eprint!("{}", e.to_cli_text());
                if g.debug {
                    eprintln!("Debug: {e:?}");
                }
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A switch never takes the next word of the line for its own value.
    #[test]
    fn a_switch_does_not_swallow_the_next_option() {
        let split = |line: &str| parse_cli(&line.split(' ').map(String::from).collect::<Vec<_>>()).unwrap();
        let (_, words, opts) = split("model add m --inside --address http://127.0.0.1:9/ask");
        assert_eq!((words.len(), opts["address"][0].as_str()), (3, "http://127.0.0.1:9/ask"));
        assert!(split("ask what --dry-run").2.contains_key("dry-run"));
        assert_eq!(split("graph status --detail --line work").2["line"][0], "work");
        assert_eq!(split("session event start --detail words").2["detail"][0], "words");
    }
}
