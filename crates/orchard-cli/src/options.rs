//! Which options a command takes. An option that a command does not know is refused before
//! anything is read or written: a wrong word must never be passed over in silence.
//!
//! A new option of a command needs its word here too.

use orchard_core::errors::{fail, ErrorCode, Result};
use std::collections::BTreeMap;

/// Commands that take options of their own, and those options. A row of two words is a command
/// with its sub-command. The row of the command alone counts for every other use of it.
/// (`--store`, `--folder`, `--keys`, `--key`, `--json`, `--debug`, `--help` and `--version` go
/// with every command.)
const OPTIONS: &[(&str, &str)] = &[
    // The store, the keys and the working folder.
    ("init", "name class"),
    ("key make", "with-vault"),
    ("key add", "name person kind role right vault also second-key"),
    ("key revoke", "reason also second-key"),
    ("key spare", "name"),
    ("key change", "role give-role take-role right give-right take-right"),
    ("key handover", "reason why"),
    ("handover stop", "reason why"),
    ("read", "line reason replace no-gitignore"),
    ("checkout", "line force"),
    ("status", "line"),
    ("history", "line at limit"),
    ("diff", "from to"),
    ("undo", "line"),
    ("redo", "line"),
    ("verify", "quick deep anchors copy export-anchors"),
    ("blame", "line"),
    ("bisect start", "line"),
    ("folder add", "line force"),
    ("audit anchor", "out"),
    ("audit check", "anchors copy"),
    // Offers, votes, reviews and files that go out.
    ("propose", "from to line reason break-glass"),
    ("proposal change", "from reason"),
    ("vote", "yes no note reason"),
    ("review", "note reason"),
    ("revert", "line reason"),
    ("conflict write", "remove"),
    ("sign", "reason"),
    ("sign list", ""),
    ("sign show", ""),
    ("sign refuse", "reason retry"),
    ("sign tries", "work tries more pass-on reason"),
    ("publish release", "item line batch why reason"),
    ("publish approve", "batch not-before"),
    ("asset lock", "minutes reason"),
    ("asset unlock", "reason"),
    ("readers review", "all remove reader way ref until reason"),
    // The map.
    ("graph", "line at helpers"),
    ("graph status", "line at helpers detail"),
    ("search", "line at tag under not-under limit loose"),
    ("explain", "line"),
    ("trace", "line inward link depth limit"),
    ("affected", "line depth limit under not-under"),
    ("impact", "line limit"),
    ("context", "line budget"),
    ("note links", "line under not-under"),
    ("note stale", "line limit"),
    ("note search", "line tag under not-under limit"),
    ("tag", "line"),
    ("tag add", "line about reason"),
    ("file words", "line"),
    ("schema list", "line limit"),
    ("schema show", "line"),
    ("schema certify", "line reason"),
    ("schema uncertify", "line reason"),
    ("term list", "line"),
    ("term show", "line"),
    ("term certify", "line reason"),
    ("term uncertify", "line reason"),
    // Who may do what.
    ("access", "person"),
    ("access show", "person"),
    ("access set", "person team everyone path reason also"),
    ("access check", "path"),
    ("access history", ""),
    ("access log", "after limit"),
    ("restricted", "all"),
    ("restricted add", "reason"),
    ("restricted remove", "reason"),
    ("persona set", "shows layer"),
    ("share give", "until pass reason"),
    ("share pass", "reason"),
    ("share end", "reason"),
    ("share confirm", "reason"),
    ("share ask", "reason"),
    ("hide", "reason"),
    ("hidden read", "out vault"),
    ("purge", "ask reason"),
    ("hold", "all"),
    ("hold set", "reason"),
    ("hold narrow", "reason"),
    ("hold end", "reason"),
    ("actor define", "reason"),
    ("actor add", "as reason"),
    ("actor off", "reason"),
    ("grant", "ended"),
    ("grant give", "minutes scope exact item"),
    ("grant end", ""),
    ("grant check", ""),
    ("register", "type state"),
    ("register add", "type version fix wrote"),
    ("register review", "no reason"),
    ("register reviewers", ""),
    ("register reviewer-give", "also reason"),
    ("register reviewer-take", "also reason"),
    ("register show", ""),
    ("register deny", "hash reason"),
    ("register undeny", "reason"),
    ("register denied", ""),
    ("register allow", "person"),
    ("register take", "person"),
    ("register picks", "person"),
    ("register check", "hash"),
    ("register remove", ""),
    ("tool", "after limit"),
    ("builder add", "name email handle team manager function fn reason"),
    ("builder off", "reason also"),
    ("builder on", "reason also"),
    ("team add", "reason"),
    ("team member", "reason"),
    ("tree propose", "team manager function fn reason"),
    ("hr fact", "team manager function fn reason"),
    ("hr", "person"),
    ("approval decide", "reason"),
    ("invite", "all"),
    ("invite create", "team manager function fn ttl reason"),
    ("invite approve", "also join-request name email handle reason"),
    ("invite end", "reason"),
    ("join", "as server"),
    ("offboard", "reason also login denylist redact-card"),
    ("company setup", "yes reason"),
    // Work.
    ("goal set", "text title"),
    ("goal close", "how met dropped reason why"),
    ("goal replace", "text title reason why"),
    ("item", "person"),
    ("item add", "text title above"),
    ("item give", "to text title above"),
    ("item ask", "to text title above"),
    ("item agree", "yes no"),
    ("item plan", "result reason changes"),
    ("item start", "result reason changes"),
    ("item hand", "result reason changes"),
    ("item accept", "result reason changes"),
    ("item return", "result reason changes"),
    ("item decline", "result reason changes"),
    ("item end", "result reason changes"),
    ("item show", ""),
    ("item chain", ""),
    ("board", "person"),
    ("playbook publish", "path change reason"),
    ("playbook derive", "reason"),
    ("playbook retire", "back"),
    ("run", "playbook open"),
    ("run open", "version"),
    ("run show", ""),
    ("run brief", ""),
    ("run stop", ""),
    ("run resume", ""),
    ("run close", "dropped"),
    ("run notes", "worked changed obstacle"),
    ("decision add", "run"),
    ("lesson", "playbook run"),
    ("lesson add", "tag run playbook"),
    ("piece open", "item"),
    ("piece check", "not-met note"),
    ("piece return", "ask-for"),
    ("judge", "yes no reason ask-for"),
    ("artifact save", "as run item"),
    ("session", "open"),
    ("session event", "session grant detail note"),
    ("session show", ""),
    ("workspace", "all"),
    ("workspace save", "text title"),
    ("workspace show", ""),
    ("workspace edit", "text title"),
    ("workspace delete", ""),
    ("workspace restore", ""),
    ("workspace pin", "off"),
    ("workspace use", ""),
    ("workspace expire", "yes"),
    ("workspace handover", "to"),
    ("memory", "all"),
    ("memory save", "text title"),
    ("memory show", ""),
    ("memory edit", "text title"),
    ("memory delete", ""),
    ("memory restore", ""),
    ("memory pin", "off"),
    ("memory use", ""),
    ("memory expire", "yes"),
    ("memory handover", "to"),
    // Other programs and other computers.
    ("tools serve", "actor inside"),
    ("server start", "host port jwks denylist"),
    ("remote add", "pin"),
    ("fetch", "remote"),
    ("sync", "remote"),
    ("sync status", ""),
    ("push", "remote token"),
    ("git import", "line reason"),
    ("git compare", "line branch"),
    ("git bundle", "line"),
    ("ci changes", "line since"),
    ("ci export", "line since"),
    ("ci record", "summary artifact"),
    ("ci results", "latest"),
    ("brain explain", "line"),
    ("brain context", "line budget"),
    ("myfiles", "line all"),
    ("myfiles open", "line out"),
    ("myfiles add", "line as reason"),
    ("model add", "inside outside address reason"),
    ("model set", "inside outside address reason"),
    ("model remove", "reason"),
    ("model off", "reason"),
    ("ask", "line source budget model provider api-key dry-run"),
    // Commands without an option of their own.
    ("rules", ""),
    ("backup", ""),
    ("restore", ""),
    ("shelf", ""),
    ("repair", ""),
    ("admin", ""),
    ("secret", ""),
    ("outbound", ""),
    ("alerts", ""),
    ("cycles", ""),
    ("teamplace", ""),
    ("clone", ""),
    ("cache", ""),
    ("seed", ""),
    ("store", ""),
];

fn row(name: &str) -> Option<&'static str> {
    OPTIONS.iter().find(|(n, _)| *n == name).map(|(_, words)| *words)
}

/// Refuses an option that the command does not take. `pos` holds the words of the command.
pub fn check(pos: &[String], opts: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let Some(cmd) = pos.first() else { return Ok(()) };
    let has_subs = OPTIONS.iter().any(|(n, _)| n.strip_prefix(cmd.as_str()).is_some_and(|rest| rest.starts_with(' ')));
    if !has_subs && row(cmd).is_none() {
        return Ok(()); // no such command: that is said where the commands are run
    }
    let both = pos.get(1).map(|sub| format!("{cmd} {sub}"));
    let words = both.as_deref().and_then(row).or_else(|| row(cmd)).unwrap_or("");
    let known: Vec<&str> = words.split_whitespace().collect();
    let Some(wrong) = opts.keys().find(|o| !known.contains(&o.as_str())) else { return Ok(()) };
    let said = both.filter(|_| has_subs).unwrap_or_else(|| cmd.clone());
    let takes = if known.is_empty() {
        "It takes no options of its own.".to_string()
    } else {
        format!("It takes: {}.", known.iter().map(|k| format!("--{k}")).collect::<Vec<_>>().join(", "))
    };
    fail(ErrorCode::Usage, format!("\"{said}\" has no option --{wrong}, so nothing was done. {takes}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(line: &str, options: &[&str]) -> Result<()> {
        let pos: Vec<String> = line.split(' ').map(String::from).collect();
        check(&pos, &options.iter().map(|o| (o.to_string(), vec!["x".to_string()])).collect())
    }

    #[test]
    fn a_wrong_option_is_refused_by_name() {
        let said = |line: &str, options: &[&str]| ask(line, options).unwrap_err().to_string();
        assert!(said("checkout", &["at"]).contains("\"checkout\" has no option --at"));
        assert!(said("read", &["banana", "reason"]).contains("\"read\" has no option --banana"));
        assert!(said("register show desk", &["type"]).contains("\"register show\" has no option --type"));
        assert!(said("rules set a=1", &["reason"]).contains("\"rules\" has no option --reason"));
        assert!(ask("tools serve", &["inside", "actor"]).is_ok());
        assert!(said("key add ben", &["reason"]).contains("\"key add\" has no option --reason"));
        // What is no command at all is said by name elsewhere.
        assert!(ask("banana", &["at"]).is_ok());
    }

    #[test]
    fn the_options_of_a_command_are_taken() {
        for (line, options) in [
            ("checkout own", &["line", "force"][..]),
            ("read", &["line", "reason", "replace"]),
            ("register", &["type"]),
            ("register list", &["state"]),
            ("sign p_1", &["reason"]),
            ("cycles", &[]),
        ] {
            assert!(ask(line, options).is_ok(), "{line} {options:?}");
        }
    }

    #[test]
    fn no_command_stands_twice() {
        let mut names: Vec<&str> = OPTIONS.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        let all = names.len();
        names.dedup();
        assert_eq!(names.len(), all);
    }
}
