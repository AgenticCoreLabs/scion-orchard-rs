//! Who asks, and what they may do. Every act of this crate that changes who may do what goes
//! through `caller` first: a live key of a person whose builder is switched on. Reading goes
//! through `ReadGate`, which is worked out once and then asked for each path.

use std::collections::BTreeMap;

use crate::actors::Reach;
use crate::people::{load_people_state, PeopleState};
use crate::rights::{access_view, own_view, AccessView};
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::registry::Register;
use orchard_core::store::Store;

/// The person behind the signature, and the words of their key.
#[derive(Debug, Clone)]
pub struct Caller {
    pub key: String,
    pub person: String,
    pub owner: bool,
    pub admin: bool,
    pub auditor: bool,
    pub hr: bool,
}

impl Caller {
    pub fn top(&self) -> bool {
        self.owner || self.admin
    }

    /// Whether a record that names a person, or one of their keys, names this caller.
    pub fn is(&self, register: &Register, name: &str) -> bool {
        name == self.key || name == self.person || register.person_of(name) == Some(self.person.as_str())
    }
}

fn caller_in(register: &Register, people: &PeopleState, key_id: &str) -> Result<Caller> {
    let Some(k) = register.get(key_id) else {
        return fail(ErrorCode::NotAllowed, "this key is not registered in this store");
    };
    if k.revoked {
        return fail(ErrorCode::NotAllowed, "this key was revoked");
    }
    if k.kind != "person" {
        return fail(ErrorCode::NotAllowed, "a person does this with their own key; the key of an AI actor or a machine never can");
    }
    if people.builders.get(&k.person).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, "this builder is switched off");
    }
    let role = |word: &str| k.roles.iter().any(|r| r == word);
    let owner = k.id == register.owner;
    Ok(Caller {
        key: k.id.clone(),
        person: k.person.clone(),
        owner,
        admin: role("admin"),
        auditor: role("auditor"),
        hr: k.rights.iter().any(|r| r == "hr"),
    })
}

pub fn caller(store: &Store, signer: &KeySigner) -> Result<Caller> {
    caller_of(store, &signer.key_id)
}

/// The same for a key that is not at hand: of the signer of a record that comes with a push.
pub fn caller_of(store: &Store, key_id: &str) -> Result<Caller> {
    caller_in(&crate::register_of(store)?, &load_people_state(store)?, key_id)
}

/// Who works in the store: a person, or an AI actor while it holds a live grant of the builder
/// behind it. The key of an actor never counts as the owner, an admin or HR.
pub fn worker(store: &Store, signer: &KeySigner) -> Result<Caller> {
    let register = crate::register_of(store)?;
    let people = load_people_state(store)?;
    let Some(k) = register.get(&signer.key_id).filter(|k| k.kind == "actor" && !k.revoked) else {
        return caller_in(&register, &people, &signer.key_id);
    };
    let actors = crate::actors::load_actors_state(store)?;
    let actor = actors.actors.get(&k.id).filter(|a| !a.off);
    if actor.and_then(|a| a.grant.as_ref()).is_none_or(|g| g.ended || g.until <= now_ms()) {
        return fail(ErrorCode::NotAllowed, "this AI actor has no live grant from the builder behind it; an AI actor has no access of its own");
    }
    if people.builders.get(&k.person).is_some_and(|b| b.off) {
        return fail(ErrorCode::NotAllowed, "the builder behind this AI actor is switched off");
    }
    Ok(Caller { key: k.id.clone(), person: k.person.clone(), owner: false, admin: false, auditor: false, hr: false })
}

pub fn owner_only(store: &Store, signer: &KeySigner, what: &str) -> Result<Caller> {
    let c = caller(store, signer)?;
    if !c.owner {
        return fail(ErrorCode::NotAllowed, format!("{what} is done by the owner"));
    }
    Ok(c)
}

pub fn owner_or_admin(store: &Store, signer: &KeySigner, what: &str) -> Result<Caller> {
    let c = caller(store, signer)?;
    if !c.top() {
        return fail(ErrorCode::NotAllowed, format!("{what} is done by the owner or an admin"));
    }
    Ok(c)
}

/// What one key may read now.
pub struct ReadGate {
    view: Option<AccessView>,
    /// What the live grant of an AI actor opens; `None` for a person, or for all folders.
    reach: Option<Reach>,
    /// The key that reads, and the person when it is the key of a person.
    me: Option<(String, Option<String>)>,
}

/// What a reader may be told of a change, or of one that is offered. Who made it is told with
/// `any`; its reason only with `all`, because a reason speaks of every file of the change. The
/// own changes of the reader are told in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Told {
    pub any: bool,
    pub all: bool,
    /// How many of its files the reader may read.
    pub files: usize,
}

impl ReadGate {
    /// Every path: of a store that limits nobody, and for the program's own work.
    pub fn open() -> Self {
        Self { view: None, reach: None, me: None }
    }

    /// `person`: whom the key `author` belongs to. An AI actor knows as its own only what its
    /// own key signed.
    pub fn told<'a>(&self, author: &str, person: Option<&str>, paths: impl IntoIterator<Item = &'a str>) -> Told {
        let (mut all, mut files) = (0, 0);
        for path in paths {
            all += 1;
            files += usize::from(self.may(path));
        }
        let own = self.me.as_ref().is_some_and(|(key, me)| key == author || (me.is_some() && me.as_deref() == person));
        Told { any: own || files > 0 || all == 0, all: own || files == all, files }
    }

    /// There is no path that this key may read: refused as a whole, before anything is told.
    pub fn check_reads_something(&self) -> Result<()> {
        if self.is_shut() {
            return fail(ErrorCode::NotAllowed, "this AI actor has no live grant from the builder behind it, so its key reads nothing (orchard grant give)");
        }
        if self.view.as_ref().is_some_and(|v| !v.reads_something()) {
            return fail(ErrorCode::NotAllowed, "this key has no right to read anything in this store; the owner gives one (orchard access set)");
        }
        Ok(())
    }

    /// An AI key without a live grant: there is nothing it may read.
    pub fn is_shut(&self) -> bool {
        self.reach.as_ref().is_some_and(Reach::is_empty)
    }

    /// Whether this key may read the store as a whole.
    pub fn reads_whole(&self) -> bool {
        self.reach.is_none() && self.view.as_ref().is_none_or(AccessView::reads_whole)
    }

    pub fn may(&self, path: &str) -> bool {
        self.view.as_ref().is_none_or(|v| v.check(path).read)
            && self.reach.as_ref().is_none_or(|r| r.opens(path))
    }
}

/// What one key may write now: the path rules of the rule book, the write rights of the
/// person, and for an AI actor also what its live grant opens. All must say yes.
pub struct WriteGate {
    person: String,
    view: AccessView,
    reach: Option<Reach>,
    deny: Vec<String>,
    policy: Vec<PolicyEntry>,
    fold: bool,
}

struct PolicyEntry {
    who: String,
    allow: Vec<String>,
    deny: Vec<String>,
}

fn starts(path: &str, prefix: &str, fold: bool) -> bool {
    let case = |t: &str| if fold { t.to_lowercase() } else { t.to_string() };
    let (p, q) = (case(path), case(prefix.strip_suffix('/').unwrap_or(prefix)));
    q.is_empty() || p == q || p.strip_prefix(&q).is_some_and(|rest| rest.starts_with('/'))
}

fn texts(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_list).unwrap_or(&[]).iter().filter_map(Value::as_str).map(ToString::to_string).collect()
}

pub fn write_gate(store: &Store, register: &Register, signer: &KeySigner, rules: &BTreeMap<String, Value>) -> Result<WriteGate> {
    write_gate_of(store, register, &signer.key_id, rules)
}

/// The gate of a key that is not at hand: of the one who offered a change, when its votes are
/// complete.
pub fn write_gate_of(store: &Store, register: &Register, key_id: &str, rules: &BTreeMap<String, Value>) -> Result<WriteGate> {
    let ReadGate { view: Some(view), reach, .. } = read_gate_of(store, key_id)? else {
        return fail(ErrorCode::NotAllowed, "this key is not a live key of this store");
    };
    let entry = |e: &Value| {
        let m = e.as_map()?;
        Some(PolicyEntry { who: m.get("who")?.as_str()?.to_string(), allow: texts(m.get("allow")), deny: texts(m.get("deny")) })
    };
    Ok(WriteGate {
        person: register.person_of(key_id).unwrap_or("").to_string(),
        view,
        reach,
        deny: texts(rules.get("paths.deny")),
        policy: rules.get("policy").and_then(Value::as_list).unwrap_or(&[]).iter().filter_map(entry).collect(),
        fold: rules.get("paths.portable").and_then(Value::as_bool).unwrap_or(true),
    })
}

impl WriteGate {
    pub fn check(&self, path: &str) -> Result<()> {
        if self.deny.iter().any(|p| starts(path, p, true)) {
            return fail(ErrorCode::NotAllowed, format!("nobody may write \"{path}\": the rule book denies that path"));
        }
        let mine: Vec<&PolicyEntry> = self.policy.iter().filter(|e| e.who == "*" || e.who == self.person).collect();
        let denied = mine.iter().any(|e| e.deny.iter().any(|p| starts(path, p, true)));
        let allowed = self.policy.is_empty() || mine.iter().any(|e| e.allow.iter().any(|p| starts(path, p, self.fold)));
        if denied || !allowed {
            return fail(ErrorCode::NotAllowed, format!("the rules of this store do not let {} write \"{path}\"", self.person));
        }
        if !self.view.may_write(path) {
            return fail(ErrorCode::NotAllowed, format!("no write right of this builder covers \"{path}\""));
        }
        if self.reach.as_ref().is_some_and(Reach::is_empty) {
            return fail(ErrorCode::NotAllowed, "this AI actor has no live grant from the builder behind it; an AI actor has no access of its own");
        }
        if self.reach.as_ref().is_some_and(|r| !r.opens(path)) {
            return fail(ErrorCode::NotAllowed, format!("the grant of this AI actor does not cover \"{path}\""));
        }
        Ok(())
    }
}

/// Whether the store limits who reads what: a right was set, or something is restricted.
pub fn limits_readers(store: &Store) -> Result<bool> {
    Ok(crate::rights::rights_set_flag(store)? || !crate::rights::restricted_list(store, false)?.is_empty())
}

/// The gate for this key. Without a key: open only while the store limits nobody, since then
/// whoever holds the store folder reads all of it anyway.
pub fn read_gate(store: &Store, signer: Option<&KeySigner>) -> Result<ReadGate> {
    let Some(signer) = signer else {
        if limits_readers(store)? {
            return fail(
                ErrorCode::NotAllowed,
                "this store has rights to read; name your key (--key or ORCHARD_KEY), so that Orchard knows what you may read",
            );
        }
        return Ok(ReadGate::open());
    };
    read_gate_of(store, &signer.key_id)
}

/// The gate of a key that is not at hand, such as the one that signed a request to a server.
pub fn read_gate_of(store: &Store, key_id: &str) -> Result<ReadGate> {
    let register = crate::register_of(store)?;
    let Some(k) = register.get(key_id).filter(|k| !k.revoked) else {
        return fail(ErrorCode::NotAllowed, "this key is not a live key of this store");
    };
    let mut reach = None;
    if k.kind == "actor" {
        let actors = crate::actors::load_actors_state(store)?;
        let grant = actors.actors.get(&k.id).filter(|a| !a.off).and_then(|a| a.grant.as_ref());
        // Without a live grant an AI key reads nothing at all, whether or not it was ever
        // tied to an actor definition.
        reach = match grant.filter(|g| !g.ended && g.until > now_ms()) {
            Some(g) => g.reach(),
            None => Some(Reach::default()),
        };
    }
    // What was shared with a person is for that person, not for their AI.
    let view = if k.kind == "actor" { own_view(store, &register, &k.person)? } else { access_view(store, &register, &k.person)? };
    if view.is_off() {
        return fail(ErrorCode::NotAllowed, "this builder is switched off");
    }
    let person = (k.kind == "person" && !k.person.is_empty()).then(|| k.person.clone());
    Ok(ReadGate { view: Some(view), reach, me: Some((k.id.clone(), person)) })
}
