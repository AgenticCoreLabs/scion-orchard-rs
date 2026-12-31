use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain, ZERO_CHAIN};
use crate::keys::{key_id_of, verify_signature, KeySigner};
use crate::records::SqliteRecords;
use std::collections::BTreeMap;

pub const KEY_EVENT_FORMAT: u64 = 1;

#[derive(Debug, Clone)]
pub struct RegisteredKey {
    pub id: String,
    pub public_key: [u8; 32],
    pub name: String,
    pub kind: String,
    pub person: String,
    pub roles: Vec<String>,
    pub rights: Vec<String>,
    pub vault: Option<[u8; 32]>,
    pub revoked: bool,
    /// The persons whose keys signed for this key: who registered it.
    pub by: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Register {
    pub store_id: String,
    pub owner: String,
    pub past_owners: Vec<String>,
    pub keys: BTreeMap<String, RegisteredKey>,
}

impl Register {
    pub fn new(store_id: &str, owner_public: &[u8; 32]) -> Result<Self> {
        let owner_id = key_id_of(owner_public)?;
        let mut keys = BTreeMap::new();
        keys.insert(
            owner_id.clone(),
            RegisteredKey {
                id: owner_id.clone(),
                public_key: *owner_public,
                name: "owner".to_string(),
                kind: "person".to_string(),
                person: "owner".to_string(),
                roles: vec!["owner".to_string()],
                rights: Vec::new(),
                vault: None,
                revoked: false,
                by: Vec::new(),
            },
        );
        Ok(Self {
            store_id: store_id.to_string(),
            past_owners: vec![owner_id.clone()],
            owner: owner_id,
            keys,
        })
    }

    pub fn get(&self, key_id: &str) -> Option<&RegisteredKey> {
        self.keys.get(key_id)
    }

    pub fn person_of(&self, key_id: &str) -> Option<&str> {
        self.keys.get(key_id).map(|k| k.person.as_str())
    }

    /// The name of the AI actor that holds this key. Nothing for a person or a machine.
    pub fn actor_of(&self, key_id: &str) -> Option<&str> {
        self.keys.get(key_id).filter(|k| k.kind == "actor").map(|k| k.name.as_str())
    }

    pub fn is_owner(&self, key_id: &str) -> bool {
        self.owner == key_id && self.keys.get(key_id).is_some_and(|k| !k.revoked)
    }

    /// The persons with a live key of their own that passes the test.
    pub fn persons_with(&self, test: impl Fn(&RegisteredKey) -> bool) -> std::collections::BTreeSet<String> {
        self.keys.values().filter(|k| !k.revoked && k.kind == "person" && test(k)).map(|k| k.person.clone()).collect()
    }

    /// The persons who hold a right.
    pub fn holders(&self, right: &str) -> std::collections::BTreeSet<String> {
        self.persons_with(|k| k.rights.iter().any(|r| r == right))
    }

    /// The persons whose vote never counts on what this machine key proposed: those who
    /// registered it without a signature of the person it is named for.
    pub fn registrars_of(&self, key_id: &str) -> &[String] {
        match self.keys.get(key_id) {
            Some(k) if k.kind == "machine" && !k.by.contains(&k.person) => &k.by,
            _ => &[],
        }
    }
}

const SPARE_RIGHT: &str = "spare-owner";

/// A use of the emergency path: what one admin took from another, until it is given back.
struct Take {
    key: String,
    roles: Vec<String>,
    rights: Vec<String>,
    by: String,
    back: bool,
}

fn end_spares(reg: &mut Register) {
    for k in reg.keys.values_mut() {
        if k.rights.iter().any(|r| r == SPARE_RIGHT) {
            k.revoked = true;
        }
    }
}

fn words(body: &BTreeMap<String, Value>, name: &str) -> Vec<String> {
    let list = body.get(name).and_then(Value::as_list).unwrap_or_default();
    list.iter().filter_map(Value::as_str).map(ToString::to_string).collect()
}

fn note_take(takes: &mut Vec<Take>, reg: &Register, body: &BTreeMap<String, Value>, target: &str, signers: &[String]) {
    let Some(k) = reg.keys.get(target) else { return };
    match body.get("route").and_then(Value::as_str) {
        Some("emergency") => {
            let (roles, rights) = (words(body, "roles"), words(body, "rights"));
            takes.push(Take {
                key: target.to_string(),
                roles: k.roles.iter().filter(|r| *r != "owner" && !roles.contains(r)).cloned().collect(),
                rights: k.rights.iter().filter(|r| !rights.contains(r)).cloned().collect(),
                by: signers.first().and_then(|s| reg.person_of(s)).unwrap_or("").to_string(),
                back: false,
            });
        }
        Some("give-back") => {
            let n = body.get("take").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok());
            if let Some(t) = n.and_then(|n| takes.get_mut(n)) {
                t.back = true;
            }
        }
        _ => {}
    }
}

/// May these keys, not all of them the owner's, sign this event? `Err` says why not.
/// The rules of `judge` in `src/truth/registry.mjs` of the JavaScript version.
/// `strict`: a new event is judged by all of them. A row that stands already is read with one
/// rule less, because older versions of this program let the owner alone add any admin.
fn judge_key_event(
    reg: &Register,
    takes: &[Take],
    kind: &str,
    body: &BTreeMap<String, Value>,
    signers: &[String],
    owner_signed: bool,
    strict: bool,
) -> std::result::Result<(), &'static str> {
    let people: Vec<&RegisteredKey> = signers.iter().filter_map(|s| reg.keys.get(s)).collect();
    if people.is_empty() {
        return Err("a key event must be signed");
    }
    if people.iter().any(|k| k.kind != "person") {
        return Err("only a person's own key can sign for the key register");
    }
    let has = |list: &[String], word: &str| list.iter().any(|r| r == word);
    let target = body
        .get("id")
        .and_then(Value::as_bytes)
        .and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok())
        .and_then(|id| reg.keys.get(&id));
    if people.iter().any(|k| has(&k.rights, SPARE_RIGHT)) {
        let revokes_owner = kind == "revoke" && target.is_some_and(|t| t.id == reg.owner && !t.revoked);
        return if revokes_owner && people.len() == 1 {
            Ok(())
        } else {
            Err("the spare owner key signs no key event but the revoke of the owner key")
        };
    }
    if kind == "owner" {
        return if owner_signed { Ok(()) } else { Err("only the owner can hand the store over") };
    }
    let admins: std::collections::BTreeSet<&str> =
        people.iter().filter(|k| has(&k.roles, "admin")).map(|k| k.person.as_str()).collect();
    let strong = owner_signed || admins.len() >= 2;
    let (roles, rights) = (words(body, "roles"), words(body, "rights"));
    let high = |list: &[String]| has(list, "admin") || has(list, "auditor");
    let owner_person = reg.person_of(&reg.owner);
    // A change of an admin or the auditor: two admins who are not the owner, or the owner
    // with one of them, or the owner alone while the store has fewer than two admins.
    let others = admins.iter().filter(|p| Some(**p) != owner_person).count();
    let live_admins: std::collections::BTreeSet<&str> = reg
        .keys
        .values()
        .filter(|k| !k.revoked && k.kind == "person" && has(&k.roles, "admin"))
        .map(|k| k.person.as_str())
        .collect();
    let enough = others >= 2 || (owner_signed && (!strict || others >= 1 || live_admins.len() < 2));
    const TWO: &str = "this act needs two different admins (or, in an emergency, the owner and one admin who is another person)";
    let holds = |person: &str, role: &str, but: Option<&str>| {
        reg.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == person && Some(k.id.as_str()) != but && has(&k.roles, role))
    };
    let mixed = |person: &str, but: Option<&str>| {
        (has(&roles, "admin") && (has(&roles, "auditor") || holds(person, "auditor", but))) || (has(&roles, "auditor") && holds(person, "admin", but))
    };
    const MIXED: &str = "one person cannot be admin and auditor";
    if kind == "add" {
        let person = body.get("person").and_then(Value::as_str).unwrap_or("");
        let key_kind = body.get("kind").and_then(Value::as_str).unwrap_or("person");
        let known = reg.keys.values().any(|k| !k.revoked && k.kind == "person" && k.person == person);
        if strict && has(&rights, SPARE_RIGHT) {
            let shape = key_kind == "person" && roles.is_empty() && rights.len() == 1 && Some(person) == owner_person;
            return if shape && owner_signed && people.len() == 1 {
                Ok(())
            } else {
                Err("the spare owner key is registered by the owner key alone, with no role and no other right")
            };
        }
        if strict {
            let id = body.get("key").and_then(Value::as_bytes).and_then(|b| key_id_of(b).ok());
            if id.is_some_and(|id| reg.keys.contains_key(&id)) {
                return Err("this key is registered already; a revoked key is never registered again");
            }
            if key_kind != "person" && !roles.is_empty() {
                return Err("only a person's own key can hold a role");
            }
            if key_kind != "person" && !known && !(key_kind == "machine" && owner_signed) {
                return Err("an AI actor or a machine needs a person of this store who answers for it");
            }
            if known && !owner_signed && !people.iter().any(|k| k.person == person) {
                return Err("a further key in the name of a person needs the owner's signature, or that person's");
            }
            if mixed(person, None) {
                return Err(MIXED);
            }
        }
        if high(&roles) && !enough {
            return Err(TWO);
        }
        if strong {
            return Ok(());
        }
        if !known || !people.iter().any(|k| k.person == person) {
            return Err("a new person is added by the owner, or by two different admins");
        }
        if admins.is_empty() || !roles.is_empty() || !rights.is_empty() {
            return Err("this key is added by the owner, or by two different admins");
        }
        return Ok(());
    }
    let target = target.ok_or("there is no such key in the register")?;
    if kind == "revoke" && target.id == reg.owner {
        return Err("the owner key is revoked only by the spare owner key");
    }
    if has(&target.rights, SPARE_RIGHT) && !target.revoked {
        let two = admins.len() >= 2 && !owner_signed && people.iter().all(|k| has(&k.roles, "admin") && Some(k.person.as_str()) != owner_person);
        return if kind == "revoke" && two { Ok(()) } else { Err("the spare owner key is revoked by two admins together, who are not the owner") };
    }
    if rights.iter().any(|r| r == SPARE_RIGHT) {
        return Err("the right spare-owner is given only by registering a spare owner key");
    }
    if kind == "set" {
        if let Some(route) = body.get("route").and_then(Value::as_str) {
            if route == "review" && (!owner_signed || target.id == reg.owner) {
                return Err("a removal by a regular review of the admins or the auditor is signed by the owner key, about another key");
            }
            // (The owner key alone gives and takes the reviewer role; anybody else by the rules below.)
            let role = |k: &RegisteredKey| k.roles.iter().filter(|r| *r != "owner" && *r != "reviewer").cloned().collect::<std::collections::BTreeSet<_>>();
            let plain = roles.iter().filter(|r| *r != "reviewer").cloned().collect::<std::collections::BTreeSet<_>>();
            if owner_signed && people.len() == 1 && (route == "reviewer-give" || route == "reviewer-take") {
                let same = plain == role(target) && rights == target.rights && roles.iter().any(|r| r == "reviewer") == (route == "reviewer-give");
                return if same && !target.revoked && target.kind == "person" { Ok(()) } else { Err("this way gives or takes the reviewer role and changes nothing else") };
            }
            return judge_route(takes, route, body, &people, target, &roles, &rights);
        }
    }
    if strict && kind == "set" && has(&roles, "reviewer") != has(&target.roles, "reviewer") && (has(&roles, "reviewer") || !people.iter().all(|k| k.person == target.person)) {
        return Err("the reviewer role is given and taken with its own commands (orchard register reviewer-give, orchard register reviewer-take), never as a bare key change");
    }
    let takes_only = roles.iter().all(|r| target.roles.contains(r)) && rights.iter().all(|r| target.rights.contains(r));
    if target.id != reg.owner && !target.revoked && (kind == "revoke" || takes_only) && people.iter().all(|k| k.person == target.person) {
        return Ok(());
    }
    if strict && kind == "set" && mixed(&target.person, Some(&target.id)) {
        return Err(MIXED);
    }
    if (high(&target.roles) || (kind == "set" && high(&roles))) && !enough {
        return Err(TWO);
    }
    if strong {
        return Ok(());
    }
    if admins.is_empty() {
        return Err("the key register is changed by the owner or an admin");
    }
    if kind == "revoke" && !target.rights.is_empty() {
        return Err("a key that holds a right is revoked by the owner, or by two different admins");
    }
    if kind == "set" && !takes_only {
        return Err("a role or a right is given by the owner, or by two different admins");
    }
    Ok(())
}

/// The ways of a "set" that one admin signs. The owner's own are not judged here.
fn judge_route(
    takes: &[Take],
    route: &str,
    body: &BTreeMap<String, Value>,
    people: &[&RegisteredKey],
    target: &RegisteredKey,
    roles: &[String],
    rights: &[String],
) -> std::result::Result<(), &'static str> {
    if route == "review" {
        // (That it is the key of the owner who signs is checked where the event is judged.)
        let only_takes = roles.iter().all(|r| target.roles.contains(r)) && rights.iter().all(|r| target.rights.contains(r));
        let takes = target.roles.iter().any(|r| (r == "admin" || r == "auditor") && !roles.contains(r));
        return if people.len() == 1 && !target.revoked && only_takes && takes {
            Ok(())
        } else {
            Err("a removal by a review of the admins or the auditor takes that role and gives nothing")
        };
    }
    let is_admin = |k: &RegisteredKey| k.roles.iter().any(|r| r == "admin");
    let old: Vec<&String> = target.roles.iter().filter(|r| *r != "owner").collect();
    let sorted = |mut list: Vec<String>| {
        list.sort();
        list.dedup();
        list
    };
    let (now_roles, now_rights) = (sorted(roles.to_vec()), sorted(rights.to_vec()));
    if target.revoked || !people.iter().all(|k| is_admin(k)) {
        return Err("this way of a key change is signed by an admin, about a live key");
    }
    if route == "reviewer-give" || route == "reviewer-take" {
        let mut want: Vec<String> = old.iter().filter(|r| **r != "reviewer").map(|r| r.to_string()).collect();
        let persons: std::collections::BTreeSet<&str> = people.iter().map(|k| k.person.as_str()).collect();
        let enough = if route == "reviewer-give" {
            want.push("reviewer".to_string());
            persons.len() >= 2
        } else {
            people.len() == 1
        };
        let same = sorted(want) == now_roles && sorted(target.rights.clone()) == now_rights;
        return if enough && same && target.kind == "person" { Ok(()) } else { Err("this way gives or takes the reviewer role and changes nothing else") };
    }
    let signer = match people {
        [one] => *one,
        _ => return Err("an emergency use is signed by one key alone"),
    };
    if signer.person == target.person {
        return Err("your own key you narrow alone, without the emergency path");
    }
    if route == "give-back" {
        let n = body.get("take").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok());
        let t = n.and_then(|n| takes.get(n)).filter(|t| !t.back && t.key == target.id && t.by != signer.person);
        let t = t.ok_or("there is no emergency use that this admin may give back")?;
        let want_roles: Vec<String> = old.iter().map(|r| r.to_string()).chain(t.roles.iter().cloned()).collect();
        let want_rights: Vec<String> = target.rights.iter().chain(t.rights.iter()).cloned().collect();
        let same = sorted(want_roles) == now_roles && sorted(want_rights) == now_rights;
        return if same { Ok(()) } else { Err("a give-back gives back exactly what the emergency use took") };
    }
    if route == "emergency" {
        let only_takes = roles.iter().all(|r| old.contains(&r)) && rights.iter().all(|r| target.rights.contains(r));
        let takes_auditor = old.iter().any(|r| **r == "auditor") && !roles.iter().any(|r| r == "auditor");
        return if only_takes && !takes_auditor && target.kind == "person" && is_admin(target) {
            Ok(())
        } else {
            Err("the emergency path only takes the admin role or a right from the key of another admin")
        };
    }
    Err("this way of a key change is signed by the owner key")
}

pub fn load_checked_register(
    records: &SqliteRecords,
    store_id: &str,
    owner_public: &[u8; 32],
) -> Result<Register> {
    load_register_at(records, store_id, owner_public, i64::MAX)
}

/// The register as it was at this time.
pub fn load_register_at(records: &SqliteRecords, store_id: &str, owner_public: &[u8; 32], until: i64) -> Result<Register> {
    Ok(load_register_and_takes(records, store_id, owner_public, until)?.0)
}

/// Judges a new key event by the full rules and writes it. Nothing is written on a refusal, so
/// a request that is not allowed can never leave a register that no longer checks.
pub fn append_checked_key_event(
    records: &SqliteRecords,
    store_id: &str,
    owner_public: &[u8; 32],
    signers: &[&KeySigner],
    kind: &str,
    body: BTreeMap<String, Value>,
    time: i64,
) -> Result<i64> {
    let (reg, takes) = load_register_and_takes(records, store_id, owner_public, i64::MAX)?;
    let mut ids: Vec<String> = Vec::new();
    for s in signers {
        if reg.get(&s.key_id).is_none_or(|k| k.revoked) {
            return fail(ErrorCode::NotAllowed, format!("the key {} is not a live key of this store", s.key_id));
        }
        if ids.contains(&s.key_id) {
            return fail(ErrorCode::Usage, "the same key signs only once");
        }
        ids.push(s.key_id.clone());
    }
    let owner_signed = ids.contains(&reg.owner);
    if let Err(why) = judge_key_event(&reg, &takes, kind, &body, &ids, owner_signed, true) {
        return fail(ErrorCode::NotAllowed, why);
    }
    append_key_event_multi(records, store_id, signers, kind, body, time)
}

fn load_register_and_takes(
    records: &SqliteRecords,
    store_id: &str,
    owner_public: &[u8; 32],
    until: i64,
) -> Result<(Register, Vec<Take>)> {
    let mut reg = Register::new(store_id, owner_public)?;
    let mut takes: Vec<Take> = Vec::new();
    let mut prev_chain = ZERO_CHAIN;
    let mut after = 0i64;
    loop {
        let rows = records.range("keys", after, 500)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            after = row.seq;
            let v = decode(&row.body)?;
            let parts = v.as_list().filter(|l| l.len() == 5).ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "key event is not readable")
            })?;
            let fmt = parts[0].as_u64().ok_or_else(|| {
                OrchardError::new(ErrorCode::Damaged, "key event has no format")
            })?;
            if fmt > KEY_EVENT_FORMAT {
                return fail(
                    ErrorCode::BadFormat,
                    format!("key event has format {fmt}"),
                );
            }
            let kind = parts[1]
                .as_str()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event kind invalid"))?;
            let body = parts[2]
                .as_map()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event body invalid"))?;
            let sigs = parts[3]
                .as_list()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event sigs invalid"))?;
            let time = parts[4]
                .as_i64()
                .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "key event time invalid"))?;
            if time > until {
                return Ok((reg, takes));
            }

            let sign_payload = encode(&Value::List(vec![
                Value::Text("key-event".to_string()),
                Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
                Value::Bytes(prev_chain.to_vec()),
                Value::Text(kind.to_string()),
                Value::Map(body.clone()),
                Value::Int(time),
            ]))?;

            let mut owner_sigs = 0usize;
            let mut signers: Vec<String> = Vec::new();
            for sig_item in sigs {
                let pair = sig_item.as_list().filter(|p| p.len() == 2).ok_or_else(|| {
                    OrchardError::new(ErrorCode::Damaged, "key event signature pair invalid")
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
                let Some(signer_key) = reg.get(&signer_id) else {
                    return fail(
                        ErrorCode::Damaged,
                        format!("key event row {} signed by unknown key {signer_id}", row.seq),
                    );
                };
                if signer_key.revoked
                    || !verify_signature(&signer_key.public_key, &sign_payload, sig_bytes)
                {
                    return fail(
                        ErrorCode::Damaged,
                        format!("key event row {} has an invalid or revoked signature", row.seq),
                    );
                }
                let is_owner = signer_id == reg.owner
                    || signer_key.roles.iter().any(|r| r == "owner")
                    || (kind == "owner"
                        && signer_key
                            .rights
                            .iter()
                            .any(|r| r == "spare-owner" || r == "handover-target"));
                if is_owner {
                    owner_sigs += 1;
                }
                if !signers.contains(&signer_id) {
                    signers.push(signer_id);
                }
            }
            // The owner alone may, as before. Everybody else is judged by the same rules as in
            // the JavaScript version (`judge` in src/truth/registry.mjs).
            if owner_sigs < signers.len().max(1) {
                if let Err(why) = judge_key_event(&reg, &takes, kind, body, &signers, owner_sigs > 0, false) {
                    return fail(
                        ErrorCode::Damaged,
                        format!("key event row {} has an unauthorized signature: {why}", row.seq),
                    );
                }
            }

            match kind {
                "add" => {
                    let pub_slice = body
                        .get("key")
                        .and_then(Value::as_bytes)
                        .filter(|b| b.len() == 32)
                        .ok_or_else(|| {
                            OrchardError::new(ErrorCode::Damaged, "key add missing 32-byte key")
                        })?;
                    let mut pub_key = [0u8; 32];
                    pub_key.copy_from_slice(pub_slice);
                    let id = key_id_of(&pub_key)?;
                    let name = body
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let kkind = body
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("person")
                        .to_string();
                    let person = body
                        .get("person")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let roles = body
                        .get("roles")
                        .and_then(Value::as_list)
                        .map(|l| {
                            l.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let rights: Vec<String> = body
                        .get("rights")
                        .and_then(Value::as_list)
                        .map(|l| {
                            l.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let vault = body.get("vault").and_then(Value::as_bytes).and_then(|b| {
                        let arr: [u8; 32] = b.try_into().ok()?;
                        Some(arr)
                    });
                    // A store has one spare owner key: a new one replaces the one before it.
                    if rights.iter().any(|r| r == SPARE_RIGHT) {
                        end_spares(&mut reg);
                    }
                    // A revoked key stays revoked, also when it is added once more.
                    let revoked = reg.keys.get(&id).is_some_and(|k| k.revoked);
                    let by: std::collections::BTreeSet<String> =
                        signers.iter().filter_map(|s| reg.person_of(s)).map(ToString::to_string).collect();
                    reg.keys.insert(
                        id.clone(),
                        RegisteredKey {
                            id,
                            public_key: pub_key,
                            name,
                            kind: kkind,
                            person,
                            roles,
                            rights,
                            vault,
                            revoked,
                            by: by.into_iter().collect(),
                        },
                    );
                }
                "set" => {
                    let target_id = id_from_bytes(
                        body.get("id")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "set missing id"))?,
                        Some(Domain::Key),
                    )?;
                    note_take(&mut takes, &reg, body, &target_id, &signers);
                    let owner_word = target_id == reg.owner;
                    if let Some(entry) = reg.keys.get_mut(&target_id) {
                        if let Some(roles) = body.get("roles").and_then(Value::as_list) {
                            entry.roles = roles
                                .iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect();
                            if owner_word && !entry.roles.iter().any(|r| r == "owner") {
                                entry.roles.push("owner".to_string());
                            }
                        }
                        if let Some(rights) = body.get("rights").and_then(Value::as_list) {
                            entry.rights = rights
                                .iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect();
                        }
                    }
                }
                "revoke" => {
                    let target_id = id_from_bytes(
                        body.get("id")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| {
                                OrchardError::new(ErrorCode::Damaged, "revoke missing id")
                            })?,
                        Some(Domain::Key),
                    )?;
                    if let Some(entry) = reg.keys.get_mut(&target_id) {
                        entry.revoked = true;
                    }
                }
                "owner" => {
                    let new_owner = id_from_bytes(
                        body.get("key")
                            .and_then(Value::as_bytes)
                            .ok_or_else(|| {
                                OrchardError::new(ErrorCode::Damaged, "owner event missing key")
                            })?,
                        Some(Domain::Key),
                    )?;
                    // The spare is the spare of ONE owner key: it ends with that owner.
                    end_spares(&mut reg);
                    if let Some(old) = reg.keys.get_mut(&reg.owner) {
                        old.roles.retain(|r| r != "owner");
                    }
                    if let Some(new_k) = reg.keys.get_mut(&new_owner) {
                        if !new_k.roles.iter().any(|r| r == "owner") {
                            new_k.roles.push("owner".to_string());
                        }
                    }
                    if !reg.past_owners.iter().any(|o| o == &reg.owner) {
                        reg.past_owners.push(reg.owner.clone());
                    }
                    if !reg.past_owners.iter().any(|o| o == &new_owner) {
                        reg.past_owners.push(new_owner.clone());
                    }
                    reg.owner = new_owner;
                }
                _ => {
                    return fail(
                        ErrorCode::Damaged,
                        format!("unknown key event kind \"{kind}\""),
                    )
                }
            }
            prev_chain = row.chain;
        }
    }
    Ok((reg, takes))
}

/// Since when each key holds this role.
pub fn role_since(records: &SqliteRecords, role: &str) -> Result<BTreeMap<String, i64>> {
    let mut since = BTreeMap::new();
    let mut after = 0i64;
    loop {
        let rows = records.range("keys", after, 500)?;
        let Some(last) = rows.last() else { return Ok(since) };
        after = last.seq;
        for row in &rows {
            let v = decode(&row.body)?;
            let Some([_, kind, body, _, time]) = v.as_list() else { continue };
            let (Some(kind), Some(body), Some(time)) = (kind.as_str(), body.as_map(), time.as_i64()) else { continue };
            let id = match kind {
                "add" => body.get("key").and_then(Value::as_bytes).and_then(|b| key_id_of(b).ok()),
                "set" => body.get("id").and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok()),
                _ => None,
            };
            let Some(id) = id else { continue };
            if words(body, "roles").iter().any(|r| r == role) {
                since.entry(id).or_insert(time);
            } else {
                since.remove(&id);
            }
        }
    }
}

pub fn append_key_event_multi(
    records: &SqliteRecords,
    store_id: &str,
    signers: &[&KeySigner],
    kind: &str,
    body: BTreeMap<String, Value>,
    time: i64,
) -> Result<i64> {
    if signers.is_empty() {
        return fail(ErrorCode::Usage, "at least one signer is required");
    }
    let head = records.head("keys")?;
    let sign_payload = encode(&Value::List(vec![
        Value::Text("key-event".to_string()),
        Value::Bytes(id_to_bytes(store_id, Some(Domain::Record))?),
        Value::Bytes(head.chain.to_vec()),
        Value::Text(kind.to_string()),
        Value::Map(body.clone()),
        Value::Int(time),
    ]))?;
    let mut sig_vals = Vec::with_capacity(signers.len());
    for signer in signers {
        let sig = signer.sign(&sign_payload);
        sig_vals.push(Value::List(vec![
            Value::Bytes(id_to_bytes(&signer.key_id, Some(Domain::Key))?),
            Value::Bytes(sig.to_vec()),
        ]));
    }
    let event_bytes = encode(&Value::List(vec![
        Value::Int(KEY_EVENT_FORMAT as i64),
        Value::Text(kind.to_string()),
        Value::Map(body),
        Value::List(sig_vals),
        Value::Int(time),
    ]))?;
    let next_seq = head.seq + 1;
    let res = records.append("keys", &next_seq.to_string(), &event_bytes)?;
    Ok(res.seq)
}

pub fn append_key_event(
    records: &SqliteRecords,
    store_id: &str,
    signer: &KeySigner,
    kind: &str,
    body: BTreeMap<String, Value>,
    time: i64,
) -> Result<i64> {
    append_key_event_multi(records, store_id, &[signer], kind, body, time)
}
