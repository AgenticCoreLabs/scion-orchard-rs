//! The admin log: one row for each act that the owner and the auditor are told about. It holds
//! facts (ids, numbers, words of the program) and never a text that somebody typed. The rows
//! are those of `src/truth/admin-rows.mjs` of the JavaScript version.

use crate::enc::{decode, encode, Value};
use crate::errors::Result;
use crate::hash::{id_from_bytes, id_to_bytes, is_id, Domain};
use crate::records::SqliteRecords;
use crate::store::Store;

pub const ADMIN_LOG: &str = "admin";
const ADMIN_FORMAT: i64 = 1;

/// A fact of a row: an id is kept as its bytes, any other word as it is.
pub fn fact(text: &str) -> Value {
    match id_to_bytes(text, None) {
        Ok(b) if is_id(text, None) => Value::Bytes(b),
        _ => Value::Text(text.to_string()),
    }
}

/// Writes one row. `alerts`: the kinds of what the owner and the auditor are told with it.
/// Call it inside the step that writes the act itself, so that no act is without its row.
pub fn log_act(store: &Store, act: &str, time: i64, by: &[&str], about: &[(&str, Value)], alerts: &[&str]) -> Result<()> {
    log_row(&store.records, act, time, by, about, alerts)
}

pub(crate) fn log_row(records: &SqliteRecords, act: &str, time: i64, by: &[&str], about: &[(&str, Value)], alerts: &[&str]) -> Result<()> {
    let keys = by.iter().map(|k| Ok(Value::Bytes(id_to_bytes(k, Some(Domain::Key))?))).collect::<Result<Vec<_>>>()?;
    let facts = about.iter().filter(|(_, v)| *v != Value::Null).map(|(k, v)| ((*k).to_string(), v.clone())).collect();
    let words = |list: &[&str]| Value::List(list.iter().map(|w| Value::Text((*w).to_string())).collect());
    let to: &[&str] = if alerts.is_empty() { &[] } else { &["auditor", "owner"] };
    let row = encode(&Value::List(vec![
        Value::Int(ADMIN_FORMAT),
        Value::Text(act.to_string()),
        Value::Int(time),
        Value::List(keys),
        Value::Map(facts),
        words(alerts),
        words(to),
    ]))?;
    records.append(ADMIN_LOG, act, &row)?;
    Ok(())
}

/// A row that somebody is told about.
#[derive(Debug, Clone)]
pub struct AlertRow {
    pub seq: i64,
    pub act: String,
    pub time: i64,
    /// The keys that signed the act.
    pub by: Vec<String>,
    /// The first id among its facts, such as the change of an emergency repair.
    pub about: Option<String>,
    pub alerts: Vec<String>,
}

/// The rows that tell one of these roles ("owner", "auditor", "admins"), oldest first.
pub fn alert_rows(store: &Store, roles: &[&str]) -> Result<Vec<AlertRow>> {
    let mut out = Vec::new();
    let mut after = 0;
    loop {
        let rows = store.records.range(ADMIN_LOG, after, 1000)?;
        let Some(last) = rows.last() else { return Ok(out) };
        after = last.seq;
        for row in &rows {
            out.extend(alert_of(row.seq, &decode(&row.body)?, roles));
        }
    }
}

fn alert_of(seq: i64, row: &Value, roles: &[&str]) -> Option<AlertRow> {
    let [_, act, time, by, about, alerts, to] = row.as_list()? else { return None };
    let words = |v: &Value| v.as_list().unwrap_or_default().iter().filter_map(|w| w.as_str().map(String::from)).collect::<Vec<_>>();
    let id = |v: &Value| v.as_bytes().and_then(|b| id_from_bytes(b, None).ok());
    let alerts = words(alerts);
    if alerts.is_empty() || !words(to).iter().any(|t| roles.contains(&t.as_str())) {
        return None;
    }
    Some(AlertRow {
        seq,
        act: act.as_str()?.to_string(),
        time: time.as_i64()?,
        by: by.as_list()?.iter().filter_map(id).collect(),
        about: about.as_map()?.values().find_map(id),
        alerts,
    })
}
