use std::collections::BTreeMap;

use orchard_core::errors::Result;
use orchard_core::records::SqliteRecords;
use orchard_core::refs::decode_ref;
use orchard_core::store::Store;
use orchard_core::tree::FlatFile;

#[derive(Debug, Clone, serde::Serialize)]
pub struct NamedRef {
    pub name: String,
    pub target: Option<String>,
    pub moves: i64,
}

pub fn list_all_refs(records: &SqliteRecords) -> Result<Vec<NamedRef>> {
    let rows = records.keys("refs", "", None)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let rv = decode_ref(&row.value)?;
        out.push(NamedRef {
            name: row.key,
            target: rv.target,
            moves: rv.moves,
        });
    }
    Ok(out)
}

/// The newest change of a line and its files. A store that was just cloned or fetched has no
/// list of them yet: then it is worked out from the changes.
pub fn head_files(store: &Store, line: &str) -> Result<(Option<String>, BTreeMap<String, FlatFile>)> {
    let head = store.records.get("refs", line)?.map(|(raw, _)| decode_ref(&raw)).transpose()?.and_then(|r| r.target);
    let files = store.files_at(head.as_deref())?;
    Ok((head, files))
}
