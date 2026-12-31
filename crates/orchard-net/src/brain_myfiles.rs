use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::now_ms;
use orchard_core::store::Store;
use orchard_governance::gate::{read_gate, ReadGate};
use orchard_graph::types::GraphSnapshot;
use orchard_graph::{build_context, ensure_graph, explain_node};
use orchard_vcs::checks::unsafe_here;
use orchard_vcs::door::check_open_without_key;
use orchard_vcs::ignore::Follow;
use orchard_vcs::work::{read_folder_as, ReadOptions};
use serde::Serialize;

use crate::util::head_files;

#[derive(Debug, Clone, Serialize)]
pub struct MyFileEntry {
    pub path: String,
    pub id: String,
    pub size: usize,
    pub line: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreLinkPair {
    pub path_a: String,
    pub path_b: String,
    pub shared_name: String,
}

/// The graph of a line, cut down to the files the key may read, as every other door does it.
fn readable_graph(store: &Store, signer: Option<&KeySigner>, line: &str) -> Result<GraphSnapshot> {
    check_open_without_key(store, signer, line)?;
    let gate = read_gate(store, signer)?;
    let mut snap = ensure_graph(store, line)?;
    snap.keep_paths(&|p| gate.may(p));
    Ok(snap)
}

/// Single-store brain explanation combining piece details, links, and context.
pub fn brain_explain(store: &Store, signer: Option<&KeySigner>, piece_query: &str, line: &str) -> Result<serde_json::Value> {
    let snap = readable_graph(store, signer, line)?;
    let exp = explain_node(&snap, piece_query)?;
    serde_json::to_value(exp)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("serialize: {e}")))
}

/// Token-budgeted context assembly for a piece.
pub fn brain_context(
    store: &Store,
    signer: Option<&KeySigner>,
    piece_query: &str,
    line: &str,
    budget: usize,
) -> Result<serde_json::Value> {
    let snap = readable_graph(store, signer, line)?;
    let ctx = build_context(store, &snap, &[piece_query.to_string()], Some(budget))?;
    serde_json::to_value(ctx)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("serialize: {e}")))
}

/// Finds shared symbol/piece names across two stores (`store links <first> <second>`), in the
/// files of each that the key may read.
pub fn store_links(first_dir: &Path, second_dir: &Path, signer: Option<&KeySigner>) -> Result<Vec<StoreLinkPair>> {
    // Not read-only: the map of a store is built on its first use and kept beside it.
    let s1 = Store::open(first_dir, false)?;
    let s2 = Store::open(second_dir, false)?;
    let g1 = readable_graph(&s1, signer, "main")?;
    let g2 = readable_graph(&s2, signer, "main")?;

    let mut names2: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in g2.nodes.values() {
        if p.name.len() >= 3 {
            names2.entry(p.name.clone()).or_default().push(p.path.clone());
        }
    }

    let mut seen = BTreeSet::new();
    let mut pairs = Vec::new();
    for p1 in g1.nodes.values() {
        if let Some(paths2) = names2.get(&p1.name) {
            for p2 in paths2 {
                let key = (p1.path.clone(), p2.clone(), p1.name.clone());
                if seen.insert(key) {
                    pairs.push(StoreLinkPair {
                        path_a: p1.path.clone(),
                        path_b: p2.clone(),
                        shared_name: p1.name.clone(),
                    });
                }
            }
        }
    }
    Ok(pairs)
}

/// Lists files in the store's line (`myfiles [--all]`).
pub fn myfiles_list(store: &Store, line: &str, show_all: bool) -> Result<Vec<MyFileEntry>> {
    myfiles_list_for(store, line, show_all, &ReadGate::open())
}

/// Only the files that the reader may read.
pub fn myfiles_list_for(store: &Store, line: &str, show_all: bool, gate: &ReadGate) -> Result<Vec<MyFileEntry>> {
    let (_, files) = head_files(store, line)?;
    let mut out = Vec::new();
    for (path, entry) in files {
        if !gate.may(&path) || (!show_all && path.starts_with('.')) {
            continue;
        }
        let size = content::get_bytes(&store.files, &entry.hash)?
            .map(|b| b.len())
            .unwrap_or(0);
        out.push(MyFileEntry {
            path,
            id: entry.hash,
            size,
            line: line.to_string(),
        });
    }
    Ok(out)
}

/// Reads a single file from the store and writes it to `out_path` (or returns its UTF-8 content).
pub fn myfiles_open(store: &Store, line: &str, rel_path: &str, out_path: Option<&Path>) -> Result<(String, usize, Option<String>)> {
    myfiles_open_for(store, line, rel_path, out_path, &ReadGate::open())
}

/// Refused for a file that the reader may not read, whether or not the line holds it.
pub fn myfiles_open_for(
    store: &Store,
    line: &str,
    rel_path: &str,
    out_path: Option<&Path>,
    gate: &ReadGate,
) -> Result<(String, usize, Option<String>)> {
    let (_, files) = head_files(store, line)?;
    let norm = rel_path.replace('\\', "/");
    if !gate.may(&norm) {
        return fail(ErrorCode::NotAllowed, format!("this key may not read \"{norm}\""));
    }
    let entry = files
        .get(&norm)
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("file not found: {norm}")))?;
    let bytes = content::get_bytes(&store.files, &entry.hash)?.unwrap_or_default();
    if let Some(dest) = out_path {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
            }
        }
        fs::write(dest, &bytes)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
        return Ok((entry.hash.clone(), bytes.len(), None));
    }
    let text = String::from_utf8(bytes.clone()).ok();
    Ok((entry.hash.clone(), bytes.len(), text))
}

/// Adds a single local file into the store on `line` (staging into a temp tree with existing head files).
pub fn myfiles_add(
    store: &mut Store,
    signer: &KeySigner,
    src_file: &Path,
    as_path: Option<&str>,
    line: &str,
    reason: Option<&str>,
) -> Result<(String, String)> {
    if !src_file.is_file() {
        return fail(
            ErrorCode::BadPath,
            format!("file not found: {}", src_file.display()),
        );
    }
    let target_rel = match as_path {
        Some(p) => p.replace('\\', "/"),
        None => src_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| OrchardError::new(ErrorCode::BadPath, "invalid source file name"))?
            .to_string(),
    };
    orchard_core::paths::split_path(&target_rel)?;

    // Rehydrate current head files so existing files aren't dropped
    // (Those that this key may not read stay in the store as they are, and are not written here.)
    let gate = read_gate(store, Some(signer))?;
    let (_, mut existing) = head_files(store, line)?;
    existing.retain(|rel, _| gate.may(rel));
    if let Some(why) = existing.keys().chain([&target_rel]).find_map(|rel| unsafe_here(rel)) {
        return fail(ErrorCode::BadPath, format!("{why}; nothing was added"));
    }
    let tmp = std::env::temp_dir().join(format!("orchard-myfiles-add-{}", now_ms()));
    fs::create_dir_all(&tmp)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
    for (rel, entry) in existing {
        let dest = tmp.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
        let bytes = content::get_bytes(&store.files, &entry.hash)?.unwrap_or_default();
        fs::write(&dest, bytes)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
    }

    let dest_new = tmp.join(&target_rel);
    if let Some(parent) = dest_new.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
    }
    fs::copy(src_file, &dest_new)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("copy: {e}")))?;

    let msg = reason
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("add {target_rel}"));
    // This folder was made for this one change, and the person named the file: nothing is ignored.
    let options = ReadOptions { follow: Follow::Nothing, ..ReadOptions::default() };
    let res = read_folder_as(store, &tmp, line, &msg, signer, &options, now_ms())?;
    let _ = fs::remove_dir_all(&tmp);
    Ok((target_rel, res.change))
}
