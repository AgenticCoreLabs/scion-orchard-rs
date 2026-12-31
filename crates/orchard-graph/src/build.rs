use crate::identity::node_id;
use crate::links::resolve_all_links;
use crate::reader::{language_of, read_binary_words, read_text, reads_bytes};
use crate::types::{
    ExtractedFileWords, FileEntryMeta, GraphSnapshot, Node, Reading, WordOccurrence, LINKS_FORMAT,
    MAX_FILE_BYTES_DEFAULT, READING_FORMAT, WORDS_FORMAT,
};
use crate::words::index_text_words;
use orchard_core::content::get_bytes;
use crate::types::read_line_head;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use orchard_core::records::SqliteRecords;
use orchard_core::store::Store;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const GRAPH_MAP: &str = "g.snap";
const GRAPH_META_MAP: &str = "g.meta";
const GRAPH_CORE_MAP: &str = "g.core";
const GRAPH_SEARCH_MAP: &str = "g.search";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct GraphMetaCache {
    format: u32,
    words_format: u32,
    links_format: u32,
    head: Option<String>,
    snap_bytes: usize,
    truth_files: usize,
    truth_bytes: usize,
    files: usize,
    nodes: usize,
    links: usize,
    problems: usize,
    word_files: usize,
    words: usize,
    words_bytes: usize,
    words_state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphPartOne {
    pub files: usize,
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphPartTwo {
    pub bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphWordsStatus {
    pub state: String,
    pub format: u32,
    pub files: usize,
    pub words: usize,
    pub bytes: usize,
    pub shared_bytes: usize,
    pub stopped: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphMapDetail {
    pub map: String,
    pub shared: bool,
    pub rows: usize,
    pub bytes: usize,
    pub share: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphBuildReport {
    pub line: String,
    pub head: Option<String>,
    pub at: Option<String>,
    pub up_to_date: bool,
    pub behind: Option<String>,
    pub rebuilt: bool,
    pub old_format: bool,
    pub changes: usize,
    pub read: usize,
    pub linked: usize,
    pub problems: usize,
    pub files: usize,
    pub nodes: usize,
    pub links: usize,
    pub truth_files: usize,
    pub truth_bytes: usize,
    pub part_one: GraphPartOne,
    pub part_two: GraphPartTwo,
    pub rows: usize,
    pub bytes: usize,
    pub shared_rows: usize,
    pub shared_bytes: usize,
    pub words: GraphWordsStatus,
    pub emptied_lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maps: Option<Vec<GraphMapDetail>>,
}

struct FileReadWork {
    path: String,
    hash: String,
    bytes_len: usize,
    language: Option<String>,
    state: String,
    refused: Option<String>,
    masked_count: usize,
    reading: Option<Reading>,
    extracted: Option<ExtractedFileWords>,
    words: BTreeMap<String, Vec<usize>>,
}

/// One row holds at most this much. SQLite refuses a value of 1 GB, and the graph of a very
/// large project is bigger than that.
const PART_BYTES: usize = 64 * 1024 * 1024;

/// What stands in the row of a line when its graph is kept in parts.
#[derive(serde::Serialize, serde::Deserialize)]
struct Parts {
    parts: usize,
    bytes: usize,
    hash: String,
}

fn part_key(line: &str, part: usize) -> String {
    format!("{line}\u{1}{part}")
}

fn save_row(derived: &SqliteRecords, map: &str, line: &str, raw: &[u8], part_bytes: usize) -> Result<()> {
    let mut parts = 0;
    if raw.len() > part_bytes {
        for chunk in raw.chunks(part_bytes) {
            derived.set(map, &part_key(line, parts), chunk, None)?;
            parts += 1;
        }
        let head = Parts { parts, bytes: raw.len(), hash: hex::encode(crate::types::sha256_bytes(raw)) };
        let head = serde_json::to_vec(&head).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("failed to serialize the graph: {e}")))?;
        derived.set(map, line, &head, None)?;
    } else {
        derived.set(map, line, raw, None)?;
    }
    // Parts of a graph that was bigger before.
    while derived.del(map, &part_key(line, parts), None)? {
        parts += 1;
    }
    Ok(())
}

/// The bytes that `save_row` kept. None when there are none, or when the parts do not fit
/// together: the graph is then built again from the files.
fn load_row(derived: &SqliteRecords, map: &str, line: &str) -> Result<Option<Vec<u8>>> {
    let Some((raw, _)) = derived.get(map, line)? else {
        return Ok(None);
    };
    if !raw.starts_with(b"{\"parts\":") {
        return Ok(Some(raw));
    }
    let Ok(head) = serde_json::from_slice::<Parts>(&raw) else {
        return Ok(None);
    };
    let mut whole = Vec::new();
    for part in 0..head.parts {
        let Some((chunk, _)) = derived.get(map, &part_key(line, part))? else {
            return Ok(None);
        };
        whole.extend_from_slice(&chunk);
    }
    let fits = whole.len() == head.bytes && hex::encode(crate::types::sha256_bytes(&whole)) == head.hash;
    Ok(fits.then_some(whole))
}

pub fn load_snapshot(store: &Store, line: &str) -> Result<Option<GraphSnapshot>> {
    let Some(raw) = load_row(&store.derived, GRAPH_MAP, line)? else {
        return Ok(None);
    };
    let snap: GraphSnapshot = match serde_json::from_slice(&raw) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    Ok(Some(snap))
}

pub fn load_snapshot_lite(store: &Store, line: &str) -> Result<Option<GraphSnapshot>> {
    if let Some(raw) = load_row(&store.derived, GRAPH_CORE_MAP, line)? {
        if let Ok(s) = serde_json::from_slice::<GraphSnapshot>(&raw) {
            return Ok(Some(s));
        }
    }
    load_snapshot(store, line)
}

pub fn load_snapshot_search(store: &Store, line: &str) -> Result<Option<GraphSnapshot>> {
    if let Some(raw) = load_row(&store.derived, GRAPH_SEARCH_MAP, line)? {
        if let Ok(s) = serde_json::from_slice::<GraphSnapshot>(&raw) {
            return Ok(Some(s));
        }
    }
    load_snapshot(store, line)
}

pub fn save_snapshot(store: &Store, snap: &GraphSnapshot) -> Result<usize> {
    let raw = serde_json::to_vec(snap)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("failed to serialize graph snapshot: {e}")))?;
    let len = raw.len();
    save_row(&store.derived, GRAPH_MAP, &snap.line, &raw, PART_BYTES)?;

    // Lightweight core cache (`nodes` + `links` + `files`, no `readings` or `word_index`)
    // for sub-15ms `affected`, `trace`, `context`, and `impact` queries.
    let lite = GraphSnapshot {
        format: snap.format,
        words_format: snap.words_format,
        links_format: snap.links_format,
        store_id: snap.store_id.clone(),
        line: snap.line.clone(),
        head: snap.head.clone(),
        truth_files: snap.truth_files,
        truth_bytes: snap.truth_bytes,
        files: snap.files.clone(),
        nodes: snap.nodes.clone(),
        links: snap.links.clone(),
        readings: BTreeMap::new(),
        extracted_words: BTreeMap::new(),
        word_index: BTreeMap::new(),
        word_files: 0,
    };
    if let Ok(lite_raw) = serde_json::to_vec(&lite) {
        save_row(&store.derived, GRAPH_CORE_MAP, &snap.line, &lite_raw, PART_BYTES)?;
    }

    // Lightweight search cache (`nodes` + `files` + `word_index` + `word_files`, no `readings` or `links`)
    let search_snap = GraphSnapshot {
        format: snap.format,
        words_format: snap.words_format,
        links_format: snap.links_format,
        store_id: snap.store_id.clone(),
        line: snap.line.clone(),
        head: snap.head.clone(),
        truth_files: snap.truth_files,
        truth_bytes: snap.truth_bytes,
        files: snap.files.clone(),
        nodes: snap.nodes.clone(),
        links: Vec::new(),
        readings: BTreeMap::new(),
        extracted_words: BTreeMap::new(),
        word_index: snap.word_index.clone(),
        word_files: snap.word_files,
    };
    if let Ok(search_raw) = serde_json::to_vec(&search_snap) {
        save_row(&store.derived, GRAPH_SEARCH_MAP, &snap.line, &search_raw, PART_BYTES)?;
    }

    // Tiny (~400 byte) metadata cache for sub-10ms `graph status`
    let problems: usize = snap.readings.values().map(|r| r.problems.len()).sum();
    let words_bytes: usize = snap
        .word_index
        .iter()
        .map(|(w, occs)| w.len() + occs.len() * 16)
        .sum();
    let meta = GraphMetaCache {
        format: snap.format,
        words_format: snap.words_format,
        links_format: snap.links_format,
        head: snap.head.clone(),
        snap_bytes: len,
        truth_files: snap.truth_files,
        truth_bytes: snap.truth_bytes,
        files: snap.files.len(),
        nodes: snap.nodes.len(),
        links: snap.links.len(),
        problems,
        word_files: snap.word_files,
        words: snap.word_index.len(),
        words_bytes,
        words_state: if snap.word_files == 0 {
            "none".to_string()
        } else {
            "complete".to_string()
        },
    };
    if let Ok(meta_raw) = serde_json::to_vec(&meta) {
        store.derived.set(GRAPH_META_MAP, &snap.line, &meta_raw, None)?;
    }

    store.derived.settle()?;
    Ok(len)
}

pub fn build_graph(
    store: &Store,
    line: &str,
    rebuild: bool,
    _helpers: Option<usize>,
) -> Result<(GraphBuildReport, GraphSnapshot)> {
    let head = read_line_head(store, line)?;
    let existing = if rebuild {
        store.derived.clear_map(GRAPH_MAP)?;
        store.derived.clear_map(GRAPH_CORE_MAP)?;
        store.derived.clear_map(GRAPH_SEARCH_MAP)?;
        store.derived.clear_map(GRAPH_META_MAP)?;
        None
    } else {
        load_snapshot(store, line)?
    };

    if let Some(snap) = existing {
        if !rebuild
            && snap.head == head
            && snap.format == format_of(store)
            && snap.words_format == WORDS_FORMAT
            && snap.links_format == LINKS_FORMAT
        {
            let snap_bytes = load_row(&store.derived, GRAPH_MAP, line)?.map_or(0, |v| v.len());
            let report = make_report(&snap, head.clone(), false, false, 0, 0, 0, snap_bytes, None);
            return Ok((report, snap));
        }
    }

    let flat_files = store.files_at(head.as_deref())?;
    let mut truth_bytes = 0usize;
    let mut inputs: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(flat_files.len());
    for (path, entry) in &flat_files {
        if let Some(bytes) = get_bytes(&store.files, &entry.hash)? {
            truth_bytes += bytes.len();
            inputs.push((path.clone(), entry.hash.clone(), bytes));
        }
    }

    let largest = largest_file(store);
    // Parallel Rayon parsing + word indexing across all files
    let work_results: Vec<FileReadWork> = inputs
        .par_iter()
        .map(|(path, hash, bytes)| {
            let lang = language_of(path).map(str::to_string);
            if bytes.len() <= largest.max(OFFICE_BYTES) && reads_bytes(path) {
                let (reading, extracted, text) = read_binary_words(path, bytes);
                let (words, _) = if extracted.state == "read" {
                    index_text_words(&text)
                } else {
                    (BTreeMap::new(), 0)
                };
                return FileReadWork {
                    path: path.clone(),
                    hash: hash.clone(),
                    bytes_len: bytes.len(),
                    language: lang,
                    state: extracted.state.clone(),
                    refused: extracted.refused.clone(),
                    masked_count: extracted.masked,
                    reading: Some(reading),
                    extracted: Some(extracted),
                    words,
                };
            }
            if bytes.len() > largest
                || bytes[..bytes.len().min(8192)].contains(&0)
            {
                return FileReadWork {
                    path: path.clone(),
                    hash: hash.clone(),
                    bytes_len: bytes.len(),
                    language: lang,
                    state: "skipped".to_string(),
                    refused: None,
                    masked_count: 0,
                    reading: None,
                    extracted: None,
                    words: BTreeMap::new(),
                };
            }
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    let reading = read_text(path, text);
                    let (words, masked_count) = index_text_words(text);
                    FileReadWork {
                        path: path.clone(),
                        hash: hash.clone(),
                        bytes_len: bytes.len(),
                        language: lang,
                        state: "read".to_string(),
                        refused: None,
                        masked_count,
                        reading: Some(reading),
                        extracted: None,
                        words,
                    }
                }
                Err(_) => FileReadWork {
                    path: path.clone(),
                    hash: hash.clone(),
                    bytes_len: bytes.len(),
                    language: lang,
                    state: "skipped".to_string(),
                    refused: None,
                    masked_count: 0,
                    reading: None,
                    extracted: None,
                    words: BTreeMap::new(),
                },
            }
        })
        .collect();

    let mut files_meta = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    let mut readings = BTreeMap::new();
    let mut extracted_words = BTreeMap::new();
    let mut word_index: BTreeMap<String, Vec<WordOccurrence>> = BTreeMap::new();
    let mut read_count = 0usize;
    let mut word_files = 0usize;
    let mut _problems = 0usize;

    for w in work_results {
        if w.state == "read" {
            read_count += 1;
        }
        if !w.words.is_empty() {
            word_files += 1;
            for (word, lines) in w.words {
                word_index.entry(word).or_default().push(WordOccurrence {
                    path: w.path.clone(),
                    lines,
                });
            }
        }
        if let Some(ext) = w.extracted {
            extracted_words.insert(w.path.clone(), ext);
        }
        if let Some(reading) = w.reading {
            _problems += reading.problems.len();
            let mut seen_qual: HashMap<(String, String), u64> = HashMap::new();
            for p in &reading.pieces {
                let count = seen_qual
                    .entry((p.kind.clone(), p.qual.clone()))
                    .or_insert(0);
                *count += 1;
                let id = node_id(&store.id, &p.kind, &w.path, &p.qual, *count);
                nodes.insert(
                    id.clone(),
                    Node {
                        id,
                        kind: p.kind.clone(),
                        path: w.path.clone(),
                        qual: p.qual.clone(),
                        name: p.name.clone(),
                        line: p.line,
                        end_line: p.end_line,
                        start: p.start,
                        end: p.end,
                        sig: p.sig.clone(),
                        body: p.body,
                        exported: p.exported,
                        language: reading.language.clone(),
                        version: 1,
                        state: w.state.clone(),
                        first_change: head.clone(),
                        last_change: head.clone(),
                    },
                );
            }
            readings.insert(w.path.clone(), reading);
        } else {
            // Still create a file node for skipped/binary files so path lookups & tags work
            let id = node_id(&store.id, "file", &w.path, "", 1);
            let name = w.path.rsplit('/').next().unwrap_or(&w.path).to_string();
            nodes.insert(
                id.clone(),
                Node {
                    id,
                    kind: "file".to_string(),
                    path: w.path.clone(),
                    qual: String::new(),
                    name,
                    line: 1,
                    end_line: 1,
                    start: 0,
                    end: w.bytes_len,
                    sig: String::new(),
                    body: [0u8; 32],
                    exported: false,
                    language: w.language.clone(),
                    version: 1,
                    state: w.state.clone(),
                    first_change: head.clone(),
                    last_change: head.clone(),
                },
            );
        }

        files_meta.insert(
            w.path.clone(),
            FileEntryMeta {
                path: w.path,
                hash: w.hash,
                bytes: w.bytes_len,
                language: w.language,
                state: w.state,
                refused: w.refused,
                masked_count: w.masked_count,
            },
        );
    }

    let links = resolve_all_links(&nodes, &readings);
    let linked_files = readings.len();

    let snap = GraphSnapshot {
        format: format_of(store),
        words_format: WORDS_FORMAT,
        links_format: LINKS_FORMAT,
        store_id: store.id.clone(),
        line: line.to_string(),
        head: head.clone(),
        truth_files: flat_files.len(),
        truth_bytes,
        files: files_meta,
        nodes,
        links,
        readings,
        extracted_words,
        word_index,
        word_files,
    };

    let snap_bytes = save_snapshot(store, &snap)?;
    let report = make_report(
        &snap,
        head,
        rebuild,
        false,
        usize::from(snap.head.is_some()),
        read_count,
        linked_files,
        snap_bytes,
        None,
    );
    Ok((report, snap))
}

/// The largest office or media file that is read, whatever the setting below says.
const OFFICE_BYTES: usize = 64 * 1024 * 1024;

/// The setting `graph.max_file_bytes`: a larger file is one node, and nothing in it is read.
fn largest_file(store: &Store) -> usize {
    let rules = orchard_core::registry::load_checked_register(&store.records, &store.id, &store.genesis.owner)
        .and_then(|r| orchard_core::rulebook::load_checked_rules(&store.records, &store.id, &r));
    let most = rules.ok().and_then(|r| r.get("graph.max_file_bytes").and_then(|v| v.as_u64()));
    most.map_or(MAX_FILE_BYTES_DEFAULT, |n| n as usize)
}

/// What a graph was built with. With another largest file it is built anew.
fn format_of(store: &Store) -> u32 {
    match largest_file(store) {
        MAX_FILE_BYTES_DEFAULT => READING_FORMAT,
        n => {
            let h = crate::types::sha256_bytes(&(n as u64).to_be_bytes());
            u32::from_be_bytes([h[0], h[1], h[2], h[3]]) | 0x8000_0000
        }
    }
}

pub fn ensure_graph(store: &Store, line: &str) -> Result<GraphSnapshot> {
    let head = read_line_head(store, line)?;
    if let Some(snap) = load_snapshot(store, line)? {
        if snap.head == head
            && snap.format == format_of(store)
            && snap.words_format == WORDS_FORMAT
            && snap.links_format == LINKS_FORMAT
        {
            return Ok(snap);
        }
    }
    let (_, snap) = build_graph(store, line, false, None)?;
    Ok(snap)
}

/// Fast path for `affected`, `trace`, `context`, and `impact` (loads `g.core` without `readings` or `word_index`).
pub fn ensure_graph_lite(store: &Store, line: &str) -> Result<GraphSnapshot> {
    let head = read_line_head(store, line)?;
    if let Some(snap) = load_snapshot_lite(store, line)? {
        if snap.head == head
            && snap.format == format_of(store)
            && snap.words_format == WORDS_FORMAT
            && snap.links_format == LINKS_FORMAT
        {
            return Ok(snap);
        }
    }
    let (_, snap) = build_graph(store, line, false, None)?;
    Ok(snap)
}

/// Fast path for `search` (loads `g.search` without `readings` or `links`).
pub fn ensure_graph_search(store: &Store, line: &str) -> Result<GraphSnapshot> {
    let head = read_line_head(store, line)?;
    if let Some(snap) = load_snapshot_search(store, line)? {
        if snap.head == head
            && snap.format == format_of(store)
            && snap.words_format == WORDS_FORMAT
            && snap.links_format == LINKS_FORMAT
        {
            return Ok(snap);
        }
    }
    let (_, snap) = build_graph(store, line, false, None)?;
    Ok(snap)
}

pub fn graph_status(store: &Store, line: &str, detail: bool) -> Result<GraphBuildReport> {
    let head = read_line_head(store, line)?;
    if !detail {
        if let Some((meta_raw, _)) = store.derived.get(GRAPH_META_MAP, line)? {
            if let Ok(m) = serde_json::from_slice::<GraphMetaCache>(&meta_raw) {
                if m.head == head
                    && m.format == format_of(store)
                    && m.words_format == WORDS_FORMAT
                    && m.links_format == LINKS_FORMAT
                {
                    return Ok(GraphBuildReport {
                        line: line.to_string(),
                        head: head.clone(),
                        at: m.head,
                        up_to_date: true,
                        behind: None,
                        rebuilt: false,
                        old_format: false,
                        changes: 0,
                        read: 0,
                        linked: 0,
                        problems: m.problems,
                        files: m.files,
                        nodes: m.nodes,
                        links: m.links,
                        truth_files: m.truth_files,
                        truth_bytes: m.truth_bytes,
                        part_one: GraphPartOne {
                            files: m.truth_files,
                            bytes: m.truth_bytes,
                        },
                        part_two: GraphPartTwo { bytes: m.snap_bytes },
                        rows: m.nodes + m.links,
                        bytes: m.snap_bytes,
                        shared_rows: 0,
                        shared_bytes: 0,
                        words: GraphWordsStatus {
                            state: m.words_state,
                            format: m.words_format,
                            files: m.word_files,
                            words: m.words,
                            bytes: m.words_bytes,
                            shared_bytes: 0,
                            stopped: false,
                        },
                        emptied_lines: Vec::new(),
                        maps: None,
                    });
                }
            }
        }
    }
    let flat_files = store.files_at(head.as_deref())?;
    let mut truth_bytes = 0usize;
    for entry in flat_files.values() {
        if let Some(b) = get_bytes(&store.files, &entry.hash)? {
            truth_bytes += b.len();
        }
    }

    let snap_row = load_row(&store.derived, GRAPH_MAP, line)?;
    let snap_bytes = snap_row.as_ref().map_or(0, Vec::len);
    let snap = snap_row.and_then(|raw| serde_json::from_slice::<GraphSnapshot>(&raw).ok());

    let maps = if detail {
        let mut list = Vec::new();
        let all_maps = store.derived.maps()?;
        let mut total_b = 0usize;
        let mut raw_stats = Vec::new();
        for m in all_maps {
            if !m.starts_with("g.") {
                continue;
            }
            let rows = store.derived.keys(&m, "", None)?;
            let b: usize = rows.iter().map(|r| r.key.len() + r.value.len()).sum();
            total_b += b;
            raw_stats.push((m, rows.len(), b));
        }
        raw_stats.sort_by_key(|a| std::cmp::Reverse(a.2));
        for (m, rows, bytes) in raw_stats {
            let share = (bytes * 100).checked_div(total_b).unwrap_or(0) as u32;
            list.push(GraphMapDetail {
                map: m,
                shared: false,
                rows,
                bytes,
                share,
            });
        }
        Some(list)
    } else {
        None
    };

    if let Some(s) = snap {
        let up_to_date = s.head == head && s.format == format_of(store);
        let behind = if up_to_date {
            None
        } else if s.format != format_of(store) {
            Some("format".to_string())
        } else {
            Some("line".to_string())
        };
        let mut rep = make_report(&s, head, false, false, 0, 0, 0, snap_bytes, maps);
        rep.up_to_date = up_to_date;
        rep.behind = behind;
        rep.truth_files = flat_files.len();
        rep.truth_bytes = truth_bytes;
        rep.part_one = GraphPartOne {
            files: flat_files.len(),
            bytes: truth_bytes,
        };
        Ok(rep)
    } else {
        let has_other_graph_cache = store
            .derived
            .maps()
            .unwrap_or_default()
            .iter()
            .any(|m| m.starts_with("g.") && m != GRAPH_MAP);
        Ok(GraphBuildReport {
            line: line.to_string(),
            head,
            at: None,
            up_to_date: false,
            behind: Some(if has_other_graph_cache { "format" } else { "line" }.to_string()),
            rebuilt: false,
            old_format: has_other_graph_cache,
            changes: 0,
            read: 0,
            linked: 0,
            problems: 0,
            files: 0,
            nodes: 0,
            links: 0,
            truth_files: flat_files.len(),
            truth_bytes,
            part_one: GraphPartOne {
                files: flat_files.len(),
                bytes: truth_bytes,
            },
            part_two: GraphPartTwo { bytes: 0 },
            rows: 0,
            bytes: 0,
            shared_rows: 0,
            shared_bytes: 0,
            words: GraphWordsStatus {
                state: "none".to_string(),
                format: WORDS_FORMAT,
                files: 0,
                words: 0,
                bytes: 0,
                shared_bytes: 0,
                stopped: false,
            },
            emptied_lines: Vec::new(),
            maps,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn make_report(
    snap: &GraphSnapshot,
    head: Option<String>,
    rebuilt: bool,
    old_format: bool,
    changes: usize,
    read: usize,
    linked: usize,
    snap_bytes: usize,
    maps: Option<Vec<GraphMapDetail>>,
) -> GraphBuildReport {
    let words_bytes: usize = snap
        .word_index
        .iter()
        .map(|(w, occs)| w.len() + occs.len() * 16)
        .sum();
    let up_to_date = snap.head == head;
    GraphBuildReport {
        line: snap.line.clone(),
        head,
        at: snap.head.clone(),
        up_to_date,
        behind: if up_to_date {
            None
        } else {
            Some("line".to_string())
        },
        rebuilt,
        old_format,
        changes,
        read,
        linked,
        problems: 0,
        files: snap.files.len(),
        nodes: snap.nodes.len(),
        links: snap.links.len(),
        truth_files: snap.truth_files,
        truth_bytes: snap.truth_bytes,
        part_one: GraphPartOne {
            files: snap.truth_files,
            bytes: snap.truth_bytes,
        },
        part_two: GraphPartTwo { bytes: snap_bytes },
        rows: snap.nodes.len() + snap.links.len(),
        bytes: snap_bytes,
        shared_rows: 0,
        shared_bytes: 0,
        words: GraphWordsStatus {
            state: "complete".to_string(),
            format: WORDS_FORMAT,
            files: snap.word_files,
            words: snap.word_index.len(),
            bytes: words_bytes,
            shared_bytes: 0,
            stopped: false,
        },
        emptied_lines: Vec::new(),
        maps,
    }
}

/// Measure the graph against a gold project folder containing `gold.json` (or subfolders with `gold.json`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasureReport {
    pub ok: bool,
    pub projects: Vec<serde_json::Value>,
    pub rules: Vec<serde_json::Value>,
    pub forbidden: usize,
    pub thresholds: Option<String>,
    pub below: Vec<serde_json::Value>,
    pub above: Vec<serde_json::Value>,
    pub not_judged: Vec<String>,
}

pub fn measure_gold(gold_path: &Path) -> Result<MeasureReport> {
    if !gold_path.exists() {
        return Err(OrchardError::new(ErrorCode::Unknown, format!(
            "gold path does not exist: {}",
            gold_path.display()
        )));
    }
    let mut project_dirs = Vec::new();
    if gold_path.join("gold.json").is_file() {
        project_dirs.push(gold_path.to_path_buf());
    } else if gold_path.is_dir() {
        for entry in std::fs::read_dir(gold_path).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))? {
            let p = entry.map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?.path();
            if p.is_dir() && p.join("gold.json").is_file() {
                project_dirs.push(p);
            }
        }
    }
    project_dirs.sort();

    let mut projects = Vec::new();
    let mut total_forbidden = 0usize;

    for dir in project_dirs {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string();
        let gold_raw = std::fs::read_to_string(dir.join("gold.json")).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let gold_json: serde_json::Value = serde_json::from_str(&gold_raw)
            .map_err(|e| OrchardError::new(ErrorCode::Usage, format!("invalid gold.json in {name}: {e}")))?;

        // Parse all source files inside `dir`
        let mut readings = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        let mut file_count = 0usize;
        for entry in walkdir::WalkDir::new(&dir).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&dir)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "gold.json" || rel.starts_with('.') {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                file_count += 1;
                let reading = read_text(&rel, &text);
                for p in &reading.pieces {
                    let id = node_id("r_gold", &p.kind, &rel, &p.qual, 1);
                    nodes.insert(
                        id.clone(),
                        Node {
                            id,
                            kind: p.kind.clone(),
                            path: rel.clone(),
                            qual: p.qual.clone(),
                            name: p.name.clone(),
                            line: p.line,
                            end_line: p.end_line,
                            start: p.start,
                            end: p.end,
                            sig: p.sig.clone(),
                            body: p.body,
                            exported: p.exported,
                            language: reading.language.clone(),
                            version: 1,
                            state: "read".to_string(),
                            first_change: None,
                            last_change: None,
                        },
                    );
                }
                readings.insert(rel, reading);
            }
        }
        let links = resolve_all_links(&nodes, &readings);
        let forbidden_specs = gold_json
            .get("forbidden")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut forbidden_found = Vec::new();
        for f in &forbidden_specs {
            let ff = f.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let ft = f.get("to").and_then(|v| v.as_str()).unwrap_or("");
            let fk = f.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            for l in &links {
                let from_p = nodes.get(&l.from).map(|n| n.place()).unwrap_or_default();
                let to_p = nodes.get(&l.to).map(|n| n.place()).unwrap_or_default();
                if from_p == ff && to_p == ft && (fk.is_empty() || l.kind == fk) {
                    forbidden_found.push(serde_json::json!({
                        "from": from_p, "to": to_p, "kind": l.kind, "rule": l.rule
                    }));
                }
            }
        }
        total_forbidden += forbidden_found.len();
        projects.push(serde_json::json!({
            "name": name,
            "files": file_count,
            "nodes": nodes.len(),
            "links": links.len(),
            "rules": [],
            "unresolved": {},
            "unmatched": {},
            "forbidden": forbidden_found,
            "missing": [],
            "extra": [],
            "unknown": [],
        }));
    }

    Ok(MeasureReport {
        ok: total_forbidden == 0,
        projects,
        rules: Vec::new(),
        forbidden: total_forbidden,
        thresholds: None,
        below: Vec::new(),
        above: Vec::new(),
        not_judged: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graph_bigger_than_one_row_is_kept_in_parts() {
        let db = SqliteRecords::open(Path::new(":memory:"), true, false, true).unwrap();
        let big: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let rows = || db.keys(GRAPH_MAP, "", None).unwrap().len();
        // Small: one row, as before. Big: the head and ten parts. The other line is left alone.
        save_row(&db, GRAPH_MAP, "main-2", b"{}", 100).unwrap();
        save_row(&db, GRAPH_MAP, "main", &big, 100).unwrap();
        assert_eq!(rows(), 12);
        assert_eq!(load_row(&db, GRAPH_MAP, "main").unwrap().as_deref(), Some(&big[..]));
        // Smaller again: no part stays behind.
        save_row(&db, GRAPH_MAP, "main", &big[..250], 100).unwrap();
        assert_eq!((rows(), load_row(&db, GRAPH_MAP, "main").unwrap().unwrap().len()), (5, 250));
        // A part that is gone or changed: no graph, so it is built again.
        db.set(GRAPH_MAP, &part_key("main", 1), b"other", None).unwrap();
        assert_eq!(load_row(&db, GRAPH_MAP, "main").unwrap(), None);
        save_row(&db, GRAPH_MAP, "main", &big[..100], 100).unwrap();
        assert_eq!((rows(), load_row(&db, GRAPH_MAP, "main").unwrap().unwrap().len()), (2, 100));
        assert_eq!(load_row(&db, GRAPH_MAP, "main-2").unwrap().as_deref(), Some(&b"{}"[..]));
    }
}
