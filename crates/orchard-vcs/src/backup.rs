use crate::verify::verify_files;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::store::{copy_database, Store};
use serde::Serialize;
use std::path::Path;
use walkdir::WalkDir;

pub const BACKUP_FORMAT: u64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct BackupResult {
    pub store: String,
    pub dest: String,
    pub files: usize,
    pub bytes: u64,
}

/// `live`: others may write in this store meanwhile. Its databases are copied first, the
/// records before the list of the contents and that before the packs, so that all that a
/// record names is in the copy.
fn copy_dir_recursive(src: &Path, dst: &Path, live: bool) -> Result<(usize, u64)> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let is_db = |p: &Path| p.extension().is_some_and(|x| x == "sqlite") && !p.ends_with("derived.sqlite");
    if live {
        let found = WalkDir::new(src).into_iter().filter_map(std::result::Result::ok).filter(|e| e.file_type().is_file() && is_db(e.path()));
        let mut dbs: Vec<_> = found.map(walkdir::DirEntry::into_path).collect();
        dbs.sort_by_key(|p| (!p.ends_with("records.sqlite"), p.clone()));
        for db in dbs {
            let target = dst.join(db.strip_prefix(src).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?);
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot create dir: {e}")))?;
            }
            copy_database(&db, &target)?;
            files += 1;
            bytes += std::fs::metadata(&target).map_or(0, |m| m.len());
        }
    }
    for entry in WalkDir::new(src) {
        let entry = entry.map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        let target = dst.join(rel);
        if entry.file_type().is_symlink() {
            continue;
        }
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot create dir: {e}"))
            })?;
        } else {
            let name = entry.file_name().to_string_lossy();
            if name.ends_with("-wal")
                || name.ends_with("-shm")
                || name == "derived.sqlite"
                || name == "write.lock"
                || (live && is_db(entry.path()))
            {
                continue;
            }
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot create parent dir: {e}"))
                })?;
            }
            let copied = std::fs::copy(entry.path(), &target).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot copy file: {e}"))
            })?;
            files += 1;
            bytes += copied;
        }
    }
    Ok((files, bytes))
}

pub fn backup_store(store: &Store, dest: &Path) -> Result<BackupResult> {
    if dest.exists() {
        return fail(
            ErrorCode::Exists,
            format!("backup destination {} already exists", dest.display()),
        );
    }
    if let (Ok(canon_src), Some(parent)) = (std::fs::canonicalize(&store.dir), dest.parent()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            if canon_parent.starts_with(&canon_src) {
                return fail(
                    ErrorCode::BadPath,
                    "backup destination cannot be inside the store directory",
                );
            }
        }
    }
    store.settle()?;
    std::fs::create_dir_all(dest).map_err(|e| {
        OrchardError::new(ErrorCode::Fault, format!("cannot create backup dir: {e}"))
    })?;
    let (files, bytes) = copy_dir_recursive(&store.dir, dest, true)?;
    Ok(BackupResult {
        store: store.id.clone(),
        dest: dest.display().to_string(),
        files,
        bytes,
    })
}

pub fn restore_store(backup_dir: &Path, dest: &Path) -> Result<BackupResult> {
    if !backup_dir.join("store.json").exists() {
        return fail(
            ErrorCode::NoStore,
            format!("there is no backup store in {}", backup_dir.display()),
        );
    }
    if dest.exists() {
        return fail(
            ErrorCode::Exists,
            format!("restore destination {} already exists", dest.display()),
        );
    }
    std::fs::create_dir_all(dest).map_err(|e| {
        OrchardError::new(ErrorCode::Fault, format!("cannot create restore dir: {e}"))
    })?;
    let (files, bytes) = copy_dir_recursive(backup_dir, dest, false)?;
    let restored = Store::open(dest, false)?;
    let report = verify_files(&restored, true)?;
    if !report.ok {
        drop(restored);
        let _ = std::fs::remove_dir_all(dest);
        return fail(
            ErrorCode::Damaged,
            format!("restored store failed verify: {}", report.problems.join("; ")),
        );
    }
    Ok(BackupResult {
        store: restored.id,
        dest: dest.display().to_string(),
        files,
        bytes,
    })
}
