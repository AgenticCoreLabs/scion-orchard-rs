use crate::change::{decode_change, ChangeRecord};
use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_of, Domain};
use crate::packs::PackFiles;
use crate::records::SqliteRecords;
use crate::tree::{build_tree_from_flat, read_root, walk_tree, write_root, FlatFile};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const STORE_FORMAT: u64 = 1;
pub const DERIVED_LAYOUT: &str = "4";
pub const CLASSES: &[&str] = &["code", "internal", "notes"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreJson {
    pub format: u64,
    pub id: String,
    pub records: String,
    pub files: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replica: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct Genesis {
    pub format: u64,
    pub name: String,
    pub cls: String,
    pub owner: [u8; 32],
    pub time: i64,
    pub nonce: [u8; 16],
}

pub fn check_store_name(name: &str) -> Result<&str> {
    let b = name.as_bytes();
    if b.is_empty()
        || b.len() > 100
        || !b[0].is_ascii_alphanumeric()
        || !b
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'_' | b'-'))
    {
        return fail(
            ErrorCode::Usage,
            "a store name is 1 to 100 letters, digits, spaces, dots, dashes or underscores",
        );
    }
    Ok(name)
}

pub fn encode_genesis(
    name: &str,
    cls: &str,
    owner: &[u8; 32],
    time: i64,
    nonce: &[u8; 16],
) -> Result<(String, Vec<u8>)> {
    check_store_name(name)?;
    if !CLASSES.contains(&cls) {
        return fail(
            ErrorCode::Usage,
            format!("the class of a store is one of: {}", CLASSES.join(", ")),
        );
    }
    if time < 0 {
        return fail(
            ErrorCode::Usage,
            "the time must be a whole number of milliseconds",
        );
    }
    let bytes = encode(&Value::List(vec![
        Value::Int(STORE_FORMAT as i64),
        Value::Text(name.to_string()),
        Value::Text(cls.to_string()),
        Value::Bytes(owner.to_vec()),
        Value::Int(time),
        Value::Bytes(nonce.to_vec()),
    ]))?;
    let id = id_of(Domain::Record, &bytes);
    Ok((id, bytes))
}

pub fn decode_genesis(bytes: &[u8]) -> Result<Genesis> {
    let v = decode(bytes)?;
    let parts = v.as_list().filter(|l| l.len() == 6).ok_or_else(|| {
        OrchardError::new(ErrorCode::Damaged, "the first record of the store is not readable")
    })?;
    let format = parts[0].as_u64().ok_or_else(|| {
        OrchardError::new(ErrorCode::Damaged, "the first record of the store is not readable")
    })?;
    if format > STORE_FORMAT {
        return fail(
            ErrorCode::BadFormat,
            format!("the store has format {format}; this program reads up to {STORE_FORMAT}"),
        );
    }
    let name = parts[1]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis name"))?
        .to_string();
    let cls = parts[2]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis class"))?
        .to_string();
    let owner_slice = parts[3]
        .as_bytes()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis owner"))?;
    let mut owner = [0u8; 32];
    owner.copy_from_slice(owner_slice);
    let time = parts[4]
        .as_i64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis time"))?;
    let nonce_slice = parts[5]
        .as_bytes()
        .filter(|b| b.len() == 16)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "bad genesis nonce"))?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(nonce_slice);
    Ok(Genesis {
        format,
        name,
        cls,
        owner,
        time,
        nonce,
    })
}

pub struct Store {
    pub dir: PathBuf,
    pub id: String,
    pub genesis: Genesis,
    pub read_only: bool,
    pub records: SqliteRecords,
    pub derived: SqliteRecords,
    pub files: PackFiles,
    /// The contents that were searched for secrets while this store is open, so that the
    /// door does not search them again.
    pub scanned: std::collections::BTreeSet<String>,
}

impl Store {
    pub fn init(dir: &Path, name: &str, cls: &str, owner: &[u8; 32], time: i64) -> Result<Self> {
        let store_json_path = dir.join("store.json");
        if store_json_path.exists() {
            return fail(
                ErrorCode::Exists,
                format!("a store exists already in {}", dir.display()),
            );
        }
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let (id, gbytes) = encode_genesis(name, cls, owner, time, &nonce)?;
        Self::begin(dir, &id, &gbytes)
    }

    /// A store that holds nothing but its first record: a new one, or a copy that is filled next.
    pub fn begin(dir: &Path, id: &str, first: &[u8]) -> Result<Self> {
        let store_json_path = dir.join("store.json");
        if store_json_path.exists() {
            return fail(ErrorCode::Exists, format!("a store exists already in {}", dir.display()));
        }
        if id_of(Domain::Record, first) != id {
            return fail(ErrorCode::Damaged, "the first record does not hash to the id of the store");
        }
        decode_genesis(first)?;
        std::fs::create_dir_all(dir).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot create store dir: {e}"))
        })?;
        let records = SqliteRecords::open(&dir.join("records.sqlite"), true, false, false)?;
        let _files = PackFiles::open(&dir.join("files"), true, false, false)?;
        records.append("genesis", id, first)?;
        records.settle()?;
        drop(records);
        drop(_files);

        let info = StoreJson {
            format: STORE_FORMAT,
            id: id.to_string(),
            records: "sqlite".to_string(),
            files: "packs".to_string(),
            replica: None,
        };
        let mut json_str = serde_json::to_string_pretty(&info)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        json_str.push('\n');
        std::fs::write(&store_json_path, json_str)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write store.json: {e}")))?;
        Self::open(dir, false)
    }

    pub fn open(dir: &Path, read_only: bool) -> Result<Self> {
        let store_json_path = dir.join("store.json");
        if !store_json_path.exists() {
            return fail(
                ErrorCode::NoStore,
                format!("there is no store in {}", dir.display()),
            );
        }
        let raw = std::fs::read_to_string(&store_json_path).map_err(|_| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("{} is not readable", store_json_path.display()),
            )
        })?;
        let info: StoreJson = serde_json::from_str(&raw).map_err(|_| {
            OrchardError::new(
                ErrorCode::Damaged,
                format!("{} is not readable", store_json_path.display()),
            )
        })?;
        if info.format < 1 {
            return fail(
                ErrorCode::Damaged,
                format!("{} has no format number", store_json_path.display()),
            );
        }
        if info.format > STORE_FORMAT {
            return fail(
                ErrorCode::BadFormat,
                format!(
                    "the store has format {}; this program reads up to {STORE_FORMAT}",
                    info.format
                ),
            );
        }
        if info.records != "sqlite" || info.files != "packs" {
            return fail(
                ErrorCode::BadFormat,
                format!(
                    "unsupported backends: records={}, files={}",
                    info.records, info.files
                ),
            );
        }

        let records = SqliteRecords::open(&dir.join("records.sqlite"), false, read_only, false)?;
        let files = PackFiles::open(&dir.join("files"), false, read_only, false)?;
        let first = records.at("genesis", 1)?.ok_or_else(|| {
            OrchardError::new(ErrorCode::Damaged, "the store has no first record")
        })?;
        if first.key != info.id || id_of(Domain::Record, &first.body) != info.id {
            return fail(
                ErrorCode::Damaged,
                "the first record does not hash to the id of the store",
            );
        }
        let genesis = decode_genesis(&first.body)?;

        let derived_path = dir.join("derived.sqlite");
        let derived = if read_only {
            if derived_path.exists() {
                SqliteRecords::open(&derived_path, false, true, true)?
            } else {
                SqliteRecords::open(Path::new(":memory:"), true, false, true)?
            }
        } else {
            let d = SqliteRecords::open(&derived_path, !derived_path.exists(), false, true)?;
            let layout_ok = d
                .get("meta", "layout")?
                .is_some_and(|(v, _)| v == DERIVED_LAYOUT.as_bytes());
            if !layout_ok {
                d.transaction(|tx| {
                    for map in tx.maps()? {
                        tx.clear_map(&map)?;
                    }
                    tx.set("meta", "layout", DERIVED_LAYOUT.as_bytes(), None)?;
                    Ok(())
                })?;
            }
            d
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            id: info.id,
            genesis,
            read_only,
            records,
            derived,
            files,
            scanned: Default::default(),
        })
    }

    pub fn change(&self, id: &str) -> Result<Option<ChangeRecord>> {
        let Some(row) = self.records.last("changes", id)? else {
            return Ok(None);
        };
        let c = decode_change(&row.body)?;
        if c.id != id {
            return fail(
                ErrorCode::Damaged,
                format!("change {id} does not hash to its id"),
            );
        }
        Ok(Some(c))
    }

    pub fn files_at(&self, change_id: Option<&str>) -> Result<BTreeMap<String, FlatFile>> {
        let Some(cid) = change_id else {
            return Ok(BTreeMap::new());
        };
        if let Some(root_opt) = read_root(&self.derived, cid)? {
            let mut out = BTreeMap::new();
            walk_tree(&self.derived, root_opt.as_deref(), "", &mut out)?;
            return Ok(out);
        }
        // Replay along first-parent chain
        let mut chain = Vec::new();
        let mut cur = Some(cid.to_string());
        let mut base_files = BTreeMap::new();
        while let Some(id) = cur {
            if let Some(root_opt) = read_root(&self.derived, &id)? {
                walk_tree(&self.derived, root_opt.as_deref(), "", &mut base_files)?;
                break;
            }
            let c = self.change(&id)?.ok_or_else(|| {
                OrchardError::new(ErrorCode::Unknown, format!("there is no change {id}"))
            })?;
            cur = c.parents.first().cloned();
            chain.push(c);
        }
        for c in chain.into_iter().rev() {
            for e in &c.entries {
                match &e.hash {
                    None => {
                        base_files.remove(&e.path);
                    }
                    Some(h) => {
                        base_files.insert(
                            e.path.clone(),
                            FlatFile {
                                path: e.path.clone(),
                                mode: e.mode as u64,
                                hash: h.clone(),
                            },
                        );
                    }
                }
            }
            if !self.read_only {
                let root_id = build_tree_from_flat(&self.derived, &base_files)?;
                write_root(&self.derived, &c.id, root_id.as_deref())?;
            }
        }
        Ok(base_files)
    }

    pub fn settle(&self) -> Result<()> {
        self.records.settle()?;
        self.derived.settle()?;
        self.files.settle()?;
        Ok(())
    }
}

/// Copies a database that other programs may have open: what still stands in its side file
/// (`-wal`) is in the copy too.
pub fn copy_database(from: &Path, to: &Path) -> Result<()> {
    let fault = |e: rusqlite::Error| OrchardError::new(ErrorCode::Fault, format!("cannot copy the database {}: {e}", from.display()));
    let db = rusqlite::Connection::open_with_flags(from, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(fault)?;
    db.busy_timeout(std::time::Duration::from_secs(5)).map_err(fault)?;
    db.execute("VACUUM INTO ?1", [to.to_string_lossy()]).map_err(fault)?;
    Ok(())
}

/// The lock of the one writer of a store: a file `.orchard.lock` that its process keeps open.
/// The system lets go of it when the process ends, however it ends. So a writer that lives is
/// never pushed aside, however long it takes, and one that crashed blocks nobody.
/// The file goes away with the lock, so the store stays clean for verification.
#[derive(Debug)]
pub struct StoreWriteLock {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl StoreWriteLock {
    pub fn acquire(store_dir: &Path) -> Result<Self> {
        let wait_ms = std::env::var("ORCHARD_LOCK_WAIT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        Self::acquire_with_wait(store_dir, wait_ms)
    }

    pub fn acquire_with_wait(store_dir: &Path, max_wait_ms: u64) -> Result<Self> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(max_wait_ms);
        let mut backoff_ms = 10u64;
        loop {
            match Self::try_acquire_once(store_dir) {
                Ok(lock) => return Ok(lock),
                Err(e) if e.code == ErrorCode::Busy && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(100);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Makes the lock file. On Windows nobody else may delete it while it is open: a lock file
    /// that can be deleted is one whose process is gone.
    #[cfg(windows)]
    fn create_lock(lock_path: &Path) -> std::io::Result<Self> {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).share_mode(FILE_SHARE_READ).open(lock_path)?;
        let _ = writeln!(f, "pid={} held", std::process::id());
        Ok(Self { path: lock_path.to_path_buf(), file: Some(f) })
    }

    /// True when the lock file may be left over: deleting it is then the test. A file without
    /// the word "held" is of an early build, which did not keep it open.
    fn is_stale(lock_path: &Path) -> bool {
        let old = std::fs::metadata(lock_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|d| d.as_secs() > 120);
        if old {
            return true;
        }
        let Ok(txt) = std::fs::read_to_string(lock_path) else {
            return false;
        };
        let Some(rest) = txt.trim().strip_prefix("pid=") else {
            return false;
        };
        rest.ends_with(" held") || rest.parse::<u32>().is_ok_and(|pid| !process_lives(pid))
    }

    /// Is this open file still the one that has the name of the lock?
    #[cfg(unix)]
    fn is_at(file: &std::fs::File, lock_path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        match (file.metadata(), std::fs::metadata(lock_path)) {
            (Ok(open), Ok(named)) => open.dev() == named.dev() && open.ino() == named.ino(),
            _ => false,
        }
    }

    /// On Linux and macOS the system keeps the lock on the open file. Only whoever has it takes
    /// the file away, so the file that is locked has to be the one that is still there.
    #[cfg(unix)]
    fn try_acquire_once(store_dir: &Path) -> Result<Self> {
        use std::fs::TryLockError;
        use std::io::Write;
        let lock_path = store_dir.join(".orchard.lock");
        let fault = |e: std::io::Error| OrchardError::new(ErrorCode::Fault, format!("cannot create store lock: {e}"));
        let busy = || fail(ErrorCode::Busy, format!("another writer holds the store lock at {}", lock_path.display()));
        for _ in 0..40 {
            let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&lock_path).map_err(fault)?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => return busy(),
                Err(TryLockError::Error(e)) => return Err(fault(e)),
            }
            if !Self::is_at(&file, &lock_path) {
                continue; // its last holder took it away in between
            }
            let new = file.metadata().map_err(fault)?.len() == 0;
            if !new && !Self::is_stale(&lock_path) {
                return busy();
            }
            file.set_len(0).map_err(fault)?;
            let _ = writeln!(file, "pid={} held", std::process::id());
            return Ok(Self { path: lock_path, file: Some(file) });
        }
        busy()
    }

    #[cfg(windows)]
    fn try_acquire_once(store_dir: &Path) -> Result<Self> {
        let lock_path = store_dir.join(".orchard.lock");
        // A file that is being deleted answers "access denied" on Windows for a moment, also to
        // the question if it is there. Only an answer that stays is a folder nobody may write.
        let mut tries = 0;
        loop {
            match Self::create_lock(&lock_path) {
                Ok(lock) => return Ok(lock),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => break,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 40 => {
                    if lock_path.exists() {
                        break;
                    }
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return fail(ErrorCode::Fault, format!("cannot create store lock: {e}")),
            }
        }
        if Self::is_stale(&lock_path) && std::fs::remove_file(&lock_path).is_ok() {
            if let Ok(lock) = Self::create_lock(&lock_path) {
                return Ok(lock);
            }
        }
        fail(
            ErrorCode::Busy,
            format!("another writer holds the store lock at {}", lock_path.display()),
        )
    }
}

/// Is there a process with this id? Unsure counts as yes: a live lock is never taken away.
fn process_lives(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        return Path::new(&format!("/proc/{pid}")).exists();
    }
    if cfg!(windows) {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output();
        return match out {
            Ok(o) if o.status.success() => {
                String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\""))
            }
            _ => true,
        };
    }
    true
}

impl Drop for StoreWriteLock {
    fn drop(&mut self) {
        // Windows deletes the file only once it is closed.
        #[cfg(windows)]
        drop(self.file.take());
        // Elsewhere it goes while it is still locked, and only if it is still this one.
        #[cfg(unix)]
        if !self.file.as_ref().is_some_and(|f| Self::is_at(f, &self.path)) {
            return;
        }
        let _ = std::fs::remove_file(&self.path);
    }
}
