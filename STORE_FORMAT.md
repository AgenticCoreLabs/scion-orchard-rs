# Scion-Orchard Store Format and Compatibility

How both editions of Scion-Orchard store data, so that each can read and check a store of the other. The paths `src/...` below are files of the JavaScript edition, [scion-orchard-js](https://github.com/AgenticCoreLabs/scion-orchard-js).

---

## 1. On-Disk Store Layout

A store directory (`ORCHARD_STORE` / `--store`) contains:
```text
<store>/
├── store.json              # {"id":"r_<64hex>","records":"sqlite","files":"packs","replica"?:true}
├── records.sqlite          # Authoritative truth logs & maps (SQLite WAL, synchronous=FULL, secure_delete=ON)
├── derived.sqlite          # Reconstructible derived data (trees, roots, graph indexes; layout="4")
├── files/
│   ├── index.sqlite        # Pack index (packs, obj, sim, dead, meta)
│   └── packs/
│       ├── p000001.pack    # Append-only sealed pack files ("ORPK\x01" + records + SEAL)
│       ├── next            # Highest allocated pack number
│       └── removed.list    # 43-byte entries for permanently wiped object IDs
└── vault/
    └── f_<64hex>.sealed    # X25519+HKDF+AES-256-GCM framed sealed copies of hidden content
```

---

## 2. Canonical Binary Encoding (`enc`, Format 1)

From `src/base/enc.mjs` (`ENCODING_FORMAT = 1`, `MAX_DEPTH = 64`):

| Tag Byte | Type | Payload |
|---|---|---|
| `0x00` | `null` | none |
| `0x01` | `false` | none |
| `0x02` | `true` | none |
| `0x03` | `uint` (`>= 0`) | shortest-form LEB128 varint (up to `2^53 - 1`) |
| `0x04` | `nint` (`< 0`) | shortest-form LEB128 varint of `(-1 - n)` |
| `0x05` | `bytes` | varint `len` + `len` raw bytes |
| `0x06` | `text` | varint `len` + `len` strict UTF-8 bytes |
| `0x07` | `list` | varint `n` + `n` encoded values |
| `0x08` | `map` | varint `n` + `n` pairs of `(varint key_len, key_utf8, value)`, strictly sorted by UTF-8 key bytes, no duplicate keys |

Strict decoder rules: non-shortest varint, trailing bytes, unsorted/duplicate map keys, invalid UTF-8, or nesting depth `> 64` MUST fail with `BAD_ENCODING` (exit 3).

---

## 3. Domain-Separated Hashing & IDs (`hash`, Format 1)

From `src/base/hash.mjs` (`HASH_FORMAT = 1`, `CHAIN_FORMAT = 1`, `MARK_FORMAT = 1`):
- **Hash function:** `SHA-256("orchard:" + domain + "\0" + data...)`
- **Text ID format:** `<letter>_<64 lowercase hex>` (`^[a-z]_[0-9a-f]{64}$`)
- **Record binary ID format:** 33 bytes = `[tag_byte, 32_raw_hash_bytes]`

| Domain | Text Prefix | Tag Byte | Meaning |
|---|---|---|---|
| `content` | `f_` | `1` | Whole file content / reason text |
| `chunk` | `k_` | `2` | Rolling-hash chunk of large content (`>= 4 MiB`) |
| `change` | `c_` | `3` | Change record |
| `tree` | `t_` | `4` | Derived directory listing |
| `key` | `y_` | `5` | Registered Ed25519 public key |
| `proposal` | `p_` | `6` | Proposal for voting |
| `record` | `r_` | `7` | Genesis / signed / chained record |
| `snapshot` | `s_` | `8` | Derived snapshot |
| `manifest` | `m_` | `9` | Chunk list manifest for large content |
| `node` | `n_` | `10` | Knowledge graph node |

- **Plain domains (no IDs):** `chain`, `sign`, `mark`, `seal`.
- **Log Hash Chain (`chainNext`):**
  `SHA-256("orchard:chain\0" || prev_chain_32B || utf8(log + "\0" + seq + "\0" + text_key + "\0") || SHA-256(body))`
  Empty log head: `seq = 0`, `chain = [0u8; 32]`.
- **Keyed Mark (`keyedMark`):** `HMAC-SHA256(key, "orchard:mark\0" || data)`.

---

## 4. SQLite Records Store (`records-sqlite`, Format 1)

From `src/storage/records-sqlite.mjs`:
- Schema:
  - `meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID` (`format` = `"1"`)
  - `log_rows (log TEXT NOT NULL, seq INTEGER NOT NULL, key BLOB NOT NULL, body BLOB NOT NULL, chain BLOB NOT NULL, PRIMARY KEY (log, seq)) WITHOUT ROWID`
  - `INDEX log_rows_by_key ON log_rows (log, key, seq)`
  - `map_rows (map TEXT NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, ver INTEGER NOT NULL, PRIMARY KEY (map, key)) WITHOUT ROWID`
  - Append-only triggers `log_rows_no_update` and `log_rows_no_delete`.
- **Short-form log key encoding:** Any log key matching `^[a-z]_[0-9a-f]{64}$` is stored as 35 bytes: `[letter_ascii, 0x5f, 0xff, 32_raw_bytes]`. All other keys are stored as UTF-8. Hash chain is always computed over the text key.
- **CAS semantics:** `set(map, key, val, expect)` checks current `ver` (`0` if absent), increments `ver = have + 1`, fails with `CAS` (exit 2) on mismatch.

---

## 5. PackFiles Storage, Chunker, Delta & Codecs (`pack`, Format 1)

From `src/storage/files-packs.mjs`, `chunker.mjs`, `delta.mjs`, `codec.mjs`, `content.mjs`:
- **Pack magic:** `"ORPK"` + `0x01`.
- **Record wire layout:**
  - `flags`: bits 0–1 kind (`0=f_`, `1=k_`, `2=m_`), bits 2–3 codec (`0=raw`, `1=brotli`, `2=zstd`), bit 4 (`0x10`) delta flag, bit 6 (`0x40`) wiped flag.
  - `varint(rawLen)`, `varint(payloadLen)`
  - `[32 bytes manifestRaw]` if `kind == 2`
  - `[33 bytes baseId]` if `flags & 0x10`
  - `payload` (`payloadLen` bytes)
- **Batch seal:** `[0x03]` + `varint(batchLen)` + `"SEAL"`.
- **Content chunking (`WHOLE_LIMIT = 4 MiB`):**
  - `GEAR[i] = LE_i32(SHA-256("orchard:gear:1:{i}")[0..4])`
  - `<= 256 MiB`: `min=16 KiB, bits=16, max=256 KiB`; `> 256 MiB`: `min=256 KiB, bits=20, max=4 MiB`.
  - Manifest: `encode([1, total_size, [[chunk_hash_32B, chunk_len], ...]])` stored under `m_<content_hash>`.
- **Delta format (`DELTA_FORMAT = 1`):** `varint(baseLen)` + `varint(targetLen)` + ops (`0x00 varint(len) literal_bytes` | `0x01 varint(off) varint(len)`).

---

## 6. Cryptography (`keys`, `seal`, `vault`)

- **Signatures (`SIGNATURE_FORMAT = 1`):** Ed25519 over `"orchard:sign\0" || message`. Private keys stored in PKCS#8 PEM (`0600` on Unix, optional AES-256-CBC passphrase encryption). Key ID = `y_` + `hashBytes("key", pubkey_32B)`.
- **Sealing (`SEAL_FORMAT = 1`):** X25519 ephemeral DH + `HKDF-SHA256(ikm=shared, salt=ephPub||readerPub, info="orchard:seal", len=32)` -> AES-256-GCM with `AAD = ephPub || readerPub`.
  Wire format: `[0x01, ephPub(32), nonce(12), ciphertext, tag(16)]`.
- **Vault (`VAULT_FORMAT = 1`):** `u32be(headLen)` + `encode([1, contentId_33B, [[adminKeyId_33B, sealedKey], ...], nonceStart_8B])` + 1 MiB AES-256-GCM frames (`u32be(len) || last_u8 || ciphertext || tag_16B`, `nonce = nonceStart || u32be(frameIndex)`, `AAD = contentId_33B || last_u8`).

---

## 7. Truth Records & Derived Trees

- **Genesis (`STORE_FORMAT = 1`):** `log="genesis"`, `seq=1`, `key=store_id`, `body=encode([1, name, cls, owner_32B, time_ms, nonce_16B])`, `store_id = idOf("record", body)`. Classes: `code`, `internal`, `notes`.
- **Change (`CHANGE_FORMAT = 1`):** `log="changes"`, `key=change_id`, `body=encode([1, parents_33B[], author_33B, time_ms, reason_content_id_33B, entries[], extra_map])`.
- **Refs & Moves (`REF_FORMAT = 1`, `MOVE_FORMAT = 1`):**
  - `map="refs"`: `key=ref_name`, `value=encode([target_33B_or_null, moves_count])`.
  - `log="moves"`: `key=ref_name`, `body=encode([1, ref, to_33B_or_null, kind, who_33B_or_null, time_or_null])`.
  - Kinds: `land`, `forward`, `undo`, `redo`, `create`, `drop`, `import`.
- **Key Register (`KEY_EVENT_FORMAT = 1`):** `log="keys"`, `body=encode([1, kind, body_map, sigs[], time_ms])`. Signed payload: `encode(["key-event", store_id_33B, prev_chain_32B, kind, body_map, time_ms])`.
- **Rulebook (`RULEBOOK_FORMAT = 1`):** `log="rulebook"`, `body=encode([1, rules_map, time_ms, sigs[], keysSeq])`. Signed payload: `encode(["rulebook", store_id_33B, prev_chain_32B, keysSeq, rules_map, time_ms])`.
- **Derived Trees (`TREE_FORMAT = 1`, `DERIVED_LAYOUT = "4"`):** `encode([[name, mode, id_33B], ...])` stored in `derived.sqlite` (`map="tree"` with 20-byte base64url key, `map="root"` with 32-byte base64url key).

---

## 8. CLI, Environment Variables, Error Codes & Command Inventory

- **Commands:** the JavaScript edition has **387**; its `docs/COMMANDS.md` lists them all. The Rust edition has the main ones, with the same names.
- **Global Options:** `--store`, `--with`, `--folder`, `--keys`, `--key`, `--json`, `--help`, `--debug`.
- **Environment Variables:** `ORCHARD_STORE`, `ORCHARD_KEYS`, `ORCHARD_KEY`, `ORCHARD_FOLDER`, `ORCHARD_KEY_PASSPHRASE`, `ORCHARD_DEBUG`.
- **Error Codes & Exit Codes (`src/base/errors.mjs`):**
  - Exit `0`: Success
  - Exit `1`: `BAD_ID`, `READ_ONLY`, `NO_STORE`, `EXISTS`, `USAGE`, `UNKNOWN`, `BAD_PATH`, `NOT_LOCAL`, `NO_CHANGE`, `NO_REASON`, `NEEDS_REASON`, `TOO_BIG`, `SECRET`, `NOT_ALLOWED`, `NEVER_AUTOMATIC`, `BAD_SIGNATURE`, `KEY_UNSAFE`, `DIRTY`, `HIDDEN_CONTENT`, `STAYS_INSIDE`, `ON_HOLD`, `PLAYBOOK_RULE`, `WAITS`
  - Exit `2`: `CAS`, `BUSY`, `STALE`, `OFFLINE`, `OVERLOAD`
  - Exit `3`: `BAD_ENCODING`, `DAMAGED`, `BAD_FORMAT`
  - Exit `4`: `FAULT`

---

## 9. Cargo Workspace Architecture

```text
scion-orchard-rs/
├── Cargo.toml
├── crates/
│   ├── orchard-core/        # enc, errors, hash, paths, codec, chunker, delta, records-sqlite, files-packs, content, keys, seal, vault, secrets, store, change, refs, tree, registry, rulebook
│   ├── orchard-vcs/         # init, read, checkout, status, history, diff, undo/redo, verify, backup/restore, blame, shelf, bisect, propose/vote/review, repair
│   ├── orchard-governance/  # keys, builders, teams, org tree, access, restricted, shares, holds, hide/purge, approvals, personas, lenses, register, actors/grants/sessions
│   ├── orchard-graph/       # parsers, Rayon parallel graph build/rebuild, search, note, tag, explain, trace, affected, impact, context, brain
│   ├── orchard-work/        # playbooks, runs, pieces, judgments, artifacts, cards, workspace/memory, myfiles
│   ├── orchard-net/         # tools serve (22 MCP tools), server, clone/fetch/push/sync, git, ci, cache, seed
│   └── orchard-cli/         # CLI dispatcher, --json/text formatting, help generator, `orchard` binary
```
