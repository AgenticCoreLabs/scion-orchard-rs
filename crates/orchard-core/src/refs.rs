use crate::enc::{decode, encode, Value};
use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::hash::{id_from_bytes, id_to_bytes, Domain};

pub const REF_FORMAT: u64 = 1;
pub const MOVE_FORMAT: u64 = 1;
pub const MOVE_KINDS: &[&str] = &["land", "forward", "undo", "redo", "create", "drop", "import"];

pub fn check_ref_name(name: &str) -> Result<&str> {
    if name.is_empty() || name.len() > 200 {
        return fail(ErrorCode::Usage, "a line name is 1 to 200 characters");
    }
    for part in name.split('/') {
        let b = part.as_bytes();
        if b.is_empty()
            || !b[0].is_ascii_alphanumeric()
            || !b
                .iter()
                .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            || part.contains("..")
            || part.ends_with('.')
            || part.ends_with(".lock")
        {
            return fail(ErrorCode::Usage, format!("\"{name}\" is not a valid line name"));
        }
    }
    Ok(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefValue {
    pub target: Option<String>,
    pub moves: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveRecord {
    pub ref_name: String,
    pub to: Option<String>,
    pub kind: String,
    pub who: Option<String>,
    pub time: Option<i64>,
    /// For an undo and a redo: when the request was signed, and the signature of `who`.
    pub at: Option<i64>,
    pub sig: Option<Vec<u8>>,
}

/// The moves that carry the signature of who made them. A line that is made or ended has its
/// signed record in the log `lines`; a landing has the signature in its change.
const SIGNED_MOVES: [&str; 2] = ["undo", "redo"];

pub fn encode_ref(target: Option<&str>, moves: i64) -> Result<Vec<u8>> {
    let t = match target {
        Some(id) => Value::Bytes(id_to_bytes(id, Some(Domain::Change))?),
        None => Value::Null,
    };
    encode(&Value::List(vec![t, Value::Int(moves)]))
}

pub fn decode_ref(bytes: &[u8]) -> Result<RefValue> {
    let v = decode(bytes)?;
    let list = v
        .as_list()
        .filter(|l| l.len() == 2)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref value is not readable"))?;
    let target = match &list[0] {
        Value::Null => None,
        Value::Bytes(b) => Some(id_from_bytes(b, Some(Domain::Change))?),
        _ => return fail(ErrorCode::Damaged, "a ref value is not readable"),
    };
    let moves = list[1]
        .as_i64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref value is not readable"))?;
    Ok(RefValue { target, moves })
}

pub fn encode_move(m: &MoveRecord) -> Result<Vec<u8>> {
    if !MOVE_KINDS.contains(&m.kind.as_str()) {
        return fail(ErrorCode::Fault, format!("unknown kind of ref move: {}", m.kind));
    }
    check_ref_name(&m.ref_name)?;
    let landing = m.kind == "land" || m.kind == "import";
    let to_val = match &m.to {
        Some(id) => Value::Bytes(id_to_bytes(id, Some(Domain::Change))?),
        None => Value::Null,
    };
    let who_val = if landing {
        Value::Null
    } else {
        let w = m
            .who
            .as_deref()
            .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "non-landing move requires who"))?;
        Value::Bytes(id_to_bytes(w, Some(Domain::Key))?)
    };
    let time_val = if landing {
        Value::Null
    } else {
        let t = m
            .time
            .ok_or_else(|| OrchardError::new(ErrorCode::Fault, "non-landing move requires time"))?;
        Value::Int(t)
    };
    let mut row = vec![
        Value::Int(MOVE_FORMAT as i64),
        Value::Text(m.ref_name.clone()),
        to_val,
        Value::Text(m.kind.clone()),
        who_val,
        time_val,
    ];
    if SIGNED_MOVES.contains(&m.kind.as_str()) {
        let Some(sig) = &m.sig else {
            return fail(ErrorCode::Fault, format!("a move of the kind \"{}\" is kept with its signature", m.kind));
        };
        row.extend([m.at.map_or(Value::Null, Value::Int), Value::Bytes(sig.clone())]);
    }
    encode(&Value::List(row))
}

pub fn decode_move(bytes: &[u8]) -> Result<MoveRecord> {
    let v = decode(bytes)?;
    let list = v
        .as_list()
        .filter(|l| l.len() == 6 || l.len() == 8)
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref move is not readable"))?;
    let fmt = list[0]
        .as_u64()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref move is not readable"))?;
    if fmt > MOVE_FORMAT {
        return fail(ErrorCode::BadFormat, format!("a ref move has format {fmt}"));
    }
    let ref_name = list[1]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref move is not readable"))?
        .to_string();
    let to = match &list[2] {
        Value::Null => None,
        Value::Bytes(b) => Some(id_from_bytes(b, Some(Domain::Change))?),
        _ => return fail(ErrorCode::Damaged, "a ref move is not readable"),
    };
    let kind = list[3]
        .as_str()
        .ok_or_else(|| OrchardError::new(ErrorCode::Damaged, "a ref move is not readable"))?
        .to_string();
    let who = match &list[4] {
        Value::Null => None,
        Value::Bytes(b) => Some(id_from_bytes(b, Some(Domain::Key))?),
        _ => return fail(ErrorCode::Damaged, "a ref move is not readable"),
    };
    let time = match &list[5] {
        Value::Null => None,
        Value::Int(t) => Some(*t),
        _ => return fail(ErrorCode::Damaged, "a ref move is not readable"),
    };
    let (at, sig) = match list.get(6..) {
        Some([Value::Null, Value::Bytes(sig)]) => (None, Some(sig.clone())),
        Some([Value::Int(at), Value::Bytes(sig)]) => (Some(*at), Some(sig.clone())),
        Some([]) => (None, None),
        _ => return fail(ErrorCode::Damaged, "a ref move is not readable"),
    };
    if sig.is_some() && !SIGNED_MOVES.contains(&kind.as_str()) {
        return fail(ErrorCode::Damaged, "a ref move is not readable");
    }
    Ok(MoveRecord {
        ref_name,
        to,
        kind,
        who,
        time,
        at,
        sig,
    })
}
