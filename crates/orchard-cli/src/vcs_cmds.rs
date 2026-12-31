use std::collections::BTreeMap;
use std::path::Path;

use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::store::Store;
use orchard_vcs::advanced::{
    bisect_reset, bisect_start, bisect_status, bisect_step, blame_for, repair_lines, repair_plan, shelf_apply,
    shelf_drop, shelf_list, shelf_save,
};
use orchard_vcs::door::local_reader;
use serde_json::{json, Value as JsonValue};

fn opt_one<'a>(opts: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    opts.get(name).and_then(|v| v.first()).map(String::as_str)
}

pub fn handle_vcs_advanced(
    sdir: &Path,
    fdir: &Path,
    pos: &[String],
    opts: &BTreeMap<String, Vec<String>>,
    key: impl FnOnce() -> Result<KeySigner>,
) -> Result<(JsonValue, String, u8)> {
    let cmd = pos[0].as_str();
    let sub = pos.get(1).map(String::as_str).unwrap_or("");
    let line = opt_one(opts, "line").unwrap_or("main");

    match cmd {
        "blame" => {
            let path = pos
                .get(1)
                .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "blame needs <path>"))?;
            let store = Store::open(sdir, true)?;
            let gate = local_reader(&store, "blame", &[line], key)?;
            let lines = blame_for(&store, line, path, &gate)?;
            let text = lines
                .iter()
                .map(|l| format!("{:>4} {} {} | {}", l.line_no, &l.change[..l.change.len().min(12)], &l.author[..l.author.len().min(10)], l.text))
                .collect::<Vec<_>>()
                .join("\n");
            Ok((json!({ "path": path, "line": line, "lines": lines }), text, 0))
        }

        "shelf" => match sub {
            "save" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf save needs <name>"))?;
                let rec = shelf_save(fdir, name)?;
                let text = format!("Saved shelf \"{}\" ({} files).", rec.name, rec.files);
                Ok((serde_json::to_value(&rec).unwrap_or_default(), text, 0))
            }
            "" | "list" => {
                let list = shelf_list(fdir)?;
                let text = if list.is_empty() {
                    "No shelves saved.".to_string()
                } else {
                    list.iter().map(|s| format!("  {}", s.name)).collect::<Vec<_>>().join("\n")
                };
                Ok((json!({ "shelves": list }), text, 0))
            }
            "apply" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf apply needs <name>"))?;
                let files = shelf_apply(fdir, name)?;
                let text = format!("Applied shelf \"{name}\" ({files} files).");
                Ok((json!({ "name": name, "files": files }), text, 0))
            }
            "drop" => {
                let name = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "shelf drop needs <name>"))?;
                shelf_drop(fdir, name)?;
                let text = format!("Dropped shelf \"{name}\".");
                Ok((json!({ "name": name, "dropped": true }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown shelf subcommand \"{other}\"")),
        },

        "bisect" => match sub {
            "start" => {
                let good = pos
                    .get(2)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "bisect start needs <good> <bad>"))?;
                let bad = pos
                    .get(3)
                    .ok_or_else(|| OrchardError::new(ErrorCode::Usage, "bisect start needs <good> <bad>"))?;
                let store = Store::open(sdir, true)?;
                let st = bisect_start(&store, fdir, line, good, bad)?;
                let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                let text = format!("Bisect started on {line}: test {cur} ({} candidates).", st.commits.len());
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "good" => {
                let st = bisect_step(fdir, true)?;
                let text = if let Some(ref c) = st.culprit {
                    format!("Bisect complete: culprit is {c}.")
                } else {
                    let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                    format!("Bisect next: test {cur}.")
                };
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "bad" => {
                let st = bisect_step(fdir, false)?;
                let text = if let Some(ref c) = st.culprit {
                    format!("Bisect complete: culprit is {c}.")
                } else {
                    let cur = st.commits.get(st.current).cloned().unwrap_or_default();
                    format!("Bisect next: test {cur}.")
                };
                Ok((serde_json::to_value(&st).unwrap_or_default(), text, 0))
            }
            "" | "status" => {
                let st = bisect_status(fdir)?;
                let text = match &st {
                    Some(s) => format!("Bisect active on {} (done={}).", s.line, s.done),
                    None => "No active bisect session.".to_string(),
                };
                Ok((json!({ "bisect": st }), text, 0))
            }
            "reset" => {
                let cleared = bisect_reset(fdir)?;
                let text = if cleared {
                    "Bisect session reset.".to_string()
                } else {
                    "No active bisect session.".to_string()
                };
                Ok((json!({ "reset": cleared }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown bisect subcommand \"{other}\"")),
        },

        "repair" => match sub {
            "" | "plan" => {
                let store = Store::open(sdir, true)?;
                let plan = repair_plan(&store)?;
                let text = plan.actions.join("\n");
                let exit = if plan.ok { 0 } else { 3 };
                Ok((serde_json::to_value(&plan).unwrap_or_default(), text, exit))
            }
            "lines" => {
                let lines = repair_lines(&Store::open(sdir, false)?)?;
                let text = if lines.is_empty() {
                    "Every line stands where its log says. Nothing was changed.".to_string()
                } else {
                    format!("Set back to what the log says: {}. Now run \"orchard verify\".", lines.join(", "))
                };
                Ok((serde_json::json!({ "lines": lines }), text, 0))
            }
            other => fail(ErrorCode::Usage, format!("unknown repair subcommand \"{other}\"")),
        },

        _ => fail(ErrorCode::Usage, format!("unknown command \"{cmd}\"")),
    }
}
