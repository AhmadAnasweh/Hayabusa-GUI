//! Shared view state of the browser UI, kept by the server so it survives restarts (the page's own storage
//! does not: each start may use another port, and the browser keeps storage per port) and so every window
//! shares it.
//!
//! * global state (`<settings>\ui-state.json`): theme, time zone, phase colours, columns, saved searches,
//!   query history, timeline export options, window positions, ...;
//! * case state (the case database, `meta.ui_state`): time range, query, filters, selection, page settings;
//! * defaults (`<settings>\ui-defaults.json`): what "Save as default" stored and "Default" goes back to.
//!
//! The server does not interpret the state: the frontend owns its shape. Writes are whole top-level keys
//! (a patch replaces the keys it names), files are written atomically (temporary file, then rename).

use anyhow::{bail, Result};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

fn read_obj(p: &Path) -> Map<String, Value> {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

pub fn write_atomic(p: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    // rename over the old file; retried briefly (antivirus or indexers may hold it for a moment)
    let mut last = None;
    for _ in 0..20 {
        match std::fs::rename(&tmp, p) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last.map(anyhow::Error::from).unwrap_or_else(|| anyhow::anyhow!("rename failed")))
}

pub fn global_path(settings: &Path) -> PathBuf {
    settings.join("ui-state.json")
}
pub fn defaults_path(settings: &Path) -> PathBuf {
    settings.join("ui-defaults.json")
}

pub fn get_global(settings: &Path) -> Map<String, Value> {
    read_obj(&global_path(settings))
}

fn merge(into: &mut Map<String, Value>, patch: &Value) -> Result<()> {
    let Some(p) = patch.as_object() else { bail!("patch must be an object") };
    for (k, v) in p {
        if v.is_null() {
            into.remove(k);
        } else {
            into.insert(k.clone(), v.clone());
        }
    }
    Ok(())
}

/// Apply a patch to the global state; returns the new state.
pub fn patch_global(settings: &Path, patch: &Value) -> Result<Map<String, Value>> {
    let mut g = get_global(settings);
    merge(&mut g, patch)?;
    let bytes = serde_json::to_vec_pretty(&Value::Object(g.clone()))?;
    if bytes.len() > 8 << 20 {
        bail!("view state too large");
    }
    write_atomic(&global_path(settings), &bytes)?;
    Ok(g)
}

pub fn get_case(db: &rusqlite::Connection) -> Result<Map<String, Value>> {
    Ok(crate::store::get_meta(db, "ui_state")?.and_then(|s| serde_json::from_str::<Value>(&s).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default())
}

pub fn patch_case(db: &rusqlite::Connection, patch: &Value) -> Result<Map<String, Value>> {
    let mut c = get_case(db)?;
    merge(&mut c, patch)?;
    let s = Value::Object(c.clone()).to_string();
    if s.len() > 8 << 20 {
        bail!("view state too large");
    }
    crate::store::set_meta(db, "ui_state", &s)?;
    Ok(c)
}

pub fn get_defaults(settings: &Path) -> Option<Value> {
    std::fs::read(defaults_path(settings)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// "Save as default": the given snapshot ({global, case}) becomes the baseline.
pub fn save_defaults(settings: &Path, snapshot: &Value) -> Result<Value> {
    if !snapshot.is_object() {
        bail!("defaults must be an object");
    }
    let v = json!({"saved": crate::util::now_iso(), "global": snapshot.get("global").cloned().unwrap_or(json!({})), "case": snapshot.get("case").cloned().unwrap_or(json!({}))});
    write_atomic(&defaults_path(settings), &serde_json::to_vec_pretty(&v)?)?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patches_and_defaults() {
        let d = std::env::temp_dir().join(format!("hg-ui-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&d).unwrap();
        patch_global(&d, &json!({"theme": "dark", "tz": "utc"})).unwrap();
        let g = patch_global(&d, &json!({"theme": "light", "tz": null})).unwrap();
        assert_eq!(g.get("theme").unwrap(), "light");
        assert!(g.get("tz").is_none());
        assert_eq!(get_global(&d).get("theme").unwrap(), "light");
        assert!(get_defaults(&d).is_none());
        save_defaults(&d, &json!({"global": {"theme": "dark"}, "case": {"query": "Level:high"}})).unwrap();
        assert_eq!(get_defaults(&d).unwrap()["case"]["query"], "Level:high");
        assert!(patch_global(&d, &json!([1])).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
