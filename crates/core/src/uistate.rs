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

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

/// The object in a settings file; none when there is no file. A file that cannot be read for a moment (an antivirus looks at
/// what was just written) is tried again for a second and then is an error, never "no settings": the next change would be
/// written back without everything else that was in it.
fn read_obj(p: &Path) -> Result<Option<Map<String, Value>>> {
    let mut last = None;
    for _ in 0..40 {
        match std::fs::read(p) {
            Ok(b) => {
                return Ok(Some(match serde_json::from_slice::<Value>(&b) {
                    Ok(Value::Object(o)) => o,
                    _ => {
                        // damaged: start afresh, but keep what is there
                        log::warn!("{} is damaged; a copy is kept beside it", p.display());
                        let _ = std::fs::copy(p, p.with_extension("damaged.json"));
                        Map::new()
                    }
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => last = Some(e),
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(last.map(anyhow::Error::from).unwrap_or_else(|| anyhow::anyhow!("not readable"))).with_context(|| format!("read {}", p.display()))
}

pub fn write_atomic(p: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    // a name of its own for every write: two at the same time must not share it
    static N: AtomicU32 = AtomicU32::new(0);
    let tmp = p.with_extension(format!("tmp{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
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

/// The global state as it was last read or written, and the time and size of the file then: only a file that another program
/// changed is read again. The lock also makes a change (read, merge, write) one step when two windows save at once.
struct Known {
    path: PathBuf,
    stamp: Option<(SystemTime, u64)>,
    state: Map<String, Value>,
}
static KNOWN: Mutex<Option<Known>> = Mutex::new(None);
fn stamp(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}
fn load_global(known: &mut Option<Known>, settings: &Path) -> Result<Map<String, Value>> {
    let path = global_path(settings);
    let now = stamp(&path);
    if let Some(k) = known.as_ref().filter(|k| k.path == path) {
        if now.is_none() && path.parent().is_some_and(Path::exists) || now == k.stamp {
            return Ok(k.state.clone());
        }
    }
    match read_obj(&path) {
        Ok(o) => {
            let state = o.unwrap_or_default();
            *known = Some(Known { path, stamp: now, state: state.clone() });
            Ok(state)
        }
        // not readable, but this program knows what is in it
        Err(e) => known.as_ref().filter(|k| k.path == path).map(|k| k.state.clone()).ok_or(e),
    }
}
pub fn get_global(settings: &Path) -> Result<Map<String, Value>> {
    load_global(&mut KNOWN.lock(), settings)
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
    let mut known = KNOWN.lock();
    let mut g = load_global(&mut known, settings)?;
    merge(&mut g, patch)?;
    let bytes = serde_json::to_vec_pretty(&Value::Object(g.clone()))?;
    if bytes.len() > 8 << 20 {
        bail!("view state too large");
    }
    let path = global_path(settings);
    write_atomic(&path, &bytes)?;
    *known = Some(Known { stamp: stamp(&path), path, state: g.clone() });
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
    read_obj(&defaults_path(settings)).ok().flatten().filter(|o| !o.is_empty()).map(Value::Object)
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
        assert_eq!(get_global(&d).unwrap().get("theme").unwrap(), "light");
        assert!(get_defaults(&d).is_none());
        save_defaults(&d, &json!({"global": {"theme": "dark"}, "case": {"query": "Level:high"}})).unwrap();
        assert_eq!(get_defaults(&d).unwrap()["case"]["query"], "Level:high");
        assert!(patch_global(&d, &json!([1])).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hg-ui-{name}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Up to 2.1 a settings file that could not be read for a moment counted as empty: the next change removed all the rest.
    #[cfg(windows)]
    #[test]
    fn a_file_in_use_never_loses_settings() {
        use std::os::windows::fs::OpenOptionsExt;
        // as a scanner does: nobody else may open it
        let hold = |p: PathBuf| std::fs::OpenOptions::new().read(true).share_mode(0).open(p).unwrap();
        let d = folder("busy");
        std::fs::write(global_path(&d), br#"{"theme":"glow","savedSearches":[{"name":"a"}],"onboarded":true}"#).unwrap();
        let held = hold(global_path(&d));
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
        });
        assert_eq!(get_global(&d).unwrap().len(), 3, "waited for");
        h.join().unwrap();
        // in use for longer than anyone waits: an error, never "no settings"
        let e = folder("busy2");
        std::fs::write(global_path(&e), br#"{"theme":"glow","onboarded":true}"#).unwrap();
        let held = hold(global_path(&e));
        assert!(get_global(&e).is_err());
        assert!(patch_global(&e, &json!({"tz": "utc"})).is_err(), "nothing is written over what could not be read");
        drop(held);
        let g = patch_global(&e, &json!({"tz": "local"})).unwrap();
        assert_eq!((g.get("theme").unwrap(), g.get("onboarded").unwrap(), g.get("tz").unwrap()), (&json!("glow"), &json!(true), &json!("local")));
        for x in [d, e] {
            let _ = std::fs::remove_dir_all(x);
        }
    }

    #[test]
    fn changes_at_the_same_time_are_all_kept() {
        let d = folder("many");
        std::thread::scope(|s| {
            for t in 0..8 {
                let d = &d;
                s.spawn(move || {
                    for i in 0..6 {
                        patch_global(d, &json!({ format!("k{t}-{i}"): i })).unwrap();
                    }
                });
            }
        });
        let on_disk: Value = serde_json::from_slice(&std::fs::read(global_path(&d)).unwrap()).unwrap();
        assert_eq!(on_disk.as_object().unwrap().len(), 48);
        assert_eq!(get_global(&d).unwrap().len(), 48);
        // changed by another program: read again
        std::fs::write(global_path(&d), br#"{"theme":"flow"}"#).unwrap();
        assert_eq!(get_global(&d).unwrap().len(), 1);
        // damaged: a copy is kept
        std::fs::write(global_path(&d), b"{ not json").unwrap();
        assert!(get_global(&d).unwrap().is_empty());
        assert!(d.join("ui-state.damaged.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
