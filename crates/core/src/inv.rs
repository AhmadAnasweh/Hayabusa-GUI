//! The analyst's investigation, stored in the case: marks on detections (attack phase, verdict, note), which
//! detections are on the Hayabusa Timeline and how (custom label, manual position, order among equal times,
//! group), and free-text timeline entries. Every change bumps a revision number and is announced on the event
//! bus, so every page and every browser window shows it at once.
//!
//! `on_timeline`: 0 = not on the timeline, 1 = placed there by marking a phase, 2 = added explicitly
//! ("Add to timeline"). Clearing the phase takes a detection off the timeline only when the phase put it there.

use crate::discover::{Mark, Marks};
use crate::store::query_json;
use anyhow::{anyhow, bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

pub const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS inv_marks (
  alert_id INTEGER PRIMARY KEY,
  phase TEXT, verdict TEXT, note TEXT,
  on_timeline INTEGER NOT NULL DEFAULT 0,
  label TEXT, pin REAL, tie REAL, grp TEXT,
  updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inv_manual (
  id INTEGER PRIMARY KEY, ts INTEGER, title TEXT NOT NULL, host TEXT, phase TEXT, note TEXT,
  pin REAL, tie REAL, grp TEXT, created TEXT NOT NULL, updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inv_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, op TEXT NOT NULL, detail TEXT);
"#;

pub const VERDICTS: &[&str] = &["malicious", "suspicious", "benign", "false positive"];

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(SCHEMA)?;
    // tags of detections from earlier versions (suspicious / benign / needs review) become verdicts and notes, once
    let done: Option<String> = c.query_row("SELECT value FROM meta WHERE key='inv_migrated'", [], |r| r.get(0)).optional()?;
    if done.is_none() {
        let tx = c.unchecked_transaction()?;
        let rows: Vec<(String, Option<String>, Option<String>)> = {
            let mut st = tx.prepare("SELECT target_id, tag, note FROM annotations WHERE target_kind='alert'")?;
            let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
            v
        };
        for (id, tag, note) in rows {
            let Ok(id) = id.parse::<i64>() else { continue };
            let verdict = match tag.as_deref() {
                Some("suspicious") => Some("suspicious"),
                Some("benign") => Some("benign"),
                _ => None,
            };
            let mut note = note.filter(|n| !n.trim().is_empty());
            if tag.as_deref() == Some("needs review") {
                note = Some(match note {
                    Some(n) => format!("needs review: {n}"),
                    None => "needs review".into(),
                });
            }
            if verdict.is_none() && note.is_none() {
                continue;
            }
            tx.execute(
                "INSERT INTO inv_marks(alert_id, verdict, note, updated) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(alert_id) DO NOTHING",
                params![id, verdict, note, crate::util::now_iso()],
            )?;
        }
        tx.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('inv_migrated', ?1)", [crate::util::now_iso()])?;
        tx.commit()?;
    }
    Ok(())
}

pub fn rev(c: &Connection) -> Result<u64> {
    Ok(c.query_row("SELECT value FROM meta WHERE key='inv_rev'", [], |r| r.get::<_, String>(0)).optional()?.and_then(|s| s.parse().ok()).unwrap_or(0))
}
fn bump(c: &Connection) -> Result<u64> {
    let r = rev(c)? + 1;
    c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('inv_rev', ?1)", [r.to_string()])?;
    Ok(r)
}
fn log(c: &Connection, op: &str, detail: &Value) -> Result<()> {
    c.execute("INSERT INTO inv_log(at, op, detail) VALUES (?1, ?2, ?3)", params![crate::util::now_iso(), op, detail.to_string()])?;
    Ok(())
}

/// Every mark, for searches (Phase:..., Verdict:...) and results.
pub fn marks(c: &Connection) -> Result<Marks> {
    let mut st = c.prepare("SELECT alert_id, phase, verdict, note, on_timeline FROM inv_marks")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, Mark { phase: r.get(1)?, verdict: r.get(2)?, note: r.get(3)?, on_timeline: r.get::<_, i64>(4)? > 0 })))?;
    let mut m = Marks::new();
    for r in rows {
        let (id, mk) = r?;
        m.insert(id, mk);
    }
    Ok(m)
}

/// The full state of one detection's mark (None = no row), for undo.
fn mark_row(c: &Connection, id: i64) -> Result<Option<Value>> {
    Ok(query_json(c, "SELECT alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp FROM inv_marks WHERE alert_id = ?1", &[&id])?.into_iter().next())
}

fn norm_phase(v: &Value) -> Option<Option<String>> {
    match v {
        Value::Null => Some(None),
        Value::String(s) if s.trim().is_empty() => Some(None),
        Value::String(s) => Some(Some(s.trim().to_string())),
        _ => None,
    }
}

/// Change the marks of detections. `p` holds the ids and only the properties to change:
///   phase (string or null), verdict (one of VERDICTS or null), note (string or null),
///   timeline ("add" | "remove"), label, pin (number or null), tie (number or null), grp (string or null).
/// Returns the new revision and every changed detection's state before the change (for undo).
pub fn mark(c: &Connection, p: &Value) -> Result<Value> {
    let ids: Vec<i64> = p.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
    if ids.is_empty() {
        bail!("no detections given");
    }
    if ids.len() > 200_000 {
        bail!("too many detections at once (at most 200,000)");
    }
    let phase = p.get("phase").map(|v| norm_phase(v).ok_or_else(|| anyhow!("phase must be text or null"))).transpose()?;
    let verdict = match p.get("verdict") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) if s.is_empty() => Some(None),
        Some(Value::String(s)) => {
            let v = s.to_ascii_lowercase().replace(['_', '-'], " ");
            if !VERDICTS.contains(&v.as_str()) {
                bail!("verdict must be one of: {}", VERDICTS.join(", "));
            }
            Some(Some(v))
        }
        _ => bail!("verdict must be text or null"),
    };
    let note = match p.get("note") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(if s.trim().is_empty() { None } else { Some(s.to_string()) }),
        _ => bail!("note must be text or null"),
    };
    let timeline = p.get("timeline").and_then(Value::as_str);
    let now = crate::util::now_iso();
    let tx = c.unchecked_transaction()?;
    let mut before = Vec::with_capacity(ids.len().min(10_000));
    {
        let exists: std::collections::HashSet<i64> = {
            // only detections of this case
            tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS inv_ids(id INTEGER PRIMARY KEY); DELETE FROM temp.inv_ids;")?;
            let mut ins = tx.prepare("INSERT OR IGNORE INTO temp.inv_ids(id) VALUES (?1)")?;
            for id in &ids {
                ins.execute([id])?;
            }
            let mut st = tx.prepare("SELECT a.id FROM alerts a JOIN temp.inv_ids t ON t.id = a.id")?;
            let s = st.query_map([], |r| r.get::<_, i64>(0))?.collect::<Result<_, _>>()?;
            s
        };
        for id in &ids {
            if !exists.contains(id) {
                continue;
            }
            let prev = mark_row(&tx, *id)?;
            if before.len() < 10_000 {
                before.push(json!({"alert_id": id, "state": prev}));
            }
            let (mut ph, mut ve, mut no, mut ot, mut label, mut pin, mut tie, mut grp): (Option<String>, Option<String>, Option<String>, i64, Option<String>, Option<f64>, Option<f64>, Option<String>) = match &prev {
                Some(r) => (
                    r["phase"].as_str().map(String::from),
                    r["verdict"].as_str().map(String::from),
                    r["note"].as_str().map(String::from),
                    r["on_timeline"].as_i64().unwrap_or(0),
                    r["label"].as_str().map(String::from),
                    r["pin"].as_f64(),
                    r["tie"].as_f64(),
                    r["grp"].as_str().map(String::from),
                ),
                None => (None, None, None, 0, None, None, None, None),
            };
            if let Some(newp) = &phase {
                match newp {
                    Some(x) => {
                        ph = Some(x.clone());
                        // marking a phase places the detection on the timeline (unless it is there already)
                        if ot == 0 {
                            ot = 1;
                        }
                    }
                    None => {
                        ph = None;
                        if ot == 1 {
                            ot = 0;
                        }
                    }
                }
            }
            if let Some(v) = &verdict {
                ve = v.clone();
            }
            if let Some(n) = &note {
                no = n.clone();
            }
            match timeline {
                Some("add") => ot = 2,
                Some("remove") => ot = 0,
                _ => {}
            }
            if let Some(v) = p.get("label") {
                label = v.as_str().filter(|s| !s.trim().is_empty()).map(String::from);
            }
            if let Some(v) = p.get("pin") {
                pin = v.as_f64();
            }
            if let Some(v) = p.get("tie") {
                tie = v.as_f64();
            }
            if let Some(v) = p.get("grp") {
                grp = v.as_str().filter(|s| !s.trim().is_empty()).map(String::from);
            }
            if ph.is_none() && ve.is_none() && no.is_none() && ot == 0 && label.is_none() && grp.is_none() {
                tx.execute("DELETE FROM inv_marks WHERE alert_id = ?1", [id])?;
            } else {
                tx.execute(
                    "INSERT INTO inv_marks(alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                     ON CONFLICT(alert_id) DO UPDATE SET phase=excluded.phase, verdict=excluded.verdict, note=excluded.note, on_timeline=excluded.on_timeline,
                       label=excluded.label, pin=excluded.pin, tie=excluded.tie, grp=excluded.grp, updated=excluded.updated",
                    params![id, ph, ve, no, ot, label, pin, tie, grp, now],
                )?;
            }
        }
    }
    let mut detail = p.clone();
    if let Some(o) = detail.as_object_mut() {
        o.remove("ids");
        o.insert("count".into(), json!(ids.len()));
        o.insert("first_ids".into(), json!(ids.iter().take(20).collect::<Vec<_>>()));
    }
    log(&tx, "mark", &detail)?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "changed": ids.len()}))
}

/// Put marks back exactly as they were (undo / redo): `items` = [{alert_id, state: {...} | null}].
pub fn restore(c: &Connection, p: &Value) -> Result<Value> {
    let items = p.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let manual = p.get("manual").and_then(Value::as_array).cloned().unwrap_or_default();
    let now = crate::util::now_iso();
    let tx = c.unchecked_transaction()?;
    let mut before = Vec::new();
    for it in &items {
        let Some(id) = it["alert_id"].as_i64() else { continue };
        before.push(json!({"alert_id": id, "state": mark_row(&tx, id)?}));
        match &it["state"] {
            Value::Null => {
                tx.execute("DELETE FROM inv_marks WHERE alert_id = ?1", [id])?;
            }
            s => {
                tx.execute(
                    "INSERT OR REPLACE INTO inv_marks(alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![id, s["phase"].as_str(), s["verdict"].as_str(), s["note"].as_str(), s["on_timeline"].as_i64().unwrap_or(0), s["label"].as_str(), s["pin"].as_f64(), s["tie"].as_f64(), s["grp"].as_str(), now],
                )?;
            }
        }
    }
    let mut manual_before = Vec::new();
    for m in &manual {
        let Some(id) = m["id"].as_i64() else { continue };
        manual_before.push(json!({"id": id, "state": manual_row(&tx, id)?}));
        match &m["state"] {
            Value::Null => {
                tx.execute("DELETE FROM inv_manual WHERE id = ?1", [id])?;
            }
            s => {
                tx.execute(
                    "INSERT OR REPLACE INTO inv_manual(id, ts, title, host, phase, note, pin, tie, grp, created, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,COALESCE(?10, ?11),?11)",
                    params![id, s["ts"].as_i64(), s["title"].as_str().unwrap_or(""), s["host"].as_str(), s["phase"].as_str(), s["note"].as_str(), s["pin"].as_f64(), s["tie"].as_f64(), s["grp"].as_str(), s["created"].as_str(), now],
                )?;
            }
        }
    }
    log(&tx, "restore", &json!({"marks": items.len(), "manual": manual.len()}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "manual_before": manual_before}))
}

fn manual_row(c: &Connection, id: i64) -> Result<Option<Value>> {
    Ok(query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created FROM inv_manual WHERE id = ?1", &[&id])?.into_iter().next())
}

/// Add or change a free-text timeline entry (`id` absent = new). `ts` may be null (an undated note).
pub fn manual_set(c: &Connection, p: &Value) -> Result<Value> {
    let now = crate::util::now_iso();
    let tx = c.unchecked_transaction()?;
    let (id, before) = match p.get("id").and_then(Value::as_i64) {
        Some(id) => {
            let prev = manual_row(&tx, id)?.ok_or_else(|| anyhow!("timeline entry {id} not found"))?;
            let mut s = prev.clone();
            for k in ["ts", "title", "host", "phase", "note", "pin", "tie", "grp"] {
                if let Some(v) = p.get(k) {
                    s[k] = v.clone();
                }
            }
            if s["title"].as_str().map(|t| t.trim().is_empty()).unwrap_or(true) {
                bail!("a timeline entry needs a title");
            }
            tx.execute(
                "UPDATE inv_manual SET ts=?2, title=?3, host=?4, phase=?5, note=?6, pin=?7, tie=?8, grp=?9, updated=?10 WHERE id=?1",
                params![id, s["ts"].as_i64(), s["title"].as_str(), s["host"].as_str(), s["phase"].as_str().filter(|x| !x.is_empty()), s["note"].as_str(), s["pin"].as_f64(), s["tie"].as_f64(), s["grp"].as_str(), now],
            )?;
            (id, Some(prev))
        }
        None => {
            let title = p.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if title.is_empty() {
                bail!("a timeline entry needs a title");
            }
            tx.execute(
                "INSERT INTO inv_manual(ts, title, host, phase, note, pin, tie, grp, created, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
                params![p.get("ts").and_then(Value::as_i64), title, p.get("host").and_then(Value::as_str), p.get("phase").and_then(Value::as_str).filter(|x| !x.is_empty()), p.get("note").and_then(Value::as_str), p.get("pin").and_then(Value::as_f64), p.get("tie").and_then(Value::as_f64), p.get("grp").and_then(Value::as_str), now],
            )?;
            (tx.last_insert_rowid(), None)
        }
    };
    log(&tx, "manual_set", p)?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "id": id, "before": before}))
}

pub fn manual_delete(c: &Connection, id: i64) -> Result<Value> {
    let tx = c.unchecked_transaction()?;
    let prev = manual_row(&tx, id)?;
    tx.execute("DELETE FROM inv_manual WHERE id = ?1", [id])?;
    log(&tx, "manual_delete", &json!({"id": id}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": prev}))
}

/// Every mark (with timeline properties), for the frontend's store.
pub fn list(c: &Connection) -> Result<Value> {
    let marks = query_json(c, "SELECT alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp, updated FROM inv_marks", &[])?;
    let manual = query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created, updated FROM inv_manual ORDER BY id", &[])?;
    Ok(json!({"rev": rev(c)?, "marks": marks, "manual": manual}))
}

/// The Hayabusa Timeline's entries: detections on the timeline with what the graphic shows, and the
/// free-text entries. The frontend orders and lays them out (and animates every change).
pub fn timeline(c: &Connection) -> Result<Value> {
    let alerts = query_json(
        c,
        "SELECT m.alert_id, m.phase, m.verdict, m.note, m.on_timeline, m.label, m.pin, m.tie, m.grp,
                a.ts, a.host, a.computer, a.rule_title, a.level, a.level_num, a.channel, a.event_id, a.record_id, a.mitre_tactics, a.mitre_tags,
                a.evtx_file, a.rule_file, a.uid, a.users, a.ips, a.details, a.run_id, a.raw_off, a.raw_sha256
         FROM inv_marks m JOIN alerts a ON a.id = m.alert_id WHERE m.on_timeline > 0 ORDER BY a.ts, m.alert_id",
        &[],
    )?;
    let manual = query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp FROM inv_manual ORDER BY id", &[])?;
    Ok(json!({"rev": rev(c)?, "alerts": alerts, "manual": manual}))
}

/// The whole investigation as JSON (export), keyed by Hayabusa's own identity of each detection
/// (EvtxFile, RecordID, Timestamp, RuleID) so it can be imported into another case of the same evidence.
pub fn export(c: &Connection, case_name: &str) -> Result<Value> {
    let marks = query_json(
        c,
        "SELECT m.phase, m.verdict, m.note, m.on_timeline, m.label, m.pin, m.tie, m.grp, a.ts, a.evtx_file, a.record_id, a.rule_id, a.rule_title, a.host
         FROM inv_marks m JOIN alerts a ON a.id = m.alert_id ORDER BY a.ts",
        &[],
    )?;
    let manual = query_json(c, "SELECT ts, title, host, phase, note, pin, tie, grp FROM inv_manual ORDER BY id", &[])?;
    Ok(json!({"format": "hayabusa-gui-investigation/1", "case": case_name, "exported": crate::util::now_iso(), "tool_version": crate::TOOL_VERSION, "marks": marks, "manual": manual}))
}

/// Import an exported investigation: marks are matched to this case's detections by (EvtxFile name,
/// RecordID, Timestamp, RuleID); manual entries are added. Returns how many matched.
pub fn import(c: &Connection, v: &Value) -> Result<Value> {
    if v["format"].as_str() != Some("hayabusa-gui-investigation/1") {
        bail!("not a Hayabusa GUI investigation file (format hayabusa-gui-investigation/1)");
    }
    let now = crate::util::now_iso();
    let tx = c.unchecked_transaction()?;
    let (mut matched, mut unmatched) = (0u64, 0u64);
    for m in v["marks"].as_array().cloned().unwrap_or_default() {
        let file = m["evtx_file"].as_str().unwrap_or("");
        let base = file.rsplit(['\\', '/']).next().unwrap_or(file).to_string();
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM alerts WHERE ts = ?1 AND COALESCE(rule_id,'') = ?2 AND (record_id IS ?3) AND (evtx_file = ?4 OR evtx_file LIKE '%' || ?5) LIMIT 1",
                params![m["ts"].as_i64(), m["rule_id"].as_str().unwrap_or(""), m["record_id"].as_i64(), file, format!("\\{base}")],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(id) => {
                matched += 1;
                tx.execute(
                    "INSERT OR REPLACE INTO inv_marks(alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![id, m["phase"].as_str(), m["verdict"].as_str(), m["note"].as_str(), m["on_timeline"].as_i64().unwrap_or(0), m["label"].as_str(), m["pin"].as_f64(), m["tie"].as_f64(), m["grp"].as_str(), now],
                )?;
            }
            None => unmatched += 1,
        }
    }
    let mut added = 0u64;
    for m in v["manual"].as_array().cloned().unwrap_or_default() {
        let title = m["title"].as_str().unwrap_or("").trim();
        if title.is_empty() {
            continue;
        }
        tx.execute(
            "INSERT INTO inv_manual(ts, title, host, phase, note, pin, tie, grp, created, updated) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)",
            params![m["ts"].as_i64(), title, m["host"].as_str(), m["phase"].as_str(), m["note"].as_str(), m["pin"].as_f64(), m["tie"].as_f64(), m["grp"].as_str(), now],
        )?;
        added += 1;
    }
    log(&tx, "import", &json!({"matched": matched, "unmatched": unmatched, "manual": added}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "matched": matched, "unmatched": unmatched, "manual_added": added}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE annotations(target_kind TEXT, target_id TEXT, tag TEXT, note TEXT);
                         CREATE TABLE alerts(id INTEGER PRIMARY KEY, ts INTEGER, host TEXT, computer TEXT, rule_title TEXT, level TEXT, level_num INTEGER, channel TEXT, event_id INTEGER, record_id INTEGER,
                         mitre_tactics TEXT, mitre_tags TEXT, evtx_file TEXT, rule_file TEXT, uid INTEGER, users TEXT, ips TEXT, details TEXT, run_id INTEGER, raw_off INTEGER, raw_sha256 TEXT, rule_id TEXT);").unwrap();
        for i in 1..=5 {
            c.execute("INSERT INTO alerts(id, ts, host, rule_title, record_id, evtx_file, rule_id) VALUES (?1, ?2, 'H', 'r', ?1, 'C:\\x\\Security.evtx', 'rid')", params![i, i * 1000]).unwrap();
        }
        c.execute("INSERT INTO annotations VALUES ('alert', '4', 'suspicious', 'old note'), ('alert', '5', 'needs review', '')", []).unwrap();
        init(&c).unwrap();
        c
    }

    #[test]
    fn marking_places_on_the_timeline_and_unmarking_removes() {
        let c = db();
        // migrated tags
        let m = marks(&c).unwrap();
        assert_eq!(m[&4].verdict.as_deref(), Some("suspicious"));
        assert_eq!(m[&5].note.as_deref(), Some("needs review"));
        let r = mark(&c, &json!({"ids": [1, 2], "phase": "Initial Access"})).unwrap();
        assert_eq!(r["changed"], 2);
        assert_eq!(timeline(&c).unwrap()["alerts"].as_array().unwrap().len(), 2);
        // verdict alone does not place on the timeline
        mark(&c, &json!({"ids": [3], "verdict": "malicious"})).unwrap();
        assert_eq!(timeline(&c).unwrap()["alerts"].as_array().unwrap().len(), 2);
        // explicit add keeps it there when the phase is cleared
        mark(&c, &json!({"ids": [2], "timeline": "add"})).unwrap();
        mark(&c, &json!({"ids": [1, 2], "phase": null})).unwrap();
        let t = timeline(&c).unwrap();
        assert_eq!(t["alerts"].as_array().unwrap().len(), 1);
        assert_eq!(t["alerts"][0]["alert_id"], 2);
        assert!(mark(&c, &json!({"ids": [1], "verdict": "evil"})).is_err());
        // unknown ids are ignored
        mark(&c, &json!({"ids": [999], "phase": "Execution"})).unwrap();
        assert!(marks(&c).unwrap().get(&999).is_none());
    }

    #[test]
    fn undo_restores_exact_state() {
        let c = db();
        mark(&c, &json!({"ids": [1], "phase": "Execution", "note": "a"})).unwrap();
        let r = mark(&c, &json!({"ids": [1], "phase": "Persistence", "verdict": "malicious"})).unwrap();
        let undo = json!({"items": r["before"]});
        restore(&c, &undo).unwrap();
        let m = marks(&c).unwrap();
        assert_eq!(m[&1].phase.as_deref(), Some("Execution"));
        assert_eq!(m[&1].verdict, None);
        // undo of the first mark removes the row
        let r0 = json!({"items": [{"alert_id": 1, "state": null}]});
        restore(&c, &r0).unwrap();
        assert!(marks(&c).unwrap().get(&1).is_none());
    }

    #[test]
    fn manual_entries_and_export_import() {
        let c = db();
        let r = manual_set(&c, &json!({"title": "Phishing mail opened", "ts": 500, "phase": "Initial Access"})).unwrap();
        let id = r["id"].as_i64().unwrap();
        manual_set(&c, &json!({"id": id, "title": "Phishing mail opened by j.doe"})).unwrap();
        assert!(manual_set(&c, &json!({"title": "  "})).is_err());
        mark(&c, &json!({"ids": [3], "phase": "Execution", "label": "payload ran"})).unwrap();
        let ex = export(&c, "t").unwrap();
        let c2 = db();
        let im = import(&c2, &ex).unwrap();
        assert_eq!(im["matched"].as_u64().unwrap(), 3); // 3 + the two migrated verdict/note rows of the first case
        assert_eq!(im["manual_added"], 1);
        let t = timeline(&c2).unwrap();
        assert_eq!(t["alerts"][0]["label"], "payload ran");
        manual_delete(&c, id).unwrap();
        assert_eq!(timeline(&c).unwrap()["manual"].as_array().unwrap().len(), 0);
        assert!(rev(&c).unwrap() >= 4);
    }
}
