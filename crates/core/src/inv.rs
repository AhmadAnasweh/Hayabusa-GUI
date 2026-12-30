//! The analyst's investigation, stored in the case: marks on detections (attack phase, verdict, note), which
//! detections are on the Hayabusa Timeline and how (custom label, manual position, order among equal times,
//! group), and free-text timeline entries. Every change bumps a revision number and is announced on the event
//! bus, so every page and every browser window shows it at once.
//!
//! `on_timeline`: 0 = not on the timeline, 1 = placed there by marking a phase, 2 = added explicitly
//! ("Add to timeline"). Clearing the phase takes a detection off the timeline only when the phase put it there.

use crate::discover::{Mark, Marks};
use crate::store::{begin, query_json};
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
  pin REAL, tie REAL, grp TEXT, created TEXT NOT NULL, updated TEXT NOT NULL, fields TEXT
);
CREATE TABLE IF NOT EXISTS inv_boxes (phase TEXT PRIMARY KEY, note TEXT NOT NULL, updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS inv_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, op TEXT NOT NULL, detail TEXT);
"#;

/// The box of the entries without a phase (its note is stored under this name).
pub const NO_PHASE: &str = "(no phase)";

/// The most detections one action takes ("Select all", then a mark): more than any case seen so far holds.
pub const MAX_IDS: usize = 1_000_000;

pub const VERDICTS: &[&str] = &["malicious", "suspicious", "benign", "false positive"];

/// What a custom event can say besides its time, title, host, phase and note: `level` (1-5), `user`, `command`, `ip` and
/// `source` (where the analyst knows it from). Kept as a JSON object; unknown keys and empty values are dropped.
const MANUAL_FIELDS: &[&str] = &["level", "user", "command", "ip", "source"];
fn manual_fields(v: &Value) -> Option<String> {
    let parsed;
    let o = match v {
        Value::Object(o) => o,
        Value::String(s) => {
            parsed = serde_json::from_str::<Value>(s).ok()?;
            parsed.as_object()?
        }
        _ => return None,
    };
    let kept: serde_json::Map<String, Value> = MANUAL_FIELDS
        .iter()
        .filter_map(|k| {
            let v = o.get(*k)?;
            let keep = match v {
                Value::String(s) => !s.trim().is_empty() && s.len() <= 20_000,
                Value::Number(n) => *k == "level" && n.as_i64().is_some_and(|n| (1..=5).contains(&n)),
                _ => false,
            };
            keep.then(|| (k.to_string(), v.clone()))
        })
        .collect();
    (!kept.is_empty()).then(|| Value::Object(kept).to_string())
}
/// `fields` of query results as an object instead of its JSON text.
fn open_fields(mut rows: Vec<Value>) -> Vec<Value> {
    for r in &mut rows {
        let v = r["fields"].as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null);
        r["fields"] = v;
    }
    rows
}

/// Everything the analyst said about the case: the phase, verdict and note of detections (`inv_marks`) and the tags and notes of events,
/// entities, links and processes (`annotations`). Up to 2.1 detections were tagged in `annotations`, too; those rows were taken over once
/// (see `init`) and count no longer.
const ANNOTATED: &str = "SELECT n.id AS id, n.target_kind AS target_kind, n.target_id AS target_id, n.tag AS tag, n.note AS note, n.created AS created, n.updated AS updated,
        CASE n.target_kind
            WHEN 'entity' THEN (SELECT kind || ': ' || label FROM entities WHERE id = CAST(n.target_id AS INTEGER))
            WHEN 'link' THEN COALESCE((SELECT label FROM links WHERE id = CAST(n.target_id AS INTEGER)), 'a connection that the last analysis no longer found')
            WHEN 'process' THEN (SELECT image || ' @ ' || host FROM processes WHERE pkey = n.target_id)
            ELSE n.target_id END AS target_label,
        NULL AS phase, NULL AS verdict, 0 AS on_timeline, NULL AS ts, NULL AS level_num, NULL AS rule_title, NULL AS host, NULL AS mitre_tactics
     FROM annotations n WHERE n.target_kind <> 'alert'
     UNION ALL
     SELECT NULL, 'alert', CAST(m.alert_id AS TEXT), m.verdict, m.note, m.updated, m.updated, a.rule_title || ' @ ' || COALESCE(a.host, ''),
        m.phase, m.verdict, m.on_timeline, a.ts, a.level_num, a.rule_title, a.host, a.mitre_tactics
     FROM inv_marks m JOIN alerts a ON a.id = m.alert_id WHERE m.phase IS NOT NULL OR m.verdict IS NOT NULL OR m.note IS NOT NULL";

/// The annotations with names that a reader understands, the one changed last first. `filter`: "" = all, "phase", "note", or a tag / verdict.
/// At most `limit` of them ("Select all" can mark hundreds of thousands), and how many there are.
pub fn annotations(c: &Connection, filter: &str, limit: i64) -> Result<(Vec<Value>, i64)> {
    let only = match filter {
        "" => "1",
        "phase" => "phase IS NOT NULL",
        "note" => "note IS NOT NULL AND TRIM(note) <> ''",
        _ => "tag = ?1",
    };
    let cond = format!("FROM ({ANNOTATED}) WHERE {only} AND ?1 = ?1");
    let total = c.query_row(&format!("SELECT COUNT(*) {cond}"), [filter], |r| r.get(0))?;
    Ok((query_json(c, &format!("SELECT * {cond} ORDER BY updated DESC, ts, id DESC LIMIT ?2"), &[&filter, &limit])?, total))
}

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(SCHEMA)?;
    if !crate::store::has_column(c, "inv_manual", "fields")? {
        c.execute_batch("ALTER TABLE inv_manual ADD COLUMN fields TEXT;")?;
    }
    // tags of detections from earlier versions (suspicious / benign / needs review) become verdicts and notes, once
    let done: Option<String> = c.query_row("SELECT value FROM meta WHERE key='inv_migrated'", [], |r| r.get(0)).optional()?;
    if done.is_none() {
        let tx = begin(c)?;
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
    let tx = begin(c)?;
    let (before, changed) = mark_in(&tx, p)?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "changed": changed}))
}

/// `mark` inside the caller's transaction: the states before the change, and how many detections it covered.
fn mark_in(tx: &Connection, p: &Value) -> Result<(Vec<Value>, usize)> {
    let ids: Vec<i64> = p.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_i64).collect()).unwrap_or_default();
    if ids.is_empty() {
        bail!("no detections given");
    }
    if ids.len() > MAX_IDS {
        bail!("too many detections at once (at most 1,000,000)");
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
    let mut before = Vec::with_capacity(ids.len());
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
            let prev = mark_row(tx, *id)?;
            before.push(json!({"alert_id": id, "state": prev}));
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
    log(tx, "mark", &detail)?;
    Ok((before, ids.len()))
}

/// Several changes as one: all of them or none, one revision, one undo step (moving or deleting many timeline
/// entries together). `calls` = [{method: "inv.mark" | "inv.manual_set" | "inv.manual_delete", params}].
/// Returns what `restore` needs to undo everything.
pub fn batch(c: &Connection, p: &Value) -> Result<Value> {
    let calls = p.get("calls").and_then(Value::as_array).cloned().unwrap_or_default();
    if calls.is_empty() {
        bail!("no changes given");
    }
    let tx = begin(c)?;
    let (mut before, mut manual_before) = (Vec::new(), Vec::new());
    // an entry changed twice in one batch goes back to its state before the first change
    let (mut seen, mut seen_manual) = (std::collections::HashSet::new(), std::collections::HashSet::new());
    for call in &calls {
        let params = call.get("params").unwrap_or(&Value::Null);
        match call.get("method").and_then(Value::as_str).unwrap_or("") {
            "inv.mark" => {
                for b in mark_in(&tx, params)?.0 {
                    if seen.insert(b["alert_id"].as_i64()) {
                        before.push(b);
                    }
                }
            }
            "inv.manual_set" => {
                let (id, prev) = manual_set_in(&tx, params)?;
                if seen_manual.insert(id) {
                    manual_before.push(json!({"id": id, "state": prev}));
                }
            }
            "inv.manual_delete" => {
                let id = params.get("id").and_then(Value::as_i64).ok_or_else(|| anyhow!("missing id"))?;
                let prev = manual_delete_in(&tx, id)?;
                if seen_manual.insert(id) {
                    manual_before.push(json!({"id": id, "state": prev}));
                }
            }
            other => bail!("not possible in a batch: {other}"),
        }
    }
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "manual_before": manual_before}))
}

/// Empty the timeline: every detection comes off it (with its label, place and group), the free-text entries and the
/// box notes are deleted. Phases, verdicts and notes of the detections stay unless `clear_marks` is true.
/// Returns what `restore` needs to put everything back.
pub fn reset(c: &Connection, p: &Value) -> Result<Value> {
    let clear = p.get("clear_marks").and_then(Value::as_bool).unwrap_or(false);
    let now = crate::util::now_iso();
    let tx = begin(c)?;
    let state = |v: Value, key: &str| json!({key: v[key].clone(), "state": v});
    let before: Vec<Value> = query_json(&tx, "SELECT alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp FROM inv_marks WHERE on_timeline > 0", &[])?.into_iter().map(|v| state(v, "alert_id")).collect();
    let manual_before: Vec<Value> = open_fields(query_json(&tx, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created, fields FROM inv_manual ORDER BY id", &[])?).into_iter().map(|v| state(v, "id")).collect();
    let boxes_before = query_json(&tx, "SELECT phase, note FROM inv_boxes ORDER BY phase", &[])?;
    if clear {
        tx.execute("DELETE FROM inv_marks WHERE on_timeline > 0", [])?;
    } else {
        tx.execute("UPDATE inv_marks SET on_timeline = 0, label = NULL, pin = NULL, tie = NULL, grp = NULL, updated = ?1 WHERE on_timeline > 0", [&now])?;
        tx.execute("DELETE FROM inv_marks WHERE on_timeline = 0 AND phase IS NULL AND verdict IS NULL AND note IS NULL AND label IS NULL AND grp IS NULL", [])?;
    }
    tx.execute("DELETE FROM inv_manual", [])?;
    tx.execute("DELETE FROM inv_boxes", [])?;
    log(&tx, "reset", &json!({"detections": before.len(), "manual": manual_before.len(), "boxes": boxes_before.len(), "clear_marks": clear}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "manual_before": manual_before, "boxes_before": boxes_before}))
}

fn box_note_in(tx: &Connection, phase: &str, note: Option<&str>) -> Result<Value> {
    let prev: Option<String> = tx.query_row("SELECT note FROM inv_boxes WHERE phase = ?1", [phase], |r| r.get(0)).optional()?;
    match note.filter(|n| !n.trim().is_empty()) {
        Some(n) => tx.execute("INSERT OR REPLACE INTO inv_boxes(phase, note, updated) VALUES (?1, ?2, ?3)", params![phase, n, crate::util::now_iso()])?,
        None => tx.execute("DELETE FROM inv_boxes WHERE phase = ?1", [phase])?,
    };
    Ok(json!({"phase": phase, "note": prev}))
}

/// The note of a phase box on the timeline (empty or null removes it).
pub fn box_note(c: &Connection, p: &Value) -> Result<Value> {
    let phase = p.get("phase").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("missing phase"))?;
    let tx = begin(c)?;
    let before = box_note_in(&tx, phase, p.get("note").and_then(Value::as_str))?;
    log(&tx, "box_note", &json!({"phase": phase}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "boxes_before": [before]}))
}

fn boxes(c: &Connection) -> Result<Value> {
    Ok(json!(query_json(c, "SELECT phase, note FROM inv_boxes ORDER BY phase", &[])?))
}

/// The malware name an antivirus detection carries ("Exploit:Script/IISNemes.A!gen"): Hayabusa's Details call it
/// Threat (Microsoft Defender 1116), the event itself "Threat Name" (1006, 1015, 1117 ...).
pub fn threat_name(details: Option<&str>, all_fields: Option<&str>) -> Option<String> {
    let find = |s: Option<&str>, keys: &[&str]| -> Option<String> {
        let v: Value = serde_json::from_str(s?).ok()?;
        keys.iter().filter_map(|k| v.get(k)).find_map(|x| x.as_str().map(str::trim).filter(|t| !t.is_empty() && *t != "-" && *t != "n/a").map(String::from))
    };
    find(all_fields, &["Threat Name", "ThreatName"]).or_else(|| find(details, &["Threat", "ThreatName", "Threat Name"]))
}

/// Put marks back exactly as they were (undo / redo): `items` = [{alert_id, state: {...} | null}], `manual` =
/// [{id, state}], `boxes` = [{phase, note | null}].
pub fn restore(c: &Connection, p: &Value) -> Result<Value> {
    let items = p.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let manual = p.get("manual").and_then(Value::as_array).cloned().unwrap_or_default();
    let box_notes = p.get("boxes").and_then(Value::as_array).cloned().unwrap_or_default();
    let now = crate::util::now_iso();
    let tx = begin(c)?;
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
                    "INSERT OR REPLACE INTO inv_manual(id, ts, title, host, phase, note, pin, tie, grp, created, updated, fields) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,COALESCE(?10, ?11),?11,?12)",
                    params![id, s["ts"].as_i64(), s["title"].as_str().unwrap_or(""), s["host"].as_str(), s["phase"].as_str(), s["note"].as_str(), s["pin"].as_f64(), s["tie"].as_f64(), s["grp"].as_str(), s["created"].as_str(), now, manual_fields(&s["fields"])],
                )?;
            }
        }
    }
    let mut boxes_before = Vec::new();
    for b in &box_notes {
        let Some(phase) = b["phase"].as_str() else { continue };
        boxes_before.push(box_note_in(&tx, phase, b["note"].as_str())?);
    }
    log(&tx, "restore", &json!({"marks": items.len(), "manual": manual.len(), "boxes": box_notes.len()}))?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": before, "manual_before": manual_before, "boxes_before": boxes_before}))
}

fn manual_row(c: &Connection, id: i64) -> Result<Option<Value>> {
    Ok(open_fields(query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created, fields FROM inv_manual WHERE id = ?1", &[&id])?).into_iter().next())
}

/// Add or change a free-text timeline entry (`id` absent = new). `ts` may be null (an undated note).
pub fn manual_set(c: &Connection, p: &Value) -> Result<Value> {
    let tx = begin(c)?;
    let (id, before) = manual_set_in(&tx, p)?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "id": id, "before": before}))
}

fn manual_set_in(tx: &Connection, p: &Value) -> Result<(i64, Option<Value>)> {
    let now = crate::util::now_iso();
    let (id, before) = match p.get("id").and_then(Value::as_i64) {
        Some(id) => {
            let prev = manual_row(tx, id)?.ok_or_else(|| anyhow!("timeline entry {id} not found"))?;
            let mut s = prev.clone();
            for k in ["ts", "title", "host", "phase", "note", "pin", "tie", "grp", "fields"] {
                if let Some(v) = p.get(k) {
                    s[k] = v.clone();
                }
            }
            if s["title"].as_str().map(|t| t.trim().is_empty()).unwrap_or(true) {
                bail!("a timeline entry needs a title");
            }
            tx.execute(
                "UPDATE inv_manual SET ts=?2, title=?3, host=?4, phase=?5, note=?6, pin=?7, tie=?8, grp=?9, updated=?10, fields=?11 WHERE id=?1",
                params![id, s["ts"].as_i64(), s["title"].as_str(), s["host"].as_str(), s["phase"].as_str().filter(|x| !x.is_empty()), s["note"].as_str(), s["pin"].as_f64(), s["tie"].as_f64(), s["grp"].as_str(), now, manual_fields(&s["fields"])],
            )?;
            (id, Some(prev))
        }
        None => {
            let title = p.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if title.is_empty() {
                bail!("a timeline entry needs a title");
            }
            tx.execute(
                "INSERT INTO inv_manual(ts, title, host, phase, note, pin, tie, grp, created, updated, fields) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10)",
                params![p.get("ts").and_then(Value::as_i64), title, p.get("host").and_then(Value::as_str), p.get("phase").and_then(Value::as_str).filter(|x| !x.is_empty()), p.get("note").and_then(Value::as_str), p.get("pin").and_then(Value::as_f64), p.get("tie").and_then(Value::as_f64), p.get("grp").and_then(Value::as_str), now, p.get("fields").and_then(manual_fields)],
            )?;
            (tx.last_insert_rowid(), None)
        }
    };
    log(tx, "manual_set", p)?;
    Ok((id, before))
}

pub fn manual_delete(c: &Connection, id: i64) -> Result<Value> {
    let tx = begin(c)?;
    let prev = manual_delete_in(&tx, id)?;
    let r = bump(&tx)?;
    tx.commit()?;
    Ok(json!({"rev": r, "before": prev}))
}

fn manual_delete_in(tx: &Connection, id: i64) -> Result<Option<Value>> {
    let prev = manual_row(tx, id)?;
    tx.execute("DELETE FROM inv_manual WHERE id = ?1", [id])?;
    log(tx, "manual_delete", &json!({"id": id}))?;
    Ok(prev)
}

/// Every mark (with timeline properties), for the frontend's store.
pub fn list(c: &Connection) -> Result<Value> {
    let marks = query_json(c, "SELECT alert_id, phase, verdict, note, on_timeline, label, pin, tie, grp, updated FROM inv_marks", &[])?;
    let manual = open_fields(query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created, updated, fields FROM inv_manual ORDER BY id", &[])?);
    Ok(json!({"rev": rev(c)?, "marks": marks, "manual": manual, "boxes": boxes(c)?}))
}

/// The Hayabusa Timeline's entries: detections on the timeline with what the graphic shows, and the
/// free-text entries. The frontend orders and lays them out (and animates every change).
pub fn timeline(c: &Connection) -> Result<Value> {
    let mut alerts = query_json(
        c,
        "SELECT m.alert_id, m.phase, m.verdict, m.note, m.on_timeline, m.label, m.pin, m.tie, m.grp,
                a.ts, a.host, a.computer, a.rule_title, a.level, a.level_num, a.channel, a.event_id, a.record_id, a.mitre_tactics, a.mitre_tags,
                a.evtx_file, a.rule_file, a.uid, a.users, a.ips, a.details, a.run_id, a.raw_off, a.raw_sha256,
                CASE WHEN f.all_fields LIKE '%Threat%' THEN f.all_fields END AS threat
         FROM inv_marks m JOIN alerts a ON a.id = m.alert_id LEFT JOIN alert_all_fields f ON f.id = a.id WHERE m.on_timeline > 0 ORDER BY a.ts, m.alert_id",
        &[],
    )?;
    for a in &mut alerts {
        a["threat"] = json!(threat_name(a["details"].as_str(), a["threat"].as_str()));
    }
    let manual = open_fields(query_json(c, "SELECT id, ts, title, host, phase, note, pin, tie, grp, created, fields FROM inv_manual ORDER BY id", &[])?);
    Ok(json!({"rev": rev(c)?, "alerts": alerts, "manual": manual, "boxes": boxes(c)?}))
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
    let mut manual = open_fields(query_json(c, "SELECT ts, title, host, phase, note, pin, tie, grp, created, fields FROM inv_manual ORDER BY id", &[])?);
    for m in &mut manual {
        // for a reader of the file: this is not from the logs
        m["origin"] = json!("custom event, added manually by the analyst");
    }
    Ok(json!({"format": "hayabusa-gui-investigation/1", "case": case_name, "exported": crate::util::now_iso(), "tool_version": crate::TOOL_VERSION, "marks": marks, "manual": manual, "boxes": boxes(c)?}))
}

/// Import an exported investigation: marks are matched to this case's detections by (EvtxFile name,
/// RecordID, Timestamp, RuleID); manual entries are added. Returns how many matched.
pub fn import(c: &Connection, v: &Value) -> Result<Value> {
    if v["format"].as_str() != Some("hayabusa-gui-investigation/1") {
        bail!("not a Hayabusa GUI investigation file (format hayabusa-gui-investigation/1)");
    }
    let now = crate::util::now_iso();
    let tx = begin(c)?;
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
            "INSERT INTO inv_manual(ts, title, host, phase, note, pin, tie, grp, created, updated, fields) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,COALESCE(?10, ?9),?9,?11)",
            params![m["ts"].as_i64(), title, m["host"].as_str(), m["phase"].as_str(), m["note"].as_str(), m["pin"].as_f64(), m["tie"].as_f64(), m["grp"].as_str(), now, m["created"].as_str(), manual_fields(&m["fields"])],
        )?;
        added += 1;
    }
    for b in v["boxes"].as_array().cloned().unwrap_or_default() {
        if let (Some(phase), Some(note)) = (b["phase"].as_str(), b["note"].as_str()) {
            box_note_in(&tx, phase, Some(note))?;
        }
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
                         mitre_tactics TEXT, mitre_tags TEXT, evtx_file TEXT, rule_file TEXT, uid INTEGER, users TEXT, ips TEXT, details TEXT, run_id INTEGER, raw_off INTEGER, raw_sha256 TEXT, rule_id TEXT);
                         CREATE TABLE alert_all_fields(id INTEGER PRIMARY KEY, all_fields TEXT);").unwrap();
        for i in 1..=5 {
            c.execute("INSERT INTO alerts(id, ts, host, rule_title, record_id, evtx_file, rule_id) VALUES (?1, ?2, 'H', 'r', ?1, 'C:\\x\\Security.evtx', 'rid')", params![i, i * 1000]).unwrap();
        }
        c.execute("INSERT INTO annotations VALUES ('alert', '4', 'suspicious', 'old note'), ('alert', '5', 'needs review', '')", []).unwrap();
        init(&c).unwrap();
        c
    }

    #[test]
    fn custom_events_keep_their_details_through_edit_undo_export_and_import() {
        let c = db();
        let r = manual_set(&c, &json!({"ts": 5000, "title": "Phishing mail opened", "host": "WS1", "phase": "Initial Access", "fields": {"level": 4, "user": "jdoe", "command": "winword.exe invoice.docm", "source": "Mail gateway", "ip": " ", "other": "x"}})).unwrap();
        let id = r["id"].as_i64().unwrap();
        let t = timeline(&c).unwrap();
        let m = &t["manual"][0];
        assert_eq!(m["fields"], json!({"level": 4, "user": "jdoe", "command": "winword.exe invoice.docm", "source": "Mail gateway"}), "empty and unknown fields are dropped");
        assert!(m["created"].as_str().is_some());
        // changing the title alone keeps the fields; undo brings the old state back, fields included
        let e = manual_set(&c, &json!({"id": id, "title": "Mail opened"})).unwrap();
        assert_eq!(timeline(&c).unwrap()["manual"][0]["fields"]["user"], "jdoe");
        manual_set(&c, &json!({"id": id, "fields": {"user": "other"}})).unwrap();
        assert_eq!(timeline(&c).unwrap()["manual"][0]["fields"], json!({"user": "other"}));
        restore(&c, &json!({"manual": [{"id": id, "state": e["before"]}]})).unwrap();
        assert_eq!(timeline(&c).unwrap()["manual"][0]["fields"]["command"], "winword.exe invoice.docm");
        // the investigation file says what it is, and another case gets the event back whole
        let x = export(&c, "case").unwrap();
        assert!(x["manual"][0]["origin"].as_str().unwrap().contains("added manually"));
        let c2 = db();
        import(&c2, &x).unwrap();
        let m2 = &timeline(&c2).unwrap()["manual"][0];
        assert_eq!((&m2["title"], &m2["fields"]["source"], &m2["created"]), (&x["manual"][0]["title"], &json!("Mail gateway"), &x["manual"][0]["created"]));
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

    #[test]
    fn a_batch_is_one_change_and_one_undo_step() {
        let c = db();
        mark(&c, &json!({"ids": [1, 2, 3], "phase": "Execution"})).unwrap();
        let m = manual_set(&c, &json!({"title": "note", "ts": 10})).unwrap()["id"].as_i64().unwrap();
        let r0 = rev(&c).unwrap();
        let state = |c: &Connection| { let mut l = list(c).unwrap(); l["rev"] = Value::Null; for k in ["marks", "manual"] { for x in l[k].as_array_mut().unwrap() { x["updated"] = Value::Null; } } l };
        let s0 = state(&c);
        // delete two detections and the free-text entry together; one of them is changed twice
        let b = batch(&c, &json!({"calls": [
            {"method": "inv.mark", "params": {"ids": [1], "pin": 5000.0}},
            {"method": "inv.mark", "params": {"ids": [1, 2], "timeline": "remove"}},
            {"method": "inv.manual_delete", "params": {"id": m}},
        ]})).unwrap();
        assert_eq!(rev(&c).unwrap(), r0 + 1);
        let t = timeline(&c).unwrap();
        assert_eq!(t["alerts"].as_array().unwrap().len(), 1);
        assert!(t["manual"].as_array().unwrap().is_empty());
        let u = restore(&c, &json!({"items": b["before"], "manual": b["manual_before"]})).unwrap();
        assert_eq!(state(&c), s0);
        // redo with what the undo returned
        restore(&c, &json!({"items": u["before"], "manual": u["manual_before"]})).unwrap();
        assert_eq!(timeline(&c).unwrap()["alerts"].as_array().unwrap().len(), 1);
        // a failing call leaves nothing behind
        let s1 = state(&c);
        assert!(batch(&c, &json!({"calls": [{"method": "inv.mark", "params": {"ids": [3], "phase": "Impact"}}, {"method": "inv.manual_set", "params": {"title": " "}}]})).is_err());
        assert_eq!(state(&c), s1);
    }

    #[test]
    fn reset_empties_the_timeline_and_can_be_undone() {
        for clear in [false, true] {
            let c = db();
            mark(&c, &json!({"ids": [1], "phase": "Execution", "note": "why", "label": "ran", "pin": 7.0})).unwrap();
            mark(&c, &json!({"ids": [2], "timeline": "add"})).unwrap();
            manual_set(&c, &json!({"title": "mail", "ts": 10})).unwrap();
            box_note(&c, &json!({"phase": "Execution", "note": "macro"})).unwrap();
            let t0 = timeline(&c).unwrap();
            assert_eq!(t0["boxes"], json!([{"phase": "Execution", "note": "macro"}]));
            let r = reset(&c, &json!({"clear_marks": clear})).unwrap();
            let t = timeline(&c).unwrap();
            assert!(t["alerts"].as_array().unwrap().is_empty() && t["manual"].as_array().unwrap().is_empty() && t["boxes"].as_array().unwrap().is_empty());
            let m = marks(&c).unwrap();
            // the phase and note of a detection survive a plain reset; a bare "added" mark leaves no row
            assert_eq!(m.get(&1).and_then(|x| x.phase.clone()).is_some(), !clear);
            assert!(!m.contains_key(&2));
            // marks that were never on the timeline are not touched
            assert_eq!(m[&4].verdict.as_deref(), Some("suspicious"));
            restore(&c, &json!({"items": r["before"], "manual": r["manual_before"], "boxes": r["boxes_before"]})).unwrap();
            let mut t1 = timeline(&c).unwrap();
            t1["rev"] = t0["rev"].clone();
            assert_eq!(t1, t0);
        }
    }

    #[test]
    fn threat_names_of_antivirus_detections() {
        let name = "Exploit:Script/IISNemes.A!gen";
        let d = json!({"Threat": name, "Severity": "Severe"}).to_string();
        assert_eq!(threat_name(Some(&d), None).as_deref(), Some(name));
        let a = json!({"Threat Name": name, "Threat ID": 1}).to_string();
        assert_eq!(threat_name(Some("{}"), Some(&a)).as_deref(), Some(name));
        assert_eq!(threat_name(Some(&json!({"Threat": "-"}).to_string()), Some("null")), None);
        assert_eq!(threat_name(Some("not json"), None), None);
        let c = db();
        c.execute("INSERT INTO alert_all_fields VALUES (1, ?1)", [&a]).unwrap();
        mark(&c, &json!({"ids": [1, 2], "phase": "Execution"})).unwrap();
        let t = timeline(&c).unwrap();
        assert_eq!(t["alerts"][0]["threat"], name);
        assert!(t["alerts"][1]["threat"].is_null());
    }
}
