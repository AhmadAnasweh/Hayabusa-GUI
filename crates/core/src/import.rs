//! Import results Hayabusa already produced (`csv-timeline` or `json-timeline`, any profile), without the EVTX
//! files. Each file is copied into the case's `hayabusa` folder unchanged (evidence), recorded as a Hayabusa run,
//! and every record becomes one detection row pointing at its exact bytes in that copy (offset, length, SHA-256),
//! the same way detections from an analysis do.
//!
//! Robust to what real exports contain: any column order and profile (minimal, standard, verbose, all-field-info,
//! super-verbose, the soc-tool profile), every timestamp style Hayabusa writes (default local time with offset,
//! `-U` UTC, `-O` ISO-8601, RFC 2822, RFC 3339, US, US military, European), JSON Lines, a JSON array or pretty
//! printed objects one after another, a UTF-8 byte order mark, CRLF line endings, malformed or truncated records
//! (skipped and reported with their line numbers), exact duplicates (kept: the table mirrors the file; reported).

use crate::case::Case;
use crate::hayabusa::AlertRow;
use crate::ingest::{Progress, ProgressHandle};
use crate::util;
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::params;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Parse every timestamp style Hayabusa writes. Returns UTC microseconds and whether the text named a zone.
pub fn parse_hayabusa_ts(s: &str) -> Option<(i64, bool)> {
    parse_hayabusa_ts_with(s, false)
}

/// `day_first`: dates written dd-mm-yyyy (Hayabusa --European-time) instead of mm-dd-yyyy (--US-time,
/// --US-military-time). The two cannot be told apart from one date like 05-06-2021: the file decides
/// (`day_first_of`).
pub fn parse_hayabusa_ts_with(s: &str, day_first: bool) -> Option<(i64, bool)> {
    let s = s.trim().trim_matches('"').trim();
    if s.is_empty() {
        return None;
    }
    use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
    // ISO-8601 / RFC 3339 with zone: 2021-11-08T21:36:45.123456Z, 2021-11-08 21:36:45.123+09:00
    if let Ok(d) = DateTime::parse_from_rfc3339(&s.replacen(' ', "T", 1)) {
        return Some((d.with_timezone(&Utc).timestamp_micros(), true));
    }
    // RFC 2822: Tue, 9 Nov 2021 06:36:45 +0900
    if let Ok(d) = DateTime::parse_from_rfc2822(s) {
        return Some((d.with_timezone(&Utc).timestamp_micros(), true));
    }
    // default / -U: 2021-11-09 06:36:45.123 +09:00 (zone after a space)
    let zone_fmts = [
        "%Y-%m-%d %H:%M:%S%.f %:z",
        "%Y-%m-%d %H:%M:%S%.f %z",
        "%Y-%m-%dT%H:%M:%S%.f %:z",
        // US: 11-09-2021 06:36:45.123 AM +09:00 ; US military: 11-09-2021 18:36:45.123 +09:00 ; European: 09-11-2021 ...
        "%m-%d-%Y %I:%M:%S%.f %p %:z",
        if day_first { "%d-%m-%Y %H:%M:%S%.f %:z" } else { "%m-%d-%Y %H:%M:%S%.f %:z" },
        if day_first { "%m-%d-%Y %H:%M:%S%.f %:z" } else { "%d-%m-%Y %H:%M:%S%.f %:z" },
        "%Y/%m/%d %H:%M:%S%.f %:z",
    ];
    for f in zone_fmts {
        if let Ok(d) = DateTime::parse_from_str(s, f) {
            return Some((d.with_timezone(&Utc).timestamp_micros(), true));
        }
    }
    // "... UTC" suffix
    if let Some(rest) = s.strip_suffix(" UTC").or_else(|| s.strip_suffix("Z")) {
        for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
            if let Ok(n) = NaiveDateTime::parse_from_str(rest, f) {
                return Some((Utc.from_utc_datetime(&n).timestamp_micros(), true));
            }
        }
    }
    // no zone at all: read as UTC (reported to the analyst)
    for f in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f", "%m-%d-%Y %I:%M:%S%.f %p", "%m-%d-%Y %H:%M:%S%.f", "%d-%m-%Y %H:%M:%S%.f", "%Y/%m/%d %H:%M:%S%.f"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, f) {
            return Some((Utc.from_utc_datetime(&n).timestamp_micros(), false));
        }
    }
    None
}

/// Whether a file writes dates day first: any date whose first number is above 12 says so; any whose second
/// number is above 12 says month first. Returns (day_first, ambiguous).
pub fn day_first_of<'a>(stamps: impl Iterator<Item = &'a str>) -> (bool, bool) {
    let re = regex::Regex::new(r"^\s*(\d{2})-(\d{2})-\d{4}").unwrap();
    let mut seen = false;
    for t in stamps.take(20_000) {
        if let Some(c) = re.captures(t) {
            seen = true;
            let (a, b): (u32, u32) = (c[1].parse().unwrap_or(0), c[2].parse().unwrap_or(0));
            if a > 12 {
                return (true, false);
            }
            if b > 12 {
                return (false, false);
            }
        }
    }
    (false, seen)
}

/// "Key: value ¦ Key: value" (Hayabusa's CSV Details / ExtraFieldInfo / AllFieldInfo) as a JSON object.
pub fn parse_pairs(s: &str) -> Value {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return Value::Object(Map::new());
    }
    if s.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(s) {
            return v;
        }
    }
    let mut m = Map::new();
    for part in s.split(" ¦ ") {
        match part.find(": ") {
            Some(i) => {
                let (k, v) = (part[..i].trim(), part[i + 2..].trim());
                let v = match v.parse::<i64>() {
                    Ok(n) if !v.starts_with('0') || v == "0" => Value::from(n),
                    _ => Value::from(v),
                };
                // a key seen twice keeps both values
                match m.get_mut(k) {
                    Some(Value::Array(a)) => a.push(v),
                    Some(prev) => {
                        let p = prev.take();
                        *prev = Value::Array(vec![p, v]);
                    }
                    None => {
                        m.insert(k.to_string(), v);
                    }
                }
            }
            None if !part.trim().is_empty() => {
                let k = if m.contains_key("Details") { format!("Details{}", m.len()) } else { "Details".into() };
                m.insert(k, Value::from(part.trim()));
            }
            None => {}
        }
    }
    Value::Object(m)
}

fn list_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).filter(|x| !x.is_empty() && x != "-").collect(),
        Value::String(s) => s.split(" ¦ ").map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && x != "-").collect(),
        _ => vec![],
    }
}
fn str_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(o) => o.to_string(),
    }
}
fn num_of(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A record (JSON object, keys as Hayabusa writes them; CSV rows are turned into one) as a detection row.
fn row_from_obj(o: &Map<String, Value>, raw: &str, day_first: bool) -> Result<(AlertRow, bool)> {
    // keys are matched without regard to letter case (profiles differ)
    let get = |k: &str| o.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v);
    let ts_s = str_of(get("Timestamp").or_else(|| get("datetime")));
    let (ts, zoned) = parse_hayabusa_ts_with(&ts_s, day_first).ok_or_else(|| anyhow!("unreadable Timestamp {:?}", util::clip(&ts_s, 60)))?;
    let rule_title = str_of(get("RuleTitle").or_else(|| get("Rule Title")));
    if rule_title.is_empty() {
        bail!("no RuleTitle");
    }
    let pairs = |v: Option<&Value>| -> Value {
        match v {
            Some(Value::String(s)) => parse_pairs(s),
            Some(Value::Object(m)) => Value::Object(m.clone()),
            Some(Value::Null) | None => Value::Null,
            Some(other) => json!({"Details": other}),
        }
    };
    let details = pairs(get("Details"));
    let mut all = pairs(get("AllFieldInfo"));
    if let Value::Object(extra) = pairs(get("ExtraFieldInfo")) {
        // ExtraFieldInfo (fields not shown in Details) together with Details is everything the event had
        let mut m = match (&all, &details) {
            (Value::Object(a), _) => a.clone(),
            (_, Value::Object(d)) => d.clone(),
            _ => Map::new(),
        };
        for (k, v) in extra {
            m.entry(k).or_insert(v);
        }
        all = Value::Object(m);
    }
    if all.is_null() {
        all = details.clone();
    }
    let level = str_of(get("Level"));
    Ok((
        AlertRow {
            ts,
            rule_title,
            level: if level.is_empty() { "informational".into() } else { level },
            computer: str_of(get("Computer")),
            channel: str_of(get("Channel")),
            provider: str_of(get("Provider")),
            event_id: num_of(get("EventID")),
            record_id: num_of(get("RecordID")).map(|r| r.max(0) as u64),
            mitre_tactics: get("MitreTactics").map(list_of).unwrap_or_default(),
            mitre_tags: get("MitreTags").map(list_of).unwrap_or_default(),
            other_tags: get("OtherTags").map(list_of).unwrap_or_default(),
            rule_author: str_of(get("RuleAuthor")),
            rule_created: str_of(get("RuleCreationDate")),
            rule_modified: str_of(get("RuleModifiedDate")),
            status: str_of(get("Status")),
            details,
            all_fields: all,
            rule_file: str_of(get("RuleFile")),
            rule_id: str_of(get("RuleID")),
            evtx_file: str_of(get("EvtxFile")),
            raw: raw.to_string(),
        },
        zoned,
    ))
}

/// One parsed record with its exact bytes in the file.
struct Rec {
    row: AlertRow,
    off: u64,
    len: u64,
    zoned: bool,
}

#[derive(Default, serde::Serialize, Clone)]
pub struct FileReport {
    pub source: String,
    pub copy: String,
    pub sha256: String,
    pub format: String,
    pub rows: u64,
    pub skipped: u64,
    pub duplicates: u64,
    pub no_zone: u64,
    pub errors: Vec<Value>,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
}

fn sniff(bytes: &[u8], path: &Path) -> &'static str {
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let first = body.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first {
        Some(b'{') | Some(b'[') => "json",
        _ if ext == "csv" || ext == "tsv" => "csv",
        _ if ext == "json" || ext == "jsonl" => "json",
        _ => "csv",
    }
}

fn parse_json(bytes: &[u8], rep: &mut FileReport, out: &mut Vec<Rec>) {
    let bom = if bytes.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
    let body = &bytes[bom..];
    // JSON Lines first: one object per line (Hayabusa -L)
    let mut ok_lines = 0u64;
    let mut bad: Vec<(u64, String)> = Vec::new();
    let mut off = 0usize;
    let mut line_no = 0u64;
    let mut tmp: Vec<Rec> = Vec::new();
    for line in body.split(|&b| b == b'\n') {
        line_no += 1;
        let start = off;
        off += line.len() + 1;
        let mut l = line;
        while l.last() == Some(&b'\r') {
            l = &l[..l.len() - 1];
        }
        if l.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let text = String::from_utf8_lossy(l);
        match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(o)) => match row_from_obj(&o, &text, false) {
                Ok((row, zoned)) => {
                    ok_lines += 1;
                    tmp.push(Rec { row, off: (bom + start) as u64, len: l.len() as u64, zoned });
                }
                Err(e) => bad.push((line_no, format!("{e:#}"))),
            },
            Ok(_) => bad.push((line_no, "not a JSON object".into())),
            Err(e) => bad.push((line_no, format!("not valid JSON: {e}"))),
        }
    }
    // a line that is a whole object means JSON Lines (pretty-printed JSON never has one: its lines are fragments, and
    // a JSON array starts with '['), however many other lines are broken: they are skipped and reported one by one
    let array = body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    if ok_lines > 0 && !array {
        rep.format = "jsonl".into();
        out.extend(tmp);
        rep.skipped += bad.len() as u64;
        for (n, m) in bad.into_iter().take(50) {
            rep.errors.push(json!({"line": n, "message": m}));
        }
        return;
    }
    // a JSON array, or pretty-printed objects one after another (json-timeline without -L)
    rep.format = "json".into();
    let text = String::from_utf8_lossy(body).to_string();
    let line_at = |pos: usize| text[..pos.min(text.len())].bytes().filter(|&b| b == b'\n').count() as u64 + 1;
    let trimmed = text.trim_start();
    let lead = text.len() - trimmed.len();
    if trimmed.starts_with('[') {
        // walk the array element by element so one bad element does not lose the rest
        let mut pos = lead + 1;
        loop {
            let rest = &text[pos..];
            let skip = rest.len() - rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',').len();
            pos += skip;
            if pos >= text.len() || text[pos..].starts_with(']') {
                break;
            }
            let mut de = serde_json::Deserializer::from_str(&text[pos..]).into_iter::<Value>();
            match de.next() {
                Some(Ok(Value::Object(o))) => {
                    let len = de.byte_offset();
                    let raw = &text[pos..pos + len];
                    match row_from_obj(&o, raw, false) {
                        Ok((row, zoned)) => out.push(Rec { row, off: (bom + pos) as u64, len: len as u64, zoned }),
                        Err(e) => {
                            rep.skipped += 1;
                            if rep.errors.len() < 50 {
                                rep.errors.push(json!({"line": line_at(pos), "message": format!("{e:#}")}));
                            }
                        }
                    }
                    pos += len;
                }
                Some(Ok(_)) => {
                    rep.skipped += 1;
                    pos += de.byte_offset().max(1);
                }
                Some(Err(e)) => {
                    rep.skipped += 1;
                    if rep.errors.len() < 50 {
                        rep.errors.push(json!({"line": line_at(pos), "message": format!("not valid JSON (the file may be truncated): {e}")}));
                    }
                    break;
                }
                None => break,
            }
        }
        return;
    }
    let mut pos = 0usize;
    let mut de = serde_json::Deserializer::from_str(&text).into_iter::<Value>();
    loop {
        let start = de.byte_offset();
        match de.next() {
            Some(Ok(Value::Object(o))) => {
                let end = de.byte_offset();
                let s0 = start + (text[start..end].len() - text[start..end].trim_start().len());
                let raw = &text[s0..end];
                match row_from_obj(&o, raw, false) {
                    Ok((row, zoned)) => out.push(Rec { row, off: (bom + s0) as u64, len: (end - s0) as u64, zoned }),
                    Err(e) => {
                        rep.skipped += 1;
                        if rep.errors.len() < 50 {
                            rep.errors.push(json!({"line": line_at(s0), "message": format!("{e:#}")}));
                        }
                    }
                }
                pos = end;
            }
            Some(Ok(_)) => rep.skipped += 1,
            Some(Err(e)) => {
                rep.skipped += 1;
                if rep.errors.len() < 50 {
                    rep.errors.push(json!({"line": line_at(pos), "message": format!("not valid JSON (the file may be truncated): {e}")}));
                }
                break;
            }
            None => break,
        }
    }
}

fn parse_csv(bytes: &[u8], rep: &mut FileReport, out: &mut Vec<Rec>) -> Result<()> {
    rep.format = "csv".into();
    let bom = if bytes.starts_with(b"\xEF\xBB\xBF") { 3 } else { 0 };
    let body = &bytes[bom..];
    let mut rdr = csv::ReaderBuilder::new().flexible(true).has_headers(true).from_reader(body);
    let headers: Vec<String> = rdr.headers().context("CSV header line")?.iter().map(|h| h.trim().to_string()).collect();
    if !headers.iter().any(|h| h.eq_ignore_ascii_case("Timestamp")) || !headers.iter().any(|h| h.eq_ignore_ascii_case("RuleTitle")) {
        bail!("not a Hayabusa timeline: the CSV header has no Timestamp and RuleTitle columns (found: {})", util::clip(&headers.join(", "), 200));
    }
    // dd-mm-yyyy or mm-dd-yyyy? one pass over the Timestamp column decides
    let ti = headers.iter().position(|h| h.eq_ignore_ascii_case("Timestamp")).unwrap_or(0);
    let (day_first, ambiguous) = {
        let mut r2 = csv::ReaderBuilder::new().flexible(true).has_headers(true).from_reader(body);
        let stamps: Vec<String> = r2.byte_records().take(20_000).filter_map(|r| r.ok()).filter_map(|r| r.get(ti).map(|b| String::from_utf8_lossy(b).to_string())).collect();
        day_first_of(stamps.iter().map(|s| s.as_str()))
    };
    if ambiguous {
        rep.errors.push(json!({"line": 0, "message": "Dates like 05-06-2021 could be day-month or month-day; no date in the file decides it. Read as month-day (Hayabusa --US-time).", "kept": true}));
    }
    let ends_with_newline = body.last() == Some(&b'\n');
    let mut rec = csv::ByteRecord::new();
    loop {
        let pos = rdr.position().clone();
        match rdr.read_byte_record(&mut rec) {
            Ok(false) => break,
            Ok(true) => {
                let pos = rec.position().cloned().unwrap_or(pos);
                let mut start = pos.byte() as usize;
                let end = rdr.position().byte() as usize;
                // the reader may place a record right after the CR of a CRLF line end
                while start < end && matches!(body.get(start), Some(b'\n') | Some(b'\r')) {
                    start += 1;
                }
                let mut raw = &body[start.min(body.len())..end.min(body.len())];
                while matches!(raw.last(), Some(b'\n') | Some(b'\r')) {
                    raw = &raw[..raw.len() - 1];
                }
                let raw_s = String::from_utf8_lossy(raw).to_string();
                let line = pos.line();
                // Hayabusa writes every record with exactly the header's columns. Any other count cannot be matched to
                // the header (a missing column in the middle would shift every later value into the wrong field), so
                // the record is skipped and reported, never imported with garbled fields.
                if rec.len() != headers.len() {
                    rep.skipped += 1;
                    if rep.errors.len() < 50 {
                        let msg = if !ends_with_newline && end >= body.len() && rec.len() < headers.len() {
                            format!("truncated record at the end of the file ({} of {} columns)", rec.len(), headers.len())
                        } else {
                            format!("{} columns where the header has {}: a broken or shifted record, skipped", rec.len(), headers.len())
                        };
                        rep.errors.push(json!({"line": line, "message": msg}));
                    }
                    continue;
                }
                let mut o = Map::new();
                for (i, h) in headers.iter().enumerate() {
                    let v = rec.get(i).map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
                    o.insert(h.clone(), Value::String(v));
                }
                match row_from_obj(&o, &raw_s, day_first) {
                    Ok((row, zoned)) => {
                        let mut r = Rec { row, off: (bom + start) as u64, len: raw.len() as u64, zoned };
                        r.row.raw = raw_s;
                        out.push(r);
                    }
                    Err(e) => {
                        rep.skipped += 1;
                        if rep.errors.len() < 50 {
                            rep.errors.push(json!({"line": line, "message": format!("{e:#}")}));
                        }
                    }
                }
            }
            Err(e) => {
                // an unterminated quote at the end of a truncated file
                rep.skipped += 1;
                if rep.errors.len() < 50 {
                    rep.errors.push(json!({"line": pos.line(), "message": format!("unreadable CSV record (the file may be truncated): {e}")}));
                }
                break;
            }
        }
    }
    Ok(())
}

/// Parse one Hayabusa results file (no database work): records and the report.
fn parse_file(path: &Path) -> Result<(Vec<Rec>, FileReport, Vec<u8>)> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let mut rep = FileReport { source: path.to_string_lossy().into_owned(), sha256: util::sha256_bytes(&bytes), ..Default::default() };
    let mut out = Vec::new();
    match sniff(&bytes, path) {
        "json" => parse_json(&bytes, &mut rep, &mut out),
        _ => parse_csv(&bytes, &mut rep, &mut out)?,
    }
    Ok((out, rep, bytes))
}

/// Import Hayabusa results files into the open case (detections only: no raw events, no topology).
pub fn import_files(case: &Arc<Case>, files: &[PathBuf], p: &ProgressHandle) -> Result<Value> {
    {
        let mut g = p.lock();
        *g = Progress { running: true, phase: "import".into(), message: "Reading Hayabusa results".into(), started: util::now_iso(), files_total: files.len() as u64, ..Default::default() };
    }
    let r = import_inner(case, files, p);
    let mut g = p.lock();
    g.running = false;
    g.finished = util::now_iso();
    match &r {
        Ok(v) => {
            g.phase = "done".into();
            g.pct = 100.0;
            g.alerts = v["rows"].as_u64().unwrap_or(0);
            g.message = format!("Imported {} detections", v["rows"]);
        }
        Err(e) => {
            g.phase = "failed".into();
            g.error = Some(format!("{e:#}"));
        }
    }
    r
}

fn import_inner(case: &Arc<Case>, files: &[PathBuf], p: &ProgressHandle) -> Result<Value> {
    if files.is_empty() {
        bail!("choose at least one Hayabusa results file (.csv, .json or .jsonl)");
    }
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    let fields_in_alerts = crate::store::has_column(&conn, "alerts", "all_fields")?;
    let hb = case.dir.join("hayabusa");
    std::fs::create_dir_all(&hb)?;
    let mut reports = Vec::new();
    let mut total = 0u64;
    let writer = case.index.writer()?;
    for (fi, path) in files.iter().enumerate() {
        p.lock().message = format!("Reading {}", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let (recs, mut rep, bytes) = parse_file(path)?;
        // the file itself goes into the case unchanged; detections point at their bytes in this copy
        let name = format!("imported-{}-{}", chrono::Utc::now().format("%Y%m%dT%H%M%S"), path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "results".into()));
        let copy = hb.join(&name);
        std::fs::write(&copy, &bytes)?;
        rep.copy = copy.to_string_lossy().into_owned();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO hayabusa_runs(started, finished, args, exit_code, output_path, output_sha256, rows, stderr_tail, rule_parse_errors, rules_loaded) VALUES (?1,?1,?2,0,?3,?4,?5,'',0,NULL)",
            params![util::now_iso(), format!("imported Hayabusa {} results from {}", rep.format, path.display()), rep.copy, rep.sha256, recs.len() as i64],
        )?;
        let run_id = tx.last_insert_rowid();
        let mut seen: HashSet<String> = HashSet::new();
        {
            let extra = if fields_in_alerts { ", all_fields" } else { "" };
            let n = 33 + fields_in_alerts as usize;
            let sql = format!(
                "INSERT INTO alerts(uid, file_id, record_id, ts, host, computer, channel, provider, event_id, rule_id, rule_title, level, level_num, rule_file, rule_status, rule_author, rule_created, rule_modified, mitre_tactics, mitre_tags, other_tags, details, evtx_file, is_correlation, process_guid, users, ips, run_id, raw_off, raw_len, raw_sha256, source, source_name{extra}) VALUES ({})",
                (1..=n).map(|i| format!("?{i}")).collect::<Vec<_>>().join(",")
            );
            let mut ins = tx.prepare(&sql)?;
            let mut ins_f = tx.prepare("INSERT INTO alert_fields(id, all_fields) VALUES (?1, ?2)")?;
            for (i, r) in recs.iter().enumerate() {
                let a = &r.row;
                let hash = util::sha256_bytes(&bytes[r.off as usize..(r.off + r.len) as usize]);
                if !seen.insert(hash.clone()) {
                    rep.duplicates += 1;
                }
                if !r.zoned {
                    rep.no_zone += 1;
                }
                rep.first_ts = Some(rep.first_ts.map_or(a.ts, |x| x.min(a.ts)));
                rep.last_ts = Some(rep.last_ts.map_or(a.ts, |x| x.max(a.ts)));
                let host = if a.computer.is_empty() { "(unknown)".to_string() } else { util::host_key(&a.computer) };
                let users = crate::ingest::alert_users_pub(&a.all_fields);
                let ips = crate::ingest::alert_ips_pub(&a.all_fields);
                let pg = a.all_fields.get("ProcessGuid").and_then(|v| v.as_str()).map(|s| s.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase());
                let (tactics, tags, other) = (serde_json::to_string(&a.mitre_tactics)?, serde_json::to_string(&a.mitre_tags)?, serde_json::to_string(&a.other_tags)?);
                let (details, all_fields) = (a.details.to_string(), a.all_fields.to_string());
                let (users_j, ips_j) = (serde_json::to_string(&users)?, serde_json::to_string(&ips)?);
                let (rid, lvl) = (a.record_id.map(|x| x as i64), crate::level_num(&a.level));
                let corr = a.is_correlation() as i64;
                let (off, len) = (r.off as i64, r.len as i64);
                let none: Option<i64> = None;
                let src = "hayabusa";
                let src_name: Option<String> = None;
                let mut vals: Vec<&dyn rusqlite::ToSql> = vec![
                    &none, &none, &rid, &a.ts, &host, &a.computer, &a.channel, &a.provider, &a.event_id, &a.rule_id, &a.rule_title, &a.level, &lvl, &a.rule_file, &a.status,
                    &a.rule_author, &a.rule_created, &a.rule_modified, &tactics, &tags, &other, &details, &a.evtx_file, &corr, &pg, &users_j, &ips_j, &run_id, &off, &len, &hash, &src, &src_name,
                ];
                if fields_in_alerts {
                    vals.push(&all_fields);
                }
                ins.execute(rusqlite::params_from_iter(vals))?;
                let aid = tx.last_insert_rowid();
                if !fields_in_alerts {
                    ins_f.execute(params![aid, all_fields])?;
                }
                writer.add_document(case.index.alert_doc(aid, None, a, &host, None, &users, &ips))?;
                if i % 5000 == 0 {
                    let mut g = p.lock();
                    g.alerts = total + i as u64;
                    g.pct = 100.0 * (fi as f64 + i as f64 / recs.len().max(1) as f64) / files.len() as f64;
                }
            }
        }
        rep.rows = recs.len() as u64;
        total += rep.rows;
        tx.commit()?;
        reports.push(rep);
        p.lock().files_done = fi as u64 + 1;
    }
    let mut writer = writer;
    writer.commit()?;
    case.index.reload()?;
    p.lock().message = "Summarising detections".into();
    crate::store::build_alert_groups(&conn)?;
    conn.execute_batch("PRAGMA analysis_limit=2000; ANALYZE;")?;
    // the manifest records what was imported
    {
        let mut m = case.manifest.write();
        for r in &reports {
            m.inputs.push(crate::case::InputRecord { path: r.source.clone(), kind: format!("hayabusa-{}", r.format), files: 1, bytes: std::fs::metadata(&r.copy).map(|x| x.len()).unwrap_or(0), added: util::now_iso() });
        }
    }
    case.save_manifest()?;
    let rep_v = serde_json::to_value(&reports)?;
    crate::store::set_meta(&conn, "import_reports", &rep_v.to_string())?;
    Ok(json!({"rows": total, "files": rep_v}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_in_every_hayabusa_style() {
        let want = 1636407405123000i64; // 2021-11-08T21:36:45.123Z
        for s in [
            "2021-11-08T21:36:45.123Z",
            "2021-11-08T21:36:45.123000Z",
            "2021-11-09 06:36:45.123 +09:00",
            "2021-11-08 21:36:45.123 +00:00",
            "2021-11-08 21:36:45.123+00:00",
            "11-09-2021 06:36:45.123 AM +09:00",
            "11-09-2021 06:36:45.123 +09:00",
            "2021-11-08 21:36:45.123 UTC",
        ] {
            assert_eq!(parse_hayabusa_ts(s).map(|x| x.0), Some(want), "{s}");
        }
        assert_eq!(parse_hayabusa_ts("Tue, 9 Nov 2021 06:36:45 +0900").map(|x| x.0), Some(want - 123000));
        assert_eq!(parse_hayabusa_ts_with("09-11-2021 06:36:45.123 +09:00", true).map(|x| x.0), Some(want));
        assert_eq!(day_first_of(["22-02-2022 22:00:00.123 +02:00"].into_iter()), (true, false));
        assert_eq!(day_first_of(["02-22-2022 22:00:00.123 -06:00"].into_iter()), (false, false));
        assert_eq!(day_first_of(["05-06-2022 22:00:00.123 -06:00"].into_iter()), (false, true));
        // no zone: read as UTC, flagged
        assert_eq!(parse_hayabusa_ts("2021-11-08 21:36:45.123"), Some((want, false)));
        // DST boundary in Europe/Berlin: 02:30 local does not exist, offsets make it exact anyway
        assert_eq!(parse_hayabusa_ts("2024-03-31 01:59:59.000 +01:00").unwrap().0 + 1_000_000, parse_hayabusa_ts("2024-03-31 03:00:00.000 +02:00").unwrap().0);
        assert!(parse_hayabusa_ts("garbage").is_none());
    }

    #[test]
    fn details_pairs() {
        let v = parse_pairs("Cmdline: cmd /c whoami ¦ PID: 0x1a ¦ LID: 0x3e7 ¦ Count: 12");
        assert_eq!(v["Cmdline"], "cmd /c whoami");
        assert_eq!(v["Count"], 12);
        assert_eq!(v["PID"], "0x1a");
        assert_eq!(parse_pairs("-"), json!({}));
    }

    fn tmp(name: &str, body: &[u8]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("hg-import-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn csv_with_bad_and_truncated_records() {
        let body = "\u{feff}Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,MitreTactics\r\n\
2021-11-09 06:36:45.123 +09:00,Logon (Network),info,DC01.corp.local,Sec,4624,10,TgtUser: alice ¦ LogonType: 3,IpAddress: 10.0.0.5,LatMov\r\n\
not a time,Broken row,high,DC01,Sec,1,11,-,-,-\r\n\
2021-11-09 06:36:46.000 +09:00,\"تسجيل دخول, عربي\",high,WS7,Sec,4625,12,TgtUser: bob,-,CredAccess ¦ InitAccess\r\n\
2021-11-09 06:36:46.000 +09:00,\"تسجيل دخول, عربي\",high,WS7,Sec,4625,12,TgtUser: bob,-,CredAccess ¦ InitAccess\r\n\
2021-11-09 06:36:47.000 +09:00,Truncated,low,WS7,Sec,4688,\"13,Cmdline: cmd";
        let p = tmp("timeline.csv", body.as_bytes());
        let (recs, rep, bytes) = parse_file(&p).unwrap();
        assert_eq!(rep.format, "csv");
        // a record with a column missing in the middle is reported, not imported with shifted values
        let shifted = "Timestamp,RuleTitle,Level,Computer,MitreTactics,MitreTags\n2021-11-09 06:36:45.123 +09:00,Good,high,A,LatMov,T1021\n2021-11-09 06:36:46.123 +09:00,Shifted,high,A,T1021\n";
        let (r2, rep2, _) = parse_file(&tmp("shifted.csv", shifted.as_bytes())).unwrap();
        assert_eq!((r2.len(), rep2.skipped), (1, 1), "{:?}", rep2.errors);
        assert_eq!(r2[0].row.mitre_tactics, vec!["LatMov"]);
        assert_eq!(recs.len(), 3, "{:?}", rep.errors);
        assert_eq!(rep.skipped, 2);
        assert_eq!(recs[0].row.all_fields["IpAddress"], "10.0.0.5");
        assert_eq!(recs[0].row.details["TgtUser"], "alice");
        assert_eq!(recs[1].row.mitre_tactics, vec!["CredAccess", "InitAccess"]);
        assert_eq!(recs[1].row.rule_title, "تسجيل دخول, عربي");
        // exact bytes of the record in the file
        let raw = &bytes[recs[0].off as usize..(recs[0].off + recs[0].len) as usize];
        assert!(String::from_utf8_lossy(raw).starts_with("2021-11-09 06:36:45.123 +09:00,Logon"), "{:?} off={} len={}", String::from_utf8_lossy(raw), recs[0].off, recs[0].len);
    }

    #[test]
    fn jsonl_array_and_pretty_json() {
        let l1 = r#"{"Timestamp":"2019-03-18T22:15:49.645889Z","RuleTitle":"Proc Exec","Level":"informational","Computer":"A","Channel":"Security","EventID":4688,"RecordID":1,"Details":{"CommandLine":"x"}}"#;
        let l2 = r#"{"Timestamp":"2019-03-18T22:15:50.000000Z","RuleTitle":"Mimikatz","Level":"critical","Computer":"A","Channel":"Security","EventID":1,"RecordID":2,"MitreTactics":["CredAccess"]}"#;
        let p = tmp("t.jsonl", format!("{l1}\n{l2}\n{{\"Timestamp\":\"2019-03-18T22:16").as_bytes());
        let (recs, rep, _) = parse_file(&p).unwrap();
        assert_eq!((rep.format.as_str(), recs.len(), rep.skipped), ("jsonl", 2, 1));
        let p = tmp("t.json", format!("[\n  {l1},\n  {l2}\n]\n").as_bytes());
        let (recs, rep, _) = parse_file(&p).unwrap();
        assert_eq!((rep.format.as_str(), recs.len()), ("json", 2));
        let pretty1 = serde_json::to_string_pretty(&serde_json::from_str::<Value>(l1).unwrap()).unwrap();
        let pretty2 = serde_json::to_string_pretty(&serde_json::from_str::<Value>(l2).unwrap()).unwrap();
        let p = tmp("t2.json", format!("{pretty1}\n{pretty2}\n").as_bytes());
        let (recs, rep, bytes) = parse_file(&p).unwrap();
        assert_eq!((rep.format.as_str(), recs.len()), ("json", 2));
        let raw = String::from_utf8_lossy(&bytes[recs[1].off as usize..(recs[1].off + recs[1].len) as usize]).to_string();
        assert!(raw.starts_with('{') && raw.ends_with('}'));
        assert!(parse_file(&tmp("x.csv", b"a,b,c\n1,2,3\n")).is_err());
        // more broken lines than good ones: still JSON Lines, every good line kept, each broken one reported
        let body = format!("{l1}\n{{\"Timestamp\": \"x\", \n[1,2,3]\n{{\"Level\":\"high\"}}\nnot json\n{l2}\n{{\"Trunc");
        let (recs, rep, _) = parse_file(&tmp("m.jsonl", body.as_bytes())).unwrap();
        assert_eq!((rep.format.as_str(), recs.len(), rep.skipped), ("jsonl", 2, 5), "{:?}", rep.errors);
        assert_eq!(rep.errors.len(), 5);
    }
}
