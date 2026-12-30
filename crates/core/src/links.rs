//! Post-processing after ingest:
//!  * tie alerts to raw events (style of graph edges), resolve process ancestry
//!  * correlation alerts -> candidate contributing detections (Hayabusa output filtered by window and
//!    group-by values; labelled "candidate", never a detection)
//!  * analyst-view links between hosts, each with the exact condition and evidence that produced it
//!  * clock-skew estimates between hosts
//!
//! Analyst-view links are inferences by this tool. They are stored apart from alerts, always shown
//! in a different style, and never counted as detections.

use crate::case::Case;
use crate::ingest::ProgressHandle;
use crate::util::{host_key, human_utc};
use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// Time window for pairing an explicit-credential event on the source with a logon on the target.
pub const PAIR_WINDOW_US: i64 = 120 * 1_000_000;
/// Window used only for estimating skew (wider so a skewed clock can still be paired).
pub const SKEW_WINDOW_US: i64 = 15 * 60 * 1_000_000;
/// Skew below this is treated as synchronised.
pub const SKEW_TOLERANCE_US: i64 = 2 * 1_000_000;

fn log(p: &ProgressHandle, m: &str) {
    let mut g = p.lock();
    g.message = m.to_string();
    g.log.push(format!("{} {m}", chrono::Utc::now().format("%H:%M:%S")));
}

pub fn post_process(case: &Arc<Case>, p: &ProgressHandle) -> Result<()> {
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    log(p, "Resolving process ancestry");
    resolve_processes(&conn)?;
    case.give_way();
    log(p, "Marking graph edges backed by Hayabusa detections");
    mark_detection_edges(&conn)?;
    log(p, "Indexing fired rules");
    index_fired_rules(case, &conn)?;
    case.give_way();
    log(p, "Finding candidate events for correlation detections");
    correlation_candidates(&conn)?;
    case.give_way();
    log(p, "Building analyst-view links and clock-skew estimates");
    rebuild_links(&conn)?;
    Ok(())
}

fn resolve_processes(c: &Connection) -> Result<()> {
    c.execute_batch(
        r#"
UPDATE processes SET parent_key = (
  SELECT p2.pkey FROM processes p2 WHERE p2.host = processes.host AND p2.pid = processes.ppid
    AND p2.ts <= processes.ts AND p2.pkey <> processes.pkey ORDER BY p2.ts DESC LIMIT 1)
WHERE parent_key IS NULL AND ppid IS NOT NULL;
DELETE FROM edges WHERE kind = 'spawned';
INSERT INTO edges(kind, src, dst, ts, uid, host, event_id, channel, user, label)
  SELECT 'spawned', pe.id, ce.id, c.ts, c.uid, c.host, NULL, NULL, c.user,
         'started ' || REPLACE(c.image, RTRIM(c.image, REPLACE(c.image, '\', '')), '')
  FROM processes c JOIN processes p ON p.pkey = c.parent_key
  JOIN entities pe ON pe.kind = 'process' AND pe.key = p.pkey
  JOIN entities ce ON ce.kind = 'process' AND ce.key = c.pkey;
"#,
    )?;
    pair_processes(c)
}

/// With Sysmon and process auditing on, every process start is in the case twice: as Sysmon 1 and as Security 4688. The
/// 4688 record gets the key of its Sysmon `twin` (same computer, process ID and program, at most 3 s apart), and the
/// process tree shows the two as one process.
pub fn pair_processes(c: &Connection) -> Result<()> {
    c.execute_batch(
        "UPDATE processes SET twin = (
           SELECT s.pkey FROM processes s WHERE s.host = processes.host AND s.pid = processes.pid AND s.source = 'Sysmon 1'
             AND s.ts BETWEEN processes.ts - 3000000 AND processes.ts + 3000000 AND LOWER(s.image) = LOWER(processes.image)
           ORDER BY ABS(s.ts - processes.ts) LIMIT 1)
         WHERE source = 'Security 4688' AND EXISTS (SELECT 1 FROM processes WHERE source = 'Sysmon 1');",
    )?;
    crate::store::set_meta(c, "processes_paired", "1")
}

fn mark_detection_edges(c: &Connection) -> Result<()> {
    c.execute_batch(
        r#"
CREATE TEMP TABLE IF NOT EXISTS uid_level AS SELECT uid, MAX(level_num) AS lv FROM alerts WHERE uid IS NOT NULL GROUP BY uid;
CREATE INDEX IF NOT EXISTS temp.uid_level_uid ON uid_level(uid);
UPDATE edges SET style = 'detection', max_level = (SELECT lv FROM uid_level WHERE uid_level.uid = edges.uid)
  WHERE uid IN (SELECT uid FROM uid_level);
INSERT OR IGNORE INTO entities(kind, key, label, count)
  SELECT 'host', host, host, 0 FROM files WHERE host IS NOT NULL GROUP BY host;
INSERT OR IGNORE INTO entities(kind, key, label, count)
  SELECT 'host', host, COALESCE(MAX(computer), host), 0 FROM alerts GROUP BY host;
UPDATE entities SET max_level = MAX(max_level, COALESCE((SELECT MAX(max_level) FROM edges WHERE edges.src = entities.id), 0));
UPDATE entities SET max_level = MAX(max_level, COALESCE((SELECT MAX(max_level) FROM edges WHERE edges.dst = entities.id), 0));
UPDATE entities SET max_level = MAX(max_level, COALESCE((SELECT MAX(level_num) FROM alerts WHERE alerts.host = entities.key), 0)) WHERE kind = 'host';
DROP TABLE IF EXISTS temp.uid_level;
"#,
    )?;
    Ok(())
}

fn index_fired_rules(case: &Arc<Case>, c: &Connection) -> Result<()> {
    let ids: Vec<(String, String, String)> = {
        let mut st = c.prepare("SELECT rule_id, MIN(rule_file), MIN(rule_title) FROM alerts WHERE rule_id <> '' AND rule_id NOT IN (SELECT rule_id FROM rules) GROUP BY rule_id")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
        v
    };
    if ids.is_empty() {
        return Ok(()); // every rule is known already: no need to read thousands of rule files again
    }
    let idx = crate::rules::RuleIndex::build(&case.dir.join("rules"))?;
    // the rule files first: reading hundreds of them takes seconds on a hard disk, and nobody else can write while a change is open
    let mut found = Vec::new();
    for (id, rule_file, title) in ids {
        // Normal case: the ID is in a rule file. Otherwise Hayabusa generated the ID (referenced rule of a
        // temporal correlation): resolve by file name + title and keep the original ID visible.
        let (path, lookup_id, note) = match idx.path_for(&id) {
            Some(p) => (p.clone(), id.clone(), String::new()),
            None => match idx.find_by_file_title(&rule_file, &title) {
                Some((p, orig)) => (p, orig.clone(), format!("Rule ID {id} was generated by Hayabusa for a per-group aggregate of a rule referenced by a temporal correlation (Count and group-by values, no single record). The rule file defines id {orig}.")),
                None => continue,
            },
        };
        if let Ok(ri) = crate::rules::load_rule(&path, &lookup_id) {
            let file = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            let corr = if note.is_empty() { ri.correlation.to_string() } else { json!({"note": note}).to_string() };
            found.push((id, ri, file, corr));
        }
    }
    let tx = crate::store::begin(c)?;
    for (id, ri, file, corr) in &found {
        tx.execute(
            "INSERT OR REPLACE INTO rules(rule_id, title, rule_file, rule_path, sha256, yaml, modified, status, level, referenced_fields, correlation) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![id, ri.title, file, ri.path, ri.sha256, ri.yaml, ri.modified, ri.status, ri.level, serde_json::to_string(&ri.referenced_fields)?, corr],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn parse_timespan_us(s: &str) -> i64 {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: i64 = n.parse().unwrap_or(0);
    n * match unit {
        "s" => 1_000_000,
        "m" => 60_000_000,
        "h" => 3_600_000_000,
        "d" => 86_400_000_000,
        _ => 60_000_000,
    }
}

/// For each correlation detection, list Hayabusa detections of the referenced rules that fall inside
/// [ts, ts + timespan] and share the correlation's group-by values. Referenced rules emit detections
/// because the case rule set enables `generate: true` (see hayabusa::prepare_rules_dir).
fn correlation_candidates(c: &Connection) -> Result<()> {
    c.execute("DELETE FROM correlation_candidates", [])?;
    let corr: Vec<(i64, i64, String, String)> = {
        let mut st = c.prepare("SELECT a.id, a.ts, a.rule_id, COALESCE(f.all_fields, 'null') FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id WHERE a.is_correlation = 1")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        v
    };
    if corr.is_empty() {
        return Ok(());
    }
    // looked up first and written in one go: nobody else can write while a change is open
    let mut found: Vec<(i64, i64, i64)> = Vec::new();
    for (aid, ts, rule_id, af) in corr {
        let (corr_def, path): (String, String) = match c.query_row("SELECT correlation, rule_path FROM rules WHERE rule_id=?1", params![rule_id], |r| Ok((r.get(0)?, r.get(1)?))) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let def: Value = serde_json::from_str(&corr_def).unwrap_or(Value::Null);
        let span = parse_timespan_us(def.get("timespan").or(def.get("timeframe")).and_then(Value::as_str).unwrap_or("5m"));
        let group_by: Vec<String> = def.get("group-by").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let refs: Vec<String> = def.get("rules").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        // Map rule names to IDs using the same (multi-document) rule file.
        let (ref_ids, ref_titles) = resolve_rule_refs(&path, &refs);
        if ref_ids.is_empty() {
            continue;
        }
        let rule_file = std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let afv: Value = serde_json::from_str(&af).unwrap_or(Value::Null);
        let ph_ids = ref_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let ph_titles = ref_titles.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        // Referenced-rule detections carry either the rule's own ID or an ID Hayabusa generated for it
        // (temporal correlations); the latter are matched by rule file + title.
        let title_clause = if ref_titles.is_empty() { String::new() } else { format!(" OR (rule_file = ? AND rule_title IN ({ph_titles}))") };
        let sql = format!("SELECT a.id, a.uid, COALESCE(f.all_fields, 'null') FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id WHERE is_correlation = 0 AND ts >= ? AND ts <= ? AND (rule_id IN ({ph_ids}){title_clause}) ORDER BY ts LIMIT 5000");
        let mut st = c.prepare(&sql)?;
        let mut pv: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(ts), Box::new(ts + span)];
        for r in &ref_ids {
            pv.push(Box::new(r.clone()));
        }
        if !ref_titles.is_empty() {
            pv.push(Box::new(rule_file.clone()));
            for t in &ref_titles {
                pv.push(Box::new(t.clone()));
            }
        }
        let rows: Vec<(i64, Option<i64>, String)> = st
            .query_map(rusqlite::params_from_iter(pv.iter().map(|b| b.as_ref())), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        for (cid, uid, caf) in rows {
            let cv: Value = serde_json::from_str(&caf).unwrap_or(Value::Null);
            let ok = group_by.iter().all(|g| match (afv.get(g), cv.get(g)) {
                (Some(a), Some(b)) => a == b || a.as_str().map(|s| s.split('/').any(|p| Some(p) == b.as_str())).unwrap_or(false),
                (None, _) => true,
                _ => false,
            });
            if ok {
                found.push((aid, uid.unwrap_or(0), cid));
            }
        }
    }
    let tx = crate::store::begin(c)?;
    {
        let mut ins = tx.prepare("INSERT OR IGNORE INTO correlation_candidates(alert_id, uid, alert_ref) VALUES (?1,?2,?3)")?;
        for (alert, uid, of) in found {
            ins.execute(params![alert, uid, of])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Resolve correlation `rules:` entries (names or IDs) to (IDs, titles) using the same rule file.
fn resolve_rule_refs(path: &str, refs: &[String]) -> (Vec<String>, Vec<String>) {
    let Ok(text) = std::fs::read_to_string(path) else { return (refs.to_vec(), vec![]) };
    let mut by_key: HashMap<String, (String, String)> = HashMap::new();
    for d in text.split("\n---") {
        if let Ok(y) = serde_norway::from_str::<serde_norway::Value>(d) {
            if let Ok(v) = serde_json::to_value(y) {
                if let Some(id) = v.get("id").and_then(Value::as_str) {
                    let title = v.get("title").and_then(Value::as_str).unwrap_or("").to_string();
                    if let Some(n) = v.get("name").and_then(Value::as_str) {
                        by_key.insert(n.to_string(), (id.to_string(), title.clone()));
                    }
                    by_key.insert(id.to_string(), (id.to_string(), title));
                }
            }
        }
    }
    let mut ids = Vec::new();
    let mut titles = Vec::new();
    for r in refs {
        match by_key.get(r) {
            Some((id, t)) => {
                ids.push(id.clone());
                if !t.is_empty() {
                    titles.push(t.clone());
                }
            }
            None => ids.push(r.clone()),
        }
    }
    (ids, titles)
}

#[derive(Clone, Debug)]
struct Ke {
    uid: i64,
    ts: i64,
    host: String,
    event_id: i64,
    record_id: i64,
    user: String,
    ip: String,
    ws: String,
    lt: String,
    target: String,
    service: String,
}

fn load_ke(c: &Connection, kinds: &[&str]) -> Result<Vec<Ke>> {
    let ph = kinds.iter().map(|_| "?").collect::<Vec<_>>().join(",");
    let mut st = c.prepare(&format!(
        "SELECT uid, ts, host, event_id, record_id, COALESCE(user,''), COALESCE(ip,''), COALESCE(workstation,''), COALESCE(logon_type,''), COALESCE(target_server,''), COALESCE(service,'') FROM key_events WHERE kind IN ({ph}) ORDER BY ts"
    ))?;
    let v = st
        .query_map(rusqlite::params_from_iter(kinds.iter()), |r| {
            Ok(Ke { uid: r.get(0)?, ts: r.get(1)?, host: r.get(2)?, event_id: r.get(3)?, record_id: r.get(4)?, user: r.get(5)?, ip: r.get(6)?, ws: r.get(7)?, lt: r.get(8)?, target: r.get(9)?, service: r.get(10)? })
        })?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

fn user_name(u: &str) -> String {
    u.rsplit('\\').next().unwrap_or(u).trim().to_ascii_lowercase()
}

struct LinkOut {
    kind: &'static str,
    ts: i64,
    src: String,
    dst: String,
    user: String,
    ip: String,
    condition: String,
    fields: Value,
    confidence: &'static str,
    evidence: Vec<i64>,
    skew_dep: bool,
    delta: Option<i64>,
    label: String,
}

/// Recompute analyst-view links and skew estimates (also called after the analyst edits offsets).
pub fn rebuild_links(c: &Connection) -> Result<()> {
    let offsets = crate::store::host_offsets(c)?;
    let adj = |h: &str, ts: i64| ts + offsets.get(h).copied().unwrap_or(0);
    let known_hosts: HashSet<String> = {
        let mut st = c.prepare("SELECT DISTINCT host FROM files WHERE host IS NOT NULL UNION SELECT DISTINCT host FROM alerts")?;
        let v = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
        v
    };
    // ip -> hosts that reported it as their own address
    let mut ip_hosts: HashMap<String, BTreeMap<String, (i64, String)>> = HashMap::new();
    {
        // evidence_uid is NULL for addresses known from the evidence folder name (no event behind them)
        let mut st = c.prepare("SELECT host, ip, COALESCE(evidence_uid, -1), source FROM host_ips")?;
        for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)))? {
            let (h, ip, uid, src) = r?;
            ip_hosts.entry(ip).or_default().insert(h, (uid, src));
        }
    }
    let unique_owner = |ip: &str| -> Option<(String, i64, String)> {
        let m = ip_hosts.get(ip)?;
        if m.len() == 1 {
            let (h, (uid, src)) = m.iter().next()?;
            Some((h.clone(), *uid, src.clone()))
        } else {
            None
        }
    };
    let mut out: Vec<LinkOut> = Vec::new();

    // L1: network/RDP logon on H2 whose source maps to another known host H1.
    let logons = load_ke(c, &["logon_success", "logon_failed"])?;
    for k in &logons {
        if !matches!(k.lt.trim(), "3" | "10") {
            continue;
        }
        let ws_host = if !k.ws.is_empty() { Some(host_key(&k.ws)) } else { None };
        let ws_match = ws_host.as_ref().filter(|w| *w != &k.host && known_hosts.contains(*w)).cloned();
        let ip_match = if k.ip.is_empty() { None } else { unique_owner(&k.ip).filter(|(h, _, _)| h != &k.host) };
        let (src, conf, cond, mut ev) = match (&ws_match, &ip_match) {
            (Some(w), Some((h, euid, esrc))) if w == h => (w.clone(), "high", format!("{} {} on {}: WorkstationName = {w} AND IpAddress = {} (an address of {w}: {esrc})", "Security", k.event_id, k.host, k.ip), vec![k.uid, *euid]),
            (_, Some((h, euid, esrc))) => (h.clone(), "medium", format!("Security {} on {}: IpAddress = {} AND {} is an address of {h} (from {esrc})", k.event_id, k.host, k.ip, k.ip), vec![k.uid, *euid]),
            (Some(w), None) => (w.clone(), "medium", format!("Security {} on {}: WorkstationName = {w} (a host in this case)", k.event_id, k.host), vec![k.uid]),
            _ => continue,
        };
        ev.dedup();
        let failed = k.event_id == 4625;
        let lt_l = if k.lt.trim() == "10" { "RDP (logon type 10)" } else { "network (logon type 3)" };
        out.push(LinkOut {
            kind: if failed { "failed_logon_from_host" } else { "logon_from_host" },
            ts: k.ts,
            src: src.clone(),
            dst: k.host.clone(),
            user: k.user.clone(),
            ip: k.ip.clone(),
            condition: cond,
            fields: json!({"event": {"uid": k.uid, "host": k.host, "event_id": k.event_id, "record_id": k.record_id, "TargetUserName": k.user, "IpAddress": k.ip, "WorkstationName": k.ws, "LogonType": k.lt}}),
            confidence: conf,
            evidence: ev,
            skew_dep: false,
            delta: None,
            label: format!("{src} {} {} over {lt_l} as {}", if failed { "failed to log on to" } else { "logged on to" }, k.host, k.user),
        });
    }

    // L2: 4648 explicit credentials on H1 targeting H2, paired with a type-3 logon on H2 by the same account.
    let explicit = load_ke(c, &["explicit_creds"])?;
    let mut by_host_user: HashMap<(String, String), Vec<&Ke>> = HashMap::new();
    for k in logons.iter().filter(|k| k.event_id == 4624 && k.lt.trim() == "3") {
        by_host_user.entry((k.host.clone(), user_name(&k.user))).or_default().push(k);
    }
    let mut skew_samples: HashMap<(String, String), Vec<(i64, i64, i64)>> = HashMap::new();
    for e in &explicit {
        if e.target.is_empty() {
            continue;
        }
        let tgt = host_key(&e.target);
        if tgt == e.host || !known_hosts.contains(&tgt) {
            continue;
        }
        let Some(cands) = by_host_user.get(&(tgt.clone(), user_name(&e.user))) else { continue };
        let t1 = adj(&e.host, e.ts);
        // nearest logon on the target within the skew window
        let best = cands.iter().map(|k| (k, adj(&k.host, k.ts) - t1)).filter(|(_, d)| d.abs() <= SKEW_WINDOW_US).min_by_key(|(_, d)| d.abs());
        let Some((k, d)) = best else { continue };
        skew_samples.entry((e.host.clone(), tgt.clone())).or_default().push((d, e.uid, k.uid));
        if d.abs() > PAIR_WINDOW_US {
            continue;
        }
        let corrected = offsets.contains_key(&e.host) && offsets.contains_key(&tgt);
        out.push(LinkOut {
            kind: "explicit_creds_then_logon",
            ts: e.ts,
            src: e.host.clone(),
            dst: tgt.clone(),
            user: e.user.clone(),
            ip: k.ip.clone(),
            condition: format!(
                "Security 4648 on {} (TargetServerName = {}, TargetUserName = {}) AND Security 4624 on {tgt} (LogonType = 3, TargetUserName = {}) within {} s (observed Δ = {:+.3} s)",
                e.host, e.target, e.user, k.user, PAIR_WINDOW_US / 1_000_000, d as f64 / 1e6
            ),
            fields: json!({"source_event": {"uid": e.uid, "host": e.host, "event_id": 4648, "record_id": e.record_id, "TargetServerName": e.target, "TargetUserName": e.user},
                           "target_event": {"uid": k.uid, "host": k.host, "event_id": 4624, "record_id": k.record_id, "TargetUserName": k.user, "LogonType": k.lt, "IpAddress": k.ip}}),
            confidence: "high",
            evidence: vec![e.uid, k.uid],
            skew_dep: !corrected,
            delta: Some(d),
            label: format!("{} used explicit credentials for {} on {tgt}; {tgt} recorded a network logon by the same account", e.host, e.user),
        });
    }

    // L3: Sysmon 3 outbound connection from H1 to an address owned by H2 (aggregated per process and port).
    {
        let mut st = c.prepare("SELECT uid, ts, host, dst_ip, dst_port, COALESCE(image,'') FROM net_conns WHERE initiated = 'true' ORDER BY ts")?;
        let rows: Vec<(i64, i64, String, String, String, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<Result<_, _>>()?;
        let mut agg: BTreeMap<(String, String, String, String), (i64, Vec<i64>, String, i64, i64)> = BTreeMap::new();
        for (uid, ts, h, ip, port, img) in rows {
            if let Some((owner, euid, esrc)) = unique_owner(&ip) {
                if owner != h {
                    let e = agg.entry((h.clone(), owner.clone(), port.clone(), img.clone())).or_insert((ts, vec![], esrc.clone(), euid, 0));
                    e.4 += 1;
                    if e.1.len() < 50 {
                        e.1.push(uid);
                    }
                    let _ = &ip;
                }
            }
        }
        for ((h, owner, port, img), (ts, mut ev, esrc, euid, n)) in agg {
            ev.push(euid);
            let base = img.rsplit('\\').next().unwrap_or(&img).to_string();
            out.push(LinkOut {
                kind: "connection_to_host",
                ts,
                src: h.clone(),
                dst: owner.clone(),
                user: String::new(),
                ip: String::new(),
                condition: format!("Sysmon 3 on {h}: Initiated = true AND DestinationIp is an address of {owner} (from {esrc}) AND DestinationPort = {port} AND Image = {img} ({n} event(s))"),
                fields: json!({"Image": img, "DestinationPort": port, "count": n}),
                confidence: "medium",
                evidence: ev,
                skew_dep: false,
                delta: None,
                label: format!("{base} on {h} connected to {owner} on port {port} ({n}×)"),
            });
        }
    }

    // L4: Kerberos service ticket on a DC requested from H1's address for a service on H2.
    for k in load_ke(c, &["kerberos_tgs"])? {
        let svc = k.service.trim_end_matches('$');
        let svc_host = host_key(svc);
        if k.ip.is_empty() || !known_hosts.contains(&svc_host) {
            continue;
        }
        if let Some((src, euid, esrc)) = unique_owner(&k.ip) {
            if src != svc_host {
                out.push(LinkOut {
                    kind: "kerberos_ticket_for_host",
                    ts: k.ts,
                    src: src.clone(),
                    dst: svc_host.clone(),
                    user: k.user.clone(),
                    ip: k.ip.clone(),
                    condition: format!("Security 4769 on {}: ServiceName = {} AND IpAddress = {} (an address of {src}, from {esrc})", k.host, k.service, k.ip),
                    fields: json!({"event": {"uid": k.uid, "host": k.host, "event_id": 4769, "record_id": k.record_id, "ServiceName": k.service, "IpAddress": k.ip, "TargetUserName": k.user}}),
                    confidence: "medium",
                    evidence: vec![k.uid, euid],
                    skew_dep: false,
                    delta: None,
                    label: format!("{src} requested a Kerberos ticket for {} ({}) as {}", svc_host, k.service, k.user),
                });
            }
        }
    }

    // Backing detections: Hayabusa alerts on any of the evidence events.
    let tx = crate::store::begin(c)?;
    // The links get new numbers. What the analyst wrote on one follows it (the same kind, hosts, account and evidence); a note on a
    // link that is gone is kept, but never lands on another one.
    const SAME: &str = "kind || '|' || COALESCE(src_host,'') || '|' || COALESCE(dst_host,'') || '|' || COALESCE(user,'') || '|' || evidence";
    let noted: Vec<(i64, String)> = tx
        .prepare(&format!("SELECT n.id, l.sig FROM annotations n JOIN (SELECT id, {SAME} AS sig FROM links) l ON l.id = CAST(n.target_id AS INTEGER) WHERE n.target_kind = 'link'"))?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    if !noted.is_empty() {
        tx.execute("UPDATE annotations SET target_id = 'gone-' || id WHERE target_kind = 'link' AND target_id NOT LIKE 'gone-%'", [])?;
    }
    tx.execute("DELETE FROM links", [])?;
    tx.execute("DELETE FROM skew WHERE method = 'paired 4648/4624'", [])?;
    {
        let mut find_alerts = tx.prepare_cached("SELECT id FROM alerts WHERE uid = ?1 AND level_num >= 2")?;
        let mut ins = tx.prepare_cached("INSERT INTO links(kind, ts, src_host, dst_host, user, ip, condition, fields, confidence, evidence, skew_dependent, delta_us, backing_alert_ids, label) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)")?;
        for l in out.iter_mut() {
            l.evidence.retain(|u| *u >= 0);
        }
        for l in &out {
            let mut backing: Vec<i64> = Vec::new();
            for u in &l.evidence {
                for r in find_alerts.query_map(params![u], |r| r.get::<_, i64>(0))? {
                    backing.push(r?);
                }
            }
            ins.execute(params![l.kind, l.ts, l.src, l.dst, l.user, l.ip, l.condition, l.fields.to_string(), l.confidence, serde_json::to_string(&l.evidence)?, l.skew_dep as i64, l.delta, serde_json::to_string(&backing)?, l.label])?;
        }
        let mut ins_skew = tx.prepare_cached("INSERT OR REPLACE INTO skew(host_a, host_b, median_delta_us, samples, method, evidence) VALUES (?1,?2,?3,?4,'paired 4648/4624',?5)")?;
        for ((a, b), mut s) in skew_samples {
            s.sort_by_key(|x| x.0);
            let med = s[s.len() / 2].0;
            let ev: Vec<Value> = s.iter().take(20).map(|(d, u1, u2)| json!({"delta_us": d, "source_uid": u1, "target_uid": u2})).collect();
            ins_skew.execute(params![a, b, med, s.len() as i64, Value::Array(ev).to_string()])?;
        }
        for (note, sig) in noted {
            tx.execute(&format!("UPDATE annotations SET target_id = (SELECT CAST(id AS TEXT) FROM links WHERE {SAME} = ?2) WHERE id = ?1 AND EXISTS (SELECT 1 FROM links WHERE {SAME} = ?2)"), params![note, sig])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Hosts whose clocks look skewed relative to a peer (|median Δ| > tolerance with ≥ 3 samples), and
/// recorded clock changes.
pub fn skew_report(c: &Connection) -> Result<Value> {
    // evidence uid lists are not sent (they made this report ~19 MB on large cases); a pair's events are
    // reachable through its link records
    let est = crate::store::query_json(c, "SELECT host_a, host_b, median_delta_us, samples, method FROM skew ORDER BY ABS(median_delta_us) DESC", &[])?;
    let flagged: Vec<Value> = est
        .iter()
        .filter(|e| e["median_delta_us"].as_i64().unwrap_or(0).abs() > SKEW_TOLERANCE_US && e["samples"].as_i64().unwrap_or(0) >= 3)
        .cloned()
        .collect();
    // per-host summary plus the most recent changes (a host whose time service resyncs constantly records
    // thousands of these)
    let changes = crate::store::query_json(c, "SELECT * FROM (SELECT uid, host, ts, old_time, new_time, source FROM time_changes ORDER BY ts DESC LIMIT 300) ORDER BY ts", &[])?;
    let change_summary = crate::store::query_json(c, "SELECT host, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM time_changes GROUP BY host ORDER BY n DESC", &[])?;
    let change_total: i64 = c.query_row("SELECT COUNT(*) FROM time_changes", [], |r| r.get(0))?;
    let offsets = crate::store::query_json(c, "SELECT host, offset_us, note, set_at FROM host_offsets ORDER BY host", &[])?;
    Ok(json!({"estimates": est, "flagged": flagged, "time_changes": changes, "time_change_summary": change_summary, "time_change_total": change_total, "offsets": offsets,
              "tolerance_s": SKEW_TOLERANCE_US / 1_000_000, "pair_window_s": PAIR_WINDOW_US / 1_000_000,
              "note": "Estimates pair Security 4648 on the source with the nearest 4624 type 3 on the target for the same account. Network latency adds a small positive bias."}))
}

pub fn describe_ts(us: i64) -> String {
    human_utc(us)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    const S: i64 = 1_000_000;
    const T0: i64 = 1_700_000_000 * S;

    fn db() -> (Connection, std::path::PathBuf) {
        let p = std::env::temp_dir().join(format!("soc-links-{}-{}.sqlite", std::process::id(), rand_suffix()));
        let c = crate::store::open(&p).unwrap();
        for (id, h) in [(1, "PC1"), (2, "PC2"), (3, "DC1")] {
            c.execute("INSERT INTO files(id, path, norm_path, sha256, size, host) VALUES (?1, ?2, ?2, 'x', 0, ?3)", params![id, format!("f{id}"), h]).unwrap();
        }
        (c, p)
    }
    fn rand_suffix() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }
    #[allow(clippy::too_many_arguments)]
    fn ke(c: &Connection, uid: i64, ts: i64, host: &str, eid: i64, kind: &str, user: &str, ip: &str, ws: &str, lt: &str, target: &str, service: &str) {
        c.execute(
            "INSERT INTO key_events(uid, ts, host, event_id, channel, kind, user, ip, workstation, logon_type, target_server, service, record_id) VALUES (?1,?2,?3,?4,'Security',?5,?6,NULLIF(?7,''),NULLIF(?8,''),NULLIF(?9,''),NULLIF(?10,''),NULLIF(?11,''),?1)",
            params![uid, ts, host, eid, kind, user, ip, ws, lt, target, service],
        )
        .unwrap();
    }

    /// Links are numbered anew by every analysis and every clock offset: a note stood on whichever link got the number.
    #[test]
    fn a_note_follows_its_link() {
        let (c, path) = db();
        c.execute("INSERT INTO host_ips VALUES ('PC1','10.0.0.5',900,'Sysmon 3 SourceIp (initiated)')", []).unwrap();
        ke(&c, 11, T0, "PC2", 4624, "logon_success", "CORP\\amy", "10.0.0.5", "PC1", "3", "", "");
        ke(&c, 12, T0 + 60 * S, "PC2", 4624, "logon_success", "CORP\\jdoe", "10.0.0.5", "PC1", "3", "", "");
        rebuild_links(&c).unwrap();
        let on = |note: &str| c.query_row("SELECT l.user FROM annotations n JOIN links l ON CAST(l.id AS TEXT) = n.target_id WHERE n.target_kind = 'link' AND n.note = ?1", [note], |r| r.get::<_, String>(0)).ok();
        let write = |user: &str, note: &str| c.execute("INSERT INTO annotations(target_kind, target_id, note, created, updated) SELECT 'link', CAST(id AS TEXT), ?2, '', '' FROM links WHERE user = ?1", params![user, note]).unwrap();
        assert_eq!((write("CORP\\amy", "about amy"), write("CORP\\jdoe", "about jdoe")), (1, 1));
        // more logs: a link before the others, so that every number moves on
        ke(&c, 1, T0 - 60 * S, "PC2", 4624, "logon_success", "CORP\\bob", "10.0.0.5", "PC1", "3", "", "");
        rebuild_links(&c).unwrap();
        assert_eq!((on("about amy").as_deref(), on("about jdoe").as_deref()), (Some("CORP\\amy"), Some("CORP\\jdoe")));
        // the link of one is gone: its note is kept and stands on no other link, also after another time
        c.execute("DELETE FROM key_events WHERE uid = 11", []).unwrap();
        rebuild_links(&c).unwrap();
        rebuild_links(&c).unwrap();
        assert_eq!((on("about amy"), on("about jdoe").as_deref()), (None, Some("CORP\\jdoe")));
        // both are listed, each with a name that a reader understands
        crate::inv::init(&c).unwrap(); // (the marks of detections are listed with them)
        let named = |note: &str| crate::inv::annotations(&c, "", 100).unwrap().0.into_iter().find(|a| a["note"] == note).unwrap()["target_label"].as_str().unwrap().to_string();
        assert_eq!(named("about amy"), "a connection that the last analysis no longer found");
        assert_eq!(named("about jdoe"), c.query_row("SELECT label FROM links WHERE user = 'CORP\\jdoe'", [], |r| r.get::<_, String>(0)).unwrap());
        assert_eq!(crate::inv::annotations(&c, "", 100).unwrap().1, 2);
        drop(c);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cross_host_links_conditions_and_skew() {
        let (c, path) = db();
        // PC1 owns 10.0.0.5 (Sysmon 3 initiated), PC2 owns 10.0.0.9
        c.execute("INSERT INTO host_ips VALUES ('PC1','10.0.0.5',900,'Sysmon 3 SourceIp (initiated)')", []).unwrap();
        c.execute("INSERT INTO host_ips VALUES ('PC2','10.0.0.9',901,'Sysmon 3 DestinationIp (inbound)')", []).unwrap();
        // L1: network logon on PC2 from PC1's address, workstation PC1 -> high confidence
        ke(&c, 1, T0, "PC2", 4624, "logon_success", "CORP\\jdoe", "10.0.0.5", "PC1", "3", "", "");
        // L1: RDP logon on PC2 by workstation name only -> medium
        ke(&c, 2, T0 + 10 * S, "PC2", 4624, "logon_success", "CORP\\amy", "", "PC1", "10", "", "");
        // Not a link: logon from an unknown address and unknown workstation
        ke(&c, 3, T0 + 20 * S, "PC2", 4624, "logon_success", "CORP\\bob", "192.0.2.1", "KALI", "3", "", "");
        // L2 with a +45 s clock difference between PC1 and PC2, five times
        for k in 0..5 {
            let t = T0 + (1000 + k * 600) * S;
            ke(&c, 100 + k, t, "PC1", 4648, "explicit_creds", "CORP\\admin", "", "", "", "pc2.corp.local", "");
            ke(&c, 200 + k, t + 45 * S, "PC2", 4624, "logon_success", "CORP\\admin", "", "", "3", "", "");
        }
        // L3: Sysmon 3 PC1 -> 10.0.0.9 (PC2)
        c.execute("INSERT INTO net_conns(uid, host, process_guid, image, src_ip, src_port, dst_ip, dst_port, initiated, ts) VALUES (300,'PC1','g1','C:\\Windows\\System32\\cmd.exe','10.0.0.5','50000','10.0.0.9','445','true',?1)", params![T0]).unwrap();
        // L4: TGS on DC1 requested from PC1's address for PC2$
        ke(&c, 400, T0 + 5 * S, "DC1", 4769, "kerberos_tgs", "jdoe", "10.0.0.5", "", "", "", "PC2$");

        rebuild_links(&c).unwrap();
        let links = crate::store::query_json(&c, "SELECT * FROM links ORDER BY ts", &[]).unwrap();
        let of = |k: &str| links.iter().filter(|l| l["kind"] == k).cloned().collect::<Vec<_>>();

        let l1 = of("logon_from_host");
        assert_eq!(l1.len(), 2, "two logons from a known host, none from KALI/192.0.2.1: {l1:?}");
        let hi = l1.iter().find(|l| l["user"] == "CORP\\jdoe").unwrap();
        assert_eq!(hi["confidence"], "high");
        assert_eq!(hi["src_host"], "PC1");
        assert!(hi["condition"].as_str().unwrap().contains("IpAddress = 10.0.0.5"));
        assert_eq!(hi["skew_dependent"], 0);
        let rdp = l1.iter().find(|l| l["user"] == "CORP\\amy").unwrap();
        assert_eq!(rdp["confidence"], "medium");
        assert!(rdp["label"].as_str().unwrap().contains("RDP"));

        let l2 = of("explicit_creds_then_logon");
        assert_eq!(l2.len(), 5);
        assert!(l2.iter().all(|l| l["skew_dependent"] == 1 && l["delta_us"] == 45 * S));
        assert!(l2[0]["condition"].as_str().unwrap().contains("TargetServerName = pc2.corp.local"));

        assert_eq!(of("connection_to_host").len(), 1);
        assert!(of("connection_to_host")[0]["condition"].as_str().unwrap().contains("DestinationPort = 445"));
        let l4 = of("kerberos_ticket_for_host");
        assert_eq!(l4.len(), 1);
        assert_eq!((l4[0]["src_host"].as_str(), l4[0]["dst_host"].as_str()), (Some("PC1"), Some("PC2")));

        // Skew: 45 s median over 5 pairs is flagged
        let rep = skew_report(&c).unwrap();
        let f = rep["flagged"].as_array().unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0]["median_delta_us"], 45 * S);

        // Analyst corrects PC2 by -45 s (and confirms PC1 at 0): skew disappears, links no longer clock-dependent
        c.execute("INSERT INTO host_offsets(host, offset_us) VALUES ('PC2', ?1), ('PC1', 0)", params![-45 * S]).unwrap();
        rebuild_links(&c).unwrap();
        let rep = skew_report(&c).unwrap();
        assert!(rep["flagged"].as_array().unwrap().is_empty(), "{rep}");
        let l2 = crate::store::query_json(&c, "SELECT * FROM links WHERE kind = 'explicit_creds_then_logon'", &[]).unwrap();
        assert!(l2.iter().all(|l| l["skew_dependent"] == 0 && l["delta_us"] == 0));
        drop(c);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn skew_beyond_pair_window_is_still_estimated_but_not_linked() {
        let (c, path) = db();
        // 5 minutes of skew: outside the 120 s pairing window, inside the 15 min estimation window
        for k in 0..4 {
            let t = T0 + k * 3600 * S;
            ke(&c, 10 + k, t, "PC1", 4648, "explicit_creds", "CORP\\svc", "", "", "", "PC2", "");
            ke(&c, 20 + k, t + 300 * S, "PC2", 4624, "logon_success", "CORP\\svc", "", "", "3", "", "");
        }
        rebuild_links(&c).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM links WHERE kind='explicit_creds_then_logon'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "no link when the clocks disagree by more than the window");
        let rep = skew_report(&c).unwrap();
        assert_eq!(rep["flagged"][0]["median_delta_us"], 300 * S, "the skew is still reported so the analyst can correct it");
        c.execute("INSERT INTO host_offsets(host, offset_us) VALUES ('PC2', ?1)", params![-300 * S]).unwrap();
        rebuild_links(&c).unwrap();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM links WHERE kind='explicit_creds_then_logon'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 4, "after correction the pairs link");
        drop(c);
        let _ = std::fs::remove_file(path);
    }
    /// Marks go to the case on a connection of their own while an analysis builds the links. SQLite refuses a transaction that
    /// has read and then wants to write when somebody else wrote in between, at once and whatever the timeout: one mark at the
    /// wrong moment ended the whole analysis with "database is locked".
    #[test]
    fn marks_made_meanwhile_do_not_end_the_analysis() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (c, path) = db();
        crate::inv::init(&c).unwrap();
        c.execute(r#"INSERT INTO rules(rule_id, title, rule_path, correlation) VALUES ('many', 'Many failed logons', 'none.yml', '{"type":"event_count","rules":["one"],"timespan":"5m"}')"#, []).unwrap();
        for (id, h) in [(1, "PC1"), (2, "PC2")] {
            c.execute("INSERT INTO entities(id, kind, key, label) VALUES (?1, 'host', ?2, ?2)", params![id, h]).unwrap();
        }
        for i in 0..40i64 {
            c.execute("INSERT INTO alerts(uid, ts, host, level_num, level, rule_title, rule_id, is_correlation, raw_sha256) VALUES (NULL, ?1, 'PC2', 3, 'medium', 'Many failed logons', 'many', 1, '')", [T0 + i * 600 * S]).unwrap();
            for k in 0..5 {
                c.execute("INSERT INTO alerts(uid, ts, host, level_num, level, rule_title, rule_id, raw_sha256) VALUES (?1, ?2, 'PC2', 2, 'low', 'Failed logon', 'one', '')", params![i * 10 + k, T0 + i * 600 * S + k * S]).unwrap();
                c.execute("INSERT INTO edges(kind, src, dst, ts, uid, host) VALUES ('logon', 1, 2, ?1, ?2, 'PC2')", params![T0 + i * 600 * S + k * S, i * 10 + k]).unwrap();
            }
        }
        let (stop, marked) = (AtomicBool::new(false), std::sync::atomic::AtomicU32::new(0));
        let own = crate::store::open(&path).unwrap();
        let built = std::thread::scope(|s| {
            s.spawn(|| {
                let own = own;
                while !stop.load(Ordering::Relaxed) {
                    crate::inv::manual_set(&own, &json!({"ts": T0, "title": "Call from the help desk"})).unwrap();
                    marked.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
            // until forty marks were made in between
            let t = std::time::Instant::now();
            let mut built = Ok(());
            while built.is_ok() && marked.load(Ordering::Relaxed) < 40 && t.elapsed().as_secs() < 60 {
                built = correlation_candidates(&c).and_then(|_| crate::net::build_conns(&c)).map(|n| assert_eq!(n, 200));
            }
            stop.store(true, Ordering::Relaxed);
            built
        });
        built.expect("the analysis goes on while the analyst works");
        assert!(marked.load(Ordering::Relaxed) >= 40, "and the analyst gets a turn");
        assert_eq!(c.query_row("SELECT COUNT(*) FROM correlation_candidates", [], |r| r.get::<_, i64>(0)).unwrap(), 200);
        drop(c);
        let _ = std::fs::remove_file(path);
    }
}
