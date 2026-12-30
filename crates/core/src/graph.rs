//! Data for the graph, timeline and process-tree views. Everything returned traces to event uids or
//! alert ids so any edge or marker can open the events behind it.

use anyhow::Result;
use rusqlite::{params_from_iter, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

use crate::store::query_json;

#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct GraphRequest {
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub kinds: Vec<String>,
    pub include_observed: bool,
    pub include_links: bool,
    pub hide_system: bool,
    pub min_level: i64,
    pub max_edges: usize,
    pub hosts: Vec<String>,
}
impl Default for GraphRequest {
    fn default() -> Self {
        Self { from_ts: None, to_ts: None, kinds: vec!["host".into(), "ip".into(), "user".into()], include_observed: true, include_links: true, hide_system: true, min_level: 0, max_edges: 1500, hosts: vec![] }
    }
}

fn is_system_label(label: &str) -> bool {
    let u = label.rsplit('\\').next().unwrap_or(label);
    crate::extract::is_system_account(u) || u.ends_with('$')
}

pub fn graph(c: &Connection, r: &GraphRequest) -> Result<Value> {
    let lo = r.from_ts.unwrap_or(i64::MIN);
    let hi = r.to_ts.unwrap_or(i64::MAX);
    let kinds: HashSet<&str> = r.kinds.iter().map(|s| s.as_str()).collect();
    let mut sql = String::from(
        "SELECT e.src, e.dst, e.kind, e.style, COUNT(*) AS n, MIN(e.ts) AS first_ts, MAX(e.ts) AS last_ts, MAX(e.max_level) AS lv,
                GROUP_CONCAT(DISTINCT e.event_id) AS eids, GROUP_CONCAT(DISTINCT e.user) AS users, GROUP_CONCAT(DISTINCT e.ip) AS ips,
                MIN(e.label) AS label, GROUP_CONCAT(DISTINCT e.host) AS hosts
         FROM edges e WHERE e.ts BETWEEN ?1 AND ?2",
    );
    if !r.include_observed {
        sql.push_str(" AND e.style = 'detection'");
    }
    if r.min_level > 0 {
        sql.push_str(&format!(" AND e.max_level >= {}", r.min_level));
    }
    sql.push_str(" GROUP BY e.src, e.dst, e.kind, e.style ORDER BY (e.style='detection') DESC, lv DESC, n DESC LIMIT 200000");
    let mut st = c.prepare(&sql)?;
    let rows = st.query_map(rusqlite::params![lo, hi], |row| {
        Ok((
            row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, String>(2)?, row.get::<_, String>(3)?, row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?, row.get::<_, i64>(6)?, row.get::<_, Option<i64>>(7)?.unwrap_or(0), row.get::<_, Option<String>>(8)?,
            row.get::<_, Option<String>>(9)?, row.get::<_, Option<String>>(10)?, row.get::<_, Option<String>>(11)?, row.get::<_, Option<String>>(12)?,
        ))
    })?;
    let ents: HashMap<i64, (String, String, String, i64, i64, i64, i64)> = {
        let mut st = c.prepare("SELECT id, kind, key, label, count, max_level, COALESCE(first_ts,0), COALESCE(last_ts,0) FROM entities")?;
        let m = st
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))))?
            .collect::<Result<_, _>>()?;
        m
    };
    let host_filter: HashSet<String> = r.hosts.iter().map(|h| h.to_ascii_uppercase()).collect();
    let mut edges = Vec::new();
    let mut used: HashSet<i64> = HashSet::new();
    let mut truncated = false;
    for row in rows {
        let (s, d, kind, style, n, f, l, lv, eids, users, ips, label, hosts) = row?;
        let (Some(se), Some(de)) = (ents.get(&s), ents.get(&d)) else { continue };
        if !kinds.contains(se.0.as_str()) || !kinds.contains(de.0.as_str()) {
            continue;
        }
        if r.hide_system && ((se.0 == "user" && is_system_label(&se.2)) || (de.0 == "user" && is_system_label(&de.2))) {
            continue;
        }
        if !host_filter.is_empty() && !hosts.as_deref().unwrap_or("").split(',').any(|h| host_filter.contains(h)) {
            continue;
        }
        if edges.len() >= r.max_edges {
            truncated = true;
            break;
        }
        used.insert(s);
        used.insert(d);
        edges.push(json!({
            "id": format!("e{s}-{d}-{kind}-{style}"), "source": s, "target": d, "kind": kind, "style": style, "count": n,
            "first_ts": f, "last_ts": l, "level": lv, "event_ids": eids.unwrap_or_default(), "users": users.unwrap_or_default(),
            "ips": ips.unwrap_or_default(), "label": label.unwrap_or_default(), "hosts": hosts.unwrap_or_default(),
        }));
    }
    let mut links_out = Vec::new();
    if r.include_links && kinds.contains("host") {
        let host_ids: HashMap<String, i64> = ents.iter().filter(|(_, v)| v.0 == "host").map(|(k, v)| (v.1.clone(), *k)).collect();
        let links = query_json(c, "SELECT * FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts", &[&lo, &hi])?;
        // aggregate per (src, dst, kind)
        let mut agg: HashMap<(String, String, String), Vec<Value>> = HashMap::new();
        for l in links {
            agg.entry((l["src_host"].as_str().unwrap_or("").into(), l["dst_host"].as_str().unwrap_or("").into(), l["kind"].as_str().unwrap_or("").into())).or_default().push(l);
        }
        for ((sh, dh, kind), ls) in agg {
            let (Some(s), Some(d)) = (host_ids.get(&sh), host_ids.get(&dh)) else { continue };
            used.insert(*s);
            used.insert(*d);
            let conf = if ls.iter().any(|l| l["confidence"] == "high") { "high" } else { "medium" };
            let skew = ls.iter().any(|l| l["skew_dependent"].as_i64() == Some(1));
            let backed = ls.iter().any(|l| l["backing_alert_ids"].as_str().map(|s| s != "[]").unwrap_or(false));
            links_out.push(json!({
                "id": format!("l{s}-{d}-{kind}"), "source": s, "target": d, "kind": kind, "style": "analyst", "count": ls.len(),
                "first_ts": ls.first().map(|l| l["ts"].clone()), "last_ts": ls.last().map(|l| l["ts"].clone()),
                "confidence": conf, "skew_dependent": skew, "backed_by_detection": backed,
                "label": ls[0]["label"], "condition": ls[0]["condition"], "link_ids": ls.iter().map(|l| l["id"].clone()).collect::<Vec<_>>(),
                "users": ls.iter().filter_map(|l| l["user"].as_str()).filter(|s| !s.is_empty()).collect::<HashSet<_>>().into_iter().collect::<Vec<_>>().join(","),
            }));
        }
    }
    let nodes: Vec<Value> = used
        .iter()
        .filter_map(|id| ents.get(id).map(|e| json!({"id": id, "kind": e.0, "key": e.1, "label": e.2, "count": e.3, "level": e.4, "first_ts": e.5, "last_ts": e.6})))
        .collect();
    Ok(json!({"nodes": nodes, "edges": edges, "links": links_out, "truncated": truncated}))
}

/// Event uids behind one aggregated graph edge.
pub fn edge_events(c: &Connection, src: i64, dst: i64, kind: &str, style: &str, lo: Option<i64>, hi: Option<i64>) -> Result<Vec<i64>> {
    let mut st = c.prepare("SELECT uid FROM edges WHERE src=?1 AND dst=?2 AND kind=?3 AND style=?4 AND ts BETWEEN ?5 AND ?6 ORDER BY ts LIMIT 2000")?;
    let v = st
        .query_map(rusqlite::params![src, dst, kind, style, lo.unwrap_or(i64::MIN), hi.unwrap_or(i64::MAX)], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct TimelineRequest {
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub min_level: i64,
    pub lane: String,
    pub max_items: usize,
    pub bins: usize,
    /// "builtin" (pinned Hayabusa + soc-tool rules), "custom" (packs, own rules, IOC); empty = all
    pub sources: String,
    pub hosts: Vec<String>,
}

fn timeline_filter(r: &TimelineRequest) -> String {
    let mut f = String::new();
    match r.sources.as_str() {
        "builtin" => f.push_str(" AND source IN ('hayabusa','soc-tool')"),
        "custom" => f.push_str(" AND source IN ('pack','custom','ioc')"),
        _ => {}
    }
    if !r.hosts.is_empty() {
        f.push_str(&format!(" AND host IN ({})", sql_list(&r.hosts)));
    }
    f
}

/// Upper-cased host keys as a quoted SQL list ('A','B').
fn sql_list(hosts: &[String]) -> String {
    hosts.iter().map(|h| format!("'{}'", h.to_ascii_uppercase().replace('\'', "''"))).collect::<Vec<_>>().join(",")
}

/// The malware name of an antivirus detection, from Hayabusa's Details: "Threat" (its short name) or "Threat Name" (rules
/// that show every event field). NULL for every other detection. The channel is looked at first: it lies at the start of
/// the row, while `details` often lies on another page of the database (one more disk read for each of 20,000 markers).
pub const THREAT_SQL: &str = "CASE WHEN instr(channel, 'Defender') > 0 AND instr(details, '\"Threat') > 0 AND json_valid(details) THEN COALESCE(json_extract(details, '$.Threat'), json_extract(details, '$.\"Threat Name\"'), json_extract(details, '$.ThreatName')) END";

/// The lane a detection is drawn on. Correlation detections spanning several computers ("A ¦ B ¦ C") share one lane instead of
/// one each.
fn lane_sql(lane: &str) -> &'static str {
    if lane == "user" {
        "COALESCE(NULLIF(json_extract(users,'$[0]'),''),'(no user)')"
    } else {
        "CASE WHEN instr(host, '¦') > 0 THEN 'Cross-host correlations' ELSE host END"
    }
}

/// The detections of some lanes, oldest first: exactly what the markers and squares of the timeline stand for. A search cannot ask
/// for them: a user's lane is the first user of the event (a name also occurs elsewhere in it), and "(no user)" or "Cross-host
/// correlations" are no values of a field.
pub fn timeline_ids(c: &Connection, r: &TimelineRequest, lanes: &[String], cap: usize) -> Result<Value> {
    let list = lanes.iter().map(|l| format!("'{}'", l.replace('\'', "''"))).collect::<Vec<_>>().join(",");
    let sql = format!("SELECT id FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{} AND {} IN ({list}) ORDER BY ts, id", timeline_filter(r), lane_sql(&r.lane));
    let mut ids: Vec<i64> = c.prepare(&sql)?.query_map(rusqlite::params![r.from_ts.unwrap_or(i64::MIN), r.to_ts.unwrap_or(i64::MAX), r.min_level], |x| x.get(0))?.collect::<Result<_, _>>()?;
    let total = ids.len();
    ids.truncate(cap);
    Ok(json!({"total": total, "ids": ids}))
}

pub fn timeline(c: &Connection, r: &TimelineRequest) -> Result<Value> {
    let extra = timeline_filter(r);
    let (dmin, dmax): (Option<i64>, Option<i64>) = c.query_row(&format!("SELECT MIN(ts), MAX(ts) FROM alerts WHERE 1=1{extra}"), [], |x| Ok((x.get(0)?, x.get(1)?)))?;
    let (emin, emax): (Option<i64>, Option<i64>) = c.query_row("SELECT MIN(first_ts), MAX(last_ts) FROM files", [], |x| Ok((x.get(0)?, x.get(1)?)))?;
    let lo = r.from_ts.or(dmin).unwrap_or(0);
    let hi = r.to_ts.or(dmax).unwrap_or(0);
    let max_items = if r.max_items == 0 { 4000 } else { r.max_items.min(50_000) };
    let lane_col = lane_sql(&r.lane);
    let n: i64 = c.query_row(&format!("SELECT COUNT(*) FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{extra}"), rusqlite::params![lo, hi, r.min_level], |x| x.get(0))?;
    let lanes = query_json(c, &format!("SELECT {lane_col} AS lane, COUNT(*) AS n, MAX(level_num) AS level FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{extra} GROUP BY lane ORDER BY level DESC, n DESC LIMIT 5000"), &[&lo, &hi, &r.min_level])?;
    let mut out = json!({"from_ts": lo, "to_ts": hi, "data_min": dmin.or(emin), "data_max": dmax.or(emax), "total": n, "lanes": lanes});
    if n as usize <= max_items {
        out["mode"] = json!("items");
        out["items"] = json!(query_json(
            c,
            &format!("SELECT id, ts, host, {lane_col} AS lane, level_num AS level, rule_title, rule_id, uid, event_id, channel, is_correlation, mitre_tags, mitre_tactics, source, source_name, {THREAT_SQL} AS threat FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{extra} ORDER BY ts LIMIT ?4"),
            &[&lo, &hi, &r.min_level, &(max_items as i64)],
        )?);
    } else {
        let bins = if r.bins == 0 { 400 } else { r.bins.min(2000) } as i64;
        let w = ((hi - lo) / bins).max(1);
        out["mode"] = json!("bins");
        out["bin_width"] = json!(w);
        out["bins"] = json!(query_json(
            c,
            &format!("SELECT ((ts - ?1) / ?4) AS bin, {lane_col} AS lane, level_num AS level, COUNT(*) AS n, MIN(rule_title) AS sample FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= ?3{extra} GROUP BY bin, lane, level ORDER BY bin"),
            &[&lo, &hi, &r.min_level, &w],
        )?);
    }
    // key events (non-alert context markers), capped
    let host_only = if r.hosts.is_empty() { String::new() } else { format!(" AND host IN ({})", sql_list(&r.hosts)) };
    out["key_events"] = json!(query_json(
        c,
        &format!("SELECT uid, ts, host, kind, event_id, user, ip FROM key_events WHERE ts BETWEEN ?1 AND ?2{host_only} AND kind IN ('explicit_creds','service_install','log_cleared','account_created','group_member_added','task_created','time_change','rdp_session') ORDER BY ts LIMIT 3000"),
        &[&lo, &hi],
    )?);
    out["links"] = json!(query_json(c, "SELECT id, ts, src_host, dst_host, kind, label, confidence, skew_dependent FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts LIMIT 3000", &[&lo, &hi])?);
    out["offsets"] = json!(crate::store::host_offsets(c)?);
    Ok(out)
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct ProcTreeRequest {
    pub host: String,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub only_alerted: bool,
    pub search: String,
    pub limit: usize,
    /// lowest severity that counts as "with detections" (2 = low; informational rules exist for every process start)
    pub min_level: Option<i64>,
    /// a process that is shown whatever the filters say, with its parents and children ("Show in process tree")
    pub focus: Option<String>,
}

/// Cases from older builds: the Sysmon and 4688 records of the same process are paired when a page first needs them.
fn paired(c: &Connection) -> Result<()> {
    if crate::store::get_meta(c, "processes_paired")?.is_none() {
        crate::links::pair_processes(c)?;
    }
    Ok(())
}

/// The process a detection belongs to: the one its event started, else the one named by its ProcessGuid.
pub fn process_of(c: &Connection, uid: Option<i64>, guid: Option<&str>) -> Result<Option<Value>> {
    paired(c)?;
    let cols = "SELECT COALESCE(twin, pkey) AS pkey, host, image, pid, cmdline, user, parent_image FROM processes WHERE";
    if let Some(u) = uid {
        if let Some(p) = query_json(c, &format!("{cols} uid = ?1 LIMIT 1"), &[&u])?.into_iter().next() {
            return Ok(Some(p));
        }
    }
    match guid.filter(|g| !g.is_empty()) {
        Some(g) => Ok(query_json(c, &format!("{cols} guid = ?1 LIMIT 1"), &[&g])?.into_iter().next()),
        None => Ok(None),
    }
}

pub fn process_hosts(c: &Connection) -> Result<Value> {
    paired(c)?;
    Ok(json!(query_json(c, "SELECT host, SUM(twin IS NULL) AS n, SUM(source='Sysmon 1') AS sysmon, SUM(source='Security 4688') AS sec4688 FROM processes GROUP BY host ORDER BY n DESC", &[])?))
}

/// Adds the parents of the processes in a temporary list to it.
const PARENTS: &str = "INSERT OR IGNORE INTO {T} SELECT COALESCE(par.twin, p.parent_key) FROM processes p JOIN {T} k ON k.pkey = p.pkey LEFT JOIN processes par ON par.pkey = p.parent_key WHERE p.parent_key IS NOT NULL;";

pub fn process_tree(c: &Connection, r: &ProcTreeRequest) -> Result<Value> {
    let lo = r.from_ts.unwrap_or(i64::MIN);
    let hi = r.to_ts.unwrap_or(i64::MAX);
    let limit = if r.limit == 0 { 5000 } else { r.limit.min(20000) } as i64;
    paired(c)?;
    let min_level = r.min_level.unwrap_or(2).clamp(1, 5);
    // alert counts per process: by ProcessGuid (Sysmon) or by the creation event uid (4688)
    let t0 = std::time::Instant::now();
    // Two indexed joins (by ProcessGuid, and by the creation event uid) instead of one OR join.
    c.execute(
        "DROP TABLE IF EXISTS temp.palerts",
        [],
    )?;
    c.execute(
        "CREATE TEMP TABLE palerts AS SELECT pkey, COUNT(*) AS n, MAX(lv) AS lv FROM (
            SELECT COALESCE(p.twin, p.pkey) AS pkey, a.id, a.level_num AS lv FROM processes p JOIN alerts a ON a.process_guid = p.guid WHERE p.host = ?1 AND p.guid IS NOT NULL AND a.level_num >= ?2
            UNION
            SELECT COALESCE(p.twin, p.pkey) AS pkey, a.id, a.level_num AS lv FROM processes p JOIN alerts a ON a.uid = p.uid WHERE p.host = ?1 AND a.level_num >= ?2
         ) GROUP BY pkey",
        rusqlite::params![r.host.to_ascii_uppercase(), min_level],
    )?;
    c.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS temp.palerts_pk ON palerts(pkey); DROP TABLE IF EXISTS temp.pnet;")?;
    c.execute("CREATE TEMP TABLE pnet AS SELECT process_guid, COUNT(*) AS n FROM net_conns WHERE host = ?1 AND process_guid IS NOT NULL GROUP BY process_guid", rusqlite::params![r.host.to_ascii_uppercase()])?;
    c.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS temp.pnet_pk ON pnet(process_guid);")?;
    if std::env::var("SOC_TIMING").is_ok() { eprintln!("palerts {:?}", t0.elapsed()); }
    let search = format!("%{}%", r.search.to_ascii_lowercase());
    let mut sql = String::from(
        "SELECT p.pkey, p.uid, p.host, p.guid, p.pid, p.ppid, COALESCE(par.twin, p.parent_key) AS parent_key, p.image, p.cmdline, p.parent_image, p.user, p.logon_id, p.integrity, p.ts, p.source,
                COALESCE(pa.n,0) AS alerts, COALESCE(pa.lv,0) AS level,
                COALESCE(nc.n, 0) AS net
         FROM processes p LEFT JOIN palerts pa ON pa.pkey = p.pkey
         LEFT JOIN pnet nc ON nc.process_guid = p.guid
         LEFT JOIN processes par ON par.pkey = p.parent_key
         WHERE p.host = ?1 AND p.twin IS NULL AND ((p.ts BETWEEN ?2 AND ?3",
    );
    // the process asked for, up to 12 parents and everything it started (3 levels)
    c.execute_batch("DROP TABLE IF EXISTS temp.pfocus; CREATE TEMP TABLE pfocus(pkey TEXT PRIMARY KEY); DROP TABLE IF EXISTS temp.pup; CREATE TEMP TABLE pup(pkey TEXT PRIMARY KEY);")?;
    if let Some(k) = r.focus.as_deref().filter(|k| !k.is_empty()) {
        c.execute("INSERT INTO pfocus(pkey) VALUES (COALESCE((SELECT twin FROM processes WHERE pkey = ?1), ?1))", [k])?;
        c.execute_batch("INSERT INTO pup SELECT pkey FROM pfocus;")?;
        for _ in 0..3 {
            // children of either record of the process
            c.execute_batch("INSERT OR IGNORE INTO pfocus SELECT COALESCE(p.twin, p.pkey) FROM processes p JOIN processes par ON par.pkey = p.parent_key JOIN pfocus k ON k.pkey = COALESCE(par.twin, par.pkey) LIMIT 2000;")?;
        }
        for _ in 0..12 {
            c.execute_batch(&PARENTS.replace("{T}", "pup"))?;
        }
        c.execute_batch("INSERT OR IGNORE INTO pfocus SELECT pkey FROM pup;")?;
    }
    if r.only_alerted {
        // alerted processes plus their ancestors (up to 6 levels) so the chain that led to them is visible
        c.execute_batch(
            "DROP TABLE IF EXISTS temp.pkeep; CREATE TEMP TABLE pkeep(pkey TEXT PRIMARY KEY);
             INSERT OR IGNORE INTO pkeep SELECT pkey FROM palerts;",
        )?;
        for _ in 0..6 {
            c.execute_batch(&PARENTS.replace("{T}", "pkeep"))?;
        }
        sql.push_str(" AND p.pkey IN (SELECT pkey FROM pkeep)");
    }
    if !r.search.is_empty() {
        sql.push_str(" AND (LOWER(p.image) LIKE ?5 OR LOWER(p.cmdline) LIKE ?5 OR LOWER(COALESCE(p.user,'')) LIKE ?5)");
    }
    sql.push_str(") OR p.pkey IN (SELECT pkey FROM pfocus)) ORDER BY (p.pkey IN (SELECT pkey FROM pfocus)) DESC, p.ts LIMIT ?4");
    let host = r.host.to_ascii_uppercase();
    let mut params: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(host), Box::new(lo), Box::new(hi), Box::new(limit)];
    if !r.search.is_empty() {
        params.push(Box::new(search));
    }
    let mut st = c.prepare(&sql)?;
    let names: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
    let rows = st.query_map(params_from_iter(params.iter().map(|b| b.as_ref())), |row| {
        let mut m = serde_json::Map::new();
        for (i, n) in names.iter().enumerate() {
            let v: rusqlite::types::Value = row.get(i)?;
            m.insert(n.clone(), match v {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(i) => json!(i),
                rusqlite::types::Value::Real(f) => json!(f),
                rusqlite::types::Value::Text(t) => json!(t),
                rusqlite::types::Value::Blob(_) => Value::Null,
            });
        }
        Ok(Value::Object(m))
    })?;
    let procs: Vec<Value> = rows.collect::<Result<_, _>>()?;
    if std::env::var("SOC_TIMING").is_ok() { eprintln!("total {:?}", t0.elapsed()); }
    Ok(json!({"host": r.host, "processes": procs, "truncated": procs.len() as i64 >= limit}))
}

pub fn process_detail(c: &Connection, pkey: &str) -> Result<Value> {
    paired(c)?;
    let pkey: String = c.query_row("SELECT COALESCE(twin, pkey) FROM processes WHERE pkey = ?1", [pkey], |r| r.get(0)).unwrap_or_else(|_| pkey.to_string());
    let p = query_json(c, "SELECT * FROM processes WHERE pkey = ?1", &[&pkey])?;
    let Some(mut p) = p.into_iter().next() else { return Ok(Value::Null) };
    let guid = p["guid"].as_str().unwrap_or("").to_string();
    let uid = p["uid"].as_i64().unwrap_or(0);
    // the same start as Security 4688 recorded it
    let twin = query_json(c, "SELECT uid, user, logon_id, integrity, cmdline FROM processes WHERE twin = ?1 LIMIT 1", &[&pkey])?.into_iter().next();
    let uid2 = twin.as_ref().and_then(|t| t["uid"].as_i64()).unwrap_or(uid);
    if let Some(t) = &twin {
        p["source"] = json!("Sysmon 1 and Security 4688");
        for k in ["user", "logon_id", "integrity", "cmdline"] {
            if p[k].as_str().map(|s| s.is_empty()).unwrap_or(true) {
                p[k] = t[k].clone();
            }
        }
    }
    let alerts = query_json(c, "SELECT id, ts, rule_title, level, level_num, uid, event_id, channel, mitre_tags FROM alerts WHERE (process_guid = ?1 AND ?1 <> '') OR uid = ?2 OR uid = ?3 ORDER BY ts, level_num DESC LIMIT 2000", &[&guid, &uid, &uid2])?;
    // written on either of the two records of the process
    let annotation = query_json(c, "SELECT * FROM annotations WHERE target_kind = 'process' AND (target_id = ?1 OR target_id IN (SELECT pkey FROM processes WHERE twin = ?1)) ORDER BY target_id = ?1 DESC LIMIT 1", &[&pkey])?.into_iter().next();
    let net = query_json(c, "SELECT uid, ts, src_ip, src_port, dst_ip, dst_port, dst_host, protocol, initiated FROM net_conns WHERE process_guid = ?1 AND ?1 <> '' ORDER BY ts LIMIT 2000", &[&guid])?;
    let children = query_json(c, "SELECT p.pkey, p.image, p.cmdline, p.ts, p.pid FROM processes p JOIN processes par ON par.pkey = p.parent_key WHERE p.twin IS NULL AND (par.pkey = ?1 OR par.twin = ?1) ORDER BY p.ts LIMIT 500", &[&pkey])?;
    let parent = query_json(c, "SELECT COALESCE(twin, pkey) AS pkey, image, cmdline, ts, pid FROM processes WHERE pkey = ?1", &[&p["parent_key"].as_str().unwrap_or("")])?;
    let mut uids: Vec<i64> = vec![uid, uid2];
    uids.extend(alerts.iter().filter_map(|a| a["uid"].as_i64()));
    uids.extend(net.iter().filter_map(|n| n["uid"].as_i64()));
    uids.sort();
    uids.dedup();
    Ok(json!({"annotation": annotation, "process": p, "alerts": alerts, "network": net, "children": children, "parent": parent.into_iter().next(), "event_uids": uids}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threat_names_in_sql_match_the_ones_of_the_timeline() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE a(id INTEGER, details TEXT, channel TEXT)").unwrap();
        let rows = [
            r#"{"Threat":"Exploit:Script/IISNemes.A!gen","Severity":"Severe"}"#,
            r#"{"Action ID":9,"Threat ID":2147,"Threat Name":"Trojan:PowerShell/Powersploit.M"}"#,
            r#"{"Threat ID":1}"#,
            r#"{"CommandLine":"echo \"Threat\""}"#,
            r#"broken "Threat" text"#,
        ];
        for (i, d) in rows.iter().enumerate() {
            c.execute("INSERT INTO a VALUES (?1, ?2, 'Microsoft-Windows-Windows Defender/Operational')", rusqlite::params![i as i64, d]).unwrap();
        }
        let got = query_json(&c, &format!("SELECT {THREAT_SQL} AS t FROM a ORDER BY id"), &[]).unwrap();
        for (g, d) in got.iter().zip(rows) {
            assert_eq!(g["t"].as_str().map(String::from), crate::inv::threat_name(Some(d), None), "{d}");
        }
        assert_eq!(got[1]["t"], "Trojan:PowerShell/Powersploit.M");
    }
}

#[cfg(test)]
mod lane_tests {
    use super::*;

    /// A square of a lane says how many detections it holds; adding them put every detection of the period on the timeline when
    /// the lane was no single computer.
    #[test]
    fn the_ids_of_a_lane_are_what_the_lane_counts() {
        let dir = std::env::temp_dir().join(format!("soc-lanes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = crate::store::open(&dir.join("case.sqlite")).unwrap();
        let add = |id: i64, ts: i64, host: &str, users: &str, lv: i64, source: &str| {
            c.execute("INSERT INTO alerts(id, ts, host, level_num, level, rule_title, raw_sha256, users, source) VALUES (?1,?2,?3,?4,'x','r','',?5,?6)", rusqlite::params![id, ts, host, lv, users, source]).unwrap();
        };
        add(1, 10, "PC1", r#"["CORP\\anna","CORP\\SYSTEM"]"#, 2, "hayabusa");
        add(2, 20, "PC2", r#"["CORP\\svc","CORP\\anna"]"#, 3, "hayabusa"); // anna is in it, but it is the lane of svc
        add(3, 30, "PC1 ¦ PC2", "[]", 4, "hayabusa");
        add(4, 40, "PC1", "[]", 1, "hayabusa");
        add(5, 50, "O'NEIL", "[]", 5, "custom");
        let lanes = |lane: &str| timeline(&c, &TimelineRequest { lane: lane.into(), min_level: 1, ..Default::default() }).unwrap()["lanes"].as_array().unwrap().clone();
        let ids = |lane: &str, of: &[&str], r: TimelineRequest| timeline_ids(&c, &TimelineRequest { lane: lane.into(), ..r }, &of.iter().map(|s| s.to_string()).collect::<Vec<_>>(), 100).unwrap();
        for lane in ["host", "user"] {
            for l in lanes(lane) {
                assert_eq!(ids(lane, &[l["lane"].as_str().unwrap()], Default::default())["total"], l["n"], "{lane} {l}");
            }
        }
        assert_eq!(ids("host", &["Cross-host correlations"], Default::default())["ids"], json!([3]));
        assert_eq!(ids("user", &["CORP\\anna"], Default::default())["ids"], json!([1]));
        assert_eq!(ids("user", &["(no user)"], Default::default())["ids"], json!([3, 4, 5]));
        assert_eq!(ids("user", &["(no user)"], TimelineRequest { from_ts: Some(35), min_level: 2, sources: "custom".into(), ..Default::default() })["ids"], json!([5]));
        assert_eq!(ids("host", &["O'NEIL", "PC1"], Default::default())["ids"], json!([1, 4, 5]));
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod process_tests {
    use super::*;

    /// services.exe -> cmd.exe -> whoami.exe, each recorded by Sysmon and by Security 4688; a fourth process only by 4688.
    #[test]
    fn one_process_recorded_twice_is_one_process() {
        let dir = std::env::temp_dir().join(format!("soc-twins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = crate::store::open(&dir.join("case.sqlite")).unwrap();
        let add = |pkey: &str, uid: i64, guid: Option<&str>, pid: i64, parent: Option<&str>, image: &str, ts: i64, source: &str| {
            c.execute("INSERT INTO processes(pkey, uid, host, guid, pid, parent_key, image, cmdline, ts, source) VALUES (?1,?2,'H',?3,?4,?5,?6,?6,?7,?8)", rusqlite::params![pkey, uid, guid, pid, parent, image, ts, source]).unwrap();
        };
        let s = 1_000_000;
        add("s1", 1, Some("g1"), 10, None, "C:\\services.exe", 100 * s, "Sysmon 1");
        add("s2", 2, Some("g2"), 20, Some("s1"), "C:\\cmd.exe", 200 * s, "Sysmon 1");
        add("s3", 3, Some("g3"), 30, Some("s2"), "C:\\whoami.exe", 300 * s, "Sysmon 1");
        add("a1", 11, None, 10, None, "C:\\Services.exe", 100 * s + 40_000, "Security 4688");
        add("a2", 12, None, 20, Some("a1"), "C:\\cmd.exe", 200 * s - 30_000, "Security 4688");
        add("a3", 13, None, 30, Some("a2"), "C:\\whoami.exe", 300 * s + 10_000, "Security 4688");
        add("a4", 14, None, 40, Some("a2"), "C:\\net.exe", 400 * s, "Security 4688");
        // the same process ID used again an hour later is another process
        add("a5", 15, None, 20, None, "C:\\cmd.exe", 4000 * s, "Security 4688");
        for (id, uid, guid, lv) in [(1, 2, Some("g2"), 4), (2, 12, None, 5), (3, 14, None, 3)] {
            c.execute("INSERT INTO alerts(id, uid, ts, host, level_num, level, rule_title, raw_sha256, process_guid) VALUES (?1,?2,0,'H',?3,'x','r','', ?4)", rusqlite::params![id, uid, lv, guid]).unwrap();
        }
        let t = process_tree(&c, &ProcTreeRequest { host: "h".into(), ..Default::default() }).unwrap();
        let got: Vec<(&str, Option<&str>, i64, i64)> = t["processes"].as_array().unwrap().iter().map(|p| (p["pkey"].as_str().unwrap(), p["parent_key"].as_str(), p["alerts"].as_i64().unwrap(), p["level"].as_i64().unwrap())).collect();
        assert_eq!(got, vec![("s1", None, 0, 0), ("s2", Some("s1"), 2, 5), ("s3", Some("s2"), 0, 0), ("a4", Some("s2"), 1, 3), ("a5", None, 0, 0)]);
        assert_eq!(process_hosts(&c).unwrap()[0]["n"], 5);
        // a detection on the 4688 record leads to the one process, with the detections and children of both records
        assert_eq!(process_of(&c, Some(12), None).unwrap().unwrap()["pkey"], "s2");
        let d = process_detail(&c, "a2").unwrap();
        assert_eq!(d["process"]["pkey"], "s2");
        assert_eq!(d["alerts"].as_array().unwrap().len(), 2);
        assert_eq!(d["children"].as_array().unwrap().iter().map(|x| x["pkey"].as_str().unwrap()).collect::<Vec<_>>(), vec!["s3", "a4"]);
        // a note written on the 4688 record (by an older version) is shown on the one process
        assert_eq!(d["annotation"], Value::Null);
        c.execute("INSERT INTO annotations(target_kind, target_id, tag, note, created, updated) VALUES ('process', 'a2', 'suspicious', 'opened by hand', '', '')", []).unwrap();
        assert_eq!(process_detail(&c, "s2").unwrap()["annotation"]["note"], "opened by hand");
        // the severity filter keeps the parents of what it finds; the focused process is shown whatever the filter says
        let ids = |r: ProcTreeRequest| process_tree(&c, &r).unwrap()["processes"].as_array().unwrap().iter().map(|p| p["pkey"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(ids(ProcTreeRequest { host: "H".into(), only_alerted: true, min_level: Some(5), ..Default::default() }), vec!["s1", "s2"]);
        assert_eq!(ids(ProcTreeRequest { host: "H".into(), search: "nothing".into(), focus: Some("a3".into()), ..Default::default() }), vec!["s1", "s2", "s3"]);
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
