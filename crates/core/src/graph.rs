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

pub fn timeline(c: &Connection, r: &TimelineRequest) -> Result<Value> {
    let extra = timeline_filter(r);
    let (dmin, dmax): (Option<i64>, Option<i64>) = c.query_row(&format!("SELECT MIN(ts), MAX(ts) FROM alerts WHERE 1=1{extra}"), [], |x| Ok((x.get(0)?, x.get(1)?)))?;
    let (emin, emax): (Option<i64>, Option<i64>) = c.query_row("SELECT MIN(first_ts), MAX(last_ts) FROM files", [], |x| Ok((x.get(0)?, x.get(1)?)))?;
    let lo = r.from_ts.or(dmin).unwrap_or(0);
    let hi = r.to_ts.or(dmax).unwrap_or(0);
    let max_items = if r.max_items == 0 { 4000 } else { r.max_items.min(50_000) };
    // correlation detections spanning several computers ("A ¦ B ¦ C") share one lane instead of one each
    let lane_col = if r.lane == "user" { "COALESCE(NULLIF(json_extract(users,'$[0]'),''),'(no user)')" } else { "CASE WHEN instr(host, '¦') > 0 THEN 'Cross-host correlations' ELSE host END" };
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
}

pub fn process_hosts(c: &Connection) -> Result<Value> {
    Ok(json!(query_json(c, "SELECT host, COUNT(*) AS n, SUM(source='Sysmon 1') AS sysmon, SUM(source='Security 4688') AS sec4688 FROM processes GROUP BY host ORDER BY n DESC", &[])?))
}

pub fn process_tree(c: &Connection, r: &ProcTreeRequest) -> Result<Value> {
    let lo = r.from_ts.unwrap_or(i64::MIN);
    let hi = r.to_ts.unwrap_or(i64::MAX);
    let limit = if r.limit == 0 { 5000 } else { r.limit.min(20000) } as i64;
    // alert counts per process: by ProcessGuid (Sysmon) or by the creation event uid (4688)
    let t0 = std::time::Instant::now();
    // Two indexed joins (by ProcessGuid, and by the creation event uid) instead of one OR join.
    c.execute(
        "DROP TABLE IF EXISTS temp.palerts",
        [],
    )?;
    c.execute(
        "CREATE TEMP TABLE palerts AS SELECT pkey, COUNT(*) AS n, MAX(lv) AS lv FROM (
            SELECT p.pkey, a.id, a.level_num AS lv FROM processes p JOIN alerts a ON a.process_guid = p.guid WHERE p.host = ?1 AND p.guid IS NOT NULL AND a.level_num >= 2
            UNION
            SELECT p.pkey, a.id, a.level_num AS lv FROM processes p JOIN alerts a ON a.uid = p.uid WHERE p.host = ?1 AND a.level_num >= 2
         ) GROUP BY pkey",
        rusqlite::params![r.host.to_ascii_uppercase()],
    )?;
    c.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS temp.palerts_pk ON palerts(pkey); DROP TABLE IF EXISTS temp.pnet;")?;
    c.execute("CREATE TEMP TABLE pnet AS SELECT process_guid, COUNT(*) AS n FROM net_conns WHERE host = ?1 AND process_guid IS NOT NULL GROUP BY process_guid", rusqlite::params![r.host.to_ascii_uppercase()])?;
    c.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS temp.pnet_pk ON pnet(process_guid);")?;
    if std::env::var("SOC_TIMING").is_ok() { eprintln!("palerts {:?}", t0.elapsed()); }
    let search = format!("%{}%", r.search.to_ascii_lowercase());
    let mut sql = String::from(
        "SELECT p.pkey, p.uid, p.host, p.guid, p.pid, p.ppid, p.parent_key, p.image, p.cmdline, p.parent_image, p.user, p.logon_id, p.integrity, p.ts, p.source,
                COALESCE(pa.n,0) AS alerts, COALESCE(pa.lv,0) AS level,
                COALESCE(nc.n, 0) AS net
         FROM processes p LEFT JOIN palerts pa ON pa.pkey = p.pkey
         LEFT JOIN pnet nc ON nc.process_guid = p.guid
         WHERE p.host = ?1 AND p.ts BETWEEN ?2 AND ?3",
    );
    if r.only_alerted {
        // alerted processes plus their ancestors (up to 6 levels) so the chain that led to them is visible
        c.execute_batch(
            "DROP TABLE IF EXISTS temp.pkeep; CREATE TEMP TABLE pkeep(pkey TEXT PRIMARY KEY);
             INSERT OR IGNORE INTO pkeep SELECT pkey FROM palerts;",
        )?;
        for _ in 0..6 {
            c.execute_batch("INSERT OR IGNORE INTO pkeep SELECT p.parent_key FROM processes p JOIN pkeep k ON k.pkey = p.pkey WHERE p.parent_key IS NOT NULL;")?;
        }
        sql.push_str(" AND p.pkey IN (SELECT pkey FROM pkeep)");
    }
    if !r.search.is_empty() {
        sql.push_str(" AND (LOWER(p.image) LIKE ?5 OR LOWER(p.cmdline) LIKE ?5 OR LOWER(COALESCE(p.user,'')) LIKE ?5)");
    }
    sql.push_str(" ORDER BY p.ts LIMIT ?4");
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
    let p = query_json(c, "SELECT * FROM processes WHERE pkey = ?1", &[&pkey])?;
    let Some(p) = p.into_iter().next() else { return Ok(Value::Null) };
    let guid = p["guid"].as_str().unwrap_or("").to_string();
    let uid = p["uid"].as_i64().unwrap_or(0);
    let alerts = query_json(c, "SELECT id, ts, rule_title, level, level_num, uid, event_id, channel, mitre_tags FROM alerts WHERE (process_guid = ?1 AND ?1 <> '') OR uid = ?2 ORDER BY ts LIMIT 2000", &[&guid, &uid])?;
    let net = query_json(c, "SELECT uid, ts, src_ip, src_port, dst_ip, dst_port, dst_host, protocol, initiated FROM net_conns WHERE process_guid = ?1 AND ?1 <> '' ORDER BY ts LIMIT 2000", &[&guid])?;
    let children = query_json(c, "SELECT pkey, image, cmdline, ts, pid FROM processes WHERE parent_key = ?1 ORDER BY ts LIMIT 500", &[&pkey])?;
    let parent = query_json(c, "SELECT pkey, image, cmdline, ts, pid FROM processes WHERE pkey = ?1", &[&p["parent_key"].as_str().unwrap_or("")])?;
    let mut uids: Vec<i64> = vec![uid];
    uids.extend(alerts.iter().filter_map(|a| a["uid"].as_i64()));
    uids.extend(net.iter().filter_map(|n| n["uid"].as_i64()));
    uids.sort();
    uids.dedup();
    Ok(json!({"process": p, "alerts": alerts, "network": net, "children": children, "parent": parent.into_iter().next(), "event_uids": uids}))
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
