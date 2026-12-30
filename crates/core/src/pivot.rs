//! Indicator search: every mention of an IP address, user, file name, hash, host or any text across a case.
//! Which hosts it appears on and in what role, when, in which events, and which rules detected activity
//! involving it. Mentions come from the search index (exact user / ip / host fields, or the value as a
//! phrase in any event field and detection); roles come from the connection and process tables.
//! Everything here is a lookup over the case: nothing is a detection of its own.

use crate::case::Case;
use crate::store::query_json;
use anyhow::{bail, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct PivotRequest {
    pub q: String,
    /// auto | ip | user | file | hash | host | text
    pub kind: String,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
}

#[derive(Deserialize, Debug, Default, Clone)]
#[serde(default)]
pub struct PivotEventsRequest {
    pub q: String,
    /// event | alert
    pub what: String,
    pub host: Option<String>,
    /// only detections of this rule
    pub rule_id: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub offset: usize,
    pub limit: usize,
}

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

/// What a typed value most likely is. Case host names win over everything but IPs and hashes.
pub fn detect_kind(v: &str, hosts: &HashSet<String>) -> &'static str {
    let t = v.trim();
    if t.parse::<std::net::IpAddr>().is_ok() {
        return "ip";
    }
    if matches!(t.len(), 32 | 40 | 64) && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return "hash";
    }
    if hosts.contains(&crate::util::host_key(t)) {
        return "host";
    }
    let low = t.to_ascii_lowercase();
    const EXT: [&str; 16] = [".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".msi", ".scr", ".sys", ".lnk", ".zip", ".iso", ".jar", ".py"];
    if t.contains('\\') && !t.contains(' ') && t.rsplit('\\').next().map(|f| f.contains('.')).unwrap_or(false) || EXT.iter().any(|e| low.ends_with(e)) {
        return "file";
    }
    if t.contains('\\') || t.contains('@') {
        return "user";
    }
    "text"
}

fn case_hosts(c: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut st = c.prepare("SELECT DISTINCT host FROM files WHERE host IS NOT NULL AND host <> '' AND host <> 'UNKNOWN' ORDER BY host")?;
    let v = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// The hosts named in one host value: Hayabusa correlation detections list several computers joined by "¦".
fn split_hosts(h: &str) -> impl Iterator<Item = String> + '_ {
    h.split('¦').map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
}

/// Host buckets of a terms aggregation: host -> (count, first ts, last ts); joined hosts counted on each.
fn host_buckets(v: &Value) -> BTreeMap<String, (u64, i64, i64)> {
    let mut m: BTreeMap<String, (u64, i64, i64)> = BTreeMap::new();
    for b in v["h"]["buckets"].as_array().cloned().unwrap_or_default() {
        let (n, lo, hi) = (b["doc_count"].as_u64().unwrap_or(0), b["lo"]["value"].as_f64().unwrap_or(0.0) as i64, b["hi"]["value"].as_f64().unwrap_or(0.0) as i64);
        for host in split_hosts(b["key"].as_str().unwrap_or("")) {
            let e = m.entry(host).or_insert((0, i64::MAX, i64::MIN));
            e.0 += n;
            e.1 = e.1.min(lo);
            e.2 = e.2.max(hi);
        }
    }
    m
}

/// The value as the user / account part of a `DOMAIN\user` or `user@domain` name.
fn account(v: &str) -> String {
    let t = v.trim();
    let t = t.rsplit('\\').next().unwrap_or(t);
    t.split('@').next().unwrap_or(t).to_ascii_lowercase()
}

pub fn search(case: &Case, req: &PivotRequest) -> Result<Value> {
    let v = req.q.trim().to_string();
    if v.is_empty() {
        bail!("Type an IP address, user, file name, hash, host or any text");
    }
    if v.len() > 300 {
        bail!("The search value is longer than 300 characters");
    }
    let t0 = std::time::Instant::now();
    let hosts_all = {
        let db = case.db.lock();
        case_hosts(&db)?
    };
    let host_set: HashSet<String> = hosts_all.iter().cloned().collect();
    let kind = if req.kind.is_empty() || req.kind == "auto" { detect_kind(&v, &host_set).to_string() } else { req.kind.clone() };

    // ---- mentions in the search index
    let idx = &case.index;
    let base = idx.mention_query(&v)?;
    let ev_q = idx.restrict(base.as_ref(), "event", req.from_ts, req.to_ts, None);
    let al_q = idx.restrict(base.as_ref(), "alert", req.from_ts, req.to_ts, None);
    let by_host = json!({"h": {"terms": {"field": "host", "size": 5000}, "aggs": {"lo": {"min": {"field": "ts"}}, "hi": {"max": {"field": "ts"}}}}});
    let ev_hosts = host_buckets(&idx.aggregate(ev_q.as_ref(), by_host.clone())?);
    let al_hosts = host_buckets(&idx.aggregate(al_q.as_ref(), by_host)?);
    let ev_total = idx.count_query(ev_q.as_ref())?;
    let al_total = idx.count_query(al_q.as_ref())?;
    let lo = ev_hosts.values().chain(al_hosts.values()).map(|x| x.1).min();
    let hi = ev_hosts.values().chain(al_hosts.values()).map(|x| x.2).max();

    // activity over time: hourly up to 4 days, daily up to a year, weekly beyond
    let histogram = match (lo, hi) {
        (Some(lo), Some(hi)) => {
            let span = (hi - lo).max(1);
            let width = if span <= 4 * DAY { HOUR } else if span <= 366 * DAY { DAY } else { 7 * DAY };
            let agg = |q: &dyn tantivy::query::Query| -> Result<BTreeMap<i64, u64>> {
                let r = idx.aggregate(q, json!({"t": {"histogram": {"field": "ts", "interval": width as f64, "min_doc_count": 1}}}))?;
                Ok(r["t"]["buckets"].as_array().cloned().unwrap_or_default().iter().map(|b| (b["key"].as_f64().unwrap_or(0.0) as i64, b["doc_count"].as_u64().unwrap_or(0))).collect())
            };
            let (e, a) = (agg(ev_q.as_ref())?, agg(al_q.as_ref())?);
            let keys: std::collections::BTreeSet<i64> = e.keys().chain(a.keys()).copied().collect();
            json!({"width": width, "bins": keys.into_iter().map(|k| json!([k, e.get(&k).copied().unwrap_or(0), a.get(&k).copied().unwrap_or(0)])).collect::<Vec<_>>()})
        }
        _ => json!({"width": HOUR, "bins": []}),
    };

    // the detections: ids from the index, rules and levels from the case database
    let alert_ids = idx.collect_u64(al_q.as_ref(), "alert_id", 200_000)?;
    let ids_json = serde_json::to_string(&alert_ids)?;
    let lo_p = req.from_ts.unwrap_or(i64::MIN);
    let hi_p = req.to_ts.unwrap_or(i64::MAX);
    let db = case.db.lock();
    let rules = query_json(
        &db,
        "SELECT rule_id, rule_title, source, COALESCE(source_name,'') AS source_name, MAX(level_num) AS level, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT host) AS hosts
         FROM alerts WHERE id IN (SELECT value FROM json_each(?1)) GROUP BY rule_id, source ORDER BY level DESC, n DESC LIMIT 300",
        &[&ids_json],
    )?;
    let mut host_levels: BTreeMap<String, i64> = BTreeMap::new();
    for r in query_json(&db, "SELECT host, MAX(level_num) AS level FROM alerts WHERE id IN (SELECT value FROM json_each(?1)) GROUP BY host", &[&ids_json])? {
        for h in split_hosts(r["host"].as_str().unwrap_or("")) {
            let e = host_levels.entry(h).or_insert(0);
            *e = (*e).max(r["level"].as_i64().unwrap_or(0));
        }
    }

    // ---- roles from the connection and process tables
    let mut roles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut links: Vec<Value> = Vec::new();
    let mut related: BTreeMap<&str, BTreeMap<String, i64>> = BTreeMap::new();
    let mut add_related = |k: &'static str, name: &str, n: i64| {
        let name = name.trim();
        if !name.is_empty() && !name.eq_ignore_ascii_case(&v) && name != "-" {
            *related.entry(k).or_default().entry(name.to_string()).or_insert(0) += n;
        }
    };
    match kind.as_str() {
        "ip" => {
            for r in query_json(&db, "SELECT host FROM host_ips WHERE ip = ?1", &[&v])? {
                roles.entry(r["host"].as_str().unwrap_or("").to_string()).or_default().push("has this address".into());
            }
            let rows = query_json(
                &db,
                "SELECT src, dst, proto, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT user) AS users
                 FROM conns WHERE (src = ?1 OR dst = ?1 OR src_ip = ?1) AND ts BETWEEN ?2 AND ?3 GROUP BY src, dst, proto ORDER BY n DESC LIMIT 400",
                &[&v, &lo_p, &hi_p],
            )?;
            for r in rows {
                let (src, dst) = (r["src"].as_str().unwrap_or(""), r["dst"].as_str().unwrap_or(""));
                let (ok, fail) = (r["ok"].as_i64().unwrap_or(0), r["fail"].as_i64().unwrap_or(0));
                let proto = r["proto"].as_str().unwrap_or("");
                let (peer, dir) = if src.eq_ignore_ascii_case(&v) || !dst.eq_ignore_ascii_case(&v) { (dst, "to") } else { (src, "from") };
                if host_set.contains(peer) {
                    roles.entry(peer.to_string()).or_default().push(if dir == "to" {
                        format!("{proto} from this address: {ok} successful, {fail} failed")
                    } else {
                        format!("{proto} to this address: {ok} successful, {fail} failed")
                    });
                }
                for u in r["users"].as_str().unwrap_or("").split(',') {
                    add_related("users", u, r["n"].as_i64().unwrap_or(0));
                }
                links.push(json!({"peer": peer, "dir": dir, "proto": proto, "ok": ok, "fail": fail, "n": r["n"], "first_ts": r["first_ts"], "last_ts": r["last_ts"]}));
            }
        }
        "user" | "text" => {
            let acc = account(&v);
            let rows = query_json(
                &db,
                "SELECT src, dst, src_ip, proto, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts
                 FROM conns WHERE (lower(user) = ?1 OR (length(user) > length(?1) AND substr(lower(user), -length(?1) - 1) = char(92) || ?1)) AND ts BETWEEN ?2 AND ?3 GROUP BY src, dst, proto ORDER BY n DESC LIMIT 400",
                &[&acc, &lo_p, &hi_p],
            )?;
            let is_user = !rows.is_empty();
            for r in &rows {
                let dst = r["dst"].as_str().unwrap_or("");
                let (ok, fail) = (r["ok"].as_i64().unwrap_or(0), r["fail"].as_i64().unwrap_or(0));
                let proto = r["proto"].as_str().unwrap_or("");
                if host_set.contains(dst) {
                    roles.entry(dst.to_string()).or_default().push(format!("{proto} as this user: {ok} successful, {fail} failed"));
                }
                add_related("ips", r["src_ip"].as_str().unwrap_or(r["src"].as_str().unwrap_or("")), r["n"].as_i64().unwrap_or(0));
                links.push(json!({"peer": dst, "dir": "to", "proto": proto, "ok": ok, "fail": fail, "n": r["n"], "first_ts": r["first_ts"], "last_ts": r["last_ts"], "from": r["src"]}));
            }
            let procs = query_json(
                &db,
                "SELECT host, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT image) AS images FROM processes
                 WHERE (lower(user) = ?1 OR (length(user) > length(?1) AND substr(lower(user), -length(?1) - 1) = char(92) || ?1)) AND ts BETWEEN ?2 AND ?3 GROUP BY host",
                &[&acc, &lo_p, &hi_p],
            )?;
            for r in &procs {
                roles.entry(r["host"].as_str().unwrap_or("").to_string()).or_default().push(format!("{} process(es) run as this user", r["n"]));
                for img in r["images"].as_str().unwrap_or("").split(',') {
                    add_related("files", img.rsplit('\\').next().unwrap_or(img), 1);
                }
            }
            if kind == "text" && (is_user || !procs.is_empty()) {
                return finish(case, &v, "user", req, hosts_all, ev_hosts, al_hosts, host_levels, ev_total, al_total, histogram, rules, roles, links, related, t0, alert_ids.len());
            }
        }
        "file" => {
            let name = v.rsplit('\\').next().unwrap_or(&v).to_ascii_lowercase();
            let full = v.to_ascii_lowercase();
            let rows = query_json(
                &db,
                "SELECT host, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts, GROUP_CONCAT(DISTINCT parent_image) AS parents, GROUP_CONCAT(DISTINCT user) AS users, GROUP_CONCAT(DISTINCT hashes) AS hashes
                 FROM processes WHERE (lower(image) = ?1 OR (length(image) > length(?2) AND substr(lower(image), -length(?2) - 1) = char(92) || ?2)) AND ts BETWEEN ?3 AND ?4 GROUP BY host",
                &[&full, &name, &lo_p, &hi_p],
            )?;
            for r in rows {
                roles.entry(r["host"].as_str().unwrap_or("").to_string()).or_default().push(format!("{} process start(s) of this file", r["n"]));
                for p in r["parents"].as_str().unwrap_or("").split(',') {
                    add_related("parents", p.rsplit('\\').next().unwrap_or(p), 1);
                }
                for u in r["users"].as_str().unwrap_or("").split(',') {
                    add_related("users", u, 1);
                }
                for h in r["hashes"].as_str().unwrap_or("").split([',', '=']) {
                    if matches!(h.trim().len(), 32 | 40 | 64) && h.trim().chars().all(|c| c.is_ascii_hexdigit()) {
                        add_related("hashes", h.trim(), 1);
                    }
                }
            }
        }
        "hash" => {
            let rows = query_json(
                &db,
                "SELECT host, image, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM processes
                 WHERE upper(hashes) LIKE '%' || upper(?1) || '%' AND ts BETWEEN ?2 AND ?3 GROUP BY host, image",
                &[&v, &lo_p, &hi_p],
            )?;
            for r in rows {
                let img = r["image"].as_str().unwrap_or("");
                roles.entry(r["host"].as_str().unwrap_or("").to_string()).or_default().push(format!("{} process start(s) with this hash", r["n"]));
                add_related("files", img.rsplit('\\').next().unwrap_or(img), r["n"].as_i64().unwrap_or(0));
            }
        }
        "host" => {
            let hk = crate::util::host_key(&v);
            roles.entry(hk.clone()).or_default().push("this host".into());
            for r in query_json(&db, "SELECT ip FROM host_ips WHERE host = ?1", &[&hk])? {
                add_related("ips", r["ip"].as_str().unwrap_or(""), 1);
            }
            let rows = query_json(
                &db,
                "SELECT src, dst, proto, SUM(outcome='ok') AS ok, SUM(outcome='fail') AS fail, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts
                 FROM conns WHERE (src = ?1 OR dst = ?1) AND ts BETWEEN ?2 AND ?3 GROUP BY src, dst, proto ORDER BY n DESC LIMIT 400",
                &[&hk, &lo_p, &hi_p],
            )?;
            for r in rows {
                let (src, dst) = (r["src"].as_str().unwrap_or(""), r["dst"].as_str().unwrap_or(""));
                let (peer, dir) = if src == hk { (dst, "to") } else { (src, "from") };
                links.push(json!({"peer": peer, "dir": dir, "proto": r["proto"], "ok": r["ok"], "fail": r["fail"], "n": r["n"], "first_ts": r["first_ts"], "last_ts": r["last_ts"]}));
            }
        }
        _ => {}
    }
    drop(db);
    finish(case, &v, &kind, req, hosts_all, ev_hosts, al_hosts, host_levels, ev_total, al_total, histogram, rules, roles, links, related, t0, alert_ids.len())
}

#[allow(clippy::too_many_arguments)]
fn finish(
    case: &Case,
    v: &str,
    kind: &str,
    req: &PivotRequest,
    hosts_all: Vec<String>,
    ev_hosts: BTreeMap<String, (u64, i64, i64)>,
    al_hosts: BTreeMap<String, (u64, i64, i64)>,
    host_levels: BTreeMap<String, i64>,
    ev_total: usize,
    al_total: usize,
    histogram: Value,
    rules: Vec<Value>,
    roles: BTreeMap<String, Vec<String>>,
    links: Vec<Value>,
    related: BTreeMap<&str, BTreeMap<String, i64>>,
    t0: std::time::Instant,
    alerts_listed: usize,
) -> Result<Value> {
    // every case host (to draw the whole map), plus hosts that only appear in the mentions
    let mut names: Vec<String> = hosts_all.clone();
    for h in ev_hosts.keys().chain(al_hosts.keys()).chain(roles.keys()) {
        if !h.is_empty() && !names.contains(h) {
            names.push(h.clone());
        }
    }
    let case_set: HashSet<&String> = hosts_all.iter().collect();
    let hosts: Vec<Value> = names
        .iter()
        .map(|h| {
            let e = ev_hosts.get(h).copied().unwrap_or((0, 0, 0));
            let a = al_hosts.get(h).copied().unwrap_or((0, 0, 0));
            let firsts = [e, a].iter().filter(|x| x.0 > 0).map(|x| x.1).min();
            let lasts = [e, a].iter().filter(|x| x.0 > 0).map(|x| x.2).max();
            let r = roles.get(h).cloned().unwrap_or_default();
            json!({
                "host": h, "case_host": case_set.contains(h), "events": e.0, "alerts": a.0, "level": host_levels.get(h).copied().unwrap_or(0),
                "first_ts": firsts, "last_ts": lasts, "roles": r, "hit": e.0 > 0 || a.0 > 0 || roles.contains_key(h),
            })
        })
        .collect();
    let related: Value = related
        .into_iter()
        .map(|(k, m)| {
            let mut v: Vec<(String, i64)> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            (k.to_string(), json!(v.into_iter().take(30).map(|(n, c)| json!({"value": n, "n": c})).collect::<Vec<_>>()))
        })
        .collect::<serde_json::Map<String, Value>>()
        .into();
    let first = hosts.iter().filter_map(|h| h["first_ts"].as_i64()).min();
    let last = hosts.iter().filter_map(|h| h["last_ts"].as_i64()).max();
    Ok(json!({
        "q": v, "kind": kind, "from_ts": req.from_ts, "to_ts": req.to_ts,
        // an index from an older build cannot hold words of 40+ characters: long hashes are then only found in
        // the process records (roles), not in the event text
        "index_misses_long": !case.index.keeps_long_words() && v.chars().filter(|c| c.is_ascii_alphanumeric()).count() >= 40 && !v.contains(char::is_whitespace),
        "events": ev_total, "alerts": al_total, "alerts_listed": alerts_listed, "first_ts": first, "last_ts": last,
        "hosts": hosts, "rules": rules, "links": links, "related": related, "histogram": histogram,
        "took_ms": t0.elapsed().as_millis() as u64,
    }))
}

/// The events or detections that mention the value, in time order, optionally for one host.
pub fn events(case: &Case, req: &PivotEventsRequest) -> Result<Value> {
    let v = req.q.trim();
    if v.is_empty() {
        bail!("empty search value");
    }
    let idx = &case.index;
    let base = idx.mention_query(v)?;
    let what = if req.what == "alert" { "alert" } else { "event" };
    let mut q = idx.restrict(base.as_ref(), what, req.from_ts, req.to_ts, req.host.as_deref());
    if let Some(r) = req.rule_id.as_deref().filter(|r| !r.is_empty() && what == "alert") {
        use tantivy::query::{BooleanQuery, Occur, TermQuery};
        let rule: Box<dyn tantivy::query::Query> = Box::new(TermQuery::new(tantivy::Term::from_field_text(idx.f.rule_id, &r.to_lowercase()), tantivy::schema::IndexRecordOption::Basic));
        q = Box::new(BooleanQuery::new(vec![(Occur::Must, q), (Occur::Must, rule)]));
    }
    let limit = if req.limit == 0 { 200 } else { req.limit.min(1000) };
    let (total, mut hits) = idx.hits(q.as_ref(), req.offset, limit, false)?;
    if what == "alert" && !hits.is_empty() {
        // details for the detection rows (the index keeps ids, titles and levels)
        let ids: Vec<u64> = hits.iter().filter_map(|h| h["alert_id"].as_u64()).collect();
        let db = case.db.lock();
        let rows = query_json(&db, "SELECT id, details, source, source_name FROM alerts WHERE id IN (SELECT value FROM json_each(?1))", &[&serde_json::to_string(&ids)?])?;
        let by_id: std::collections::HashMap<i64, Value> = rows.into_iter().map(|r| (r["id"].as_i64().unwrap_or(0), r)).collect();
        for h in hits.iter_mut() {
            if let Some(r) = h["alert_id"].as_i64().and_then(|i| by_id.get(&i)) {
                h["summary"] = json!(crate::util::clip(&r["details"].as_str().unwrap_or("").replace(['{', '}', '"'], ""), 300));
                h["source"] = r["source"].clone();
                h["source_name"] = r["source_name"].clone();
            }
        }
    }
    Ok(json!({"total": total, "hits": hits, "offset": req.offset}))
}

/// Starting points for a case: internet addresses with successful logons, the most targeted accounts,
/// and process images behind the highest detections.
pub fn suggest(case: &Case) -> Result<Value> {
    starting_points(&case.db.lock())
}
pub(crate) fn starting_points(db: &rusqlite::Connection) -> Result<Value> {
    use crate::net::LOGON; // a visit of a web server is a connection, not a logon
    let ips = query_json(db, &format!("SELECT src AS value, SUM(outcome='ok' AND {LOGON}) AS ok, COUNT(*) AS n FROM conns WHERE src_kind = 'ip' GROUP BY src ORDER BY ok DESC, n DESC LIMIT 4"), &[])?;
    let users = query_json(db, &format!("SELECT user AS value, COUNT(*) AS n FROM conns WHERE user IS NOT NULL AND user <> '' AND user <> '-' AND {LOGON} GROUP BY lower(user) ORDER BY n DESC LIMIT 4"), &[])?;
    let files = query_json(
        db,
        "SELECT p.image AS value, COUNT(*) AS n FROM processes p WHERE p.image IS NOT NULL AND p.image <> '' AND p.uid IN (SELECT uid FROM alerts WHERE level_num >= 4 AND uid IS NOT NULL LIMIT 20000) GROUP BY lower(p.image) ORDER BY n DESC LIMIT 4",
        &[],
    )?;
    Ok(json!({"ip": ips, "user": users, "file": files}))
}

#[cfg(test)]
mod tests {
    use super::detect_kind;
    #[test]
    fn kinds() {
        let hosts: std::collections::HashSet<String> = ["DC01".to_string()].into_iter().collect();
        assert_eq!(detect_kind("10.0.0.5", &hosts), "ip");
        assert_eq!(detect_kind("fe80::1", &hosts), "ip");
        assert_eq!(detect_kind("d41d8cd98f00b204e9800998ecf8427e", &hosts), "hash");
        assert_eq!(detect_kind("dc01", &hosts), "host");
        assert_eq!(detect_kind("mimikatz.exe", &hosts), "file");
        assert_eq!(detect_kind(r"C:\Temp\x.ps1", &hosts), "file");
        assert_eq!(detect_kind(r"CORP\jdoe", &hosts), "user");
        assert_eq!(detect_kind("jdoe@corp.local", &hosts), "user");
        assert_eq!(detect_kind("administrator", &hosts), "text");
    }
}
