//! Attack summary for a time window: template sentences filled with real event fields, plus
//! dashboard cards. Every sentence carries the event uids / alert ids / link ids it came from.
//! No language model is used.

use crate::case::Case;
use crate::search::SearchRequest;
use crate::store::query_json;
use crate::util::human_utc;
use anyhow::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Deserialize, Debug, Clone)]
#[serde(default)]
pub struct SummaryRequest {
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub min_level: i64,
    pub max_sentences: usize,
    pub group_window_s: i64,
}
impl Default for SummaryRequest {
    fn default() -> Self {
        Self { from_ts: None, to_ts: None, min_level: 2, max_sentences: 400, group_window_s: 300 }
    }
}

fn first_str(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(x) = v.get(*k) {
            let s = match x {
                Value::String(s) => s.clone(),
                Value::Null => continue,
                o => o.to_string(),
            };
            if !crate::util::is_empty_value(&s) {
                return Some(s);
            }
        }
    }
    None
}
fn clip(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n { format!("{t}…") } else { t }
}

/// A short, factual phrase from the fields Hayabusa reported for an alert.
pub fn detail_phrase(details: &Value, all: &Value) -> String {
    let get = |keys: &[&str]| first_str(details, keys).or_else(|| first_str(all, keys));
    let mut p = Vec::new();
    if let Some(u) = get(&["TargetUserName", "TgtUser", "User", "TargetUser", "SubjectUserName", "SrcUser"]) {
        p.push(format!("user {}", clip(&u, 60)));
    }
    if let Some(ip) = get(&["IpAddress", "SrcIP", "SourceIp", "SourceIP", "SrcIp", "Address", "Param3"]) {
        p.push(format!("from {ip}"));
    }
    if let Some(d) = get(&["DestinationIp", "TgtIP", "DstIP"]) {
        p.push(format!("to {d}"));
    }
    if let Some(s) = get(&["ServiceName", "Svc", "Service"]) {
        p.push(format!("service {}", clip(&s, 60)));
    }
    if let Some(c) = get(&["CommandLine", "Cmdline", "Cmd", "ProcessCommandLine"]) {
        p.push(format!("command line \"{}\"", clip(&c, 160)));
    } else if let Some(i) = get(&["Image", "Proc", "NewProcessName", "ImagePath", "Path", "ProcessName"]) {
        p.push(format!("process {}", clip(&i, 120)));
    }
    if p.is_empty() {
        if let Some(sb) = get(&["ScriptBlockText", "ScriptBlock", "Payload"]) {
            p.push(format!("script \"{}\"", clip(&sb, 120)));
        }
    }
    p.join(", ")
}

fn logon_type_words(lt: &str) -> &'static str {
    match lt.trim() {
        "2" => "interactively (logon type 2)",
        "3" => "over the network (logon type 3)",
        "7" => "by unlocking the workstation (logon type 7)",
        "8" => "over the network with cleartext credentials (logon type 8)",
        "9" => "with new credentials (logon type 9)",
        "10" => "over RDP (logon type 10)",
        "11" => "with cached credentials (logon type 11)",
        _ => "",
    }
}

pub fn summary(case: &Case, r: &SummaryRequest) -> Result<Value> {
    let c = case.db.lock();
    let lo = r.from_ts.unwrap_or(i64::MIN);
    let hi = r.to_ts.unwrap_or(i64::MAX);
    let mut sentences: Vec<Value> = Vec::new();
    let mut covered: HashSet<i64> = HashSet::new();

    // 1. Hayabusa detections, grouped by (rule, host) when they repeat within the window.
    let alerts = query_json(
        &c,
        "SELECT a.id, a.uid, a.ts, a.host, a.rule_title, a.rule_id, a.level, a.level_num, a.channel, a.event_id, a.record_id, a.details, f.all_fields AS all_fields, a.is_correlation, a.mitre_tactics, a.mitre_tags FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id WHERE a.ts BETWEEN ?1 AND ?2 AND a.level_num >= ?3 ORDER BY a.ts LIMIT 50000",
        &[&lo, &hi, &r.min_level],
    )?;
    let gw = r.group_window_s * 1_000_000;
    let mut open: HashMap<(String, String), usize> = HashMap::new();
    let mut groups: Vec<Vec<&Value>> = Vec::new();
    for a in &alerts {
        let key = (a["rule_id"].as_str().unwrap_or("").to_string(), a["host"].as_str().unwrap_or("").to_string());
        let ts = a["ts"].as_i64().unwrap_or(0);
        if let Some(&gi) = open.get(&key) {
            let last = groups[gi].last().unwrap()["ts"].as_i64().unwrap_or(0);
            if ts - last <= gw {
                groups[gi].push(a);
                continue;
            }
        }
        open.insert(key, groups.len());
        groups.push(vec![a]);
    }
    for g in &groups {
        let a = g[0];
        let det: Value = serde_json::from_str(a["details"].as_str().unwrap_or("null")).unwrap_or(Value::Null);
        let all: Value = serde_json::from_str(a["all_fields"].as_str().unwrap_or("null")).unwrap_or(Value::Null);
        let phrase = detail_phrase(&det, &all);
        let ts = a["ts"].as_i64().unwrap_or(0);
        let src = if a["is_correlation"].as_i64() == Some(1) {
            format!("Source: Hayabusa correlation rule over {} {} events (no single record).", a["channel"].as_str().unwrap_or(""), a["event_id"])
        } else if g.len() == 1 {
            format!("Source: {} {}, record {}.", a["channel"].as_str().unwrap_or(""), a["event_id"], a["record_id"])
        } else {
            let recs: Vec<String> = g.iter().take(5).map(|x| x["record_id"].to_string()).collect();
            format!("Source: {} {}, records {}{}.", a["channel"].as_str().unwrap_or(""), a["event_id"], recs.join(", "), if g.len() > 5 { ", …" } else { "" })
        };
        let text = if g.len() == 1 {
            format!(
                "{}: Hayabusa rule \"{}\" ({}) fired on {}{}. {}",
                human_utc(ts), a["rule_title"].as_str().unwrap_or(""), a["level"].as_str().unwrap_or(""), a["host"].as_str().unwrap_or(""),
                if phrase.is_empty() { String::new() } else { format!(": {phrase}") }, src
            )
        } else {
            let t2 = g.last().unwrap()["ts"].as_i64().unwrap_or(0);
            format!(
                "{} to {}: Hayabusa rule \"{}\" ({}) fired {} times on {}{}. {}",
                human_utc(ts), human_utc(t2), a["rule_title"].as_str().unwrap_or(""), a["level"].as_str().unwrap_or(""), g.len(), a["host"].as_str().unwrap_or(""),
                if phrase.is_empty() { String::new() } else { format!(" (first: {phrase})") }, src
            )
        };
        let uids: Vec<i64> = g.iter().filter_map(|x| x["uid"].as_i64()).collect();
        covered.extend(uids.iter().copied());
        sentences.push(json!({"ts": ts, "kind": "detection", "level": a["level_num"], "text": text,
            "refs": {"alert_ids": g.iter().map(|x| x["id"].clone()).collect::<Vec<_>>(), "uids": uids}}));
    }

    // 2. Analyst-view links.
    let links = query_json(&c, "SELECT * FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts LIMIT 5000", &[&lo, &hi])?;
    let mut link_src: HashMap<i64, String> = HashMap::new();
    for l in &links {
        let ev: Vec<i64> = serde_json::from_str(l["evidence"].as_str().unwrap_or("[]")).unwrap_or_default();
        for u in &ev {
            link_src.insert(*u, l["src_host"].as_str().unwrap_or("").to_string());
        }
        let skew = if l["skew_dependent"].as_i64() == Some(1) { " Depends on uncorrected clocks." } else { "" };
        let text = format!(
            "{}: {}. Analyst-view link (inferred by this tool, {} confidence, not a detection).{} Condition: {}",
            human_utc(l["ts"].as_i64().unwrap_or(0)), l["label"].as_str().unwrap_or(""), l["confidence"].as_str().unwrap_or(""), skew, l["condition"].as_str().unwrap_or("")
        );
        sentences.push(json!({"ts": l["ts"], "kind": "link", "level": 0, "text": text, "refs": {"link_ids": [l["id"]], "uids": ev}}));
    }

    // 3. Key events not already covered by a detection sentence.
    let kes = query_json(
        &c,
        "SELECT uid, ts, host, kind, event_id, channel, record_id, user, ip, logon_type, workstation, target_server, service, image, extra FROM key_events
         WHERE ts BETWEEN ?1 AND ?2 AND (kind IN ('service_install','log_cleared','account_created','group_member_added','task_created','time_change','explicit_creds')
           OR (kind = 'logon_success' AND logon_type IN ('3','10'))) ORDER BY ts LIMIT 20000",
        &[&lo, &hi],
    )?;
    for k in &kes {
        let uid = k["uid"].as_i64().unwrap_or(0);
        if covered.contains(&uid) {
            continue;
        }
        let user = k["user"].as_str().unwrap_or("").to_string();
        let uname = user.rsplit('\\').next().unwrap_or(&user).to_string();
        if k["kind"] == "logon_success" && (crate::extract::is_system_account(&uname) || uname.ends_with('$')) {
            continue;
        }
        let host = k["host"].as_str().unwrap_or("");
        let ts = human_utc(k["ts"].as_i64().unwrap_or(0));
        let src = format!("Source: {} {}, record {}.", k["channel"].as_str().unwrap_or(""), k["event_id"], k["record_id"]);
        let ip = k["ip"].as_str().unwrap_or("");
        let text = match k["kind"].as_str().unwrap_or("") {
            "logon_success" => {
                let from_host = link_src.get(&uid).cloned();
                let how = logon_type_words(k["logon_type"].as_str().unwrap_or(""));
                match from_host {
                    Some(h) => format!("{ts}: {h} logged on to {host} {how}{} as {user}. {src} (Source host from an analyst-view link.)", if ip.is_empty() { String::new() } else { format!(" from {ip}") }),
                    None => format!("{ts}: {user} logged on to {host} {how}{}. {src}", if ip.is_empty() { String::new() } else { format!(" from {ip}") }),
                }
            }
            "explicit_creds" => format!("{ts}: On {host}, a process used explicit credentials for {user}{}. {src}", k["target_server"].as_str().filter(|s| !s.is_empty()).map(|s| format!(" to access {s}")).unwrap_or_default()),
            "service_install" => format!("{ts}: Service \"{}\" was installed on {host}{}. {src}", k["service"].as_str().unwrap_or("?"), k["image"].as_str().map(|i| format!(" with image path {}", clip(i, 160))).unwrap_or_default()),
            "log_cleared" => format!("{ts}: An event log was cleared on {host}{}. {src}", if user.is_empty() { String::new() } else { format!(" by {user}") }),
            "account_created" => format!("{ts}: Account {user} was created on {host}. {src}"),
            "group_member_added" => format!("{ts}: {user} was added to group {} on {host}. {src}", k["service"].as_str().unwrap_or("?")),
            "task_created" => format!("{ts}: Scheduled task {} was created or updated on {host}. {src}", k["service"].as_str().unwrap_or("?")),
            "time_change" => format!("{ts}: The system time on {host} was changed ({}). {src}", k["extra"].as_str().unwrap_or("")),
            _ => continue,
        };
        sentences.push(json!({"ts": k["ts"], "kind": "event", "level": 0, "text": text, "refs": {"uids": [uid]}}));
    }
    sentences.sort_by_key(|s| s["ts"].as_i64().unwrap_or(0));
    let total_sentences = sentences.len();
    let truncated = total_sentences > r.max_sentences;
    sentences.truncate(r.max_sentences);

    // Dashboard cards
    let by_level = query_json(&c, "SELECT level_num AS level, COUNT(*) AS n FROM alerts WHERE ts BETWEEN ?1 AND ?2 GROUP BY level_num ORDER BY level_num DESC", &[&lo, &hi])?;
    let top_alerts = query_json(&c, "SELECT rule_title, rule_id, MAX(level_num) AS level, COUNT(*) AS n, COUNT(DISTINCT host) AS hosts FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= 2 GROUP BY rule_id ORDER BY level DESC, n DESC LIMIT 15", &[&lo, &hi])?;
    let top_hosts = query_json(&c, "SELECT host, COUNT(*) AS n, MAX(level_num) AS level FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND level_num >= 2 GROUP BY host ORDER BY level DESC, n DESC LIMIT 15", &[&lo, &hi])?;
    let top_users = query_json(&c, "SELECT j.value AS user, COUNT(*) AS n, MAX(a.level_num) AS level FROM alerts a, json_each(a.users) j WHERE a.ts BETWEEN ?1 AND ?2 AND a.level_num >= 2 AND j.value NOT LIKE '%$' AND j.value NOT LIKE 'NT AUTHORITY\\%' AND j.value NOT LIKE 'Window Manager\\%' AND j.value NOT LIKE 'Font Driver Host\\%' GROUP BY j.value ORDER BY level DESC, n DESC LIMIT 15", &[&lo, &hi])?;
    let top_ips = query_json(&c, "SELECT j.value AS ip, COUNT(*) AS n, MAX(a.level_num) AS level FROM alerts a, json_each(a.ips) j WHERE a.ts BETWEEN ?1 AND ?2 AND a.level_num >= 2 GROUP BY j.value ORDER BY level DESC, n DESC LIMIT 15", &[&lo, &hi])?;
    let src_ips = query_json(&c, "SELECT ip, COUNT(*) AS n, COUNT(DISTINCT host) AS hosts FROM key_events WHERE ts BETWEEN ?1 AND ?2 AND kind IN ('logon_success','logon_failed') AND ip IS NOT NULL GROUP BY ip ORDER BY n DESC LIMIT 15", &[&lo, &hi])?;
    let lateral = query_json(&c, "SELECT id, ts, host, rule_title, level_num AS level, uid FROM alerts WHERE ts BETWEEN ?1 AND ?2 AND mitre_tactics LIKE '%\"LatMov\"%' ORDER BY ts LIMIT 200", &[&lo, &hi])?;
    let alert_total: i64 = c.query_row("SELECT COUNT(*) FROM alerts WHERE ts BETWEEN ?1 AND ?2", rusqlite::params![lo, hi], |x| x.get(0))?;
    drop(c);
    let events = case.index.count(&SearchRequest { kind: "event".into(), from_ts: r.from_ts, to_ts: r.to_ts, ..Default::default() })?;
    let mut tactic_counts: BTreeMap<String, i64> = BTreeMap::new();
    for a in &alerts {
        let t: Vec<String> = serde_json::from_str(a["mitre_tactics"].as_str().unwrap_or("[]")).unwrap_or_default();
        for x in t {
            *tactic_counts.entry(crate::tactic_name(&x).to_string()).or_default() += 1;
        }
    }
    Ok(json!({
        "from_ts": r.from_ts, "to_ts": r.to_ts,
        "narrative": sentences, "narrative_total": total_sentences, "narrative_truncated": truncated,
        "narrative_note": "Generated from templates filled with event fields. Each sentence links to the events it came from. No language model is used.",
        "cards": {
            "events": events, "alerts": alert_total, "alerts_by_level": by_level, "top_alerts": top_alerts, "top_hosts": top_hosts,
            "top_users": top_users, "top_alert_ips": top_ips, "top_logon_source_ips": src_ips, "lateral_movement_alerts": lateral,
            "analyst_links": links.iter().map(|l| json!({"id": l["id"], "ts": l["ts"], "label": l["label"], "confidence": l["confidence"], "skew_dependent": l["skew_dependent"], "kind": l["kind"]})).collect::<Vec<_>>(),
            "tactics": tactic_counts,
        }
    }))
}
