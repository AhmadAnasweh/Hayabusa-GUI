//! Built-in baseline rules ("anomalies"). Hayabusa answers "does this event match a known-bad pattern";
//! these rules answer "is this unusual *for this host / user / pair* compared with its own history",
//! which catches quiet attacks no signature names (a host suddenly receiving 40x its usual logons, the
//! first SMB session ever between two servers, a password-guessing source that finally succeeds).
//!
//! Every finding is stored in `anomalies`, never in `alerts`, and is always shown as
//! "baseline anomaly" with the numbers that triggered it (observed value, baseline, score), so an
//! analyst can judge it. Statistics are robust (median and MAD), and "first-time" rules only fire after a
//! per-host learning window.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const DAY: i64 = 86_400_000_000;
/// Cap per rule so a pathological case cannot flood the alert page; the rest is counted.
const MAX_PER_RULE: usize = 400;

pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}
pub const RULES: &[RuleInfo] = &[
    RuleInfo { id: "BA-001", title: "Inbound connection volume far above this host's normal", category: "Network volume", description: "Daily inbound connections/authentications to a host compared with its own median day (robust z-score on median/MAD). Hidden brute force, spraying or scanning shows up as a spike even when each event alone looks harmless." },
    RuleInfo { id: "BA-002", title: "Failed logon volume far above this host's normal", category: "Authentication", description: "Daily failed logons (4625) against a host compared with its own history." },
    RuleInfo { id: "BA-003", title: "Unusually many distinct sources contacted this host", category: "Network volume", description: "Number of different source hosts/IPs per day compared with the host's normal number of peers." },
    RuleInfo { id: "BA-004", title: "Outbound connection volume far above this host's normal", category: "Network volume", description: "Daily connections a host initiated (Sysmon 3, Security 5156, NTLM/explicit credentials) compared with its history." },
    RuleInfo { id: "BA-005", title: "Host reached unusually many destinations (fan-out)", category: "Lateral movement", description: "Distinct destinations a host contacted in one day compared with its normal; typical for scanning and lateral movement." },
    RuleInfo { id: "BA-006", title: "First-time contact between two endpoints over this protocol", category: "Lateral movement", description: "A source reached a case host over a protocol (SMB, RDP, network logon, WinRM, …) for the first time after the host's learning window. Lateral movement creates new host pairs." },
    RuleInfo { id: "BA-007", title: "Successful logon from an internet address not seen before", category: "Authentication", description: "A public IP authenticated successfully to a case host after the learning window, and had not been seen during it." },
    RuleInfo { id: "BA-008", title: "Successful logon after repeated failures from the same source", category: "Authentication", description: "A source with many failed logons against a host then logged on successfully within 24 hours: password guessing that worked." },
    RuleInfo { id: "BA-009", title: "Account logged on to this host for the first time", category: "Authentication", description: "A (non-system) account logged on interactively, over RDP or the network to a host where it was not seen during the learning window." },
    RuleInfo { id: "BA-010", title: "Logon at an unusual hour for this account", category: "Authentication", description: "Successful logon in an hour of day this account almost never uses (<2% of its logons, at least 30 logons of history)." },
    RuleInfo { id: "BA-011", title: "Process creation volume far above this host's normal", category: "Process usage", description: "Daily process starts (Sysmon 1 / Security 4688) compared with the host's history." },
    RuleInfo { id: "BA-012", title: "Rare process on this host", category: "Process usage", description: "An executable that first ran on the host after its learning window and is rare across the case (at most 2 hosts, at most 3 runs)." },
    RuleInfo { id: "BA-013", title: "New service installed after the learning window", category: "Persistence", description: "A service name (7045/4697) not installed during the learning window." },
    RuleInfo { id: "BA-014", title: "Detection volume far above this host's normal", category: "Detection volume", description: "Daily Hayabusa detections (medium and above) on a host compared with its history: many small signals at once." },
    RuleInfo { id: "BA-015", title: "First connection from this address or country to the device", category: "Threat intel", description: "An internet address, or a country, connected to a device for the first time within the chosen window (default 1 day): no connection from it to this device in the N days before, and the device has at least N days of logs before it. Countries and verdicts come from the threat-intelligence lookups (VirusTotal / AbuseIPDB); high when the country is on the high-risk list or the address is malicious. Runs only when the case has lookup results." },
    RuleInfo { id: "BA-016", title: "First appearance of this address or country in the case", category: "Threat intel", description: "The same as BA-015 for the case as a whole: an internet address or a country not seen anywhere in the case in the N days before (the first device it reached is named). Runs only when the case has lookup results." },
];
pub fn rule(id: &str) -> &'static RuleInfo {
    RULES.iter().find(|r| r.id == id).unwrap_or(&RULES[0])
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}
/// (median, robust sigma). The sigma has a Poisson-like floor so quiet hosts with a median of 1 do not
/// turn every handful of events into a spike.
pub fn baseline(vals: &[f64]) -> (f64, f64) {
    let mut v = vals.to_vec();
    let med = median(&mut v);
    let mut dev: Vec<f64> = vals.iter().map(|x| (x - med).abs()).collect();
    let mad = median(&mut dev);
    (med, (1.4826 * mad).max(med.sqrt()).max(1.0))
}
/// Volume spikes on their own are a lead, not an incident: high only when extreme.
fn level_for(score: f64) -> i64 {
    if score >= 30.0 {
        4
    } else if score >= 10.0 {
        3
    } else {
        2
    }
}
fn fmt_day(day: i64) -> String {
    crate::util::ts_from_micros(day * DAY).format("%Y-%m-%d").to_string()
}
fn fmt_n(x: f64) -> String {
    let n = x.round() as i64;
    let s = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

struct Finding {
    rule: &'static str,
    level: i64,
    host: Option<String>,
    ts: i64,
    first: i64,
    last: i64,
    entity: String,
    observed: f64,
    baseline: f64,
    score: f64,
    description: String,
    details: Value,
    uids: Vec<i64>,
}

/// Active days per host (any detection, key event or connection that day).
fn active_days(c: &Connection) -> Result<HashMap<String, BTreeSet<i64>>> {
    let mut m: HashMap<String, BTreeSet<i64>> = HashMap::new();
    // Baselines are per case endpoint (a host with log files in the case). Correlation detections name
    // several computers ("A ¦ B") and events can carry stray Computer names; neither is an endpoint.
    let endpoints: HashSet<String> = c.prepare("SELECT DISTINCT host FROM files WHERE host IS NOT NULL AND host <> 'UNKNOWN' AND records > 0")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for sql in [
        "SELECT host, ts / 86400000000 FROM key_events WHERE host IS NOT NULL GROUP BY host, ts / 86400000000",
        "SELECT host, ts / 86400000000 FROM alerts GROUP BY host, ts / 86400000000",
        "SELECT dst, ts / 86400000000 FROM conns WHERE dst_kind='host' GROUP BY dst, ts / 86400000000",
        "SELECT host, ts / 86400000000 FROM processes WHERE host IS NOT NULL GROUP BY host, ts / 86400000000",
    ] {
        for r in c.prepare(sql)?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (h, d) = r?;
            if d > 3650 && endpoints.contains(&h) {
                // ignore 1601/1970 placeholder timestamps
                m.entry(h).or_default().insert(d);
            }
        }
    }
    Ok(m)
}

/// Last day of the learning window: the first quarter of the host's active days (3..14 days).
/// None when the host has too little history to have a baseline.
fn learn_until(days: &BTreeSet<i64>) -> Option<i64> {
    if days.len() < 6 {
        return None;
    }
    let k = ((days.len() as f64 * 0.25).ceil() as usize).clamp(3, 14);
    days.iter().nth(k - 1).copied()
}

/// Daily-volume spike detector shared by BA-001..005, 011, 014.
#[allow(clippy::too_many_arguments)]
fn spikes(
    rule_id: &'static str,
    series: &HashMap<String, BTreeMap<i64, f64>>,
    days: &HashMap<String, BTreeSet<i64>>,
    min_abs: f64,
    what: &str,
    out: &mut Vec<Finding>,
    mut evidence: impl FnMut(&str, i64) -> (i64, i64, Vec<i64>, Value),
) {
    for (host, s) in series {
        let Some(hd) = days.get(host) else { continue }; // case endpoints only
        let active: BTreeSet<i64> = hd.union(&s.keys().copied().collect()).copied().collect();
        if active.len() < 8 {
            continue;
        }
        let all: Vec<(i64, f64)> = active.iter().map(|d| (*d, s.get(d).copied().unwrap_or(0.0))).collect();
        for (day, x) in &all {
            if *x < min_abs {
                continue;
            }
            let others: Vec<f64> = all.iter().filter(|(d, _)| d != day).map(|(_, v)| *v).collect();
            let (med, sigma) = baseline(&others);
            let score = (x - med) / sigma;
            if score >= 5.0 && *x >= 2.0 * med.max(1.0) {
                let (first, last, uids, details) = evidence(host, *day);
                let ratio = if med >= 1.0 { format!("{:.0}× its median day ({})", x / med, fmt_n(med)) } else { format!("its median day has {}", fmt_n(med)) };
                out.push(Finding {
                    rule: rule_id,
                    level: level_for(score),
                    host: Some(host.clone()),
                    ts: day * DAY,
                    first,
                    last,
                    entity: host.clone(),
                    observed: *x,
                    baseline: med,
                    score,
                    description: format!("{host}: {} {what} on {}, {ratio}; robust z = {score:.1}", fmt_n(*x), fmt_day(*day)),
                    details: json!({"day": fmt_day(*day), "threshold_rule": "z >= 5 and value >= 2x median", "sigma": sigma, "baseline_days": others.len(), "evidence": details}),
                    uids,
                });
            }
        }
    }
}

fn series(c: &Connection, sql: &str) -> Result<HashMap<String, BTreeMap<i64, f64>>> {
    let mut m: HashMap<String, BTreeMap<i64, f64>> = HashMap::new();
    for r in c.prepare(sql)?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, f64>(2)?)))? {
        let (h, d, n) = r?;
        if d > 3650 {
            m.entry(h).or_default().insert(d, n);
        }
    }
    Ok(m)
}

fn conn_evidence(c: &Connection, host: &str, day: i64, side: &str) -> (i64, i64, Vec<i64>, Value) {
    let lo = day * DAY;
    let hi = lo + DAY - 1;
    let col = if side == "dst" { "dst" } else { "src" };
    let other = if side == "dst" { "src" } else { "dst" };
    let span: (i64, i64) = c.query_row(&format!("SELECT COALESCE(MIN(ts),?2), COALESCE(MAX(ts),?2) FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3"), params![host, lo, hi], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((lo, lo));
    let uids: Vec<i64> = c.prepare(&format!("SELECT uid FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3 ORDER BY ts LIMIT 300")).and_then(|mut s| s.query_map(params![host, lo, hi], |r| r.get(0))?.collect()).unwrap_or_default();
    let top = crate::store::query_json(c, &format!("SELECT {other} AS peer, proto, COUNT(*) AS n, SUM(outcome='fail') AS fail FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3 GROUP BY peer, proto ORDER BY n DESC LIMIT 8"), &[&host, &lo, &hi]).unwrap_or_default();
    (span.0, span.1, uids, json!({"top_peers": top}))
}

/// Recompute every baseline rule. Returns (findings written, per-rule counts incl. suppressed).
pub fn run(c: &Connection, mut on_progress: impl FnMut(f64, &str)) -> Result<Value> {
    c.execute("DELETE FROM anomalies WHERE rule_id NOT IN ('BA-015','BA-016')", [])?;
    let days = active_days(c)?;
    let learn: HashMap<String, i64> = days.iter().filter_map(|(h, d)| learn_until(d).map(|l| (h.clone(), l))).collect();
    let mut f: Vec<Finding> = Vec::new();

    on_progress(0.05, "connection volume");
    let s = series(c, "SELECT dst, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE dst_kind='host' GROUP BY dst, d")?;
    spikes("BA-001", &s, &days, 30.0, "inbound connections/authentications", &mut f, |h, d| conn_evidence(c, h, d, "dst"));
    let s = series(c, "SELECT dst, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE dst_kind='host' AND outcome='fail' GROUP BY dst, d")?;
    spikes("BA-002", &s, &days, 20.0, "failed logons", &mut f, |h, d| conn_evidence(c, h, d, "dst"));
    let s = series(c, "SELECT dst, ts / 86400000000 AS d, COUNT(DISTINCT src) FROM conns WHERE dst_kind='host' GROUP BY dst, d")?;
    spikes("BA-003", &s, &days, 8.0, "distinct sources", &mut f, |h, d| conn_evidence(c, h, d, "dst"));
    on_progress(0.25, "outbound volume");
    let s = series(c, "SELECT src, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE src_kind='host' GROUP BY src, d")?;
    spikes("BA-004", &s, &days, 30.0, "outbound connections", &mut f, |h, d| conn_evidence(c, h, d, "src"));
    let s = series(c, "SELECT src, ts / 86400000000 AS d, COUNT(DISTINCT dst) FROM conns WHERE src_kind='host' GROUP BY src, d")?;
    spikes("BA-005", &s, &days, 5.0, "distinct destinations", &mut f, |h, d| conn_evidence(c, h, d, "src"));

    on_progress(0.4, "first-time contacts");
    // BA-006 first contact per (src, dst, proto) after the destination's learning window
    {
        let mut st = c.prepare("SELECT src, src_kind, dst, proto, MIN(ts), COUNT(*), SUM(outcome='ok'), MAX(level) FROM conns WHERE dst_kind='host' GROUP BY src, dst, proto")?;
        let rows: Vec<(String, String, String, String, i64, i64, i64, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?.collect::<Result<_, _>>()?;
        let lateral = ["SMB", "RDP", "Network logon", "WinRM", "RPC", "NTLM", "Kerberos", "Explicit credentials", "SSH"];
        for (src, sk, dst, proto, first, n, ok, lv) in rows {
            let Some(lu) = learn.get(&dst) else { continue };
            // internet sources are covered by BA-007; here: hosts and internal addresses (lateral movement)
            let internal = sk == "host" || crate::net::is_internal_ip(&src);
            if !internal || first / DAY <= *lu || !lateral.contains(&proto.as_str()) {
                continue;
            }
            let level = if ok > 0 && matches!(proto.as_str(), "SMB" | "RDP" | "WinRM" | "Explicit credentials") { 4 } else if ok > 0 { 3 } else { 2 };
            let uids: Vec<i64> = c.prepare("SELECT uid FROM conns WHERE src=?1 AND dst=?2 AND proto=?3 ORDER BY ts LIMIT 200")?.query_map(params![src, dst, proto], |r| r.get(0))?.collect::<Result<_, _>>()?;
            let users = crate::store::query_json(c, "SELECT user, COUNT(*) AS n FROM conns WHERE src=?1 AND dst=?2 AND proto=?3 GROUP BY user ORDER BY n DESC LIMIT 5", &[&src, &dst, &proto])?;
            f.push(Finding {
                rule: "BA-006",
                level: level.max(if lv >= 4 { 4 } else { 0 }),
                host: Some(dst.clone()),
                ts: first,
                first,
                last: first,
                entity: format!("{src} → {dst} ({proto})"),
                observed: n as f64,
                baseline: 0.0,
                score: 0.0,
                description: format!("First {proto} contact from {src} to {dst} at {} ({} event(s), {} successful). Never seen during {dst}'s learning window (until {}).", crate::util::human_utc(first), n, ok, fmt_day(*lu)),
                details: json!({"proto": proto, "source": src, "source_kind": sk, "learning_until": fmt_day(*lu), "users": users, "detection_level": lv}),
                uids,
            });
        }
    }
    on_progress(0.5, "internet logons");
    // BA-007 / BA-008: successful logons from the internet, and success after failures
    {
        let mut st = c.prepare("SELECT src, dst, MIN(ts), COUNT(*), MAX(level), GROUP_CONCAT(DISTINCT proto), GROUP_CONCAT(DISTINCT user) FROM conns WHERE src_kind='ip' AND outcome='ok' AND dst_kind='host' GROUP BY src, dst")?;
        let rows: Vec<(String, String, i64, i64, i64, String, Option<String>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?.collect::<Result<_, _>>()?;
        for (src, dst, first, n, _lv, protos, users) in rows {
            if crate::net::is_internal_ip(&src) {
                continue;
            }
            let fails_before: i64 = c.query_row("SELECT COUNT(*) FROM conns WHERE src=?1 AND dst=?2 AND outcome='fail' AND ts BETWEEN ?3 AND ?4", params![src, dst, first - DAY, first], |r| r.get(0))?;
            let uids: Vec<i64> = c.prepare("SELECT uid FROM conns WHERE src=?1 AND dst=?2 AND outcome='ok' ORDER BY ts LIMIT 100")?.query_map(params![src, dst], |r| r.get(0))?.collect::<Result<_, _>>()?;
            if fails_before >= 10 {
                f.push(Finding {
                    rule: "BA-008",
                    level: 5,
                    host: Some(dst.clone()),
                    ts: first,
                    first: first - DAY,
                    last: first,
                    entity: format!("{src} → {dst}"),
                    observed: fails_before as f64,
                    baseline: 0.0,
                    score: fails_before as f64,
                    description: format!("{src} failed to log on to {dst} {fails_before} times in the 24 h before its first successful logon at {} ({protos}; account(s): {}).", crate::util::human_utc(first), users.clone().unwrap_or_default()),
                    details: json!({"source": src, "failed_before": fails_before, "successful_logons": n, "protocols": protos, "users": users}),
                    uids: uids.clone(),
                });
            }
            let Some(lu) = learn.get(&dst) else { continue };
            if first / DAY > *lu {
                let seen_before: i64 = c.query_row("SELECT COUNT(*) FROM conns WHERE src=?1 AND ts < ?2", params![src, (*lu + 1) * DAY], |r| r.get(0))?;
                if seen_before == 0 {
                    f.push(Finding {
                        rule: "BA-007",
                        level: 4,
                        host: Some(dst.clone()),
                        ts: first,
                        first,
                        last: first,
                        entity: format!("{src} → {dst}"),
                        observed: n as f64,
                        baseline: 0.0,
                        score: 0.0,
                        description: format!("Internet address {src} logged on successfully to {dst} at {} ({n} successful logon(s), {protos}; account(s): {}). Not seen during the learning window.", crate::util::human_utc(first), users.clone().unwrap_or_default()),
                        details: json!({"source": src, "protocols": protos, "users": users, "learning_until": fmt_day(*lu)}),
                        uids,
                    });
                }
            }
        }
    }
    on_progress(0.6, "accounts");
    // BA-009 first logon of an account on a host; BA-010 unusual hour
    {
        let mut st = c.prepare("SELECT host, user, ts, logon_type, uid, ip FROM key_events WHERE kind='logon_success' AND user IS NOT NULL AND logon_type IN ('2','3','10','11') ORDER BY ts")?;
        let rows: Vec<(String, String, i64, String, i64, Option<String>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, Option<String>>(3)?.unwrap_or_default(), r.get(4)?, r.get(5)?)))?.collect::<Result<_, _>>()?;
        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut hours: HashMap<String, [u32; 24]> = HashMap::new();
        for (host, user, ts, _, _, _) in &rows {
            let base = user.rsplit('\\').next().unwrap_or(user);
            if crate::extract::is_system_account(base) || base.ends_with('$') {
                continue;
            }
            let h = ((ts / 3_600_000_000) % 24) as usize;
            hours.entry(user.to_ascii_lowercase()).or_insert([0; 24])[h] += 1;
            let _ = host;
        }
        for (host, user, ts, lt, uid, ip) in &rows {
            let base = user.rsplit('\\').next().unwrap_or(user);
            if crate::extract::is_system_account(base) || base.ends_with('$') || base.is_empty() || base == "-" {
                continue;
            }
            let key = (host.clone(), user.to_ascii_lowercase());
            let first = seen.insert(key);
            if first {
                if let Some(lu) = learn.get(host) {
                    if ts / DAY > *lu {
                        let how = match lt.as_str() { "10" => "over RDP", "3" => "over the network", "2" => "interactively", _ => "with cached credentials" };
                        f.push(Finding {
                            rule: "BA-009",
                            level: if lt == "10" || lt == "2" { 3 } else { 2 },
                            host: Some(host.clone()),
                            ts: *ts,
                            first: *ts,
                            last: *ts,
                            entity: format!("{user} @ {host}"),
                            observed: 1.0,
                            baseline: 0.0,
                            score: 0.0,
                            description: format!("{user} logged on to {host} {how} for the first time at {}{}; the account was not seen on this host during its learning window (until {}).", crate::util::human_utc(*ts), ip.as_ref().map(|i| format!(" from {i}")).unwrap_or_default(), fmt_day(*lu)),
                            details: json!({"logon_type": lt, "ip": ip}),
                            uids: vec![*uid],
                        });
                    }
                }
            }
            if let Some(hist) = hours.get(&user.to_ascii_lowercase()) {
                let total: u32 = hist.iter().sum();
                let h = ((ts / 3_600_000_000) % 24) as usize;
                let near = hist[h] + hist[(h + 23) % 24] + hist[(h + 1) % 24];
                if total >= 30 && (near as f64) < 0.02 * total as f64 {
                    f.push(Finding {
                        rule: "BA-010",
                        level: 2,
                        host: Some(host.clone()),
                        ts: *ts,
                        first: *ts,
                        last: *ts,
                        entity: format!("{user} @ {host}"),
                        observed: near as f64,
                        baseline: total as f64,
                        score: 0.0,
                        description: format!("{user} logged on to {host} at {:02}:00 UTC hour; only {near} of the account's {total} logons fall within ±1 h of this hour.", h),
                        details: json!({"hour_utc": h, "hour_histogram": hist.to_vec(), "logon_type": lt}),
                        uids: vec![*uid],
                    });
                }
            }
        }
    }
    on_progress(0.75, "process usage");
    let s = series(c, "SELECT host, ts / 86400000000 AS d, COUNT(*) FROM processes WHERE host IS NOT NULL GROUP BY host, d")?;
    spikes("BA-011", &s, &days, 50.0, "process starts", &mut f, |h, d| {
        let lo = d * DAY;
        let top = crate::store::query_json(c, "SELECT image, COUNT(*) AS n FROM processes WHERE host=?1 AND ts BETWEEN ?2 AND ?3 GROUP BY image ORDER BY n DESC LIMIT 8", &[&h, &lo, &(lo + DAY - 1)]).unwrap_or_default();
        let uids: Vec<i64> = c.prepare("SELECT uid FROM processes WHERE host=?1 AND ts BETWEEN ?2 AND ?3 ORDER BY ts LIMIT 300").and_then(|mut s| s.query_map(params![h, lo, lo + DAY - 1], |r| r.get(0))?.collect()).unwrap_or_default();
        (lo, lo + DAY - 1, uids, json!({"top_images": top}))
    });
    {
        let mut st = c.prepare("SELECT host, image, MIN(ts), COUNT(*), MIN(uid), MIN(cmdline) FROM processes WHERE host IS NOT NULL AND image <> '' GROUP BY host, LOWER(image)")?;
        let rows: Vec<(String, String, i64, i64, i64, Option<String>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<Result<_, _>>()?;
        let mut hosts_per: HashMap<String, HashSet<String>> = HashMap::new();
        for (h, img, ..) in &rows {
            hosts_per.entry(img.to_ascii_lowercase()).or_default().insert(h.clone());
        }
        for (h, img, first, n, uid, cmd) in rows {
            let Some(lu) = learn.get(&h) else { continue };
            let spread = hosts_per.get(&img.to_ascii_lowercase()).map(|s| s.len()).unwrap_or(1);
            if first / DAY > *lu && spread <= 2 && n <= 3 {
                let lower = img.to_ascii_lowercase();
                let odd_path = ["\\users\\", "\\temp\\", "\\appdata\\", "\\programdata\\", "\\public\\", "\\perflogs\\", "\\downloads\\"].iter().any(|p| lower.contains(p));
                f.push(Finding {
                    rule: "BA-012",
                    level: if odd_path { 3 } else { 2 },
                    host: Some(h.clone()),
                    ts: first,
                    first,
                    last: first,
                    entity: format!("{img} @ {h}"),
                    observed: n as f64,
                    baseline: spread as f64,
                    score: 0.0,
                    description: format!("{img} first ran on {h} at {} ({n} run(s); on {spread} host(s) in the case){}.", crate::util::human_utc(first), if odd_path { "; it runs from a user-writable folder" } else { "" }),
                    details: json!({"image": img, "runs": n, "hosts_in_case": spread, "command_line": cmd}),
                    uids: vec![uid],
                });
            }
        }
    }
    on_progress(0.85, "services and detections");
    {
        let mut st = c.prepare("SELECT host, COALESCE(service,'?'), MIN(ts), MIN(uid), MIN(image), COUNT(*) FROM key_events WHERE kind='service_install' AND host IS NOT NULL GROUP BY host, LOWER(COALESCE(service,'?'))")?;
        let rows: Vec<(String, String, i64, i64, Option<String>, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<Result<_, _>>()?;
        for (h, svc, first, uid, img, n) in rows {
            let Some(lu) = learn.get(&h) else { continue };
            if first / DAY > *lu {
                f.push(Finding {
                    rule: "BA-013",
                    level: 3,
                    host: Some(h.clone()),
                    ts: first,
                    first,
                    last: first,
                    entity: format!("{svc} @ {h}"),
                    observed: n as f64,
                    baseline: 0.0,
                    score: 0.0,
                    description: format!("Service \"{svc}\" was installed on {h} at {}{}.", crate::util::human_utc(first), img.as_ref().map(|i| format!(" ({i})")).unwrap_or_default()),
                    details: json!({"service": svc, "image": img, "installs": n}),
                    uids: vec![uid],
                });
            }
        }
    }
    let s = series(c, "SELECT host, ts / 86400000000 AS d, COUNT(*) FROM alerts WHERE level_num >= 3 GROUP BY host, d")?;
    let before = f.len();
    spikes("BA-014", &s, &days, 25.0, "medium+ detections", &mut f, |h, d| {
        let lo = d * DAY;
        let top = crate::store::query_json(c, "SELECT rule_title, MAX(level_num) AS level, COUNT(*) AS n FROM alerts WHERE host=?1 AND ts BETWEEN ?2 AND ?3 AND level_num >= 3 GROUP BY rule_title ORDER BY n DESC LIMIT 8", &[&h, &lo, &(lo + DAY - 1)]).unwrap_or_default();
        let uids: Vec<i64> = c.prepare("SELECT uid FROM alerts WHERE host=?1 AND ts BETWEEN ?2 AND ?3 AND level_num >= 3 AND uid IS NOT NULL ORDER BY ts LIMIT 300").and_then(|mut s| s.query_map(params![h, lo, lo + DAY - 1], |r| r.get(0))?.collect()).unwrap_or_default();
        (lo, lo + DAY - 1, uids, json!({"top_rules": top}))
    });
    // Detection-volume spikes restate what the detections already show: keep only clear ones (>= 5x the
    // median day, z >= 8) and never above medium, so they point at days without flooding the alert page.
    let mut i = before;
    while i < f.len() {
        if f[i].rule == "BA-014" && (f[i].score < 8.0 || f[i].observed < 5.0 * f[i].baseline.max(1.0)) {
            f.remove(i);
        } else {
            f[i].level = f[i].level.min(3);
            i += 1;
        }
    }

    on_progress(0.95, "writing findings");
    // cap per rule (strongest first)
    let mut by_rule: BTreeMap<&str, Vec<Finding>> = BTreeMap::new();
    for x in f {
        by_rule.entry(x.rule).or_default().push(x);
    }
    let tx = c.unchecked_transaction()?;
    let mut counts = serde_json::Map::new();
    let mut written = 0usize;
    {
        let mut ins = tx.prepare("INSERT INTO anomalies(rule_id, rule_title, category, level_num, host, ts, first_ts, last_ts, entity, observed, baseline, score, description, details, uids) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)")?;
        for (rid, mut list) in by_rule {
            list.sort_by(|a, b| (b.level, b.score as i64, -b.ts).cmp(&(a.level, a.score as i64, -a.ts)));
            let total = list.len();
            list.truncate(MAX_PER_RULE);
            let info = rule(rid);
            for x in &list {
                ins.execute(params![x.rule, info.title, info.category, x.level, x.host, x.ts, x.first, x.last, x.entity, x.observed, x.baseline, x.score, x.description, x.details.to_string(), serde_json::to_string(&x.uids)?])?;
                written += 1;
            }
            counts.insert(rid.to_string(), json!({"found": total, "stored": list.len()}));
        }
    }
    tx.commit()?;
    let learned: serde_json::Map<String, Value> = learn.iter().map(|(h, d)| (h.clone(), json!(fmt_day(*d)))).collect();
    let summary = json!({"written": written, "rules": counts, "learning_until": learned, "hosts_without_baseline": days.iter().filter(|(_, d)| d.len() < 6).map(|(h, _)| h.clone()).collect::<Vec<_>>()});
    crate::store::set_meta(c, "anomaly_summary", &summary.to_string())?;
    // the threat-intel first-seen rules (BA-015/016) follow the connections, when the case has lookups
    if let Some((true, days, risky)) = crate::intel::case_rules(c) {
        let _ = crate::intel::first_seen(c, days, &risky);
    }
    Ok(summary)
}

/// Data for the anomaly dashboard.
pub fn dashboard(c: &Connection) -> Result<Value> {
    let rules: Vec<Value> = RULES.iter().map(|r| json!({"id": r.id, "title": r.title, "category": r.category, "description": r.description})).collect();
    let summary: Value = crate::store::get_meta(c, "anomaly_summary")?.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
    let by_rule = crate::store::query_json(c, "SELECT rule_id, rule_title, category, COUNT(*) AS n, MAX(level_num) AS level, COUNT(DISTINCT host) AS hosts FROM anomalies GROUP BY rule_id ORDER BY rule_id", &[])?;
    let by_host = crate::store::query_json(c, "SELECT host, COUNT(*) AS n, MAX(level_num) AS level, SUM(level_num>=4) AS high FROM anomalies GROUP BY host ORDER BY level DESC, n DESC", &[])?;
    let list = crate::store::query_json(c, "SELECT id, rule_id, rule_title, category, level_num, host, ts, first_ts, last_ts, entity, observed, baseline, score, description FROM anomalies ORDER BY level_num DESC, ts LIMIT 2000", &[])?;
    // per-host daily inbound connections with baseline band, for the volume charts
    let s = series(c, "SELECT dst, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE dst_kind='host' GROUP BY dst, d")?;
    let fails = series(c, "SELECT dst, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE dst_kind='host' AND outcome='fail' GROUP BY dst, d")?;
    let outb = series(c, "SELECT src, ts / 86400000000 AS d, COUNT(*) FROM conns WHERE src_kind='host' GROUP BY src, d")?;
    let procs = series(c, "SELECT host, ts / 86400000000 AS d, COUNT(*) FROM processes WHERE host IS NOT NULL GROUP BY host, d")?;
    let days = active_days(c)?;
    let mut hosts: Vec<&String> = days.keys().collect();
    hosts.sort();
    let mut volume = Vec::new();
    for h in hosts {
        let d = &days[h];
        if d.is_empty() {
            continue;
        }
        let pts = |m: &HashMap<String, BTreeMap<i64, f64>>| -> Vec<Value> { d.iter().map(|day| json!([day * DAY, m.get(h).and_then(|x| x.get(day)).copied().unwrap_or(0.0)])).collect() };
        let inb: Vec<f64> = d.iter().map(|day| s.get(h).and_then(|x| x.get(day)).copied().unwrap_or(0.0)).collect();
        let (med, sigma) = baseline(&inb);
        volume.push(json!({
            "host": h, "inbound": pts(&s), "failed": pts(&fails), "outbound": pts(&outb), "processes": pts(&procs),
            "median": med, "threshold": med + 5.0 * sigma, "learning_until": learn_until(d).map(|x| x * DAY),
        }));
    }
    Ok(json!({"rules": rules, "summary": summary, "by_rule": by_rule, "by_host": by_host, "list": list, "volume": volume}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn robust_baseline() {
        let (m, s) = baseline(&[10.0, 12.0, 9.0, 11.0, 10.0, 300.0]);
        assert!((m - 10.5).abs() < 0.01);
        assert!(s < 5.0, "one outlier must not inflate sigma: {s}");
        let (_, s2) = baseline(&[1.0, 1.0, 1.0]);
        assert!(s2 >= 1.0);
    }
    #[test]
    fn learning_window() {
        let d: BTreeSet<i64> = (100..140).collect();
        assert_eq!(learn_until(&d), Some(109));
        let short: BTreeSet<i64> = (1..4).collect();
        assert_eq!(learn_until(&short), None);
    }
}
