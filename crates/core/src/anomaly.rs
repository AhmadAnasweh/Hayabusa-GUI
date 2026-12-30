//! Built-in baseline rules ("anomalies"). Hayabusa answers "does this event match a known-bad pattern";
//! these rules answer "is this unusual *for this host / user / pair* compared with its own history",
//! which catches quiet attacks no signature names (a host suddenly receiving 40x its usual logons, the
//! first SMB session ever between two servers, a password-guessing source that finally succeeds).
//!
//! Every finding is stored in `anomalies`, never in `alerts`, and is always shown as
//! "baseline anomaly" with the numbers that triggered it (observed value, baseline, score), so an
//! analyst can judge it. Statistics are robust (median and MAD), and "first-time" rules only fire after a
//! per-host learning window.
//!
//! A host is compared day by day. When its logs cover only a few days (a busy server overwrites them quickly, which is
//! usual for triage collections) it is compared hour by hour instead; before, such a host was left out and the dashboard
//! of a whole case could stay empty.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const DAY: i64 = 86_400_000_000;
const HOUR: i64 = 3_600_000_000;
/// Active days a host needs for a day-by-day learning window, and for day-by-day volumes.
const DAYS_LEARN: usize = 6;
const DAYS_VOLUME: usize = 8;
/// Active hours a host needs when it has fewer days than that.
const HOURS_MIN: usize = 12;
/// Events that only say that a connection was made (Sysmon 3, Security 5156): no logon, whatever the port is called.
const NOT_A_LOGON: &str = "COALESCE(event_id, 0) NOT IN (3, 5156)";
/// Cap per rule so a pathological case cannot flood the alert page; the rest is counted.
const MAX_PER_RULE: usize = 400;

pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}
pub const RULES: &[RuleInfo] = &[
    RuleInfo { id: "BA-001", title: "Inbound connection volume far above this host's normal", category: "Network volume", description: "Inbound connections and authentications per day (per hour when the logs cover only a few days) compared with the host's own median (robust z-score on median/MAD). Hidden brute force, spraying or scanning shows up as a spike even when each event alone looks harmless." },
    RuleInfo { id: "BA-002", title: "Failed logon volume far above this host's normal", category: "Authentication", description: "Failed logons (4625) against a host per day (per hour when the logs cover only a few days) compared with its own history." },
    RuleInfo { id: "BA-003", title: "Unusually many distinct sources contacted this host", category: "Network volume", description: "Number of different source hosts/IPs per day (or hour) compared with the host's normal number of peers." },
    RuleInfo { id: "BA-004", title: "Outbound connection volume far above this host's normal", category: "Network volume", description: "Connections per day (or hour) a host initiated (Sysmon 3, Security 5156, NTLM/explicit credentials) compared with its history." },
    RuleInfo { id: "BA-005", title: "Host reached unusually many destinations (fan-out)", category: "Lateral movement", description: "Distinct destinations a host contacted in one day (or hour) compared with its normal; typical for scanning and lateral movement." },
    RuleInfo { id: "BA-006", title: "First-time contact between two endpoints over this protocol", category: "Lateral movement", description: "A source reached a case host over a protocol (SMB, RDP, network logon, WinRM, …) for the first time after the host's learning window. Lateral movement creates new host pairs." },
    RuleInfo { id: "BA-007", title: "Successful logon from an internet address not seen before", category: "Authentication", description: "A public IP authenticated successfully to a case host after the learning window, and had not been seen during it." },
    RuleInfo { id: "BA-008", title: "Successful logon after repeated failures from the same source", category: "Authentication", description: "A source with many failed logons against a host then logged on successfully within 24 hours: password guessing that worked." },
    RuleInfo { id: "BA-009", title: "Account logged on to this host for the first time", category: "Authentication", description: "A (non-system) account logged on interactively, over RDP or the network to a host where it was not seen during the learning window." },
    RuleInfo { id: "BA-010", title: "Logon at an unusual hour for this account", category: "Authentication", description: "Successful logon in an hour of day this account almost never uses (<2% of its logons, at least 30 logons of history)." },
    RuleInfo { id: "BA-011", title: "Process creation volume far above this host's normal", category: "Process usage", description: "Process starts (Sysmon 1 / Security 4688) per day (or hour) compared with the host's history." },
    RuleInfo { id: "BA-012", title: "Rare process on this host", category: "Process usage", description: "An executable that first ran on the host after its learning window and is rare across the case (at most 2 hosts, at most 3 runs)." },
    RuleInfo { id: "BA-013", title: "New service installed after the learning window", category: "Persistence", description: "A service name (7045/4697) not installed during the learning window." },
    RuleInfo { id: "BA-014", title: "Detection volume far above this host's normal", category: "Detection volume", description: "Hayabusa detections (medium and above) per day (or hour) on a host compared with its history: many small signals at once." },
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
/// A day ("2026-12-05") or an hour ("2026-12-05 13:00 UTC") by its start.
fn fmt_start(ts: i64, unit: i64) -> String {
    crate::util::ts_from_micros(ts).format(if unit == DAY { "%Y-%m-%d" } else { "%Y-%m-%d %H:00 UTC" }).to_string()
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

/// Active days (or hours) per host: any detection, key event, connection or process start in them.
fn active(c: &Connection, unit: i64) -> Result<HashMap<String, BTreeSet<i64>>> {
    let mut m: HashMap<String, BTreeSet<i64>> = HashMap::new();
    // Baselines are per case endpoint (a host with log files in the case). Correlation detections name
    // several computers ("A ¦ B") and events can carry stray Computer names; neither is an endpoint.
    let endpoints: HashSet<String> = c.prepare("SELECT DISTINCT host FROM files WHERE host IS NOT NULL AND host <> 'UNKNOWN' AND records > 0")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    for sql in [
        "SELECT host, ts / {U} FROM key_events WHERE host IS NOT NULL GROUP BY host, ts / {U}",
        "SELECT host, ts / {U} FROM alerts GROUP BY host, ts / {U}",
        "SELECT dst, ts / {U} FROM conns WHERE dst_kind='host' GROUP BY dst, ts / {U}",
        "SELECT host, ts / {U} FROM processes WHERE host IS NOT NULL GROUP BY host, ts / {U}",
    ] {
        for r in c.prepare(&sql.replace("{U}", &unit.to_string()))?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            let (h, d) = r?;
            if d * (unit / HOUR) > 3650 * 24 && endpoints.contains(&h) {
                // ignore 1601/1970 placeholder timestamps
                m.entry(h).or_default().insert(d);
            }
        }
    }
    Ok(m)
}

/// How one host is compared with itself.
struct Clock {
    /// DAY or HOUR: the length of the periods its volumes are counted in
    unit: i64,
    /// its active periods (start / unit)
    active: BTreeSet<i64>,
    /// end of the learning window (µs): what comes after it can be "for the first time". None: too little history.
    learned: Option<i64>,
    /// its text form
    learned_text: String,
}

/// End of the learning window: the first quarter of the host's active periods (3..14 days, 3..72 hours).
fn learn_end(active: &BTreeSet<i64>, unit: i64) -> Option<i64> {
    if active.len() < if unit == DAY { DAYS_LEARN } else { HOURS_MIN } {
        return None;
    }
    let k = ((active.len() as f64 * 0.25).ceil() as usize).clamp(3, if unit == DAY { 14 } else { 72 });
    active.iter().nth(k - 1).map(|p| (p + 1) * unit)
}

/// Every case endpoint and how it is compared: by days when it has enough of them, else by hours.
fn clocks(c: &Connection) -> Result<HashMap<String, Clock>> {
    let days = active(c, DAY)?;
    let hours = if days.values().any(|d| d.len() < DAYS_VOLUME) { active(c, HOUR)? } else { HashMap::new() };
    Ok(days
        .into_iter()
        .map(|(h, d)| {
            let hs = hours.get(&h).cloned().unwrap_or_default();
            let by_hour = d.len() < DAYS_VOLUME && hs.len() >= HOURS_MIN;
            let (learned, lu) = match learn_end(&d, DAY) {
                Some(t) => (Some(t), DAY),
                None => (learn_end(&hs, HOUR), HOUR),
            };
            let learned_text = learned.map(|t| fmt_start(if lu == DAY { t - DAY } else { t }, lu)).unwrap_or_default();
            (h, Clock { unit: if by_hour { HOUR } else { DAY }, active: if by_hour { hs } else { d }, learned, learned_text })
        })
        .collect())
}
impl Clock {
    /// Enough periods for a median that means something.
    fn has_volume(&self) -> bool {
        self.active.len() >= if self.unit == DAY { DAYS_VOLUME } else { HOURS_MIN }
    }
}

/// Volume spike detector shared by BA-001..005, 011, 014. `sql` counts per host and period ("{U}" = its length in µs).
/// Unusual hours that follow each other are one finding.
#[allow(clippy::too_many_arguments)]
fn spikes(
    c: &Connection,
    rule_id: &'static str,
    sql: &str,
    clocks: &HashMap<String, Clock>,
    min_abs: f64,
    what: &str,
    out: &mut Vec<Finding>,
    mut evidence: impl FnMut(&str, i64, i64) -> (i64, i64, Vec<i64>, Value),
) -> Result<()> {
    for unit in [DAY, HOUR] {
        if !clocks.values().any(|k| k.unit == unit && k.has_volume()) {
            continue;
        }
        let (word, ratio_min) = if unit == DAY { ("day", 2.0) } else { ("hour", 3.0) };
        for (host, s) in &series(c, sql, unit)? {
            // case endpoints only
            let Some(k) = clocks.get(host).filter(|k| k.unit == unit && k.has_volume()) else { continue };
            let periods: BTreeSet<i64> = k.active.union(&s.keys().copied().collect()).copied().collect();
            let all: Vec<(i64, f64)> = periods.iter().map(|d| (*d, s.get(d).copied().unwrap_or(0.0))).collect();
            let mut hits: Vec<(i64, f64, f64, f64, f64)> = Vec::new(); // period, value, median, sigma, score
            for (p, x) in &all {
                if *x < min_abs {
                    continue;
                }
                let others: Vec<f64> = all.iter().filter(|(d, _)| d != p).map(|(_, v)| *v).collect();
                let (med, sigma) = baseline(&others);
                let score = (x - med) / sigma;
                if score >= 5.0 && *x >= ratio_min * med.max(1.0) {
                    hits.push((*p, *x, med, sigma, score));
                }
            }
            let mut i = 0;
            while i < hits.len() {
                let mut j = i;
                while unit == HOUR && j + 1 < hits.len() && hits[j + 1].0 == hits[j].0 + 1 {
                    j += 1;
                }
                let run = &hits[i..=j];
                let (p, x, med, sigma, score) = *run.iter().max_by(|a, b| a.4.total_cmp(&b.4)).unwrap();
                let (lo, hi) = (run[0].0 * unit, (run[run.len() - 1].0 + 1) * unit - 1);
                let (first, last, uids, details) = evidence(host, lo, hi);
                let ratio = if med >= 1.0 { format!("{:.0}× its median {word} ({})", x / med, fmt_n(med)) } else { format!("its median {word} has {}", fmt_n(med)) };
                let when = if unit == DAY { format!("on {}", fmt_start(p * unit, unit)) } else { format!("in the hour from {}", fmt_start(p * unit, unit)) };
                let more = if run.len() > 1 { format!(" (the highest of {} unusual hours in a row, from {})", run.len(), fmt_start(lo, unit)) } else { String::new() };
                out.push(Finding {
                    rule: rule_id,
                    level: level_for(score),
                    host: Some(host.clone()),
                    ts: lo,
                    first,
                    last,
                    entity: host.clone(),
                    observed: x,
                    baseline: med,
                    score,
                    description: format!("{host}: {} {what} {when}{more}, {ratio}; robust z = {score:.1}", fmt_n(x)),
                    details: json!({word: fmt_start(p * unit, unit), "periods": run.len(), "threshold_rule": format!("z >= 5 and value >= {ratio_min}x median"), "sigma": sigma, "compared_with": format!("{} other active {word}s", all.len() - 1), "evidence": details}),
                    uids,
                });
                i = j + 1;
            }
        }
    }
    Ok(())
}

fn series(c: &Connection, sql: &str, unit: i64) -> Result<HashMap<String, BTreeMap<i64, f64>>> {
    let mut m: HashMap<String, BTreeMap<i64, f64>> = HashMap::new();
    for r in c.prepare(&sql.replace("{U}", &unit.to_string()))?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, f64>(2)?)))? {
        let (h, d, n) = r?;
        if d * (unit / HOUR) > 3650 * 24 {
            m.entry(h).or_default().insert(d, n);
        }
    }
    Ok(m)
}

fn conn_evidence(c: &Connection, host: &str, lo: i64, hi: i64, side: &str) -> (i64, i64, Vec<i64>, Value) {
    let col = if side == "dst" { "dst" } else { "src" };
    let other = if side == "dst" { "src" } else { "dst" };
    let span: (i64, i64) = c.query_row(&format!("SELECT COALESCE(MIN(ts),?2), COALESCE(MAX(ts),?2) FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3"), params![host, lo, hi], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((lo, lo));
    let uids: Vec<i64> = c.prepare(&format!("SELECT uid FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3 ORDER BY ts LIMIT 300")).and_then(|mut s| s.query_map(params![host, lo, hi], |r| r.get(0))?.collect()).unwrap_or_default();
    let top = crate::store::query_json(c, &format!("SELECT {other} AS peer, proto, COUNT(*) AS n, SUM(outcome='fail') AS fail FROM conns WHERE {col} = ?1 AND ts BETWEEN ?2 AND ?3 GROUP BY peer, proto ORDER BY n DESC LIMIT 8"), &[&host, &lo, &hi]).unwrap_or_default();
    (span.0, span.1, uids, json!({"top_peers": top}))
}

/// Goes up when the rules change: a case computed with older ones is computed again when its dashboard opens.
pub const RULES_VERSION: i64 = 2;
/// Whether the findings in the case are from the present rules (older cases left hosts with short logs out).
pub fn up_to_date(c: &Connection) -> bool {
    crate::store::get_meta(c, "anomaly_summary").ok().flatten().and_then(|s| serde_json::from_str::<Value>(&s).ok()).is_some_and(|v| v["version"].as_i64() == Some(RULES_VERSION))
}

/// Findings of older rules are computed again, once per case. True when they were.
pub fn refresh(case: &crate::case::Case) -> Result<bool> {
    if up_to_date(&case.db.lock()) {
        return Ok(false);
    }
    let _one = case.anomaly_lock.lock();
    if up_to_date(&case.db.lock()) {
        return Ok(false); // another page asked first
    }
    run(&crate::store::open(&case.dir.join("case.sqlite"))?, |_, _| {})?;
    Ok(true)
}

/// Recompute every baseline rule. Returns (findings written, per-rule counts incl. suppressed).
pub fn run(c: &Connection, mut on_progress: impl FnMut(f64, &str)) -> Result<Value> {
    let clocks = clocks(c)?;
    // host -> (end of its learning window in µs, the same as text)
    let learn: HashMap<String, (i64, String)> = clocks.iter().filter_map(|(h, k)| k.learned.map(|t| (h.clone(), (t, k.learned_text.clone())))).collect();
    let mut f: Vec<Finding> = Vec::new();

    on_progress(0.05, "connection volume");
    spikes(c, "BA-001", "SELECT dst, ts / {U} AS d, COUNT(*) FROM conns WHERE dst_kind='host' GROUP BY dst, d", &clocks, 30.0, "inbound connections/authentications", &mut f, |h, a, b| conn_evidence(c, h, a, b, "dst"))?;
    spikes(c, "BA-002", "SELECT dst, ts / {U} AS d, COUNT(*) FROM conns WHERE dst_kind='host' AND outcome='fail' GROUP BY dst, d", &clocks, 20.0, "failed logons", &mut f, |h, a, b| conn_evidence(c, h, a, b, "dst"))?;
    spikes(c, "BA-003", "SELECT dst, ts / {U} AS d, COUNT(DISTINCT src) FROM conns WHERE dst_kind='host' GROUP BY dst, d", &clocks, 8.0, "distinct sources", &mut f, |h, a, b| conn_evidence(c, h, a, b, "dst"))?;
    on_progress(0.25, "outbound volume");
    spikes(c, "BA-004", "SELECT src, ts / {U} AS d, COUNT(*) FROM conns WHERE src_kind='host' GROUP BY src, d", &clocks, 30.0, "outbound connections", &mut f, |h, a, b| conn_evidence(c, h, a, b, "src"))?;
    spikes(c, "BA-005", "SELECT src, ts / {U} AS d, COUNT(DISTINCT dst) FROM conns WHERE src_kind='host' GROUP BY src, d", &clocks, 5.0, "distinct destinations", &mut f, |h, a, b| conn_evidence(c, h, a, b, "src"))?;

    on_progress(0.4, "first-time contacts");
    // BA-006 first contact per (src, dst, proto) after the destination's learning window
    {
        let mut st = c.prepare("SELECT src, src_kind, dst, proto, MIN(ts), COUNT(*), SUM(outcome='ok'), MAX(level) FROM conns WHERE dst_kind='host' GROUP BY src, dst, proto")?;
        let rows: Vec<(String, String, String, String, i64, i64, i64, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?.collect::<Result<_, _>>()?;
        let lateral = ["SMB", "RDP", "Network logon", "WinRM", "RPC", "NTLM", "Kerberos", "Explicit credentials", "SSH"];
        for (src, sk, dst, proto, first, n, ok, lv) in rows {
            let Some((lu, lu_text)) = learn.get(&dst) else { continue };
            // internet sources are covered by BA-007; here: hosts and internal addresses (lateral movement)
            let internal = sk == "host" || crate::net::is_internal_ip(&src);
            if !internal || first < *lu || !lateral.contains(&proto.as_str()) {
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
                description: format!("First {proto} contact from {src} to {dst} at {} ({} event(s), {} successful). Never seen during {dst}'s learning window (until {lu_text}).", crate::util::human_utc(first), n, ok),
                details: json!({"proto": proto, "source": src, "source_kind": sk, "learning_until": lu_text, "users": users, "detection_level": lv}),
                uids,
            });
        }
    }
    on_progress(0.5, "internet logons");
    // BA-007 / BA-008: successful logons from the internet, and success after failures
    {
        // logon events only: a visitor of a web server is a connection, not a logon
        let mut st = c.prepare(&format!("SELECT src, dst, MIN(ts), COUNT(*), MAX(level), GROUP_CONCAT(DISTINCT proto), GROUP_CONCAT(DISTINCT user) FROM conns WHERE src_kind='ip' AND outcome='ok' AND dst_kind='host' AND {NOT_A_LOGON} GROUP BY src, dst"))?;
        let rows: Vec<(String, String, i64, i64, i64, String, Option<String>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?.collect::<Result<_, _>>()?;
        for (src, dst, first, n, _lv, protos, users) in rows {
            if crate::net::is_internal_ip(&src) {
                continue;
            }
            let fails_before: i64 = c.query_row("SELECT COUNT(*) FROM conns WHERE src=?1 AND dst=?2 AND outcome='fail' AND ts BETWEEN ?3 AND ?4", params![src, dst, first - DAY, first], |r| r.get(0))?;
            let uids: Vec<i64> = c.prepare(&format!("SELECT uid FROM conns WHERE src=?1 AND dst=?2 AND outcome='ok' AND {NOT_A_LOGON} ORDER BY ts LIMIT 100"))?.query_map(params![src, dst], |r| r.get(0))?.collect::<Result<_, _>>()?;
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
            let Some((lu, lu_text)) = learn.get(&dst) else { continue };
            if first >= *lu {
                let seen_before: i64 = c.query_row("SELECT COUNT(*) FROM conns WHERE src=?1 AND ts < ?2", params![src, lu], |r| r.get(0))?;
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
                        details: json!({"source": src, "protocols": protos, "users": users, "learning_until": lu_text}),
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
                if let Some((lu, lu_text)) = learn.get(host) {
                    if ts >= lu {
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
                            description: format!("{user} logged on to {host} {how} for the first time at {}{}; the account was not seen on this host during its learning window (until {lu_text}).", crate::util::human_utc(*ts), ip.as_ref().map(|i| format!(" from {i}")).unwrap_or_default()),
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
    spikes(c, "BA-011", "SELECT host, ts / {U} AS d, COUNT(*) FROM processes WHERE host IS NOT NULL GROUP BY host, d", &clocks, 50.0, "process starts", &mut f, |h, lo, hi| {
        let top = crate::store::query_json(c, "SELECT image, COUNT(*) AS n FROM processes WHERE host=?1 AND ts BETWEEN ?2 AND ?3 GROUP BY image ORDER BY n DESC LIMIT 8", &[&h, &lo, &hi]).unwrap_or_default();
        let uids: Vec<i64> = c.prepare("SELECT uid FROM processes WHERE host=?1 AND ts BETWEEN ?2 AND ?3 ORDER BY ts LIMIT 300").and_then(|mut s| s.query_map(params![h, lo, hi], |r| r.get(0))?.collect()).unwrap_or_default();
        (lo, hi, uids, json!({"top_images": top}))
    })?;
    {
        let mut st = c.prepare("SELECT host, image, MIN(ts), COUNT(*), MIN(uid), MIN(cmdline) FROM processes WHERE host IS NOT NULL AND image <> '' GROUP BY host, LOWER(image)")?;
        let rows: Vec<(String, String, i64, i64, i64, Option<String>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<Result<_, _>>()?;
        let mut hosts_per: HashMap<String, HashSet<String>> = HashMap::new();
        for (h, img, ..) in &rows {
            hosts_per.entry(img.to_ascii_lowercase()).or_default().insert(h.clone());
        }
        for (h, img, first, n, uid, cmd) in rows {
            let Some((lu, _)) = learn.get(&h) else { continue };
            let spread = hosts_per.get(&img.to_ascii_lowercase()).map(|s| s.len()).unwrap_or(1);
            if first >= *lu && spread <= 2 && n <= 3 {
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
            let Some((lu, _)) = learn.get(&h) else { continue };
            if first >= *lu {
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
    let before = f.len();
    spikes(c, "BA-014", "SELECT host, ts / {U} AS d, COUNT(*) FROM alerts WHERE level_num >= 3 GROUP BY host, d", &clocks, 25.0, "medium+ detections", &mut f, |h, lo, hi| {
        let top = crate::store::query_json(c, "SELECT rule_title, MAX(level_num) AS level, COUNT(*) AS n FROM alerts WHERE host=?1 AND ts BETWEEN ?2 AND ?3 AND level_num >= 3 GROUP BY rule_title ORDER BY n DESC LIMIT 8", &[&h, &lo, &hi]).unwrap_or_default();
        let uids: Vec<i64> = c.prepare("SELECT uid FROM alerts WHERE host=?1 AND ts BETWEEN ?2 AND ?3 AND level_num >= 3 AND uid IS NOT NULL ORDER BY ts LIMIT 300").and_then(|mut s| s.query_map(params![h, lo, hi], |r| r.get(0))?.collect()).unwrap_or_default();
        (lo, hi, uids, json!({"top_rules": top}))
    })?;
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
    // The old findings go when the new ones come, in one step: a page never sees none, and two runs at the same time (an old
    // case is brought up to date while its evidence is read) leave the findings of one of them, not of both.
    let tx = crate::store::begin(c)?;
    tx.execute("DELETE FROM anomalies WHERE rule_id NOT IN ('BA-015','BA-016')", [])?;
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
    let learned: serde_json::Map<String, Value> = learn.iter().map(|(h, (_, text))| (h.clone(), json!(text))).collect();
    let names = |want: &dyn Fn(&Clock) -> bool| -> Vec<String> {
        let mut v: Vec<String> = clocks.iter().filter(|(_, k)| want(k)).map(|(h, _)| h.clone()).collect();
        v.sort();
        v
    };
    let summary = json!({"version": RULES_VERSION, "written": written, "rules": counts, "learning_until": learned,
        "hosts_without_baseline": names(&|k| k.learned.is_none()), "hosts_by_hour": names(&|k| k.unit == HOUR && k.has_volume())});
    crate::store::set_meta(&tx, "anomaly_summary", &summary.to_string())?;
    tx.commit()?;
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
    // volumes per host and day (or hour) with their baseline, for the charts
    const VOLUMES: [(&str, &str); 4] = [
        ("inbound", "SELECT dst, ts / {U} AS d, COUNT(*) FROM conns WHERE dst_kind='host' GROUP BY dst, d"),
        ("failed", "SELECT dst, ts / {U} AS d, COUNT(*) FROM conns WHERE dst_kind='host' AND outcome='fail' GROUP BY dst, d"),
        ("outbound", "SELECT src, ts / {U} AS d, COUNT(*) FROM conns WHERE src_kind='host' GROUP BY src, d"),
        ("processes", "SELECT host, ts / {U} AS d, COUNT(*) FROM processes WHERE host IS NOT NULL GROUP BY host, d"),
    ];
    let clocks = clocks(c)?;
    let mut hosts: Vec<&String> = clocks.keys().collect();
    hosts.sort();
    let mut volume = Vec::new();
    for unit in [DAY, HOUR] {
        if !clocks.values().any(|k| k.unit == unit) {
            continue;
        }
        let all: Vec<(&str, HashMap<String, BTreeMap<i64, f64>>)> = VOLUMES.iter().map(|(n, sql)| Ok((*n, series(c, sql, unit)?))).collect::<Result<_>>()?;
        for h in &hosts {
            let k = &clocks[*h];
            if k.unit != unit || k.active.is_empty() {
                continue;
            }
            let mut v = json!({"host": h, "unit": unit, "learning_until": k.learned});
            for (name, m) in &all {
                v[*name] = json!(k.active.iter().map(|p| json!([p * unit, m.get(*h).and_then(|x| x.get(p)).copied().unwrap_or(0.0)])).collect::<Vec<_>>());
            }
            volume.push(v);
        }
    }
    volume.sort_by(|a, b| a["host"].as_str().cmp(&b["host"].as_str()));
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
        assert_eq!(learn_end(&d, DAY), Some(110 * DAY));
        let short: BTreeSet<i64> = (1..4).collect();
        assert_eq!(learn_end(&short, DAY), None);
        let hours: BTreeSet<i64> = (0..60).collect();
        assert_eq!(learn_end(&hours, HOUR), Some(15 * HOUR));
    }

    /// Three days of logs of one web server: too short for days, plenty for hours.
    #[test]
    fn a_case_of_a_few_days_is_compared_hour_by_hour() {
        let dir = std::env::temp_dir().join(format!("soc-anomaly-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = crate::store::open(&dir.join("case.sqlite")).unwrap();
        let t0 = 20_000 * DAY;
        c.execute("INSERT INTO files(path, norm_path, sha256, size, host, records) VALUES ('a','a','x',1,'WEB',10)", []).unwrap();
        let tx = c.unchecked_transaction().unwrap();
        for h in 0..72i64 {
            // some 10 connections an hour; 400 in the hours 50 and 51
            for i in 0..if (50..52).contains(&h) { 400 } else { 8 + h % 5 } {
                tx.execute("INSERT INTO conns(ts, src, src_kind, dst, dst_kind, proto, outcome, event_id, uid) VALUES (?1,'WEB','host',?2,'ip','HTTPS','ok',3,?3)", params![t0 + h * HOUR + i * 1000, format!("8.8.{}.{}", i / 200, i % 200), h * 1000 + i]).unwrap();
            }
        }
        // a visitor of the web server is no logon; an RDP logon from the internet late in the logs is
        tx.execute("INSERT INTO conns(ts, src, src_kind, dst, dst_kind, proto, outcome, event_id, uid) VALUES (?1,'9.9.9.9','ip','WEB','host','HTTP','ok',3,900001), (?1,'7.7.7.7','ip','WEB','host','RDP','ok',4624,900002)", params![t0 + 60 * HOUR]).unwrap();
        tx.execute("INSERT INTO processes(pkey, uid, host, image, ts) VALUES ('p1', 1, 'WEB', 'C:\\Users\\Public\\x.exe', ?1), ('p0', 2, 'WEB', 'C:\\Windows\\System32\\svchost.exe', ?2)", params![t0 + 61 * HOUR, t0]).unwrap();
        for h in 0..72i64 {
            tx.execute("INSERT INTO key_events(uid, ts, host, kind) VALUES (?1, ?2, 'WEB', 'process')", params![800_000 + h, t0 + h * HOUR]).unwrap();
        }
        tx.commit().unwrap();
        assert!(!up_to_date(&c));
        let sum = run(&c, |_, _| {}).unwrap();
        assert_eq!(sum["hosts_by_hour"], json!(["WEB"]));
        assert_eq!(sum["hosts_without_baseline"], json!([]));
        assert!(up_to_date(&c));
        let got = crate::store::query_json(&c, "SELECT rule_id, entity, observed, description FROM anomalies ORDER BY rule_id", &[]).unwrap();
        let of = |r: &str| got.iter().filter(|g| g["rule_id"] == r).collect::<Vec<_>>();
        assert_eq!(of("BA-004").len(), 1, "two unusual hours in a row are one finding: {got:#?}");
        assert_eq!(of("BA-004")[0]["observed"], 400.0);
        assert!(of("BA-004")[0]["description"].as_str().unwrap().contains("the highest of 2 unusual hours in a row"));
        assert_eq!(of("BA-007").len(), 1, "{got:#?}");
        assert!(of("BA-007")[0]["entity"].as_str().unwrap().starts_with("7.7.7.7"));
        assert_eq!(of("BA-012").len(), 1);
        let d = dashboard(&c).unwrap();
        assert_eq!(d["volume"][0]["unit"], HOUR);
        assert_eq!(d["volume"][0]["outbound"].as_array().unwrap().len(), 72);
        // again, and four times at once: the same findings, none twice
        let count = || c.query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get::<_, i64>(0)).unwrap();
        let n = count();
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| run(&crate::store::open(&dir.join("case.sqlite")).unwrap(), |_, _| {}).unwrap());
            }
        });
        assert_eq!((n > 0, count()), (true, n));
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
