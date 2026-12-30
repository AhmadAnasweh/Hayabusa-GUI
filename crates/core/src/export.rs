//! Exports. Every export records the Hayabusa version, rules commit and rule-set hash, and the
//! SHA-256 of each input file.
//!   html  - one self-contained, read-only file (inline CSS/JS/data, no network)
//!   pdf   - the HTML report printed by Microsoft Edge (headless)
//!   docx  - Word document with the same sections
//!   csv   - alert timeline; every row carries hayabusa_version, rules_commit and evtx_sha256
//!   json  - alert timeline (+ optional raw events) with a provenance object
//!   sigma / ioc - findings turned into an IOC list and generated Sigma rules

use crate::case::Case;
use crate::narrative::{self, SummaryRequest};
use crate::search::SearchRequest;
use crate::store::query_json;
use crate::util::{html_escape as esc, human_utc, iso_utc};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

// the light palette of frontend/src/lib/format.ts (SEV_LIGHT): reports are light documents
pub const LEVEL_COLORS: [(&str, &str); 6] = [
    ("critical", "#d42a6a"),
    ("high", "#f0621a"),
    ("medium", "#d6a600"),
    ("low", "#3b82f6"),
    ("informational", "#8b95a7"),
    ("unknown", "#5f6b7d"),
];
pub fn level_color(n: i64) -> &'static str {
    LEVEL_COLORS.iter().find(|(k, _)| *k == crate::level_name(n)).map(|x| x.1).unwrap_or("#8590a2")
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(default)]
pub struct ExportRequest {
    pub format: String,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub min_level: i64,
    pub include_events: bool,
    pub title: String,
    /// for sigma/ioc: explicit IOC values ("type,value" lines); empty = use annotated entities
    pub iocs: String,
    /// for sigma-from-event: {title, level, fields: {Channel, EventID, Field: value...}}
    pub rule: Value,
    pub out_path: Option<String>,
}

fn out_file(case: &Case, req: &ExportRequest, ext: &str) -> PathBuf {
    if let Some(p) = &req.out_path {
        return PathBuf::from(p);
    }
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    case.dir.join("exports").join(format!("{}-{stamp}.{ext}", sanitize(&case.manifest.read().name)))
}
fn sanitize(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    if t.is_empty() { "case".into() } else { t }
}

pub fn export(case: &Case, req: &ExportRequest) -> Result<Value> {
    std::fs::create_dir_all(case.dir.join("exports"))?;
    let path = match req.format.as_str() {
        "html" => {
            let p = out_file(case, req, "html");
            std::fs::write(&p, html_report(case, req)?)?;
            p
        }
        "pdf" => {
            let html = out_file(case, &ExportRequest { out_path: None, ..req.clone() }, "print.html");
            std::fs::write(&html, html_report(case, &ExportRequest { format: "pdf".into(), ..req.clone() })?)?;
            let p = out_file(case, req, "pdf");
            print_pdf(&html, &p)?;
            p
        }
        "docx" => {
            let p = out_file(case, req, "docx");
            docx_report(case, req, &p)?;
            p
        }
        "csv" => {
            let p = out_file(case, req, "csv");
            csv_timeline(case, req, &p)?;
            p
        }
        "json" => {
            let p = out_file(case, req, "json");
            json_timeline(case, req, &p)?;
            p
        }
        "ioc" | "sigma" => {
            let p = out_file(case, req, if req.format == "ioc" { "iocs.txt" } else { "sigma" });
            ioc_sigma_export(case, req, &p)?
        }
        "sigma-from-event" => {
            let p = out_file(case, req, "yml");
            std::fs::write(&p, sigma_from_fields(&req.rule)?)?;
            p
        }
        f => bail!("unknown export format {f}"),
    };
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok(json!({"path": path.to_string_lossy(), "bytes": size, "format": req.format}))
}

fn alerts_in(case: &Case, req: &ExportRequest, limit: i64) -> Result<Vec<Value>> {
    let c = case.db.lock();
    query_json(
        &c,
        "SELECT a.id, a.ts, a.host, a.computer, a.channel, a.event_id, a.record_id, a.level, a.level_num, a.rule_title, a.rule_id, a.rule_file,
                a.rule_modified, a.rule_status, a.mitre_tactics, a.mitre_tags, a.details, a.evtx_file, a.uid, a.is_correlation, f.sha256 AS evtx_sha256,
                r.sha256 AS rule_sha256, m.verdict AS annotation_tag, m.note AS annotation_note, m.phase AS analyst_phase, COALESCE(m.on_timeline, 0) > 0 AS on_timeline
         FROM alerts a LEFT JOIN files f ON f.id = a.file_id LEFT JOIN rules r ON r.rule_id = a.rule_id
         LEFT JOIN inv_marks m ON m.alert_id = a.id
         WHERE a.ts BETWEEN ?1 AND ?2 AND a.level_num >= ?3 ORDER BY a.ts LIMIT ?4",
        &[&req.from_ts.unwrap_or(i64::MIN), &req.to_ts.unwrap_or(i64::MAX), &req.min_level, &limit],
    )
}

/// What the analyst said about a detection, in one line: "Execution · malicious · note".
fn analyst(a: &Value) -> String {
    ["analyst_phase", "annotation_tag", "annotation_note"].iter().filter_map(|k| a[*k].as_str().map(str::trim).filter(|s| !s.is_empty())).collect::<Vec<_>>().join(" · ")
}
/// The same for a row of `inv::annotations` (detections, events, entities, links, processes): its tags, without the note.
fn tags_of(a: &Value) -> String {
    ["phase", "tag"].iter().filter_map(|k| a[*k].as_str().map(str::trim).filter(|s| !s.is_empty())).collect::<Vec<_>>().join(" · ")
}
/// Reports list at most so many annotations (the newest); the CSV and JSON timelines have the marks of every detection.
const MAX_ANNOTATIONS: i64 = 2000;

fn provenance_html(p: &Value) -> String {
    let h = &p["hayabusa"];
    let mut s = String::from("<section id='provenance'><h2>Provenance</h2><table class='kv'>");
    for (k, v) in [
        ("Generated (UTC)", p["generated"].as_str().unwrap_or("").to_string()),
        ("Tool", format!("{} {}", p["tool"].as_str().unwrap_or(""), p["tool_version"].as_str().unwrap_or(""))),
        ("Detection engine", format!("Hayabusa {} (exe SHA-256 {})", h["version"].as_str().unwrap_or(""), h["exe_sha256"].as_str().unwrap_or(""))),
        ("Hayabusa release zip SHA-256", h["release_zip_sha256"].as_str().unwrap_or("").to_string()),
        ("Rules", format!("hayabusa-rules commit {} · {} rule files · rule-set hash {}", h["rules_commit"].as_str().unwrap_or(""), h["rule_files"], h["rules_hash"].as_str().unwrap_or(""))),
        ("Rule options", h["options"].to_string()),
        ("Custom rule sources", h["custom_rule_sources"].to_string()),
        ("IOC lists", h["ioc_sources"].to_string()),
        ("Note", p["detection_engine"].as_str().unwrap_or("").to_string()),
    ] {
        s.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(&v)));
    }
    s.push_str("</table><h3>Input files</h3><table class='grid'><tr><th>Path</th><th>Host</th><th>Records</th><th>SHA-256</th></tr>");
    for f in p["input_files"].as_array().unwrap_or(&vec![]) {
        s.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td class='mono'>{}</td></tr>", esc(f["path"].as_str().unwrap_or("")), esc(f["host"].as_str().unwrap_or("")), f["records"], esc(f["sha256"].as_str().unwrap_or(""))));
    }
    s.push_str("</table></section>");
    s
}

fn timeline_svg(alerts: &[Value]) -> String {
    if alerts.is_empty() {
        return "<p>No detections in range.</p>".into();
    }
    let mut hosts: Vec<String> = alerts.iter().map(|a| a["host"].as_str().unwrap_or("").to_string()).collect();
    hosts.sort();
    hosts.dedup();
    let lo = alerts.iter().filter_map(|a| a["ts"].as_i64()).min().unwrap_or(0);
    let hi = alerts.iter().filter_map(|a| a["ts"].as_i64()).max().unwrap_or(lo + 1).max(lo + 1);
    let (w, lane, left) = (1000.0, 22.0, 150.0);
    let h = hosts.len() as f64 * lane + 40.0;
    let mut s = format!("<svg viewBox='0 0 {w} {h}' class='tl' role='img' aria-label='Detections per host over time'>");
    for (i, host) in hosts.iter().enumerate() {
        let y = 20.0 + i as f64 * lane;
        s.push_str(&format!("<text x='4' y='{}' class='lane'>{}</text><line x1='{left}' x2='{w}' y1='{}' y2='{}' class='laneline'/>", y + 4.0, esc(host), y, y));
    }
    for a in alerts.iter().take(20000) {
        let i = hosts.iter().position(|x| x == a["host"].as_str().unwrap_or("")).unwrap_or(0);
        let x = left + (a["ts"].as_i64().unwrap_or(lo) - lo) as f64 / (hi - lo) as f64 * (w - left - 10.0);
        let y = 20.0 + i as f64 * lane;
        let lv = a["level_num"].as_i64().unwrap_or(0);
        s.push_str(&format!("<circle cx='{x:.1}' cy='{y}' r='{}' fill='{}'><title>{} · {} · {}</title></circle>", 2 + lv.min(4), level_color(lv), esc(&human_utc(a["ts"].as_i64().unwrap_or(0))), esc(a["rule_title"].as_str().unwrap_or("")), crate::level_name(lv)));
    }
    s.push_str(&format!("<text x='{left}' y='{}' class='axis'>{}</text><text x='{}' y='{}' class='axis' text-anchor='end'>{}</text></svg>", h - 4.0, esc(&human_utc(lo)), w - 4.0, h - 4.0, esc(&human_utc(hi))));
    s
}

const REPORT_CSS: &str = r#"
:root{--bg:#fff;--fg:#1d2430;--mut:#5b6575;--line:#dde2ea;--card:#f6f8fb;--crit:#d42a6a;--high:#f0621a;--med:#d6a600;--low:#3b82f6;--info:#8b95a7}
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",system-ui,sans-serif;color:var(--fg);background:var(--bg);margin:0;padding:24px 32px;max-width:1400px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;border-bottom:2px solid var(--line);padding-bottom:4px;margin-top:28px}h3{font-size:14px}
.sub{color:var(--mut)}.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:10px}.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px}
.card b{font-size:20px;display:block}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:4px 6px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--card);font-weight:600}.mono{font-family:Consolas,monospace;font-size:11px;word-break:break-all}.kv th{width:220px}
.lv{display:inline-block;padding:0 6px;border-radius:3px;color:#fff;font-size:11px;font-weight:600}.lv-5{background:var(--crit)}.lv-4{background:var(--high)}.lv-3{background:var(--med);color:#1a1a1a}.lv-2{background:var(--low)}.lv-1,.lv-0{background:var(--info)}
ol.narr li{margin:4px 0}.link{border-left:3px dashed #7c5cff;padding-left:6px}.tag{font-size:11px;padding:0 4px;border:1px solid var(--line);border-radius:3px}
svg.tl{width:100%;background:var(--card);border:1px solid var(--line)}svg .lane{font-size:10px;fill:var(--mut)}svg .laneline{stroke:var(--line)}svg .axis{font-size:10px;fill:var(--mut)}
input.filter{width:320px;padding:4px 8px;margin:6px 0}details pre{white-space:pre-wrap;font-size:11px;background:var(--card);padding:6px}
.banner{background:#fff4e5;border:1px solid #f0c36d;padding:6px 10px;border-radius:4px;margin:8px 0}
@media print{body{padding:0}input.filter{display:none}h2{page-break-after:avoid}tr{page-break-inside:avoid}}
"#;

pub fn html_report(case: &Case, req: &ExportRequest) -> Result<String> {
    let prov = case.provenance()?;
    let sum = narrative::summary(case, &SummaryRequest { from_ts: req.from_ts, to_ts: req.to_ts, min_level: req.min_level.max(2), max_sentences: 2000, ..Default::default() })?;
    let alerts = alerts_in(case, req, if req.format == "pdf" { 3000 } else { 20000 })?;
    let (links, (mut annotations, annotated), skew) = {
        let c = case.db.lock();
        (
            query_json(&c, "SELECT * FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts LIMIT 5000", &[&req.from_ts.unwrap_or(i64::MIN), &req.to_ts.unwrap_or(i64::MAX)])?,
            crate::inv::annotations(&c, "", MAX_ANNOTATIONS)?,
            crate::links::skew_report(&c)?,
        )
    };
    annotations.reverse(); // in the order in which they were made
    let m = case.manifest.read().clone();
    let title = if req.title.is_empty() { format!("Incident report: {}", m.name) } else { req.title.clone() };
    let range = format!(
        "{} to {}",
        req.from_ts.map(human_utc).unwrap_or_else(|| "start of data".into()),
        req.to_ts.map(human_utc).unwrap_or_else(|| "end of data".into())
    );
    let cards = &sum["cards"];
    let mut h = String::with_capacity(1 << 20);
    h.push_str(&format!("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>{}</title><style>{REPORT_CSS}</style></head><body>", esc(&title)));
    h.push_str(&format!("<h1>{}</h1><div class='sub'>Time range (UTC): {} · Hayabusa {} · rules {} · generated {}</div>", esc(&title), esc(&range), esc(prov["hayabusa"]["version"].as_str().unwrap_or("")), esc(&prov["hayabusa"]["rules_commit"].as_str().unwrap_or("").chars().take(12).collect::<String>()), esc(prov["generated"].as_str().unwrap_or(""))));
    h.push_str("<div class='banner'>Read-only report. Detections come from Hayabusa only. Items marked <b>analyst-view link</b> are relationships inferred by this tool from event fields; they are not detections and are not proof.</div>");
    h.push_str("<h2>Overview</h2><div class='cards'>");
    h.push_str(&format!("<div class='card'><b>{}</b>events in range</div><div class='card'><b>{}</b>Hayabusa detections in range</div>", cards["events"], cards["alerts"]));
    for l in cards["alerts_by_level"].as_array().unwrap_or(&vec![]) {
        let n = l["level"].as_i64().unwrap_or(0);
        h.push_str(&format!("<div class='card'><b>{}</b><span class='lv lv-{n}'>{}</span></div>", l["n"], crate::level_name(n)));
    }
    h.push_str(&format!("<div class='card'><b>{}</b>analyst-view links</div></div>", links.len()));
    for (name, key, col) in [("Top detections", "top_alerts", "rule_title"), ("Top hosts", "top_hosts", "host"), ("Top users", "top_users", "user"), ("Top IPs in detections", "top_alert_ips", "ip"), ("Top logon source IPs", "top_logon_source_ips", "ip")] {
        h.push_str(&format!("<h3>{name}</h3><table class='grid'><tr><th>{col}</th><th>count</th><th>max level</th></tr>"));
        for r in cards[key].as_array().unwrap_or(&vec![]).iter().take(10) {
            let lv = r["level"].as_i64().unwrap_or(0);
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>", esc(r[col].as_str().unwrap_or("")), r["n"], if r.get("level").is_some() { format!("<span class='lv lv-{lv}'>{}</span>", crate::level_name(lv)) } else { String::new() }));
        }
        h.push_str("</table>");
    }
    h.push_str("<h2>Timeline</h2>");
    h.push_str(&timeline_svg(&alerts));
    h.push_str("<h2>What happened (template narrative)</h2><p class='sub'>Each sentence is built from event fields and links to its source records below. No language model is used.</p><ol class='narr'>");
    for s in sum["narrative"].as_array().unwrap_or(&vec![]) {
        let cls = if s["kind"] == "link" { " class='link'" } else { "" };
        let refs: Vec<String> = s["refs"]["alert_ids"].as_array().map(|a| a.iter().take(8).map(|x| format!("<a href='#a{x}'>alert {x}</a>")).collect()).unwrap_or_default();
        h.push_str(&format!("<li{cls}>{} {}</li>", esc(s["text"].as_str().unwrap_or("")), refs.join(" ")));
    }
    h.push_str("</ol>");
    if sum["narrative_truncated"].as_bool() == Some(true) {
        h.push_str(&format!("<p class='sub'>Narrative truncated: {} sentences in range.</p>", sum["narrative_total"]));
    }
    h.push_str("<h2>Analyst-view links</h2><p class='sub'>Inferred by this tool. The condition column shows exactly which fields produced each link.</p><table class='grid'><tr><th>Time (UTC)</th><th>From</th><th>To</th><th>Link</th><th>Confidence</th><th>Clock</th><th>Condition</th></tr>");
    for l in &links {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class='mono'>{}</td></tr>",
            esc(&human_utc(l["ts"].as_i64().unwrap_or(0))), esc(l["src_host"].as_str().unwrap_or("")), esc(l["dst_host"].as_str().unwrap_or("")), esc(l["label"].as_str().unwrap_or("")),
            esc(l["confidence"].as_str().unwrap_or("")), if l["skew_dependent"].as_i64() == Some(1) { "depends on uncorrected clocks" } else { "not time-dependent / corrected" }, esc(l["condition"].as_str().unwrap_or(""))
        ));
    }
    h.push_str("</table><h3>Clock skew</h3>");
    let flagged = skew["flagged"].as_array().cloned().unwrap_or_default();
    if flagged.is_empty() {
        h.push_str("<p>No host pair exceeded the skew tolerance with 3 or more paired samples.</p>");
    } else {
        h.push_str("<table class='grid'><tr><th>Source</th><th>Target</th><th>Median Δ (s)</th><th>Samples</th></tr>");
        for f in flagged {
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{:.3}</td><td>{}</td></tr>", esc(f["host_a"].as_str().unwrap_or("")), esc(f["host_b"].as_str().unwrap_or("")), f["median_delta_us"].as_i64().unwrap_or(0) as f64 / 1e6, f["samples"]));
        }
        h.push_str("</table>");
    }
    h.push_str(&format!("<h2>Detections ({} shown)</h2><input class='filter' placeholder='Filter rows…' oninput='filt(this.value)' aria-label='Filter detections'><table class='grid' id='alerts'><tr><th>Time (UTC)</th><th>Host</th><th>Level</th><th>Rule</th><th>ATT&amp;CK</th><th>Source</th><th>Details</th><th>Analyst</th></tr>", alerts.len()));
    for a in &alerts {
        let lv = a["level_num"].as_i64().unwrap_or(0);
        let tags: Vec<String> = serde_json::from_str(a["mitre_tags"].as_str().unwrap_or("[]")).unwrap_or_default();
        let tac: Vec<String> = serde_json::from_str::<Vec<String>>(a["mitre_tactics"].as_str().unwrap_or("[]")).unwrap_or_default().iter().map(|t| crate::tactic_name(t).to_string()).collect();
        h.push_str(&format!(
            "<tr id='a{}'><td>{}</td><td>{}</td><td><span class='lv lv-{lv}'>{}</span></td><td>{}<div class='mono'>{} · modified {} · {}</div></td><td>{}</td><td>{} {} · record {}<div class='mono'>{}</div></td><td class='mono'>{}</td><td>{}</td></tr>",
            a["id"], esc(&iso_utc(a["ts"].as_i64().unwrap_or(0))), esc(a["host"].as_str().unwrap_or("")), esc(a["level"].as_str().unwrap_or("")),
            esc(a["rule_title"].as_str().unwrap_or("")), esc(a["rule_id"].as_str().unwrap_or("")), esc(a["rule_modified"].as_str().unwrap_or("")), esc(a["rule_file"].as_str().unwrap_or("")),
            esc(&format!("{} {}", tac.join(", "), tags.join(", "))), esc(a["channel"].as_str().unwrap_or("")), a["event_id"], a["record_id"],
            esc(a["evtx_file"].as_str().unwrap_or("")), esc(&a["details"].as_str().unwrap_or("").chars().take(600).collect::<String>()),
            esc(&analyst(a))
        ));
    }
    h.push_str("</table>");
    h.push_str("<h2>Analyst annotations</h2>");
    if annotated > annotations.len() as i64 {
        h.push_str(&format!("<p class='sub'>The newest {} of {annotated}. The CSV and JSON timelines have the marks of every detection.</p>", annotations.len()));
    }
    h.push_str("<table class='grid'><tr><th>Target</th><th>Phase, verdict or tag</th><th>Note</th><th>Updated</th></tr>");
    for a in &annotations {
        let name = a["target_label"].as_str().or(a["target_id"].as_str()).unwrap_or("");
        h.push_str(&format!("<tr><td>{}: {}</td><td><span class='tag'>{}</span></td><td>{}</td><td>{}</td></tr>", if a["target_kind"] == "alert" { "detection".into() } else { esc(a["target_kind"].as_str().unwrap_or("")) }, esc(name), esc(&tags_of(a)), esc(a["note"].as_str().unwrap_or("")), esc(a["updated"].as_str().unwrap_or(""))));
    }
    h.push_str("</table>");
    if req.include_events {
        h.push_str("<h2>Source events referenced by the narrative</h2>");
        let mut uids: Vec<i64> = sum["narrative"].as_array().unwrap_or(&vec![]).iter().flat_map(|s| s["refs"]["uids"].as_array().cloned().unwrap_or_default()).filter_map(|u| u.as_i64()).collect();
        uids.sort();
        uids.dedup();
        for u in uids.iter().take(500) {
            if let Some(ev) = case.index.get_by_uid(*u)? {
                h.push_str(&format!("<details><summary>{} · {} · {} {} · record {}</summary><pre>{}</pre></details>", esc(&iso_utc(ev["ts"].as_i64().unwrap_or(0))), esc(ev["host"].as_str().unwrap_or("")), esc(ev["channel"].as_str().unwrap_or("")), ev["event_id"], ev["record_id"], esc(&serde_json::to_string_pretty(&ev["raw"]).unwrap_or_default())));
            }
        }
    }
    h.push_str(&provenance_html(&prov));
    h.push_str("<script>function filt(q){q=q.toLowerCase();for(const r of document.querySelectorAll('#alerts tr:not(:first-child)')){r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}}</script>");
    h.push_str(&format!("<script type='application/json' id='provenance-data'>{}</script>", esc(&prov.to_string())));
    h.push_str("</body></html>");
    Ok(h)
}

fn find_edge() -> Option<PathBuf> {
    for base in [std::env::var("ProgramFiles(x86)").ok(), std::env::var("ProgramFiles").ok(), std::env::var("LOCALAPPDATA").ok()].into_iter().flatten() {
        let p = Path::new(&base).join("Microsoft\\Edge\\Application\\msedge.exe");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// The file:// address of a file. A case may be called "Incident #4471": everything after a # is a place inside the page, so Edge looked for
/// another file, and no PDF ever came.
fn file_url(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.strip_prefix("//?/").unwrap_or(&s);
    let mut u = String::from(if s.starts_with("//") { "file:" } else { "file:///" });
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b':' | b'-' | b'_' | b'.' | b'~' => u.push(b as char),
            _ => u.push_str(&format!("%{b:02X}")),
        }
    }
    u
}

pub fn print_pdf(html: &Path, pdf: &Path) -> Result<()> {
    let edge = find_edge().context("PDF export needs Microsoft Edge (msedge.exe), which was not found. Export HTML and print it to PDF instead.")?;
    let profile = std::env::temp_dir().join(format!("soc-tool-pdf-{}", std::process::id()));
    let url = file_url(html);
    let mut cmd = std::process::Command::new(edge);
    cmd.args([
        "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--no-pdf-header-footer",
        &format!("--user-data-dir={}", profile.display()), &format!("--print-to-pdf={}", pdf.display()), &url,
    ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let _ = std::fs::remove_file(pdf);
    let st = cmd.status()?;
    // msedge.exe hands the work to child processes and can exit before the PDF is written:
    // wait until the file exists and its size has stopped changing (max 120 s).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut last = 0u64;
    let mut stable = 0;
    while std::time::Instant::now() < deadline {
        let len = std::fs::metadata(pdf).map(|m| m.len()).unwrap_or(0);
        if len > 0 && len == last {
            stable += 1;
            if stable >= 3 {
                break;
            }
        } else {
            stable = 0;
        }
        last = len;
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    let _ = std::fs::remove_dir_all(&profile);
    if std::fs::metadata(pdf).map(|m| m.len()).unwrap_or(0) == 0 {
        bail!("Edge could not print the report to PDF (exit {:?}, no file after 120 s)", st.code());
    }
    Ok(())
}

fn docx_report(case: &Case, req: &ExportRequest, out: &Path) -> Result<()> {
    use docx_rs::*;
    let prov = case.provenance()?;
    let sum = narrative::summary(case, &SummaryRequest { from_ts: req.from_ts, to_ts: req.to_ts, min_level: req.min_level.max(2), max_sentences: 1000, ..Default::default() })?;
    let alerts = alerts_in(case, req, 2000)?;
    let (links, (mut annotations, annotated)) = {
        let c = case.db.lock();
        (
            query_json(&c, "SELECT ts, src_host, dst_host, label, confidence, skew_dependent, condition FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts LIMIT 2000", &[&req.from_ts.unwrap_or(i64::MIN), &req.to_ts.unwrap_or(i64::MAX)])?,
            crate::inv::annotations(&c, "", MAX_ANNOTATIONS)?,
        )
    };
    annotations.reverse();
    let name = case.manifest.read().name.clone();
    let p = |t: &str| Paragraph::new().add_run(Run::new().add_text(t));
    let hd = |t: &str, sz: usize| Paragraph::new().add_run(Run::new().add_text(t).bold().size(sz));
    let cell = |t: &str| TableCell::new().add_paragraph(Paragraph::new().add_run(Run::new().add_text(t).size(16)));
    let hcell = |t: &str| TableCell::new().add_paragraph(Paragraph::new().add_run(Run::new().add_text(t).size(16).bold())).shading(Shading::new().fill("E8ECF2"));
    let mut d = Docx::new()
        .add_paragraph(hd(&if req.title.is_empty() { format!("Incident report: {name}") } else { req.title.clone() }, 36))
        .add_paragraph(p(&format!(
            "Time range (UTC): {} to {}. Detections by Hayabusa {} (rules commit {}). Analyst-view links are inferred by this tool and are not detections.",
            req.from_ts.map(human_utc).unwrap_or_else(|| "start".into()), req.to_ts.map(human_utc).unwrap_or_else(|| "end".into()),
            prov["hayabusa"]["version"].as_str().unwrap_or(""), prov["hayabusa"]["rules_commit"].as_str().unwrap_or("")
        )))
        .add_paragraph(hd("Overview", 28))
        .add_paragraph(p(&format!("{} events and {} Hayabusa detections in range; {} analyst-view links.", sum["cards"]["events"], sum["cards"]["alerts"], links.len())));
    d = d.add_paragraph(hd("What happened", 28));
    for s in sum["narrative"].as_array().unwrap_or(&vec![]) {
        d = d.add_paragraph(Paragraph::new().add_run(Run::new().add_text(s["text"].as_str().unwrap_or("")).size(18)).numbering(NumberingId::new(1), IndentLevel::new(0)));
    }
    d = d.add_paragraph(hd("Analyst-view links", 28));
    let mut rows = vec![TableRow::new(vec![hcell("Time (UTC)"), hcell("From"), hcell("To"), hcell("Link"), hcell("Confidence"), hcell("Condition")])];
    for l in &links {
        rows.push(TableRow::new(vec![cell(&human_utc(l["ts"].as_i64().unwrap_or(0))), cell(l["src_host"].as_str().unwrap_or("")), cell(l["dst_host"].as_str().unwrap_or("")), cell(l["label"].as_str().unwrap_or("")), cell(&format!("{}{}", l["confidence"].as_str().unwrap_or(""), if l["skew_dependent"].as_i64() == Some(1) { " (clock-dependent)" } else { "" })), cell(l["condition"].as_str().unwrap_or(""))]));
    }
    d = d.add_table(Table::new(rows));
    d = d.add_paragraph(hd("Detections", 28));
    let mut rows = vec![TableRow::new(vec![hcell("Time (UTC)"), hcell("Host"), hcell("Level"), hcell("Rule (ID)"), hcell("ATT&CK"), hcell("Source"), hcell("Analyst")])];
    for a in &alerts {
        let tags: Vec<String> = serde_json::from_str(a["mitre_tags"].as_str().unwrap_or("[]")).unwrap_or_default();
        rows.push(TableRow::new(vec![
            cell(&iso_utc(a["ts"].as_i64().unwrap_or(0))), cell(a["host"].as_str().unwrap_or("")), cell(a["level"].as_str().unwrap_or("")),
            cell(&format!("{} ({})", a["rule_title"].as_str().unwrap_or(""), a["rule_id"].as_str().unwrap_or(""))), cell(&tags.join(", ")),
            cell(&format!("{} {} record {}", a["channel"].as_str().unwrap_or(""), a["event_id"], a["record_id"])), cell(&analyst(a)),
        ]));
    }
    d = d.add_table(Table::new(rows));
    if !annotations.is_empty() {
        d = d.add_paragraph(hd("Analyst annotations", 28));
        if annotated > annotations.len() as i64 {
            d = d.add_paragraph(p(&format!("The newest {} of {annotated}. The CSV and JSON timelines have the marks of every detection.", annotations.len())));
        }
        let mut rows = vec![TableRow::new(vec![hcell("Target"), hcell("Phase, verdict or tag"), hcell("Note")])];
        for a in &annotations {
            let kind = if a["target_kind"] == "alert" { "detection" } else { a["target_kind"].as_str().unwrap_or("") };
            rows.push(TableRow::new(vec![cell(&format!("{kind}: {}", a["target_label"].as_str().or(a["target_id"].as_str()).unwrap_or(""))), cell(&tags_of(a)), cell(a["note"].as_str().unwrap_or(""))]));
        }
        d = d.add_table(Table::new(rows));
    }
    d = d.add_paragraph(hd("Provenance", 28));
    d = d.add_paragraph(p(&format!("Generated {} by {} {}. Hayabusa exe SHA-256 {}. Rule-set hash {} ({} files).", prov["generated"].as_str().unwrap_or(""), prov["tool"].as_str().unwrap_or(""), prov["tool_version"].as_str().unwrap_or(""), prov["hayabusa"]["exe_sha256"].as_str().unwrap_or(""), prov["hayabusa"]["rules_hash"].as_str().unwrap_or(""), prov["hayabusa"]["rule_files"])));
    let mut rows = vec![TableRow::new(vec![hcell("Input file"), hcell("Host"), hcell("SHA-256")])];
    for f in prov["input_files"].as_array().unwrap_or(&vec![]) {
        rows.push(TableRow::new(vec![cell(f["path"].as_str().unwrap_or("")), cell(f["host"].as_str().unwrap_or("")), cell(f["sha256"].as_str().unwrap_or(""))]));
    }
    d = d.add_table(Table::new(rows));
    d = d
        .add_abstract_numbering(AbstractNumbering::new(1).add_level(Level::new(0, Start::new(1), NumberFormat::new("decimal"), LevelText::new("%1."), LevelJc::new("left"))))
        .add_numbering(Numbering::new(1, 1));
    let f = std::fs::File::create(out)?;
    d.build().pack(f)?;
    Ok(())
}

fn csv_timeline(case: &Case, req: &ExportRequest, out: &Path) -> Result<()> {
    let prov = case.provenance()?;
    let hv = prov["hayabusa"]["version"].as_str().unwrap_or("").to_string();
    let rc = prov["hayabusa"]["rules_commit"].as_str().unwrap_or("").to_string();
    let rh = prov["hayabusa"]["rules_hash"].as_str().unwrap_or("").to_string();
    let alerts = alerts_in(case, req, i64::MAX)?;
    let mut w = csv::Writer::from_path(out)?;
    w.write_record([
        "timestamp_utc", "host", "computer", "level", "rule_title", "rule_id", "rule_file", "rule_modified", "rule_sha256", "mitre_tactics", "mitre_tags", "channel", "event_id", "record_id",
        "details", "evtx_file", "evtx_sha256", "is_correlation", "analyst_tag", "analyst_note", "hayabusa_version", "rules_commit", "rule_set_hash", "analyst_phase", "on_timeline",
    ])?;
    for a in &alerts {
        let s = |k: &str| a[k].as_str().map(String::from).unwrap_or_else(|| if a[k].is_null() { String::new() } else { a[k].to_string() });
        w.write_record([
            iso_utc(a["ts"].as_i64().unwrap_or(0)), s("host"), s("computer"), s("level"), s("rule_title"), s("rule_id"), s("rule_file"), s("rule_modified"), s("rule_sha256"),
            s("mitre_tactics"), s("mitre_tags"), s("channel"), s("event_id"), s("record_id"), s("details"), s("evtx_file"), s("evtx_sha256"), s("is_correlation"),
            s("annotation_tag"), s("annotation_note"), hv.clone(), rc.clone(), rh.clone(), s("analyst_phase"), s("on_timeline"),
        ])?;
    }
    w.flush()?;
    std::fs::write(out.with_extension("provenance.json"), serde_json::to_vec_pretty(&prov)?)?;
    Ok(())
}

fn json_timeline(case: &Case, req: &ExportRequest, out: &Path) -> Result<()> {
    let prov = case.provenance()?;
    let alerts = alerts_in(case, req, i64::MAX)?;
    let mut events = Vec::new();
    if req.include_events {
        let r = case.index.search(&SearchRequest { kind: "event".into(), from_ts: req.from_ts, to_ts: req.to_ts, limit: 5000, include_raw: true, ..Default::default() })?;
        events = r.hits;
    }
    let links = {
        let c = case.db.lock();
        query_json(&c, "SELECT * FROM links WHERE ts BETWEEN ?1 AND ?2 ORDER BY ts", &[&req.from_ts.unwrap_or(i64::MIN), &req.to_ts.unwrap_or(i64::MAX)])?
    };
    let doc = json!({"provenance": prov, "time_range": {"from": req.from_ts.map(iso_utc), "to": req.to_ts.map(iso_utc)},
        "alerts": alerts, "analyst_view_links": links, "events": events, "events_note": if req.include_events { "first 5000 raw events in range" } else { "raw events not included" }});
    std::fs::write(out, serde_json::to_vec_pretty(&doc)?)?;
    Ok(())
}

/// IOC list from analyst annotations (entities tagged suspicious) or explicit values, plus the
/// generated Sigma rules (same generator as ingest).
fn ioc_sigma_export(case: &Case, req: &ExportRequest, out: &Path) -> Result<PathBuf> {
    let mut text = String::new();
    let prov = case.provenance()?;
    text.push_str(&format!("# IOC list exported by {} {} from case {}\n# Hayabusa {} rules {} · generated {}\n", crate::TOOL_NAME, crate::TOOL_VERSION, case.manifest.read().name, prov["hayabusa"]["version"].as_str().unwrap_or(""), prov["hayabusa"]["rules_commit"].as_str().unwrap_or(""), prov["generated"].as_str().unwrap_or("")));
    if !req.iocs.trim().is_empty() {
        text.push_str(&req.iocs);
        text.push('\n');
    } else {
        let c = case.db.lock();
        let rows = query_json(&c, "SELECT n.target_id, n.note, e.kind, e.key FROM annotations n JOIN entities e ON n.target_kind = 'entity' AND CAST(e.id AS TEXT) = n.target_id WHERE n.tag = 'suspicious'", &[])?;
        for r in rows {
            let kind = r["kind"].as_str().unwrap_or("");
            let key = r["key"].as_str().unwrap_or("");
            if kind == "ip" {
                text.push_str(&format!("ip,{key},{}\n", r["note"].as_str().unwrap_or("").replace(',', ";")));
            }
        }
        // a process is tagged in the process tree or in the entity graph; it may stand in the case twice (Sysmon and Security log), and
        // the hashes are in one of the two records
        let hashes = query_json(
            &c,
            "WITH t AS (SELECT target_id AS pkey FROM annotations WHERE target_kind = 'process' AND tag = 'suspicious'
                        UNION SELECT e.key FROM annotations n JOIN entities e ON CAST(e.id AS TEXT) = n.target_id WHERE n.target_kind = 'entity' AND n.tag = 'suspicious' AND e.kind = 'process'),
                  one AS (SELECT DISTINCT COALESCE(p.twin, p.pkey) AS pkey FROM processes p JOIN t ON t.pkey = p.pkey)
             SELECT DISTINCT p.hashes FROM processes p JOIN one ON one.pkey = p.pkey OR one.pkey = p.twin WHERE p.hashes IS NOT NULL",
            &[],
        )?;
        for hrow in hashes {
            for part in hrow["hashes"].as_str().unwrap_or("").split(',') {
                if let Some((t, v)) = part.split_once('=') {
                    let t = t.trim().to_ascii_lowercase();
                    if matches!(t.as_str(), "md5" | "sha1" | "sha256") {
                        text.push_str(&format!("{t},{}\n", v.trim()));
                    }
                }
            }
        }
    }
    if req.format == "ioc" {
        std::fs::write(out, &text)?;
        return Ok(out.to_path_buf());
    }
    std::fs::create_dir_all(out)?;
    let list = crate::ioc::parse_list(&text)?;
    let name = format!("{}-findings", sanitize(&case.manifest.read().name));
    let rules = crate::ioc::render_rules(&name, &crate::util::sha256_bytes(text.as_bytes()), &list, &chrono::Utc::now().format("%Y-%m-%d").to_string());
    std::fs::write(out.join(format!("{name}.iocs.txt")), &text)?;
    for (f, y) in rules {
        std::fs::write(out.join(f), y)?;
    }
    Ok(out.to_path_buf())
}

/// A Sigma rule from fields the analyst picked on an event (exact-match selection).
pub fn sigma_from_fields(rule: &Value) -> Result<String> {
    let fields = rule.get("fields").and_then(Value::as_object).context("rule.fields required")?;
    if !fields.contains_key("Channel") || !fields.contains_key("EventID") {
        bail!("Channel and EventID are required so Hayabusa's channel filter loads the rule");
    }
    let title = rule.get("title").and_then(Value::as_str).unwrap_or("Rule from soc-tool finding");
    let level = rule.get("level").and_then(Value::as_str).unwrap_or("medium");
    let id = {
        let h = crate::util::sha256_bytes(format!("{title}{}", Value::Object(fields.clone())).as_bytes());
        format!("{}-{}-5{}-a{}-{}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
    };
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let mut sel = String::new();
    for (k, v) in fields {
        let vs = v.as_str().map(String::from).unwrap_or_else(|| v.to_string());
        if k == "EventID" {
            sel.push_str(&format!("        EventID: {vs}\n"));
        } else {
            sel.push_str(&format!("        {k}: {}\n", q(&vs)));
        }
    }
    Ok(format!(
        "title: {}\nid: {id}\nstatus: experimental\ndescription: Generated from an analyst finding in soc-tool. Review before use.\nauthor: soc-tool analyst export\ndate: {}\nlogsource:\n    product: windows\ndetection:\n    selection:\n{sel}    condition: selection\nfalsepositives:\n    - Unknown\nlevel: {level}\n",
        q(title), chrono::Utc::now().format("%Y-%m-%d")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_of_a_file_survives_every_name() {
        assert_eq!(file_url(Path::new("C:\\Cases\\Incident #4471 100%.case\\exports\\a.html")), "file:///C:/Cases/Incident%20%234471%20100%25.case/exports/a.html");
        assert_eq!(file_url(Path::new("D:\\قضية\\a?b.html")), "file:///D:/%D9%82%D8%B6%D9%8A%D8%A9/a%3Fb.html");
        assert_eq!(file_url(Path::new("\\\\server\\share\\a.html")), "file://server/share/a.html");
        assert_eq!(file_url(Path::new("\\\\?\\C:\\x\\a.html")), "file:///C:/x/a.html");
    }

    /// Phase, verdict and note of a detection are in every report. From 2.0 to the third build of 2.2 none of them was: the marks had moved to
    /// a table of their own, and the exports went on reading the old one.
    #[test]
    fn what_the_analyst_said_is_in_every_export() {
        let dir = std::env::temp_dir().join(format!("soc-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let case = Case::create(&dir, "Incident #4471").unwrap();
        {
            let c = case.db.lock();
            for i in 1..=4 {
                c.execute("INSERT INTO alerts(id, ts, host, level, level_num, rule_title, rule_id, channel, event_id, record_id, raw_sha256, details, mitre_tags, mitre_tactics) VALUES (?1, ?2, 'WS1', ?3, ?4, ?5, 'r', 'Security', 4688, ?1, '', '{}', '[]', '[]')",
                    rusqlite::params![i, i * 1_000_000, if i == 4 { "low" } else { "high" }, if i == 4 { 2 } else { 4 }, format!("Rule {i}")]).unwrap();
            }
            // a tag of 1.x that was taken over once and changed since: only what counts now is exported
            c.execute("INSERT INTO annotations(target_kind, target_id, tag, note, created, updated) VALUES ('alert', '1', 'benign', 'OLD-TAG', '', '')", []).unwrap();
            crate::inv::mark(&c, &json!({"ids": [1], "phase": "Execution", "verdict": "malicious", "note": "CONFIRMED <by> the user"})).unwrap();
            crate::inv::mark(&c, &json!({"ids": [2], "verdict": "false positive"})).unwrap();
            crate::inv::mark(&c, &json!({"ids": [4], "note": "below the severity of the report"})).unwrap();
            // the same process recorded twice, tagged in the tree; the hashes are in the Sysmon record
            for (pkey, uid, twin, hashes) in [("s1", 1, None, Some("MD5=0123456789ABCDEF0123456789ABCDEF,SHA256=AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12")), ("a1", 2, Some("s1"), None), ("s2", 3, None, Some("MD5=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"))] {
                c.execute("INSERT INTO processes(pkey, uid, host, image, cmdline, ts, source, twin, hashes) VALUES (?1, ?2, 'WS1', 'C:\\x.exe', 'x', 1, 's', ?3, ?4)", rusqlite::params![pkey, uid, twin, hashes]).unwrap();
            }
            c.execute("INSERT INTO annotations(target_kind, target_id, tag, note, created, updated) VALUES ('process', 'a1', 'suspicious', 'dropper', '', '')", []).unwrap();
        }
        let run = |format: &str, min_level: i64| PathBuf::from(export(&case, &ExportRequest { format: format.into(), min_level, ..Default::default() }).unwrap()["path"].as_str().unwrap());
        // CSV: the columns by name
        let mut r = csv::Reader::from_path(run("csv", 0)).unwrap();
        let head = r.headers().unwrap().clone();
        let col = |rec: &csv::StringRecord, k: &str| rec.get(head.iter().position(|h| h == k).unwrap()).unwrap().to_string();
        let rows: Vec<csv::StringRecord> = r.records().map(|x| x.unwrap()).collect();
        assert_eq!(rows.len(), 4);
        assert_eq!((col(&rows[0], "analyst_tag"), col(&rows[0], "analyst_note"), col(&rows[0], "analyst_phase"), col(&rows[0], "on_timeline")), ("malicious".into(), "CONFIRMED <by> the user".into(), "Execution".into(), "1".into()));
        assert_eq!((col(&rows[1], "analyst_tag"), col(&rows[1], "on_timeline"), col(&rows[2], "analyst_tag")), ("false positive".into(), "0".into(), String::new()));
        assert_eq!(col(&rows[3], "analyst_note"), "below the severity of the report");
        // JSON
        let j: Value = serde_json::from_slice(&std::fs::read(run("json", 0)).unwrap()).unwrap();
        assert_eq!((&j["alerts"][0]["analyst_phase"], &j["alerts"][0]["annotation_tag"], &j["alerts"][0]["annotation_note"]), (&json!("Execution"), &json!("malicious"), &json!("CONFIRMED <by> the user")));
        // HTML: beside the detection, and in the list of annotations, which also has the marked detection that the report leaves out
        let h = std::fs::read_to_string(run("html", 3)).unwrap();
        assert_eq!(h.matches("CONFIRMED &lt;by&gt; the user").count(), 2);
        assert!(h.contains("Execution · malicious") && h.contains("false positive") && h.contains("detection: Rule 4 @ WS1") && h.contains("below the severity of the report") && h.contains("dropper"));
        assert!(!h.contains("OLD-TAG"));
        // Word
        let t = docx_rs::read_docx(&std::fs::read(run("docx", 3)).unwrap()).unwrap().json();
        assert!(t.contains("Execution · malicious · CONFIRMED") && t.contains("false positive") && t.contains("detection: Rule 4 @ WS1") && t.contains("dropper"), "{t}");
        // the IOC list has the hashes of the tagged process, once, and of no other
        let i = std::fs::read_to_string(run("ioc", 0)).unwrap();
        assert_eq!((i.matches("AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12").count(), i.contains("FFFFFFFF")), (1, false), "{i}");
        // the list for the page: newest first, one kind, not more than asked for
        let c = case.db.lock();
        let list = |filter: &str, n: i64| { let (r, t) = crate::inv::annotations(&c, filter, n).unwrap(); (r.iter().map(|x| x["target_id"].as_str().unwrap().to_string()).collect::<Vec<_>>(), t) };
        assert_eq!(list("", 100).1, 4);
        assert_eq!((list("malicious", 100), list("phase", 100), list("suspicious", 100)), ((vec!["1".into()], 1), (vec!["1".into()], 1), (vec!["a1".into()], 1)));
        assert_eq!((list("note", 2).0.len(), list("note", 2).1), (2, 3));
        drop(c);
        drop(case);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
