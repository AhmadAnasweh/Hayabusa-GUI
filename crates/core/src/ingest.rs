//! Ingest pipeline (runs in the background):
//!   1. enumerate .evtx files, hash them read-only, record them
//!   2. build the case rule set (pinned rules + custom Sigma + IOC-generated)
//!   3. run Hayabusa (subprocess) while, in parallel, parsing every record for the raw-event index
//!   4. load Hayabusa's JSONL verbatim into the alert table and the index
//!   5. post-process: tie alerts to events, build links, estimate clock skew

use crate::case::{Case, InputRecord};
use crate::extract::{self, EntRef, Extracted, NormEvent};
use crate::hayabusa::{self, HayabusaDist, RuleSetOptions, RunSpec};
use crate::util;
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IngestRequest {
    pub inputs: Vec<String>,
    pub custom_rule_dirs: Vec<String>,
    /// community rule packs to run (folders containing PACK.json)
    pub rule_packs: Vec<String>,
    pub ioc_files: Vec<String>,
    /// skip the built-in baseline (anomaly) rules
    pub skip_anomaly: bool,
    pub options: RuleSetOptions,
    /// "computer" (Computer field, default) or "folder" (first folder under the input root).
    pub host_from: String,
    /// only read the raw events of evidence files an earlier analysis recorded but never read (`inputs` is not used,
    /// Hayabusa does not run again, detections and marks stay as they are)
    pub events_only: bool,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct Progress {
    pub running: bool,
    pub phase: String,
    pub message: String,
    pub files_total: u64,
    pub files_done: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub events: u64,
    pub alerts: u64,
    pub hayabusa_state: String,
    pub started: String,
    pub finished: String,
    pub error: Option<String>,
    pub log: Vec<String>,
    /// Overall completion 0..100, weighted by the expected duration of every step (see `Step`).
    pub pct: f64,
    /// Estimated seconds left (None until enough work is done to estimate).
    pub eta_s: Option<f64>,
    pub elapsed_s: f64,
    pub steps: Vec<Step>,
    #[serde(skip)]
    pub(crate) t0: Option<std::time::Instant>,
}

/// One pipeline step. `weight` is the expected duration in seconds for this input (from the
/// calibration of earlier runs, or defaults), so the overall bar moves at a steady rate.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Step {
    pub id: String,
    pub label: String,
    pub weight: f64,
    pub frac: f64,
    pub state: String,
    pub detail: String,
    /// Steps that run at the same time share a group; the ETA uses the slowest step of a group.
    pub group: String,
    pub secs: f64,
    #[serde(skip)]
    pub(crate) started: Option<std::time::Instant>,
}

/// (id, label, parallel group, default seconds per GB of EVTX, fixed seconds)
const STEPS: &[(&str, &str, &str, f64, f64)] = &[
    // defaults measured on a 3.35 GB / 745-file case; replaced by this machine's own timings after a run
    ("enumerate", "Find .evtx files", "enumerate", 0.2, 0.5),
    ("hash", "Hash evidence (SHA-256)", "hash", 25.0, 0.5),
    ("rules", "Prepare rule set", "rules", 0.0, 8.0),
    ("parse", "Parse & index raw events", "scan", 50.0, 2.0),
    ("hayabusa", "Hayabusa detection scan", "scan", 122.0, 10.0),
    ("alerts", "Load detections", "alerts", 34.0, 1.0),
    ("link", "Link events & hosts", "link", 20.0, 2.0),
    ("anomaly", "Baseline anomaly rules", "anomaly", 6.0, 1.0),
    ("finalize", "Finalize case", "finalize", 0.5, 1.0),
];

/// Steps that do not happen when only the raw events are read.
const NOT_FOR_EVENTS: &[&str] = &["rules", "hayabusa", "alerts"];

impl Progress {
    fn init_steps(&mut self, calib: &Calibration, gb: f64, events_only: bool) {
        self.steps = STEPS
            .iter()
            .filter(|s| !events_only || !NOT_FOR_EVENTS.contains(&s.0))
            .map(|(id, label, group, per_gb, fixed)| {
                let (pg, fx) = calib.0.get(*id).copied().unwrap_or((*per_gb, *fixed));
                Step { id: id.to_string(), label: label.to_string(), group: group.to_string(), weight: (pg * gb + fx).max(0.2), state: "pending".into(), ..Default::default() }
            })
            .collect();
        self.t0 = Some(std::time::Instant::now());
    }
    fn recompute(&mut self) {
        let now = std::time::Instant::now();
        let t0 = *self.t0.get_or_insert(now);
        self.elapsed_s = now.duration_since(t0).as_secs_f64();
        let total: f64 = self.steps.iter().map(|s| s.weight).sum();
        if total <= 0.0 {
            return;
        }
        let done: f64 = self.steps.iter().map(|s| s.weight * s.frac.clamp(0.0, 1.0)).sum();
        self.pct = (100.0 * done / total).clamp(0.0, 100.0);
        // Remaining expected seconds: steps of one group run in parallel, so take the slowest of each group.
        let mut groups: Vec<(String, f64, f64)> = Vec::new(); // group, remaining, expected total
        for s in &self.steps {
            let rem = s.weight * (1.0 - s.frac.clamp(0.0, 1.0));
            match groups.iter_mut().find(|g| g.0 == s.group) {
                Some(g) => {
                    g.1 = g.1.max(rem);
                    g.2 = g.2.max(s.weight);
                }
                None => groups.push((s.group.clone(), rem, s.weight)),
            }
        }
        let rem: f64 = groups.iter().map(|g| g.1).sum();
        let expected_done: f64 = groups.iter().map(|g| g.2 - g.1).sum();
        // Correct the calibration by how fast this machine actually is on this input so far.
        if expected_done > 2.0 && self.elapsed_s > 4.0 {
            let speed = (self.elapsed_s / expected_done).clamp(0.2, 5.0);
            self.eta_s = Some(rem * speed);
        } else {
            self.eta_s = None;
        }
    }
}

pub(crate) fn step_update(p: &ProgressHandle, id: &str, frac: f64, detail: Option<String>) {
    let mut g = p.lock();
    if let Some(s) = g.steps.iter_mut().find(|s| s.id == id) {
        if s.state == "pending" {
            s.state = "running".into();
            s.started = Some(std::time::Instant::now());
        }
        // never move backwards, never claim done before step_done
        s.frac = s.frac.max(frac.clamp(0.0, 0.995));
        if let Some(d) = detail {
            s.detail = d;
        }
        if let Some(t) = s.started {
            s.secs = t.elapsed().as_secs_f64();
        }
    }
    g.recompute();
}
pub(crate) fn step_done(p: &ProgressHandle, id: &str, detail: Option<String>) {
    let mut g = p.lock();
    if let Some(s) = g.steps.iter_mut().find(|s| s.id == id) {
        if s.state == "pending" {
            s.started = Some(std::time::Instant::now());
        }
        if let Some(t) = s.started {
            s.secs = t.elapsed().as_secs_f64();
        }
        s.frac = 1.0;
        s.state = "done".into();
        if let Some(d) = detail {
            s.detail = d;
        }
    }
    g.recompute();
}

/// Measured seconds per GB (and fixed overhead) of every step, kept in the settings folder so the
/// progress bar of the next run is weighted by how long each step really takes on this machine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Calibration(pub HashMap<String, (f64, f64)>);
impl Calibration {
    pub fn load(path: Option<&Path>) -> Self {
        path.and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    fn learn(&mut self, steps: &[Step], gb: f64) {
        if gb < 0.05 {
            return; // tiny inputs are dominated by fixed costs; they would skew the per-GB rates
        }
        for s in steps.iter().filter(|s| s.state == "done") {
            let (def_pg, def_fx) = STEPS.iter().find(|x| x.0 == s.id).map(|x| (x.3, x.4)).unwrap_or((1.0, 1.0));
            let (old_pg, fx) = self.0.get(&s.id).copied().unwrap_or((def_pg, def_fx));
            let measured = ((s.secs - fx).max(0.0) / gb).max(0.0);
            // moving average: adapts quickly, but one odd run does not dominate
            self.0.insert(s.id.clone(), (0.4 * old_pg + 0.6 * measured, fx));
        }
    }
}

/// Number of records in an EVTX file, from its chunk headers (first/last record number of each 64 KiB
/// chunk). Lets the parse step report progress inside large files instead of only per finished file.
pub fn evtx_record_count(path: &Path) -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut total = 0u64;
    let mut buf = [0u8; 24];
    let mut off = 4096u64;
    while off + 24 <= len {
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(&mut buf).ok()?;
        if &buf[0..8] == b"ElfChnk\0" {
            let first = u64::from_le_bytes(buf[8..16].try_into().ok()?);
            let last = u64::from_le_bytes(buf[16..24].try_into().ok()?);
            if last >= first && last - first < 100_000 {
                total += last - first + 1;
            }
        }
        off += 65536;
    }
    Some(total)
}

pub type ProgressHandle = Arc<Mutex<Progress>>;

fn plog(p: &ProgressHandle, msg: impl Into<String>) {
    let mut g = p.lock();
    let m = msg.into();
    log::info!("{m}");
    g.message = m.clone();
    g.log.push(format!("{} {}", chrono::Utc::now().format("%H:%M:%S"), m));
    if g.log.len() > 300 {
        g.log.remove(0);
    }
}
fn phase(p: &ProgressHandle, ph: &str) {
    p.lock().phase = ph.into();
    plog(p, format!("Phase: {ph}"));
}

struct FileJob {
    id: i64,
    path: PathBuf,
    size: u64,
    folder_host: Option<String>,
    /// first folder under the input root when it is an IP address (triage collections are often
    /// stored per endpoint address); recorded as one of the host's addresses
    folder_ip: Option<String>,
    records_hint: u64,
    /// an earlier analysis may have left some of its events in the index
    repeat: bool,
}

/// What the case knows about one evidence file.
struct KnownFile {
    id: i64,
    path: String,
    root: Option<String>,
    sha256: String,
    size: i64,
    records: i64,
    host: Option<String>,
    state: Option<String>,
}
impl KnownFile {
    /// Its raw events are in the case. Cases from older builds have no `state`: there a file is complete when it was
    /// finished (`host` is written last) and the index holds as many events as were counted.
    fn complete(&self, case: &Case) -> Result<bool> {
        Ok(match self.state.as_deref() {
            Some("done") => true,
            Some(_) => false,
            None => self.host.is_some() && (self.records == 0 || case.index.event_count(Some(self.id))? as i64 >= self.records),
        })
    }
}
fn known_file(c: &rusqlite::Connection, cond: &str, p: &[&dyn rusqlite::ToSql]) -> Result<Vec<KnownFile>> {
    let mut st = c.prepare_cached(&format!("SELECT id, path, input_root, sha256, size, COALESCE(records, 0), host, state FROM files WHERE {cond} ORDER BY id"))?;
    let v = st
        .query_map(p, |r| Ok(KnownFile { id: r.get(0)?, path: r.get(1)?, root: r.get(2)?, sha256: r.get(3)?, size: r.get(4)?, records: r.get(5)?, host: r.get(6)?, state: r.get(7)? }))?
        .collect::<Result<_, _>>()?;
    Ok(v)
}

/// Everything read from one evidence file, out of the database again (the index follows in `parse_all`).
fn purge_events(c: &rusqlite::Connection, file_id: i64) -> Result<()> {
    let (lo, hi) = (util::make_uid(file_id, 0), util::make_uid(file_id + 1, 0) - 1);
    for t in ["edges", "key_events", "processes", "net_conns", "time_changes"] {
        c.execute(&format!("DELETE FROM {t} WHERE uid BETWEEN ?1 AND ?2"), params![lo, hi])?;
    }
    c.execute("DELETE FROM host_ips WHERE evidence_uid BETWEEN ?1 AND ?2", params![lo, hi])?;
    c.execute("DELETE FROM erid_map WHERE file_id = ?1", params![file_id])?;
    Ok(())
}

/// In the case's `meta` from the start of an analysis until Hayabusa's detections are loaded: why they are not all there ("0"
/// when they are). Reading the events afterwards (`events_only`) does not change it: Hayabusa has to run again.
const DETECTIONS_PENDING: &str = "detections_pending";
const NOT_FINISHED: &str = "The analysis stopped before all detections were in the case";

/// What is missing in the case, for the notice above every page.
///  * `unread`: the raw events behind the detections. When an analysis stopped early they are not there, and the process tree,
///    devices, topology, anomaly and raw-event pages are empty; they can be read afterwards (`events_only`).
///  * `no_detections`: Hayabusa did not finish (it, or the analysis, was stopped), with the reason. Such a case must never look
///    like logs without findings: the evidence has to be analysed again.
pub fn health(case: &Case) -> Result<serde_json::Value> {
    let (all, alerts, last, unfinished, runs, pending) = {
        let db = case.db.lock();
        let all = known_file(&db, "1 = 1", &[])?;
        let alerts: i64 = db.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
        let runs: i64 = db.query_row("SELECT COUNT(*) FROM hayabusa_runs", [], |r| r.get(0))?;
        let pending = crate::store::get_meta(&db, DETECTIONS_PENDING)?;
        let last = crate::store::get_meta(&db, "last_analysis")?.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
        let unfinished = crate::store::get_meta(&db, "finish_pending")?.as_deref() == Some("1");
        (all, alerts, last, unfinished, runs, pending)
    };
    // older cases: one count for the whole case first, file by file only when that does not add up
    let old = all.iter().any(|f| f.state.is_none() && f.host.is_some());
    let adds_up = !old || case.index.event_count(None)? as i64 >= all.iter().map(|f| f.records).sum::<i64>();
    let (mut unread, mut missing, mut failed, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    let mut folder: Option<String> = None;
    for f in &all {
        let complete = if f.state.is_none() && f.host.is_some() && adds_up { true } else { f.complete(case)? };
        if complete {
            continue;
        }
        if f.state.as_deref() == Some("failed") {
            failed += 1;
            continue;
        }
        unread += 1;
        bytes += f.size.max(0) as u64;
        folder = folder.or_else(|| f.root.clone().or_else(|| Path::new(&f.path).parent().map(|p| p.to_string_lossy().into_owned())));
        if !Path::new(&f.path).is_file() {
            missing += 1;
        }
    }
    let no_detections = match pending.as_deref() {
        Some("0") => None,
        Some(why) => Some(why.to_string()),
        // written by an older version, which did not keep this: not one detection, and Hayabusa never got to the end
        None => (alerts == 0 && !all.is_empty() && (runs == 0 || unread > 0 || unfinished)).then(|| NOT_FINISHED.to_string()),
    };
    let mut roots: Vec<String> = Vec::new();
    for r in all.iter().filter_map(|f| f.root.as_ref()) {
        if !roots.contains(r) {
            roots.push(r.clone());
        }
    }
    let blocked = case.manifest.read().hayabusa.blocked_rules.len();
    Ok(serde_json::json!({
        "no_detections": no_detections, "roots": roots,
        "files": all.len(), "unread": unread, "unread_bytes": bytes, "missing": missing, "failed": failed, "folder": folder, "alerts": alerts, "unfinished": unfinished,
        "blocked_rules": blocked, "last_error": last.as_ref().filter(|l| l["ok"] == false).map(|l| l["error"].clone()),
    }))
}

/// An evidence folder must not contain the case folder: Hayabusa searches input folders recursively and
/// would read the case's own files (live-collected log copies would be analysed twice). Inputs inside the
/// case (live collection) are fine.
pub fn check_inputs(case_dir: &Path, inputs: &[String]) -> Result<()> {
    let key = |p: &Path| util::norm_path(&std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())).trim_end_matches('\\').to_string();
    let case_key = key(case_dir);
    for i in inputs {
        let pb = PathBuf::from(i);
        if !pb.is_dir() {
            continue;
        }
        let k = key(&pb);
        if case_key == k || case_key.starts_with(&format!("{k}\\")) {
            anyhow::bail!(
                "The case folder {} is inside the evidence folder {i}. Hayabusa searches evidence folders with all their subfolders, so it would also read the case's own files. Create the case outside the evidence folder (Close case, then New case) and add the folder there.",
                case_dir.display()
            );
        }
    }
    Ok(())
}

pub fn find_evtx(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }
    let mut v: Vec<PathBuf> = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false))
        .map(|e| e.into_path())
        .collect();
    v.sort();
    v
}

fn folder_ip(root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(root).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?.as_os_str().to_string_lossy().into_owned();
    comps.next()?;
    first.parse::<std::net::IpAddr>().ok().map(|_| first)
}

fn folder_host(root: &Path, file: &Path) -> Option<String> {
    let rel = file.strip_prefix(root).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?;
    comps.next()?; // must be a folder, not the file itself
    Some(util::host_key(&first.as_os_str().to_string_lossy()))
}

pub fn run_ingest(case: Arc<Case>, dist: HayabusaDist, req: IngestRequest, p: ProgressHandle, calib_path: Option<PathBuf>) -> Result<()> {
    {
        let mut g = p.lock();
        *g = Progress { running: true, started: util::now_iso(), ..Default::default() };
        let calib = Calibration::load(calib_path.as_deref());
        // provisional weights until the input size is known (enumerate step)
        g.init_steps(&calib, 1.0, req.events_only);
    }
    case.stop_background();
    let r = if req.events_only { events_inner(&case, &p, calib_path.as_deref()) } else { ingest_inner(&case, &dist, &req, &p, calib_path.as_deref()) };
    {
        // how it ended, for the next time the case is opened
        let v = serde_json::json!({"finished": util::now_iso(), "ok": r.is_ok(), "error": r.as_ref().err().map(|e| format!("{e:#}")), "events_only": req.events_only});
        let _ = crate::store::set_meta(&case.db.lock(), "last_analysis", &v.to_string());
    }
    case.check_health();
    let mut g = p.lock();
    g.running = false;
    g.finished = util::now_iso();
    match &r {
        Ok(()) => {
            g.phase = "done".into();
            g.message = "Ingest complete".into();
            g.pct = 100.0;
            g.eta_s = Some(0.0);
        }
        Err(e) => {
            g.phase = "failed".into();
            g.error = Some(format!("{e:#}"));
            g.message = format!("Ingest failed: {e:#}");
            for s in g.steps.iter_mut().filter(|s| s.state == "running") {
                s.state = "failed".into();
            }
        }
    }
    r
}

fn ingest_inner(case: &Arc<Case>, dist: &HayabusaDist, req: &IngestRequest, p: &ProgressHandle, calib_path: Option<&Path>) -> Result<()> {
    phase(p, "enumerate");
    step_update(p, "enumerate", 0.1, Some("searching input folders".into()));
    let host_from = if req.host_from == "folder" { "folder" } else { "computer" };
    case.manifest.write().host_from = host_from.into();
    check_inputs(&case.dir, &req.inputs)?;
    let mut roots: Vec<(PathBuf, bool, Vec<PathBuf>)> = Vec::new();
    for i in &req.inputs {
        let pb = PathBuf::from(i);
        if !pb.exists() {
            anyhow::bail!("Input does not exist: {i}");
        }
        let files = find_evtx(&pb);
        plog(p, format!("{} -> {} .evtx file(s)", pb.display(), files.len()));
        roots.push((pb.clone(), pb.is_dir(), files));
    }
    let all: Vec<(PathBuf, PathBuf)> = roots.iter().flat_map(|(r, _, fs)| fs.iter().map(move |f| (r.clone(), f.clone()))).collect();
    if all.is_empty() {
        anyhow::bail!("No .evtx files found in the selected inputs");
    }
    let sizes: Vec<u64> = all.iter().map(|(_, f)| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).collect();
    let total_bytes: u64 = sizes.iter().sum();
    {
        let calib = Calibration::load(calib_path);
        let mut g = p.lock();
        g.files_total = all.len() as u64;
        g.bytes_total = total_bytes;
        // real weights for this input size
        let gb = total_bytes as f64 / 1e9;
        let done_enum = g.steps.iter().find(|s| s.id == "enumerate").map(|s| (s.started, s.frac)).unwrap_or((None, 0.0));
        g.init_steps(&calib, gb, false);
        if let Some(s) = g.steps.iter_mut().find(|s| s.id == "enumerate") {
            s.started = done_enum.0;
            s.frac = done_enum.1;
            s.state = "running".into();
        }
    }
    step_done(p, "enumerate", Some(format!("{} files, {}", all.len(), human_bytes(total_bytes))));

    phase(p, "hash");
    step_update(p, "hash", 0.0, Some("SHA-256 of every input file (read-only)".into()));
    let hashed = AtomicU64::new(0);
    let hashed_bytes = AtomicU64::new(0);
    let hashes: Vec<(Result<String>, u64)> = all
        .par_iter()
        .zip(sizes.par_iter())
        .map(|((_, f), sz)| {
            let h = util::sha256_file(f);
            // record count from chunk headers, for in-file parse progress
            let rc = evtx_record_count(f).unwrap_or(0);
            let n = hashed.fetch_add(1, Ordering::Relaxed) + 1;
            let b = hashed_bytes.fetch_add(*sz, Ordering::Relaxed) + sz;
            if n % 10 == 0 || n as usize == all.len() {
                step_update(p, "hash", b as f64 / total_bytes.max(1) as f64, Some(format!("{n}/{} files", all.len())));
            }
            (h, rc)
        })
        .collect();
    let mut jobs: Vec<FileJob> = Vec::new();
    let (mut again, mut skipped, mut changed) = (0usize, 0usize, 0usize);
    let mut closed: Vec<String> = Vec::new();
    {
        let db = case.db.lock();
        let tx = crate::store::begin(&db)?;
        for (((root, f), size), (h, rc)) in all.iter().zip(&sizes).zip(hashes) {
            let np = util::norm_path(f);
            let known = known_file(&tx, "norm_path = ?1", &[&np])?.pop();
            let h = match h {
                Ok(h) => h,
                Err(e) => {
                    // One log that something on the computer (an antivirus, a program that uses it) does not let anybody open must
                    // not end the analysis of all the others: the case page names it with the reason.
                    let why = format!("cannot be opened: {}", e.root_cause());
                    closed.push(format!("{} ({})", f.display(), e.root_cause()));
                    match known {
                        Some(k) if k.complete(case)? => {} // its events are in the case from before
                        Some(k) => {
                            tx.execute("UPDATE files SET state='failed', error=?2 WHERE id=?1", params![k.id, why])?;
                        }
                        None => {
                            tx.execute(
                                "INSERT INTO files(path, norm_path, sha256, size, input_root, state, error) VALUES (?1,?2,'',?3,?4,'failed',?5)",
                                params![f.to_string_lossy(), np, *size as i64, root.to_string_lossy(), why],
                            )?;
                        }
                    }
                    continue;
                }
            };
            let (id, repeat) = match known {
                // a file counts as read only when its events are in the case: an analysis that stopped early had recorded
                // every file already, and the next one skipped them all (detections, but no process tree, no devices ...)
                Some(k) if k.sha256 == h && k.complete(case)? => {
                    skipped += 1;
                    continue;
                }
                Some(k) => {
                    if k.sha256 != h && !k.sha256.is_empty() {
                        changed += 1;
                    } else {
                        again += 1;
                    }
                    purge_events(&tx, k.id)?;
                    tx.execute(
                        "UPDATE files SET sha256=?2, size=?3, input_root=?4, state='pending', error=NULL, records=0, parse_errors=0, host=NULL, host_source=NULL, channel=NULL, first_ts=NULL, last_ts=NULL WHERE id=?1",
                        params![k.id, h, *size as i64, root.to_string_lossy()],
                    )?;
                    (k.id, true)
                }
                None => {
                    tx.execute(
                        "INSERT INTO files(path, norm_path, sha256, size, input_root, state) VALUES (?1,?2,?3,?4,?5,'pending')",
                        params![f.to_string_lossy(), np, h, *size as i64, root.to_string_lossy()],
                    )?;
                    (tx.last_insert_rowid(), false)
                }
            };
            let fh = if host_from == "folder" { folder_host(root, f) } else { None };
            jobs.push(FileJob { id, path: f.clone(), size: *size, folder_host: fh, folder_ip: folder_ip(root, f), records_hint: rc, repeat });
        }
        if closed.len() < all.len() {
            crate::store::set_meta(&tx, DETECTIONS_PENDING, NOT_FINISHED)?; // until they are loaded, whatever ends this run
        }
        tx.commit()?;
    }
    if !closed.is_empty() {
        plog(p, format!("WARNING: {} log file(s) cannot be opened and are left out: {}{}", closed.len(), closed.iter().take(5).cloned().collect::<Vec<_>>().join(", "), if closed.len() > 5 { ", …" } else { "" }));
        if closed.len() == all.len() {
            anyhow::bail!("None of the {} log files can be opened, first {}. Is an antivirus or another program holding them?", all.len(), closed[0]);
        }
    }
    if skipped > 0 {
        plog(p, format!("{skipped} file(s) are in the case already and have not changed: their events are not read again"));
    }
    if again > 0 {
        plog(p, format!("{again} file(s) were recorded by an analysis that stopped before it had read them: they are read now"));
    }
    if changed > 0 {
        plog(p, format!("{changed} file(s) changed since they were analysed (different SHA-256): they are read again"));
    }
    step_done(p, "hash", Some(format!("{} files hashed", all.len() - closed.len())));
    {
        let mut m = case.manifest.write();
        for (r, is_dir, fs) in &roots {
            m.inputs.push(InputRecord {
                path: r.to_string_lossy().into_owned(),
                kind: if *is_dir { "folder".into() } else { "file".into() },
                files: fs.len(),
                bytes: fs.iter().map(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).sum(),
                added: util::now_iso(),
            });
        }
    }
    case.save_manifest()?;

    phase(p, "rules");
    step_update(p, "rules", 0.0, Some("building the case rule set".into()));
    let mut sources: Vec<hayabusa::RuleSource> = Vec::new();
    let bundled_custom = dist.dir.join("soc-tool-rules");
    if bundled_custom.is_dir() {
        sources.push(hayabusa::RuleSource { kind: "soc-tool".into(), name: "soc-tool correlations".into(), path: bundled_custom });
    }
    for pk in &req.rule_packs {
        let pb = PathBuf::from(pk);
        let name = std::fs::read(pb.join("PACK.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v["name"].as_str().map(String::from)).unwrap_or_else(|| pb.file_name().unwrap_or_default().to_string_lossy().into_owned());
        sources.push(hayabusa::RuleSource { kind: "pack".into(), name, path: pb });
    }
    for d in &req.custom_rule_dirs {
        let pb = PathBuf::from(d);
        sources.push(hayabusa::RuleSource { kind: "custom".into(), name: pb.file_name().unwrap_or_default().to_string_lossy().into_owned(), path: pb });
    }
    if !req.ioc_files.is_empty() {
        let ioc_dir = case.dir.join("ioc-rules");
        let _ = std::fs::remove_dir_all(&ioc_dir);
        util::ensure_dir(&ioc_dir)?;
        for f in &req.ioc_files {
            let n = crate::ioc::generate_from_file(Path::new(f), &ioc_dir)?;
            plog(p, format!("IOC list {f}: generated {n} Sigma rule file(s)"));
        }
        sources.push(hayabusa::RuleSource { kind: "ioc".into(), name: "IOC list".into(), path: ioc_dir });
    }
    let rules_dir = case.dir.join("rules");
    let prepared = hayabusa::prepare_rules_dir(dist, &rules_dir, &sources, |f, d| step_update(p, "rules", f, Some(d.to_string())))?;
    for r in &prepared.reports {
        plog(
            p,
            format!(
                "Rules [{}] {}: {} file(s), {} converted from generic Sigma, {} rule file(s) added, {} duplicate(s) of built-in rules skipped, {} id(s) reassigned, {} not convertible",
                r.kind, r.name, r.files, r.converted, r.rules_written, r.duplicates_of_builtin, r.reassigned_ids, r.failed.len()
            ),
        );
    }
    {
        let db = case.db.lock();
        let tx = crate::store::begin(&db)?;
        tx.execute("DELETE FROM rule_sources", [])?;
        {
            let mut ins = tx.prepare("INSERT OR REPLACE INTO rule_sources(rule_id, kind, name, file) VALUES (?1,?2,?3,?4)")?;
            for (id, kind, name, file) in &prepared.sources {
                ins.execute(params![id, kind, name, file])?;
            }
        }
        crate::store::set_meta(&tx, "rule_source_reports", &serde_json::to_string(&prepared.reports)?)?;
        tx.commit()?;
    }
    plog(p, format!("Rule set ready: {} rule files, hash {}", prepared.rule_files, &prepared.rules_hash[..16]));
    if !prepared.blocked.is_empty() {
        let names: Vec<&str> = prepared.blocked.iter().take(5).map(|b| b.file.as_str()).collect();
        plog(p, format!("WARNING: {} rule file(s) could not be used and do not run: {}{} ({}). The analysis goes on without them.", prepared.blocked.len(), names.join(", "), if prepared.blocked.len() > 5 { ", ..." } else { "" }, prepared.blocked[0].reason));
    }
    {
        let mut m = case.manifest.write();
        m.hayabusa.version = dist.version.clone();
        m.hayabusa.exe_sha256 = dist.exe_sha256.clone();
        m.hayabusa.rules_commit = dist.rules_commit.clone();
        m.hayabusa.rule_files = prepared.rule_files;
        m.hayabusa.rules_hash = prepared.rules_hash.clone();
        m.hayabusa.blocked_rules = prepared.blocked.clone();
        m.hayabusa.options = req.options.clone();
        m.hayabusa.custom_rule_sources = sources.iter().map(|c| format!("[{}] {}", c.kind, c.path.to_string_lossy())).collect();
        m.hayabusa.ioc_sources = req.ioc_files.clone();
    }
    case.save_manifest()?;
    let rules_bytes: u64 = walkdir::WalkDir::new(&rules_dir).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()).map(|e| e.metadata().map(|m| m.len()).unwrap_or(0)).sum();
    step_done(p, "rules", Some(format!("{} rule files", prepared.rule_files)));

    phase(p, "scan");
    // Hayabusa runs in its own thread while records are parsed for the raw index.
    let hb_case = case.clone();
    let hb_dist = dist.clone();
    let hb_rules = rules_dir.clone();
    let hb_p = p.clone();
    let hb_opts = req.options.clone();
    let hb_roots: Vec<(PathBuf, bool, u64)> = roots.iter().map(|(r, d, fs)| (r.clone(), *d, fs.iter().map(|f| std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)).sum())).collect();
    let hb_total: u64 = hb_roots.iter().map(|r| r.2).sum::<u64>() + rules_bytes * hb_roots.len() as u64;
    step_update(p, "hayabusa", 0.0, Some("starting".into()));
    let hb_thread = std::thread::spawn(move || -> Result<(Vec<PathBuf>, Option<String>)> {
        let mut outs = Vec::new();
        let mut stopped: Option<String> = None;
        let work = hb_case.dir.join("hayabusa");
        let mut base_done = 0u64;
        for (i, (root, is_dir, root_bytes)) in hb_roots.iter().enumerate() {
            let out = work.join(format!("run-{}-{}.jsonl", chrono::Utc::now().format("%Y%m%dT%H%M%S"), i));
            hb_p.lock().hayabusa_state = format!("running {}/{}: {}", i + 1, hb_roots.len(), root.display());
            let started = util::now_iso();
            let spec = RunSpec { dist: &hb_dist, rules_dir: &hb_rules, input: root, input_is_dir: *is_dir, output: &out, work_dir: &work, options: &hb_opts };
            let io_p = hb_p.clone();
            let expect = root_bytes + rules_bytes;
            let base = base_done;
            // Hayabusa works in two phases: scanning (reads rules + EVTX; tracked by its read counter) and
            // post-processing (sorting, de-duplicating and writing the timeline, no reads). The second phase
            // is ~45% of its time, so it advances on elapsed time against the expected duration, and on bytes
            // written, whichever is further. Shares measured on real cases.
            const READ_SHARE: f64 = 0.55;
            let post_expected = (expect as f64 / 1e9 * 54.0).max(5.0);
            let read_done_at: Arc<Mutex<Option<std::time::Instant>>> = Arc::new(Mutex::new(None));
            let res = hayabusa::run(
                &spec,
                |l| {
                    if l.contains("Total") || l.contains("Saved") || l.contains("Elapsed") || l.contains("Error") {
                        plog(&hb_p, format!("hayabusa: {l}"));
                    }
                },
                move |read, written| {
                    let rf = (read.min(expect) as f64) / expect.max(1) as f64;
                    let (inner, what) = if rf < 0.985 {
                        (READ_SHARE * rf, format!("scanned {} of {}", human_bytes(read.min(expect)), human_bytes(expect)))
                    } else {
                        let t = *read_done_at.lock().get_or_insert_with(std::time::Instant::now);
                        let by_time = t.elapsed().as_secs_f64() / post_expected;
                        let by_bytes = written as f64 / (expect as f64 * 0.32).max(1.0);
                        let post = by_time.max(by_bytes).min(0.97);
                        (READ_SHARE + (1.0 - READ_SHARE) * post, if written > 1_000_000 { format!("writing timeline ({})", human_bytes(written)) } else { "sorting and de-duplicating detections".to_string() })
                    };
                    let frac = (base as f64 + inner * expect as f64) / hb_total.max(1) as f64;
                    step_update(&io_p, "hayabusa", frac, Some(what));
                },
            )?;
            base_done += root_bytes + rules_bytes;
            let (sha, rows) = if out.exists() {
                let rows = std::io::BufReader::new(std::fs::File::open(&out)?).lines().count();
                (util::sha256_file(&out)?, rows as i64)
            } else {
                (String::new(), 0)
            };
            {
                let db = hb_case.db.lock();
                db.execute(
                    "INSERT INTO hayabusa_runs(started, finished, args, exit_code, output_path, output_sha256, rows, stderr_tail, rule_parse_errors, rules_loaded) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![started, util::now_iso(), serde_json::to_string(&res.args)?, res.exit_code, out.to_string_lossy(), sha, rows, res.stderr_tail, res.rule_parse_errors as i64, res.rules_loaded.map(|x| x as i64)],
                )?;
            }
            if res.rule_parse_errors > 0 {
                plog(&hb_p, format!("WARNING: Hayabusa could not parse {} rule file(s); those rules did not run. See {}\\logs", res.rule_parse_errors, work.display()));
            }
            if res.exit_code != 0 {
                // it always ends with 0: something stopped it (an antivirus, no memory) or it gave up. What it has written is
                // loaded, but the case says that this is not everything
                let said = res.stderr_tail.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(|l| format!(" (\"{l}\")")).unwrap_or_default();
                let why = format!("Hayabusa stopped before it had finished (code {}) on {}{said}", res.exit_code, root.display());
                plog(&hb_p, format!("WARNING: {why}"));
                stopped.get_or_insert(why);
            }
            plog(&hb_p, format!("Hayabusa finished {}: {rows} detections", root.display()));
            if out.exists() {
                outs.push(out);
            }
        }
        hb_p.lock().hayabusa_state = "finished".into();
        step_done(&hb_p, "hayabusa", Some(if stopped.is_some() { "stopped early".into() } else { "finished".into() }));
        Ok((outs, stopped))
    });

    step_update(p, "parse", 0.0, Some("parsing records".into()));
    parse_all(case, &jobs, p)?;
    step_done(p, "parse", Some(format!("{} events", p.lock().events)));

    let (outs, stopped) = hb_thread.join().map_err(|_| anyhow::anyhow!("Hayabusa thread panicked"))??;

    phase(p, "alerts");
    load_alerts(case, &outs, p)?;
    crate::store::set_meta(&case.db.lock(), DETECTIONS_PENDING, stopped.as_deref().unwrap_or("0"))?;
    step_done(p, "alerts", Some(format!("{} detections", p.lock().alerts)));

    finish(case, p, req.skip_anomaly, total_bytes, calib_path)
}

/// Read the raw events of files an earlier analysis recorded but never read. The detections, marks and the timeline stay
/// exactly as they are; the detections are tied to their events, then links, connections and baseline rules are built.
fn events_inner(case: &Arc<Case>, p: &ProgressHandle, calib_path: Option<&Path>) -> Result<()> {
    phase(p, "enumerate");
    step_update(p, "enumerate", 0.1, Some("looking up the evidence files".into()));
    let known = known_file(&case.db.lock(), "1 = 1", &[])?;
    let mut want = Vec::new();
    for k in known {
        if !k.complete(case)? {
            want.push(k);
        }
    }
    if want.is_empty() {
        plog(p, "The events of every evidence file are in the case already");
    }
    let (here, gone): (Vec<_>, Vec<_>) = want.into_iter().partition(|k| Path::new(&k.path).is_file());
    if here.is_empty() && !gone.is_empty() {
        anyhow::bail!("The evidence is no longer at {}. Connect the drive or put the folder back, then try again.", gone[0].root.clone().unwrap_or_else(|| gone[0].path.clone()));
    }
    if !gone.is_empty() {
        plog(p, format!("{} evidence file(s) are no longer where they were and cannot be read (first: {})", gone.len(), gone[0].path));
    }
    let total_bytes: u64 = here.iter().map(|k| k.size.max(0) as u64).sum();
    {
        let calib = Calibration::load(calib_path);
        let mut g = p.lock();
        g.files_total = here.len() as u64;
        g.bytes_total = total_bytes;
        g.init_steps(&calib, total_bytes as f64 / 1e9, true);
    }
    step_done(p, "enumerate", Some(format!("{} files, {}", here.len(), human_bytes(total_bytes))));

    phase(p, "hash");
    step_update(p, "hash", 0.0, Some("checking that the evidence has not changed (SHA-256)".into()));
    let done = AtomicU64::new(0);
    let checked: Vec<(KnownFile, Result<(), String>, u64)> = here
        .into_par_iter()
        .map(|k| {
            let path = PathBuf::from(&k.path);
            let same = match util::sha256_file(&path) {
                Ok(h) if h == k.sha256 => Ok(()),
                Ok(_) if k.sha256.is_empty() => Err("could not be opened during the analysis, so Hayabusa has not seen it either: analyse the folder again".to_string()),
                // the detections came from another version of this file: its events would not belong to them
                Ok(_) => Err("changed since the analysis (another SHA-256): analyse the folder again to bring it up to date".to_string()),
                Err(e) => Err(format!("cannot be opened: {}", e.root_cause())),
            };
            let rc = evtx_record_count(&path).unwrap_or(0);
            let b = done.fetch_add(k.size.max(0) as u64, Ordering::Relaxed) + k.size.max(0) as u64;
            step_update(p, "hash", b as f64 / total_bytes.max(1) as f64, None);
            (k, same, rc)
        })
        .collect();
    let folder = case.manifest.read().host_from == "folder";
    let mut jobs = Vec::new();
    let mut differ = 0usize;
    {
        let db = case.db.lock();
        let tx = crate::store::begin(&db)?;
        for (k, same, rc) in checked {
            if let Err(why) = same {
                // named with its reason on the case page; the other files are read
                differ += 1;
                tx.execute("UPDATE files SET state='failed', error=?2 WHERE id=?1", params![k.id, why])?;
                continue;
            }
            purge_events(&tx, k.id)?;
            tx.execute("UPDATE files SET state='pending', error=NULL, records=0, parse_errors=0, host=NULL, first_ts=NULL, last_ts=NULL WHERE id=?1", params![k.id])?;
            let path = PathBuf::from(&k.path);
            let root = k.root.as_ref().map(PathBuf::from).unwrap_or_else(|| path.clone());
            jobs.push(FileJob { id: k.id, folder_host: if folder { folder_host(&root, &path) } else { None }, folder_ip: folder_ip(&root, &path), path, size: k.size.max(0) as u64, records_hint: rc, repeat: true });
        }
        tx.commit()?;
    }
    if differ > 0 {
        plog(p, format!("{differ} evidence file(s) changed since the analysis or cannot be opened, and were not read: the case page names them"));
    }
    step_done(p, "hash", Some(format!("{} files checked", jobs.len() + differ)));

    phase(p, "scan");
    step_update(p, "parse", 0.0, Some("parsing records".into()));
    parse_all(case, &jobs, p)?;
    step_done(p, "parse", Some(format!("{} events", p.lock().events)));
    // the detections were loaded in an earlier run: the database is cold, and the next steps look up every one of them
    step_update(p, "link", 0.01, Some("reading the case database".into()));
    crate::store::read_ahead(&case.dir.join("case.sqlite"));
    relink_alerts(case, p)?;
    finish(case, p, false, total_bytes, calib_path)
}

/// Detections loaded before the events were read: where a log's record numbers differ from its EventRecordIDs the event
/// behind a detection is known only now.
fn relink_alerts(case: &Arc<Case>, p: &ProgressHandle) -> Result<()> {
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    if !conn.query_row("SELECT EXISTS(SELECT 1 FROM erid_map)", [], |r| r.get::<_, bool>(0))? {
        return Ok(()); // the usual case: record numbers and EventRecordIDs are the same
    }
    let n = conn.execute(
        "UPDATE alerts SET uid = (SELECT m.uid FROM erid_map m WHERE m.file_id = alerts.file_id AND m.erid = alerts.record_id AND m.ts = alerts.ts)
         WHERE file_id IN (SELECT DISTINCT file_id FROM erid_map)
           AND EXISTS (SELECT 1 FROM erid_map m WHERE m.file_id = alerts.file_id AND m.erid = alerts.record_id AND m.ts = alerts.ts AND m.uid IS NOT alerts.uid)",
        [],
    )?;
    if n > 0 {
        plog(p, format!("{n} detection(s) tied to their event by EventRecordID and time"));
        rebuild_alert_docs(case, &conn)?;
        // the detections index keeps each detection's event too
        let _ = std::fs::write(crate::discover::root_dir(&case.dir).join("CURRENT"), "");
    }
    Ok(())
}

/// Write every detection of the database into the search index again.
fn rebuild_alert_docs(case: &Arc<Case>, conn: &rusqlite::Connection) -> Result<()> {
    let mut writer = case.index.writer()?;
    case.index.delete_alerts(&writer)?;
    let mut st = conn.prepare(
        "SELECT a.id, a.uid, a.file_id, a.host, a.users, a.ips, a.ts, a.rule_title, a.level, COALESCE(a.computer,''), COALESCE(a.channel,''), COALESCE(a.provider,''), a.event_id, a.record_id,
                a.mitre_tactics, a.mitre_tags, COALESCE(a.rule_id,''), a.details, f.all_fields FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id",
    )?;
    let list = |s: Option<String>| -> Vec<String> { s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default() };
    let json = |s: Option<String>| -> serde_json::Value { s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(serde_json::Value::Null) };
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let a = hayabusa::AlertRow {
            ts: r.get(6)?, rule_title: r.get(7)?, level: r.get(8)?, computer: r.get(9)?, channel: r.get(10)?, provider: r.get(11)?, event_id: r.get(12)?,
            record_id: r.get::<_, Option<i64>>(13)?.map(|x| x as u64), mitre_tactics: list(r.get(14)?), mitre_tags: list(r.get(15)?), other_tags: vec![], rule_author: String::new(), rule_created: String::new(),
            rule_modified: String::new(), status: String::new(), details: json(r.get(17)?), all_fields: json(r.get(18)?), rule_file: String::new(), rule_id: r.get(16)?, evtx_file: String::new(), raw: String::new(),
        };
        let (users, ips) = (list(r.get(4)?), list(r.get(5)?));
        writer.add_document(case.index.alert_doc(r.get(0)?, r.get(1)?, &a, &r.get::<_, String>(3)?, r.get(2)?, &users, &ips))?;
    }
    writer.commit()?;
    case.index.reload()
}

/// The steps after the events and detections are in the case: links, connections, baseline rules, statistics.
fn finish(case: &Arc<Case>, p: &ProgressHandle, skip_anomaly: bool, total_bytes: u64, calib_path: Option<&Path>) -> Result<()> {
    phase(p, "link");
    // The statistics SQLite plans with may be from before these events were in the case (tables that were empty then): it
    // would go through every process for every process. With current ones the joins use their indexes.
    step_update(p, "link", 0.03, Some("updating database statistics".into()));
    crate::store::open(&case.dir.join("case.sqlite"))?.execute_batch("PRAGMA analysis_limit=2000; ANALYZE;")?;
    step_update(p, "link", 0.05, Some("process ancestry, cross-host links, clock skew".into()));
    let link_expected = p.lock().steps.iter().find(|s| s.id == "link").map(|s| s.weight).unwrap_or(30.0);
    let lr = {
        let _creep = Creep::start(p, "link", 0.05, 0.85, link_expected * 0.8);
        crate::links::post_process(case, p)
    };
    lr?;
    step_update(p, "link", 0.85, Some("building the connection table".into()));
    let nconn = {
        let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
        crate::net::build_conns(&conn)?
    };
    plog(p, format!("Connections: {nconn} endpoint-to-endpoint records"));
    step_done(p, "link", Some(format!("{nconn} connections")));

    phase(p, "anomaly");
    if skip_anomaly {
        step_done(p, "anomaly", Some("skipped".into()));
    } else {
        let _one = case.anomaly_lock.lock();
        let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
        let sum = crate::anomaly::run(&conn, |f, d| step_update(p, "anomaly", f, Some(d.to_string())))?;
        plog(p, format!("Baseline rules: {} finding(s)", sum["written"]));
        step_done(p, "anomaly", Some(format!("{} findings", sum["written"])));
    }

    phase(p, "finalize");
    step_update(p, "finalize", 0.05, Some("summarising detections for the alert page".into()));
    crate::store::build_alert_groups(&crate::store::open(&case.dir.join("case.sqlite"))?)?;
    step_update(p, "finalize", 0.1, Some("updating database statistics".into()));
    crate::store::open(&case.dir.join("case.sqlite"))?.execute_batch("PRAGMA analysis_limit=2000; ANALYZE;")?;
    step_update(p, "finalize", 0.2, Some("compacting the database journal".into()));
    {
        let db_path = case.dir.join("case.sqlite");
        let before = crate::store::wal_bytes(&db_path);
        match crate::store::open(&db_path).and_then(|c| crate::store::compact_wal(&c, 10_000)) {
            Ok((0, _, _)) => plog(p, format!("Database journal compacted ({} MB folded back)", before >> 20)),
            Ok(_) => plog(p, "Database journal: a page was still reading; it is compacted the next time the case is opened".to_string()),
            Err(e) => plog(p, format!("Database journal not compacted: {e:#}")),
        }
    }
    step_update(p, "finalize", 0.3, Some("reloading the search index".into()));
    case.index.reload()?;
    case.save_manifest()?;
    crate::store::set_meta(&case.db.lock(), "finish_pending", "0")?;
    step_done(p, "finalize", None);
    if let Some(cp) = calib_path {
        let mut cal = Calibration::load(Some(cp));
        let steps = p.lock().steps.clone();
        cal.learn(&steps, total_bytes as f64 / 1e9);
        let _ = std::fs::write(cp, serde_json::to_vec_pretty(&cal).unwrap_or_default());
    }
    plog(p, "Case ready");
    Ok(())
}

/// Moves a step forward on elapsed time while a long call without its own progress runs (dropped = stops).
struct Creep {
    run: Arc<std::sync::atomic::AtomicBool>,
    th: Option<std::thread::JoinHandle<()>>,
}
impl Creep {
    fn start(p: &ProgressHandle, id: &'static str, from: f64, to: f64, expected_secs: f64) -> Self {
        let run = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (p2, r2) = (p.clone(), run.clone());
        let th = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while r2.load(Ordering::Relaxed) {
                let f = (t0.elapsed().as_secs_f64() / expected_secs.max(1.0)).min(0.97);
                step_update(&p2, id, from + (to - from) * f, None);
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        });
        Self { run, th: Some(th) }
    }
}
impl Drop for Creep {
    fn drop(&mut self) {
        self.run.store(false, Ordering::Relaxed);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

pub fn human_bytes(b: u64) -> String {
    let f = b as f64;
    if f >= 1e9 {
        format!("{:.2} GB", f / 1e9)
    } else if f >= 1e6 {
        format!("{:.1} MB", f / 1e6)
    } else {
        format!("{:.0} KB", f / 1e3)
    }
}

enum Msg {
    Batch(Vec<(NormEvent, Extracted)>),
    Remap { file_id: i64, rows: Vec<(i64, i64, i64)> },
    FileDone { id: i64, records: u64, errors: u64, first: Option<i64>, last: Option<i64>, host: String, host_source: String, channel: String, folder_ip: Option<String> },
}

fn parse_all(case: &Arc<Case>, jobs: &[FileJob], p: &ProgressHandle) -> Result<()> {
    let writer = RwLock::new(case.index.writer()?);
    for j in jobs.iter().filter(|j| j.repeat) {
        case.index.delete_events_of(&writer.read(), j.id)?;
    }
    let failures: Mutex<Vec<(i64, String)>> = Mutex::new(Vec::new());
    let (tx, rx) = crossbeam_channel::bounded::<Msg>(64);
    let db_case = case.clone();
    let db_p = p.clone();
    let db_thread = std::thread::spawn(move || db_writer(&db_case, rx, &db_p));
    let offsets = { crate::store::host_offsets(&case.db.lock())? };
    let _ = offsets; // offsets are applied at query time, never written into stored timestamps

    let docs_since_commit = AtomicU64::new(0);
    jobs.par_iter().for_each(|job| {
        let r = parse_file(case, job, &writer, &tx, p, &docs_since_commit);
        if let Err(e) = r {
            plog(p, format!("Parse error in {}: {e:#}", job.path.display()));
            failures.lock().push((job.id, format!("{e:#}")));
            p.lock().bytes_done += job.size / 2; // unknown share was credited; keep the bar moving
        }
        {
            let (done, total) = {
                let mut g = p.lock();
                g.files_done += 1;
                (g.bytes_done, g.bytes_total)
            };
            let _ = (done, total);
        }
        if docs_since_commit.load(Ordering::Relaxed) > 2_000_000 {
            docs_since_commit.store(0, Ordering::Relaxed);
            if let Some(mut w) = writer.try_write() {
                let _ = w.commit();
                let _ = case.index.reload();
            }
        }
    });
    drop(tx);
    db_thread.join().map_err(|_| anyhow::anyhow!("database writer panicked"))??;
    writer.write().commit()?;
    case.index.reload()?;
    // only now are the events of these files safely in the case (database and index)
    let failures: HashMap<i64, String> = failures.into_inner().into_iter().collect();
    let db = case.db.lock();
    let tx = crate::store::begin(&db)?;
    for j in jobs {
        let e = failures.get(&j.id);
        tx.execute("UPDATE files SET state=?2, error=?3 WHERE id=?1", params![j.id, if e.is_some() { "failed" } else { "done" }, e])?;
    }
    // links, connections and baseline rules still have to be built from them (cleared at the end of `finish`)
    crate::store::set_meta(&tx, "finish_pending", "1")?;
    tx.commit()?;
    Ok(())
}

fn parse_file(
    case: &Arc<Case>,
    job: &FileJob,
    writer: &RwLock<tantivy::IndexWriter>,
    tx: &crossbeam_channel::Sender<Msg>,
    p: &ProgressHandle,
    docs: &AtomicU64,
) -> Result<()> {
    // File::open is read-only: the original evidence is never modified.
    let mut parser = evtx::EvtxParser::from_path(&job.path)
        .with_context(|| format!("open {}", job.path.display()))?
        .with_configuration(evtx::ParserSettings::new().num_threads(0));
    let mut batch = Vec::with_capacity(2000);
    let (mut n, mut errs) = (0u64, 0u64);
    let (mut first, mut last): (Option<i64>, Option<i64>) = (None, None);
    let mut host_counts: HashMap<String, u64> = HashMap::new();
    let mut channel = String::new();
    let mut remap: Vec<(i64, i64, i64)> = Vec::new();
    let mut credited = 0u64;
    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                errs += 1;
                continue;
            }
        };
        // Time and record number exactly as Hayabusa reports them: <TimeCreated SystemTime> and
        // <EventRecordID>. The record header's own timestamp/number can differ (exported, re-saved or
        // merged logs), and merged logs can repeat an EventRecordID inside one file.
        let ts = rec
            .data
            .pointer("/Event/System/TimeCreated/#attributes/SystemTime")
            .and_then(|v| v.as_str())
            .and_then(util::parse_iso_micros)
            .unwrap_or_else(|| rec.timestamp.timestamp_micros());
        let header_id = rec.event_record_id;
        let erid = rec
            .data
            .pointer("/Event/System/EventRecordID")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())).or_else(|| v.get("#text").and_then(|t| t.as_u64())))
            .unwrap_or(header_id);
        let mut e = extract::normalize(&rec.data, job.id, erid, ts, job.folder_host.as_deref());
        // uid from the header number: unique within the file even when EventRecordIDs repeat
        e.uid = util::make_uid(job.id, header_id);
        if erid != header_id {
            remap.push((erid as i64, ts, e.uid));
        }
        if let Some(fh) = &job.folder_host {
            e.host = fh.clone();
        }
        if channel.is_empty() {
            channel = e.channel.clone();
        }
        *host_counts.entry(e.host.clone()).or_default() += 1;
        // Ignore zero/placeholder timestamps (1601 epoch) when computing the file's time range.
        if ts > 315_532_800_000_000 {
            first = Some(first.map_or(ts, |f: i64| f.min(ts)));
            last = Some(last.map_or(ts, |l: i64| l.max(ts)));
        }
        let x = extract::extract(&e);
        let users: Vec<String> = x.entities.iter().filter(|en| en.kind == "user").map(|en| en.label.clone()).collect();
        let ips: Vec<String> = x.entities.iter().filter(|en| en.kind == "ip").map(|en| en.key.clone()).collect();
        let doc = case.index.event_doc(&e, &rec.data, &users, &ips);
        writer.read().add_document(doc)?;
        n += 1;
        batch.push((e, x));
        if batch.len() >= 2000 {
            tx.send(Msg::Batch(std::mem::take(&mut batch)))?;
            // in-file progress: share of this file's records (from its chunk headers) parsed so far
            let est = if job.records_hint > 0 { ((n as f64 / job.records_hint as f64).min(1.0) * job.size as f64) as u64 } else { 0 };
            let add = est.saturating_sub(credited);
            credited += add;
            let (done, total) = {
                let mut g = p.lock();
                g.events += 2000;
                g.bytes_done += add;
                (g.bytes_done, g.bytes_total)
            };
            step_update(p, "parse", done as f64 / total.max(1) as f64, None);
        }
    }
    let rem = batch.len() as u64;
    if !batch.is_empty() {
        tx.send(Msg::Batch(batch))?;
    }
    p.lock().events += rem;
    docs.fetch_add(n, Ordering::Relaxed);
    let (host, host_source) = if let Some(fh) = &job.folder_host {
        (fh.clone(), "folder name".to_string())
    } else {
        (host_counts.into_iter().max_by_key(|(_, c)| *c).map(|(h, _)| h).unwrap_or_else(|| "UNKNOWN".into()), "Computer field".to_string())
    };
    if !remap.is_empty() {
        tx.send(Msg::Remap { file_id: job.id, rows: remap })?;
    }
    let (done, total) = {
        let mut g = p.lock();
        g.bytes_done += job.size.saturating_sub(credited);
        (g.bytes_done, g.bytes_total)
    };
    step_update(p, "parse", done as f64 / total.max(1) as f64, None);
    tx.send(Msg::FileDone { id: job.id, records: n, errors: errs, first, last, host, host_source, channel, folder_ip: job.folder_ip.clone() })?;
    Ok(())
}

struct EntAgg {
    id: i64,
    label: String,
    host: Option<String>,
    first: i64,
    last: i64,
    count: i64,
}

fn db_writer(case: &Arc<Case>, rx: crossbeam_channel::Receiver<Msg>, p: &ProgressHandle) -> Result<()> {
    // Own connection so API reads are never blocked by ingest writes.
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    let mut ents: HashMap<(String, String), EntAgg> = HashMap::new();
    {
        let mut st = conn.prepare("SELECT id, kind, key, label, host, first_ts, last_ts, count FROM entities")?;
        let rows = st.query_map([], |r| {
            Ok(((r.get::<_, String>(1)?, r.get::<_, String>(2)?), EntAgg { id: r.get(0)?, label: r.get(3)?, host: r.get(4)?, first: r.get::<_, Option<i64>>(5)?.unwrap_or(i64::MAX), last: r.get::<_, Option<i64>>(6)?.unwrap_or(i64::MIN), count: r.get(7)? }))
        })?;
        for r in rows {
            let (k, v) = r?;
            ents.insert(k, v);
        }
    }
    let mut next_id: i64 = conn.query_row("SELECT COALESCE(MAX(id),0)+1 FROM entities", [], |r| r.get(0))?;
    let mut ent_id = |ents: &mut HashMap<(String, String), EntAgg>, e: &EntRef, ts: i64, host: &str| -> i64 {
        let k = (e.kind.to_string(), e.key.clone());
        let a = ents.entry(k).or_insert_with(|| {
            let id = next_id;
            next_id += 1;
            EntAgg { id, label: e.label.clone(), host: if e.kind == "host" { None } else { Some(host.to_string()) }, first: ts, last: ts, count: 0 }
        });
        a.first = a.first.min(ts);
        a.last = a.last.max(ts);
        a.count += 1;
        if e.kind == "host" && a.label.len() < e.label.len() {
            a.label = e.label.clone(); // prefer the FQDN
        }
        a.id
    };
    for msg in rx {
        case.give_way();
        match msg {
            Msg::Batch(items) => {
                let tx = crate::store::begin(&conn)?;
                {
                    let mut ins_edge = tx.prepare_cached("INSERT INTO edges(kind, src, dst, ts, uid, host, event_id, channel, user, ip, logon_type, label) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
                    let mut ins_ke = tx.prepare_cached("INSERT OR REPLACE INTO key_events(uid, ts, host, event_id, channel, kind, user, ip, workstation, logon_type, logon_id, target_server, process_guid, image, cmdline, service, extra, record_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)")?;
                    let mut ins_proc = tx.prepare_cached("INSERT OR IGNORE INTO processes(pkey, uid, host, guid, pid, parent_key, parent_guid, ppid, image, cmdline, parent_image, user, logon_id, integrity, hashes, ts, source) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)")?;
                    let mut ins_net = tx.prepare_cached("INSERT INTO net_conns(uid, host, process_guid, image, src_ip, src_port, dst_ip, dst_port, dst_host, protocol, initiated, ts) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
                    let mut ins_hip = tx.prepare_cached("INSERT OR IGNORE INTO host_ips(host, ip, evidence_uid, source) VALUES (?1,?2,?3,?4)")?;
                    let mut ins_tc = tx.prepare_cached("INSERT OR IGNORE INTO time_changes(uid, host, ts, old_time, new_time, source) VALUES (?1,?2,?3,?4,?5,?6)")?;
                    for (e, x) in &items {
                        for en in &x.entities {
                            ent_id(&mut ents, en, e.ts, &e.host);
                        }
                        for ed in &x.edges {
                            let s = ent_id(&mut ents, &ed.src, e.ts, &e.host);
                            let d = ent_id(&mut ents, &ed.dst, e.ts, &e.host);
                            ins_edge.execute(params![ed.kind, s, d, e.ts, e.uid, e.host, e.event_id, e.channel, ed.user, ed.ip, ed.logon_type, ed.label])?;
                        }
                        if let Some(k) = &x.key_event {
                            ins_ke.execute(params![e.uid, e.ts, e.host, e.event_id, e.channel, k.kind, k.user, k.ip, k.workstation, k.logon_type, k.logon_id, k.target_server, k.process_guid, k.image, k.cmdline, k.service, k.extra, e.record_id as i64])?;
                        }
                        if let Some(pr) = &x.process {
                            ins_proc.execute(params![pr.pkey, e.uid, e.host, pr.guid, pr.pid, pr.parent_key, pr.parent_guid, pr.ppid, pr.image, pr.cmdline, pr.parent_image, pr.user, pr.logon_id, pr.integrity, pr.hashes, e.ts, pr.source])?;
                        }
                        if let Some(n) = &x.netconn {
                            ins_net.execute(params![e.uid, e.host, n.process_guid, n.image, n.src_ip, n.src_port, n.dst_ip, n.dst_port, n.dst_host, n.protocol, n.initiated, e.ts])?;
                        }
                        for (h, ip, src) in &x.host_ips {
                            ins_hip.execute(params![h, ip, e.uid, src])?;
                        }
                        if let Some((o, n, src)) = &x.time_change {
                            ins_tc.execute(params![e.uid, e.host, e.ts, o, n, src])?;
                        }
                    }
                }
                tx.commit()?;
            }
            Msg::Remap { file_id, rows } => {
                let tx = crate::store::begin(&conn)?;
                {
                    let mut ins = tx.prepare_cached("INSERT INTO erid_map(file_id, erid, ts, uid) VALUES (?1,?2,?3,?4)")?;
                    for (erid, ts, uid) in rows {
                        ins.execute(params![file_id, erid, ts, uid])?;
                    }
                }
                tx.commit()?;
            }
            Msg::FileDone { id, records, errors, first, last, host, host_source, channel, folder_ip } => {
                conn.execute(
                    "UPDATE files SET records=?2, parse_errors=?3, first_ts=?4, last_ts=?5, host=?6, host_source=?7, channel=?8 WHERE id=?1",
                    params![id, records as i64, errors as i64, first, last, host, host_source, channel],
                )?;
                if let Some(ip) = folder_ip {
                    if records > 0 && host != "UNKNOWN" {
                        conn.execute("INSERT OR IGNORE INTO host_ips(host, ip, evidence_uid, source) VALUES (?1, ?2, NULL, 'evidence folder name')", params![host, ip])?;
                    }
                }
            }
        }
    }
    plog(p, format!("Writing {} entities", ents.len()));
    let tx = crate::store::begin(&conn)?;
    {
        let mut up = tx.prepare("INSERT INTO entities(id, kind, key, label, host, first_ts, last_ts, count) VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(kind,key) DO UPDATE SET label=excluded.label, first_ts=excluded.first_ts, last_ts=excluded.last_ts, count=excluded.count")?;
        for ((kind, key), a) in &ents {
            up.execute(params![a.id, kind, key, a.label, a.host, a.first, a.last, a.count])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn load_alerts(case: &Arc<Case>, outs: &[PathBuf], p: &ProgressHandle) -> Result<()> {
    let conn = crate::store::open(&case.dir.join("case.sqlite"))?;
    let mut file_ids: HashMap<String, (i64, String)> = HashMap::new();
    {
        let mut st = conn.prepare("SELECT norm_path, id, COALESCE(host,'') FROM files")?;
        for r in st.query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get::<_, i64>(1)?, r.get::<_, String>(2)?))))? {
            let (k, v) = r?;
            file_ids.insert(k, v);
        }
    }
    let host_from_folder = case.manifest.read().host_from == "folder";
    let run_ids: HashMap<String, i64> = {
        let mut st = conn.prepare("SELECT output_path, id FROM hayabusa_runs")?;
        let m = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?.collect::<Result<_, _>>()?;
        m
    };
    let rule_src: HashMap<String, (String, String)> = {
        let mut st = conn.prepare("SELECT rule_id, kind, name FROM rule_sources")?;
        let m = st.query_map([], |r| Ok((r.get::<_, String>(0)?.to_ascii_lowercase(), (r.get::<_, String>(1)?, r.get::<_, String>(2)?))))?.collect::<Result<_, _>>()?;
        m
    };
    let total_bytes: u64 = outs.iter().map(|o| std::fs::metadata(o).map(|m| m.len()).unwrap_or(0)).sum::<u64>().max(1);
    let mut read_bytes = 0u64;
    step_update(p, "alerts", 0.0, Some(format!("{} of Hayabusa output", human_bytes(total_bytes))));
    // an analysis that ended between the two commits left detections in the database that the search does not know
    let in_db: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
    if in_db > 0 && case.index.alert_count()? as i64 != in_db {
        rebuild_alert_docs(case, &conn)?;
    }
    // the same evidence analysed again (with more rules, or after an interrupted run): detections that are in the case
    // already are not added a second time, so counts stay true and marks keep pointing at them
    let mut have: HashMap<u64, u32> = if in_db > 0 { known_detections(&conn)? } else { HashMap::new() };
    let mut dups = 0u64;
    let writer = case.index.writer()?;
    let mut total = 0u64;
    let mut unmapped = 0u64;
    // Cases from older builds keep each line in alerts.raw_line too; new cases only point into the file.
    // and keep the event fields in the alerts row; new cases keep them in alert_fields.
    let keep_raw_line = crate::store::has_column(&conn, "alerts", "raw_line")?;
    let fields_in_alerts = crate::store::has_column(&conn, "alerts", "all_fields")?;
    let mut extra_cols = String::new();
    if fields_in_alerts {
        extra_cols.push_str(", all_fields");
    }
    if keep_raw_line {
        extra_cols.push_str(", raw_line");
    }
    let n_params = 33 + fields_in_alerts as usize + keep_raw_line as usize;
    let insert_sql = format!(
        "INSERT INTO alerts(uid, file_id, record_id, ts, host, computer, channel, provider, event_id, rule_id, rule_title, level, level_num, rule_file, rule_status, rule_author, rule_created, rule_modified, mitre_tactics, mitre_tags, other_tags, details, evtx_file, is_correlation, process_guid, users, ips, run_id, raw_off, raw_len, raw_sha256, source, source_name{extra_cols}) VALUES ({})",
        (1..=n_params).map(|i| format!("?{i}")).collect::<Vec<_>>().join(","),
    );
    for out in outs {
        let run_id = run_ids.get(&out.to_string_lossy().into_owned()).copied();
        let dups_before = dups;
        let mut f = std::io::BufReader::new(std::fs::File::open(out)?);
        // Hundreds of thousands of detections take minutes, and nobody else can write meanwhile: every few seconds what is loaded
        // is kept and the analyst's marks get their turn. When it ends in the middle the case says that detections are missing
        // (DETECTIONS_PENDING), and the next analysis adds the others.
        let mut tx = crate::store::begin(&conn)?;
        let mut since = std::time::Instant::now();
        {
            let mut ins = conn.prepare_cached(&insert_sql)?;
            let mut ins_fields = conn.prepare_cached("INSERT INTO alert_fields(id, all_fields) VALUES (?1, ?2)")?;
            let mut buf: Vec<u8> = Vec::with_capacity(4096);
            let mut offset: u64 = 0;
            loop {
                buf.clear();
                let n = std::io::BufRead::read_until(&mut f, b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                if since.elapsed().as_millis() >= 2500 {
                    tx.commit()?;
                    case.give_way();
                    tx = crate::store::begin(&conn)?;
                    since = std::time::Instant::now();
                }
                // exact byte position of this line in Hayabusa's output (without its line ending)
                let line_off = offset;
                offset += n as u64;
                read_bytes += n as u64;
                let mut end = buf.len();
                while end > 0 && (buf[end - 1] == b'\n' || buf[end - 1] == b'\r') {
                    end -= 1;
                }
                let line = std::str::from_utf8(&buf[..end]).with_context(|| format!("Hayabusa output line {} is not UTF-8", total + 1))?;
                if line.trim().is_empty() {
                    continue;
                }
                let a = hayabusa::parse_row(line).with_context(|| format!("parse Hayabusa output line {}", total + 1))?;
                let fid = file_ids.get(&util::norm_path(Path::new(&a.evtx_file))).cloned();
                if !have.is_empty() {
                    let af = if a.record_id.is_none() { a.all_fields.to_string() } else { String::new() };
                    if let Some(n) = have.get_mut(&detection_key(fid.as_ref().map(|x| x.0), a.record_id.map(|r| r as i64), a.ts, &a.rule_id, &a.rule_title, &a.computer, &af)).filter(|n| **n > 0) {
                        *n -= 1;
                        dups += 1;
                        continue;
                    }
                }
                if fid.is_none() && !a.evtx_file.is_empty() {
                    unmapped += 1;
                }
                let host = match (&fid, host_from_folder) {
                    (Some((_, h)), true) if !h.is_empty() => h.clone(),
                    _ => util::host_key(&a.computer),
                };
                let uid = match (&fid, a.record_id) {
                    (Some((id, _)), Some(r)) => Some(resolve_uid(&conn, *id, r, a.ts)?),
                    _ => None,
                };
                let users = alert_users(&a.all_fields);
                let ips = alert_ips(&a.all_fields);
                let (src_kind, src_name) = match rule_src.get(&a.rule_id.to_ascii_lowercase()) {
                    Some((k, n)) => (k.as_str(), Some(n.as_str())),
                    None => ("hayabusa", None),
                };
                let pg = a.all_fields.get("ProcessGuid").and_then(|v| v.as_str()).map(|s| s.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase());
                let (tactics, tags, other) = (serde_json::to_string(&a.mitre_tactics)?, serde_json::to_string(&a.mitre_tags)?, serde_json::to_string(&a.other_tags)?);
                let (details, all_fields) = (a.details.to_string(), a.all_fields.to_string());
                let (users_j, ips_j) = (serde_json::to_string(&users)?, serde_json::to_string(&ips)?);
                let (rid, lvl) = (a.record_id.map(|r| r as i64), crate::level_num(&a.level));
                let (fid_v, corr, raw_len, hash) = (fid.as_ref().map(|x| x.0), a.is_correlation() as i64, end as i64, hayabusa::raw_hash(line));
                let off = line_off as i64;
                let mut vals: Vec<&dyn rusqlite::ToSql> = vec![
                    &uid, &fid_v, &rid, &a.ts, &host, &a.computer, &a.channel, &a.provider, &a.event_id,
                    &a.rule_id, &a.rule_title, &a.level, &lvl, &a.rule_file, &a.status, &a.rule_author, &a.rule_created, &a.rule_modified,
                    &tactics, &tags, &other, &details, &a.evtx_file, &corr, &pg,
                    &users_j, &ips_j, &run_id, &off, &raw_len, &hash, &src_kind, &src_name,
                ];
                if fields_in_alerts {
                    vals.push(&all_fields);
                }
                if keep_raw_line {
                    vals.push(&line);
                }
                ins.execute(rusqlite::params_from_iter(vals))?;
                let aid = conn.last_insert_rowid();
                if !fields_in_alerts {
                    ins_fields.execute(params![aid, all_fields])?;
                }
                writer.add_document(case.index.alert_doc(aid, uid, &a, &host, fid.as_ref().map(|x| x.0), &users, &ips))?;
                total += 1;
                if total % 5000 == 0 {
                    p.lock().alerts = total;
                    step_update(p, "alerts", 0.45 * read_bytes as f64 / total_bytes as f64, Some(format!("{total} detections loaded")));
                }
            }
        }
        if let Some(id) = run_id {
            tx.execute("UPDATE hayabusa_runs SET duplicates = ?2 WHERE id = ?1", params![id, (dups - dups_before) as i64])?;
        }
        tx.commit()?;
    }
    // committing the search index takes longer than reading: advance on time while it runs
    let commit_expected = (total_bytes as f64 / 1e9 * 62.0).max(2.0);
    let ticking = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let tick = {
        let (p2, run) = (p.clone(), ticking.clone());
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while run.load(Ordering::Relaxed) {
                let f = (t0.elapsed().as_secs_f64() / commit_expected).min(0.97);
                step_update(&p2, "alerts", 0.45 + 0.55 * f, Some("writing the detection search index".into()));
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        })
    };
    let mut writer = writer;
    let cr = writer.commit();
    ticking.store(false, Ordering::Relaxed);
    let _ = tick.join();
    cr?;
    p.lock().alerts = total;
    plog(p, format!("Loaded {total} Hayabusa detections ({unmapped} could not be mapped to an input file{})", if dups > 0 { format!("; {dups} were in the case already") } else { String::new() }));
    Ok(())
}

/// What makes two Hayabusa rows the same detection: the same rule on the same record. A correlation has no record: the rule
/// of the same title at the same time with the same values (its ID does not count: Hayabusa gives the rules behind a
/// correlation a new random ID in every run).
fn detection_key(file_id: Option<i64>, record_id: Option<i64>, ts: i64, rule_id: &str, title: &str, computer: &str, correlation_fields: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let rule = if record_id.is_some() { rule_id } else { "" };
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (file_id, record_id, ts, rule, title, computer, correlation_fields).hash(&mut h);
    h.finish()
}
fn known_detections(c: &rusqlite::Connection) -> Result<HashMap<u64, u32>> {
    let mut m: HashMap<u64, u32> = HashMap::new();
    let mut st = c.prepare("SELECT a.file_id, a.record_id, a.ts, COALESCE(a.rule_id,''), a.rule_title, COALESCE(a.computer,''), CASE WHEN a.record_id IS NULL THEN COALESCE(f.all_fields,'null') ELSE '' END FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id AND a.record_id IS NULL")?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        let (rule, title, comp, af): (String, String, String, String) = (r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?);
        *m.entry(detection_key(r.get(0)?, r.get(1)?, r.get(2)?, &rule, &title, &comp, &af)).or_default() += 1;
    }
    Ok(m)
}

/// Event uid for a Hayabusa row (file, EventRecordID, timestamp). Normally the record header number equals
/// EventRecordID; where it does not, erid_map holds the mapping and the timestamp picks the record.
pub fn resolve_uid(c: &rusqlite::Connection, file_id: i64, erid: u64, ts: i64) -> Result<i64> {
    let mut st = c.prepare_cached("SELECT ts, uid FROM erid_map WHERE file_id = ?1 AND erid = ?2")?;
    let cands: Vec<(i64, i64)> = st.query_map(params![file_id, erid as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    if let Some((_, uid)) = cands.iter().find(|(t, _)| *t == ts) {
        return Ok(*uid);
    }
    Ok(util::make_uid(file_id, erid))
}

pub fn alert_users_pub(af: &serde_json::Value) -> Vec<String> {
    alert_users(af)
}
pub fn alert_ips_pub(af: &serde_json::Value) -> Vec<String> {
    alert_ips(af)
}

fn alert_users(af: &serde_json::Value) -> Vec<String> {
    let mut v = Vec::new();
    for (uk, dk) in [("TargetUserName", "TargetDomainName"), ("SubjectUserName", "SubjectDomainName"), ("User", ""), ("AccountName", "")] {
        if let Some(u) = af.get(uk).and_then(|x| x.as_str()) {
            if !util::is_empty_value(u) && !extract::is_system_account(u) && !u.trim().ends_with('$') {
                let d = if dk.is_empty() { "" } else { af.get(dk).and_then(|x| x.as_str()).unwrap_or("") };
                v.push(extract::user_ent(d, u).label);
            }
        }
    }
    v.sort();
    v.dedup();
    v
}
fn alert_ips(af: &serde_json::Value) -> Vec<String> {
    let mut v = Vec::new();
    for k in ["IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "ClientAddress", "Address", "Param3"] {
        if let Some(ip) = af.get(k).and_then(|x| x.as_str()) {
            if util::is_useful_ip(ip) {
                v.push(util::clean_ip(ip));
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::{check_inputs, detection_key, health, DETECTIONS_PENDING};
    use serde_json::{json, Value};

    /// An analysis that ended before Hayabusa's detections were loaded left a case that looked like logs without findings, and
    /// "Read the events now" took the last hint away.
    #[test]
    fn a_case_without_detections_says_why() {
        let dir = std::env::temp_dir().join(format!("soc-no-detections-{}.case", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let case = crate::case::Case::create(&dir, "x").unwrap();
        let sql = |q: &str| case.db.lock().execute(q, []).map(|_| ()).unwrap();
        let why = || health(&case).unwrap()["no_detections"].clone();
        assert_eq!(why(), Value::Null, "nothing was analysed yet");
        sql("INSERT INTO files(path, norm_path, sha256, size, input_root, state, records, host) VALUES ('C:\\ev\\a.evtx', 'a', 'x', 1, 'C:\\ev', 'done', 5, 'H')");
        assert!(why().as_str().unwrap().contains("before all detections were in the case"), "an older case, its events read afterwards: Hayabusa never ran");
        sql("INSERT INTO hayabusa_runs(exit_code, rows) VALUES (0, 0)");
        assert_eq!(why(), Value::Null, "it ran to its end and found nothing");
        let set = |v: &str| crate::store::set_meta(&case.db.lock(), DETECTIONS_PENDING, v).unwrap();
        set("Hayabusa stopped before it had finished (code 1) on C:\\ev");
        sql("INSERT INTO alerts(ts, host, level_num, level, rule_title, raw_sha256) VALUES (1, 'H', 4, 'high', 'T', '')");
        assert!(why().as_str().unwrap().contains("code 1"), "also when some detections are there");
        assert_eq!(health(&case).unwrap()["roots"], json!(["C:\\ev"]));
        set("0");
        assert_eq!(why(), Value::Null);
        drop(case);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_same_detection_in_a_second_run() {
        let rec = |rule: &str, id: i64| detection_key(Some(1), Some(id), 5, rule, "Title", "HOST", "");
        assert_eq!(rec("a", 7), rec("a", 7));
        assert_ne!(rec("a", 7), rec("b", 7), "two rules on one record are two detections");
        assert_ne!(rec("a", 7), rec("a", 8), "one rule on two records too");
        // a correlation: the ID of its rule is another one in every run
        let cor = |rule: &str, fields: &str| detection_key(None, None, 5, rule, "Title", "HOST", fields);
        assert_eq!(cor("a282deb1", r#"{"Count":6}"#), cor("a8965a7c", r#"{"Count":6}"#));
        assert_ne!(cor("a282deb1", r#"{"Count":6}"#), cor("a282deb1", r#"{"Count":2}"#));
    }

    #[test]
    fn evidence_folder_must_not_contain_the_case() {
        let base = std::env::temp_dir().join(format!("soc-check-inputs-{}", std::process::id()));
        let evidence = base.join("all evtx");
        let inside = evidence.join("new.case");
        let outside = base.join("Example.case");
        let live = outside.join("evidence").join("live");
        for d in [&inside, &live] {
            std::fs::create_dir_all(d).unwrap();
        }
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        // the case inside the evidence folder is refused, also when the path is typed with / and a trailing slash
        assert!(check_inputs(&inside, &[s(&evidence)]).is_err());
        assert!(check_inputs(&inside, &[s(&evidence).replace('\\', "/") + "/"]).is_err());
        // a case next to the evidence is fine, and so are inputs inside the case (live collection)
        assert!(check_inputs(&outside, &[s(&evidence)]).is_ok());
        assert!(check_inputs(&outside, &[s(&live)]).is_ok());
        // a sibling whose name only starts the same is not "inside"
        let similar = base.join("all evtx 2").join("x.case");
        std::fs::create_dir_all(&similar).unwrap();
        assert!(check_inputs(&similar, &[s(&evidence)]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
