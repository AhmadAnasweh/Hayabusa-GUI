//! Runs the bundled Hayabusa binary and loads its JSONL output verbatim.
//! The tool never adds, removes or alters a detection: every alert row in the case database is one
//! Hayabusa output line, and `raw_line` keeps that line byte-for-byte.

use crate::util::{self, sha256_bytes};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const HAYABUSA_EXE_SHA256: &str = "b73e41ca75f1f79348550242cd02a9d37207240cd72b1256549ee704969bf403";

#[derive(Clone, Debug, Serialize)]
pub struct HayabusaDist {
    pub dir: PathBuf,
    pub exe: PathBuf,
    pub exe_sha256: String,
    pub version: String,
    pub rules_commit: String,
}

impl HayabusaDist {
    /// Validate a Hayabusa distribution directory (exe + rules + config).
    pub fn open(dir: &Path) -> Result<Self> {
        let exe = dir.join(crate::HAYABUSA_EXE_NAME);
        if !exe.exists() {
            bail!("Hayabusa binary not found at {}", exe.display());
        }
        let sha = util::sha256_file(&exe)?;
        if sha != HAYABUSA_EXE_SHA256 {
            bail!(
                "Hayabusa binary hash mismatch: expected {HAYABUSA_EXE_SHA256}, found {sha}. Refusing to run an unverified binary."
            );
        }
        for sub in ["rules", "config"] {
            if !dir.join(sub).is_dir() {
                bail!("Hayabusa distribution is missing its {sub} folder ({})", dir.display());
            }
        }
        let rules_commit = read_rules_commit(&dir.join("rules")).unwrap_or_else(|| crate::HAYABUSA_RULES_COMMIT.to_string());
        Ok(Self { dir: dir.to_path_buf(), exe, exe_sha256: sha, version: crate::HAYABUSA_VERSION.into(), rules_commit })
    }
}

fn read_rules_commit(rules: &Path) -> Option<String> {
    let head = std::fs::read_to_string(rules.join(".git").join("HEAD")).ok()?;
    let head = head.trim();
    if let Some(r) = head.strip_prefix("ref: ") {
        let p = rules.join(".git").join(r.replace('/', "\\"));
        return std::fs::read_to_string(p).ok().map(|s| s.trim().to_string());
    }
    Some(head.to_string())
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct RuleSetOptions {
    /// Minimum rule level to load (Hayabusa -m). Default informational: logon/process events are needed for linking.
    pub min_level: String,
    pub enable_noisy: bool,
    /// -A: load rules even when the channel filter would skip them (two bundled rules have no Channel).
    pub enable_all_rules: bool,
}
impl Default for RuleSetOptions {
    fn default() -> Self {
        Self { min_level: "informational".into(), enable_noisy: false, enable_all_rules: true }
    }
}

pub struct RunSpec<'a> {
    pub dist: &'a HayabusaDist,
    pub rules_dir: &'a Path,
    pub input: &'a Path,
    pub input_is_dir: bool,
    pub output: &'a Path,
    pub work_dir: &'a Path,
    pub options: &'a RuleSetOptions,
}

pub struct RunResult {
    pub args: Vec<String>,
    pub exit_code: i32,
    pub stderr_tail: String,
    /// "Rule parsing errors: N" as printed by Hayabusa (0 when absent).
    pub rule_parse_errors: u64,
    pub rules_loaded: Option<u64>,
}

pub fn build_args(s: &RunSpec) -> Vec<String> {
    let mut a: Vec<String> = vec!["dfir-timeline".into()];
    a.push(if s.input_is_dir { "-d".into() } else { "-f".into() });
    a.push(s.input.to_string_lossy().into_owned());
    a.extend(
        [
            "-r", &s.rules_dir.to_string_lossy(),
            "-c", &s.rules_dir.join("config").to_string_lossy(),
            "-p", crate::HAYABUSA_PROFILE,
            "-t", "jsonl",
            "-o", &s.output.to_string_lossy(),
            "-w", // no wizard: rule selection is explicit and recorded
            "-O", // ISO-8601, always UTC, microseconds
            "-b", // no abbreviations (full level and channel names)
            "-K", "-q", "-C",
            "-m", &s.options.min_level,
        ]
        .iter()
        .map(|x| x.to_string()),
    );
    if s.options.enable_all_rules {
        a.push("-A".into());
    }
    if s.options.enable_noisy {
        a.push("-n".into());
    }
    a
}

/// Run Hayabusa once. `on_line` receives progress text lines from stdout/stderr.
pub fn run(spec: &RunSpec, mut on_line: impl FnMut(&str), on_io: impl Fn(u64, u64) + Send + Sync + 'static) -> Result<RunResult> {
    let args = build_args(spec);
    util::ensure_dir(spec.work_dir)?;
    let mut cmd = Command::new(&spec.dist.exe);
    cmd.args(&args).current_dir(spec.work_dir).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    util::no_window(&mut cmd);
    let mut child = cmd.spawn().with_context(|| format!("start {}", spec.dist.exe.display()))?;
    let stderr = child.stderr.take().unwrap();
    let err_thread = std::thread::spawn(move || {
        let mut tail: Vec<String> = Vec::new();
        for l in BufReader::new(stderr).lines().map_while(Result::ok) {
            tail.push(strip_ansi(&l));
            if tail.len() > 40 {
                tail.remove(0);
            }
        }
        tail.join("\n")
    });
    // Hayabusa draws no progress bar when its output is piped. Its I/O counters (bytes read: rules +
    // EVTX; bytes written: the timeline) are an exact, cheap progress signal.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let io_thread = {
        let stop = stop.clone();
        let h = child_handle(&child);
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some((r, w)) = io_counters(h) {
                    on_io(r, w);
                }
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        })
    };
    let stdout = child.stdout.take().unwrap();
    let mut rule_parse_errors = 0u64;
    let mut rules_loaded = None;
    let num = |s: &str| s.split(':').nth(1).map(|x| x.trim().replace(',', "")).and_then(|x| x.split_whitespace().next().map(String::from)).and_then(|x| x.parse::<u64>().ok());
    for l in BufReader::new(stdout).lines().map_while(Result::ok) {
        let l = strip_ansi(&l);
        if l.contains("Rule parsing errors:") {
            rule_parse_errors = num(&l).unwrap_or(0);
        }
        if l.trim_start().starts_with("Total detection rules:") {
            rules_loaded = num(&l);
        }
        if !l.trim().is_empty() {
            on_line(&l);
        }
    }
    let status = child.wait()?;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = io_thread.join(); // before `child` (and its handle) is dropped
    let stderr_tail = err_thread.join().unwrap_or_default();
    Ok(RunResult { args, exit_code: status.code().unwrap_or(-1), stderr_tail, rule_parse_errors, rules_loaded })
}

#[cfg(windows)]
fn child_handle(c: &std::process::Child) -> usize {
    use std::os::windows::io::AsRawHandle;
    c.as_raw_handle() as usize
}
#[cfg(not(windows))]
fn child_handle(_c: &std::process::Child) -> usize {
    0
}
/// (bytes read, bytes written) by a process.
#[cfg(windows)]
fn io_counters(h: usize) -> Option<(u64, u64)> {
    use windows_sys::Win32::System::Threading::{GetProcessIoCounters, IO_COUNTERS};
    let mut c: IO_COUNTERS = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetProcessIoCounters(h as _, &mut c) };
    (ok != 0).then_some((c.ReadTransferCount, c.WriteTransferCount))
}
#[cfg(not(windows))]
fn io_counters(_h: usize) -> Option<(u64, u64)> {
    None
}

pub fn strip_ansi(s: &str) -> String {
    static RE: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]").unwrap());
    RE.replace_all(s, "").into_owned()
}

/// One Hayabusa output row, typed. `raw` is the exact JSONL line.
#[derive(Clone, Debug, Serialize)]
pub struct AlertRow {
    pub ts: i64,
    pub rule_title: String,
    pub level: String,
    pub computer: String,
    pub channel: String,
    pub provider: String,
    pub event_id: Option<i64>,
    pub record_id: Option<u64>,
    pub mitre_tactics: Vec<String>,
    pub mitre_tags: Vec<String>,
    pub other_tags: Vec<String>,
    pub rule_author: String,
    pub rule_created: String,
    pub rule_modified: String,
    pub status: String,
    pub details: Value,
    pub all_fields: Value,
    pub rule_file: String,
    pub rule_id: String,
    pub evtx_file: String,
    pub raw: String,
}

impl AlertRow {
    pub fn is_correlation(&self) -> bool {
        self.record_id.is_none()
    }
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(o) => o.to_string(),
    }
}
fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect(),
        Some(Value::String(s)) if !s.is_empty() => s.split(" ¦ ").map(String::from).collect(),
        _ => vec![],
    }
}
fn num(v: &Value, k: &str) -> Option<i64> {
    match v.get(k)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

pub fn parse_row(line: &str) -> Result<AlertRow> {
    let v: Value = serde_json::from_str(line).context("Hayabusa JSONL line is not JSON")?;
    let ts_s = s(&v, "Timestamp");
    let ts = util::parse_iso_micros(&ts_s).ok_or_else(|| anyhow!("bad Timestamp {ts_s:?} (expected -O ISO-8601)"))?;
    Ok(AlertRow {
        ts,
        rule_title: s(&v, "RuleTitle"),
        level: s(&v, "Level"),
        computer: s(&v, "Computer"),
        channel: s(&v, "Channel"),
        provider: s(&v, "Provider"),
        event_id: num(&v, "EventID"),
        record_id: num(&v, "RecordID").map(|x| x as u64),
        mitre_tactics: list(&v, "MitreTactics"),
        mitre_tags: list(&v, "MitreTags"),
        other_tags: list(&v, "OtherTags"),
        rule_author: s(&v, "RuleAuthor"),
        rule_created: s(&v, "RuleCreationDate"),
        rule_modified: s(&v, "RuleModifiedDate"),
        status: s(&v, "Status"),
        details: v.get("Details").cloned().unwrap_or(Value::Null),
        all_fields: v.get("AllFieldInfo").cloned().unwrap_or(Value::Null),
        rule_file: s(&v, "RuleFile"),
        rule_id: s(&v, "RuleID"),
        evtx_file: s(&v, "EvtxFile"),
        raw: line.to_string(),
    })
}

pub fn raw_hash(line: &str) -> String {
    sha256_bytes(line.as_bytes())
}

/// A folder of extra rules run alongside the pinned set.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct RuleSource {
    /// "pack" (bundled community pack), "custom" (the analyst's own), "ioc" (generated), "soc-tool"
    pub kind: String,
    pub name: String,
    pub path: PathBuf,
}

/// A rule file Windows would not let this tool read or write, almost always because an antivirus objects to the attack
/// strings a detection rule has to contain. The analysis goes on without that one rule and says so everywhere.
#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
pub struct BlockedRule {
    pub file: String,
    pub reason: String,
}

/// What went into the case rule set.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PreparedRules {
    pub rule_files: usize,
    pub rules_hash: String,
    /// rule files that did not run because they could not be read or written
    pub blocked: Vec<BlockedRule>,
    /// rule id -> (kind, source name, relative file) for every rule that is not part of the pinned set
    #[serde(skip)]
    pub sources: Vec<(String, String, String, String)>,
    pub reports: Vec<SourceReport>,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct SourceReport {
    pub kind: String,
    pub name: String,
    pub path: String,
    pub files: usize,
    pub converted: usize,
    pub passed_through: usize,
    pub rules_written: usize,
    pub duplicates_of_builtin: usize,
    pub reassigned_ids: usize,
    pub failed: Vec<(String, String)>,
}

fn rule_ids_in(text: &str) -> Vec<String> {
    static RE: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r#"(?m)^\s*-?\s*id:\s*['"]?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"#).unwrap());
    RE.captures_iter(text).map(|c| c[1].to_ascii_lowercase()).collect()
}
fn top_ids(text: &str) -> Vec<String> {
    static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r#"(?m)^id:\s*['"]?([^\s'"]+)"#).unwrap());
    RE.captures_iter(text).map(|c| c[1].to_ascii_lowercase()).collect()
}

/// Repeats a file operation that a scanner or indexer holding the file for a moment can make fail. A file that stays
/// blocked is reported by the caller; nothing here tries to get around the block.
pub(crate) struct Retry {
    /// waits left: many blocked files must not add up to minutes
    budget: u32,
}
impl Retry {
    pub(crate) fn new() -> Self {
        Self { budget: 60 }
    }
    pub(crate) fn run<T>(&mut self, f: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
        let mut wait = 30;
        loop {
            match f() {
                Err(e) if held(&e) && wait <= 120 && self.budget > 0 => {
                    self.budget -= 1;
                    std::thread::sleep(std::time::Duration::from_millis(wait));
                    wait *= 2;
                }
                r => return r,
            }
        }
    }
}
/// Access denied, sharing violation, lock violation.
fn held(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5 | 32 | 33))
}
/// Why a rule file was left out, in words an analyst can act on.
pub(crate) fn block_reason(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(5) => "access denied (usually the antivirus blocks this file)".into(),
        Some(225 | 226) => "the antivirus reports this file as malicious".into(),
        Some(32 | 33) => "in use by another program".into(),
        _ => e.to_string(),
    }
}
fn is_rule_file(p: &Path) -> bool {
    p.extension().map(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml")).unwrap_or(false)
}

/// Copy the pinned rule set into the case, then convert and add every extra rule source (community
/// packs, the analyst's folders, IOC rules) so the run is reproducible and every rule file can be hashed.
/// * Pack rules whose id (or original Sigma id) is already in the pinned set are skipped: they would
///   only produce the same detection twice.
/// * The analyst's rules are never dropped: a clashing id is replaced by a derived one (recorded).
pub fn prepare_rules_dir(dist: &HayabusaDist, case_rules: &Path, sources: &[RuleSource], mut on_progress: impl FnMut(f64, &str)) -> Result<PreparedRules> {
    if case_rules.exists() {
        std::fs::remove_dir_all(case_rules).with_context(|| format!("clear {}", case_rules.display()))?;
    }
    let src = dist.dir.join("rules");
    let mut out = PreparedRules::default();
    let mut builtin_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut retry = Retry::new();
    let entries: Vec<_> = walkdir::WalkDir::new(&src).into_iter().filter_map(Result::ok).collect();
    let total = entries.len().max(1);
    for (i, e) in entries.iter().enumerate() {
        let rel = e.path().strip_prefix(&src)?;
        if rel.components().next().map(|c| c.as_os_str() == ".git").unwrap_or(false) {
            continue;
        }
        let dst = case_rules.join(rel);
        if e.file_type().is_dir() {
            util::ensure_dir(&dst)?;
        } else {
            // the copy is read back: a rule this tool cannot read, Hayabusa cannot read either
            let copied = retry.run(|| std::fs::copy(e.path(), &dst).map(|_| ()));
            if is_rule_file(&dst) {
                match copied.and_then(|_| retry.run(|| std::fs::read(&dst))) {
                    Ok(b) => {
                        builtin_ids.extend(rule_ids_in(&String::from_utf8_lossy(&b)));
                    }
                    Err(err) => {
                        out.blocked.push(BlockedRule { file: rel.to_string_lossy().into_owned(), reason: block_reason(&err) });
                        let _ = std::fs::remove_file(&dst);
                    }
                }
            } else {
                // Hayabusa's own configuration: it cannot run without it
                copied.with_context(|| format!("copy {} into the case", e.path().display()))?;
            }
        }
        if i % 500 == 0 {
            on_progress(0.6 * i as f64 / total as f64, "copying the pinned Hayabusa rule set");
        }
    }
    let conv = crate::sigma::Converter::embedded()?.lenient();
    let custom_root = util::ensure_dir(&case_rules.join("soc-tool-custom"))?;
    let mut seen: std::collections::HashSet<String> = builtin_ids.clone();
    for (i, s) in sources.iter().enumerate() {
        on_progress(0.6 + 0.35 * i as f64 / sources.len().max(1) as f64, &format!("converting {} rules: {}", s.kind, s.name));
        let mut rep = SourceReport { kind: s.kind.clone(), name: s.name.clone(), path: s.path.to_string_lossy().into_owned(), ..Default::default() };
        if !s.path.exists() {
            rep.failed.push((s.path.to_string_lossy().into_owned(), "folder does not exist".into()));
            out.reports.push(rep);
            continue;
        }
        let safe: String = s.name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
        let target = util::ensure_dir(&custom_root.join(format!("{:02}-{}-{}", i, s.kind, safe)))?;
        let dr = crate::sigma::prepare_dir(&conv, &s.path, &target)?;
        rep.files = dr.files;
        rep.converted = dr.converted;
        rep.passed_through = dr.passed_through;
        rep.failed = dr.failed.clone();
        // dedupe / re-id per written file
        for e in walkdir::WalkDir::new(&target).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()) {
            let shown = || format!("{}: {}", s.name, e.path().strip_prefix(&target).unwrap_or(e.path()).display());
            let text = match retry.run(|| std::fs::read_to_string(e.path())) {
                Ok(t) => t,
                Err(err) => {
                    out.blocked.push(BlockedRule { file: shown(), reason: block_reason(&err) });
                    continue;
                }
            };
            let ids = top_ids(&text);
            let all = rule_ids_in(&text);
            let rel = e.path().strip_prefix(&target).unwrap_or(e.path()).to_string_lossy().into_owned();
            let clash = ids.iter().any(|id| seen.contains(id)) || (s.kind == "pack" && all.iter().any(|id| builtin_ids.contains(id)));
            if clash && s.kind == "pack" {
                retry.run(|| std::fs::remove_file(e.path())).with_context(|| format!("remove the duplicate rule {}", e.path().display()))?;
                rep.duplicates_of_builtin += 1;
                continue;
            }
            let mut text2 = text.clone();
            let mut final_ids = Vec::new();
            for id in &ids {
                if seen.contains(id) {
                    // the analyst's copy of an existing rule: keep it, under a derived id
                    let h = sha256_bytes(format!("{id}:{}:{}", s.kind, s.name).as_bytes());
                    let nid = format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]);
                    text2 = text2.replacen(&format!("id: {id}"), &format!("id: {nid}"), 1);
                    rep.reassigned_ids += 1;
                    final_ids.push(nid);
                } else {
                    final_ids.push(id.clone());
                }
            }
            if text2 != text {
                if let Err(err) = retry.run(|| std::fs::write(e.path(), &text2)) {
                    out.blocked.push(BlockedRule { file: shown(), reason: block_reason(&err) });
                    continue;
                }
            }
            for id in final_ids {
                seen.insert(id.clone());
                out.sources.push((id, s.kind.clone(), s.name.clone(), rel.clone()));
            }
            rep.rules_written += 1;
        }
        out.reports.push(rep);
    }
    on_progress(0.96, "enabling correlation sub-rule output");
    // Rule configuration change (documented): referenced rules of correlations emit their own
    // detections (`generate: true`), so the events behind a correlation are Hayabusa-attributed.
    let modified = enable_correlation_generate(case_rules, &mut retry, &mut out.blocked)?;
    retry.run(|| std::fs::write(case_rules.join("soc-tool-modified-rules.txt"), modified.join("\n"))).context("write soc-tool-modified-rules.txt")?;
    let reports = serde_json::to_vec_pretty(&out.reports)?;
    retry.run(|| std::fs::write(case_rules.join("soc-tool-rule-sources.json"), &reports)).context("write soc-tool-rule-sources.json")?;
    let mut hashes: Vec<String> = Vec::new();
    for e in walkdir::WalkDir::new(case_rules).into_iter().filter_map(Result::ok) {
        if e.file_type().is_file() && is_rule_file(e.path()) {
            match retry.run(|| std::fs::read(e.path())) {
                Ok(b) => hashes.push(sha256_bytes(&b)),
                Err(err) => out.blocked.push(BlockedRule { file: e.path().strip_prefix(case_rules).unwrap_or(e.path()).to_string_lossy().into_owned(), reason: block_reason(&err) }),
            }
        }
    }
    // a file blocked at more than one step is one rule that did not run
    let mut seen_files = std::collections::HashSet::new();
    out.blocked.retain(|b| seen_files.insert(b.file.clone()));
    if !out.blocked.is_empty() {
        let list: Vec<String> = out.blocked.iter().map(|b| format!("{}\t{}", b.file, b.reason)).collect();
        let _ = std::fs::write(case_rules.join("soc-tool-blocked-rules.txt"), list.join("\n"));
    }
    out.rule_files = hashes.len();
    hashes.sort();
    out.rules_hash = sha256_bytes(hashes.join("\n").as_bytes());
    Ok(out)
}

/// Rule packs shipped next to the executable (`rules\packs\<name>\PACK.json`).
pub fn list_packs(dirs: &[PathBuf]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        let mut v: Vec<_> = rd.filter_map(Result::ok).filter(|e| e.path().join("PACK.json").exists()).collect();
        v.sort_by_key(|e| e.file_name());
        for e in v {
            let mut j: serde_json::Value = std::fs::read(e.path().join("PACK.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::json!({}));
            j["path"] = serde_json::json!(e.path().to_string_lossy());
            if j.get("name").is_none() {
                j["name"] = serde_json::json!(e.file_name().to_string_lossy());
            }
            out.push(j);
        }
    }
    out
}

/// Count of Sigma/Hayabusa rule files under a folder (for the pre-analysis prompt).
pub fn count_rule_files(dir: &Path) -> usize {
    walkdir::WalkDir::new(dir).into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file() && e.path().extension().map(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml")).unwrap_or(false)).count()
}

/// Insert `generate: true` into every correlation block that does not set `generate`.
/// Returns the files changed (relative paths); files that cannot be read or written are added to `blocked`.
pub(crate) fn enable_correlation_generate(case_rules: &Path, retry: &mut Retry, blocked: &mut Vec<BlockedRule>) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for e in walkdir::WalkDir::new(case_rules).into_iter().filter_map(Result::ok) {
        if !e.file_type().is_file() || e.path().extension().map(|x| x != "yml").unwrap_or(true) {
            continue;
        }
        let shown = e.path().strip_prefix(case_rules).unwrap_or(e.path()).to_string_lossy().into_owned();
        let text = match retry.run(|| std::fs::read(e.path())) {
            Ok(b) => match String::from_utf8(b) {
                Ok(t) => t,
                Err(_) => continue, // not text: Hayabusa reports it
            },
            Err(err) => {
                blocked.push(BlockedRule { file: shown, reason: block_reason(&err) });
                continue;
            }
        };
        if !text.lines().any(|l| l.trim_end() == "correlation:") {
            continue;
        }
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        let lines: Vec<&str> = text.split(newline).collect();
        let mut out: Vec<String> = Vec::with_capacity(lines.len() + 2);
        let mut i = 0;
        let mut did = false;
        while i < lines.len() {
            out.push(lines[i].to_string());
            if lines[i].trim_end() == "correlation:" && !lines[i].starts_with(' ') {
                // find block extent and indentation
                let mut j = i + 1;
                let mut indent: Option<String> = None;
                let mut has_generate = false;
                while j < lines.len() && (lines[j].starts_with(' ') || lines[j].trim().is_empty()) {
                    if indent.is_none() && !lines[j].trim().is_empty() {
                        // indentation of the first key in the block
                        indent = Some(lines[j][..lines[j].len() - lines[j].trim_start().len()].to_string());
                    }
                    if lines[j].trim_start().starts_with("generate:") {
                        has_generate = true;
                    }
                    j += 1;
                }
                if !has_generate {
                    let indent = indent.unwrap_or_else(|| "    ".into());
                    out.push(format!("{indent}generate: true # added by soc-tool: emit referenced-rule detections"));
                    did = true;
                }
            }
            i += 1;
        }
        if did {
            match retry.run(|| std::fs::write(e.path(), out.join(newline))) {
                Ok(()) => changed.push(shown),
                Err(err) => blocked.push(BlockedRule { file: shown, reason: block_reason(&err) }),
            }
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_detection_and_correlation_rows() {
        let l = r#"{"Timestamp":"2016-09-19T16:50:06.513129Z","RuleTitle":"PW Guessing","Level":"medium","Computer":"DESKTOP-M5SN04R","Channel":"Security","EventID":4625,"RecordID":"","AllFieldInfo":{"Count":3558,"IpAddress":"192.168.198.149"},"RuleFile":"x.yml","RuleID":"23179f25","EvtxFile":"a.evtx"}"#;
        let r = parse_row(l).unwrap();
        assert!(r.is_correlation());
        assert_eq!(r.event_id, Some(4625));
        assert_eq!(r.ts, 1474303806513129);
        let l2 = r#"{"Timestamp":"2017-08-30T19:13:38.198482Z","RuleTitle":"PwSh Scriptblock","Level":"informational","Computer":"SEC511","Channel":"Microsoft-Windows-PowerShell/Operational","EventID":4104,"MitreTags":["T1059.001"],"RecordID":631706,"RuleID":"0f3b","EvtxFile":"b.evtx"}"#;
        let r2 = parse_row(l2).unwrap();
        assert_eq!(r2.record_id, Some(631706));
        assert_eq!(r2.mitre_tags, vec!["T1059.001"]);
    }
    #[test]
    fn generate_injection_keeps_yaml_valid() {
        let d = std::env::temp_dir().join(format!("soc-gen-test-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let rule = "title: PW Guessing\nid: x\ncorrelation:\n    type: event_count\n    rules:\n        - incorrect_password\n    group-by:\n        - IpAddress\n    timespan: 5m\n    condition:\n        gte: 5\nlevel: medium\n---\ntitle: base\nid: y\nname: incorrect_password\n";
        std::fs::write(d.join("r.yml"), rule).unwrap();
        let mut blocked = Vec::new();
        let changed = enable_correlation_generate(&d, &mut Retry::new(), &mut blocked).unwrap();
        assert_eq!(changed.len(), 1);
        let t = std::fs::read_to_string(d.join("r.yml")).unwrap();
        let first = t.split("\n---").next().unwrap();
        let v: serde_norway::Value = serde_norway::from_str(first).expect("still valid YAML");
        assert_eq!(v["correlation"]["generate"], serde_norway::Value::Bool(true));
        assert_eq!(v["correlation"]["type"], serde_norway::Value::String("event_count".into()));
        // idempotent
        assert!(enable_correlation_generate(&d, &mut Retry::new(), &mut blocked).unwrap().is_empty());
        assert!(blocked.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
    /// Kaspersky blocked two of the installed rule files: every analysis died with "Access is denied" and the case stayed
    /// without raw events. A file opened without sharing stands in for the block.
    #[cfg(windows)]
    #[test]
    fn a_blocked_rule_file_does_not_stop_the_analysis() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = std::env::temp_dir().join(format!("soc-blocked-rules-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let rules = d.join("dist").join("rules");
        std::fs::create_dir_all(rules.join("config")).unwrap();
        std::fs::write(rules.join("config").join("channel_abbreviations.txt"), "x").unwrap();
        let rule = |id: &str| format!("title: T\nid: {id}\nlevel: high\ndetection:\n    selection:\n        Channel: Security\n    condition: selection\n");
        std::fs::write(rules.join("ok.yml"), rule("11111111-1111-1111-1111-111111111111")).unwrap();
        std::fs::write(rules.join("blocked.yml"), rule("22222222-2222-2222-2222-222222222222")).unwrap();
        let hold = std::fs::OpenOptions::new().read(true).share_mode(0).open(rules.join("blocked.yml")).unwrap();
        let dist = HayabusaDist { dir: d.join("dist"), exe: "e".into(), exe_sha256: "".into(), version: "4.4.0".into(), rules_commit: "".into() };
        let case_rules = d.join("case").join("rules");
        let r = prepare_rules_dir(&dist, &case_rules, &[], |_, _| {}).expect("the analysis goes on");
        assert_eq!(r.rule_files, 1);
        assert_eq!(r.blocked.len(), 1, "{:?}", r.blocked);
        assert_eq!(r.blocked[0].file, "blocked.yml");
        assert!(case_rules.join("ok.yml").exists() && !case_rules.join("blocked.yml").exists());
        assert!(std::fs::read_to_string(case_rules.join("soc-tool-blocked-rules.txt")).unwrap().contains("blocked.yml"));
        drop(hold);
        let r = prepare_rules_dir(&dist, &case_rules, &[], |_, _| {}).unwrap();
        assert_eq!((r.rule_files, r.blocked.len()), (2, 0));
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn args_are_explicit() {
        let a = build_args(&RunSpec {
            dist: &HayabusaDist { dir: "d".into(), exe: "e".into(), exe_sha256: "".into(), version: "4.4.0".into(), rules_commit: "".into() },
            rules_dir: Path::new("r"),
            input: Path::new("in"),
            input_is_dir: true,
            output: Path::new("o.jsonl"),
            work_dir: Path::new("w"),
            options: &RuleSetOptions::default(),
        });
        for f in ["-w", "-O", "-b", "-A", "jsonl", crate::HAYABUSA_PROFILE] {
            assert!(a.iter().any(|x| x == f), "missing {f}");
        }
    }
}
