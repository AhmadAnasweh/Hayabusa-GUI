//! Detections index of the Search page (a Kibana Discover over Hayabusa's timeline) and of the alert list of
//! the Hayabusa Timeline page.
//!
//! One Tantivy document per Hayabusa output line, every column of Hayabusa's timeline under its own name
//! (Timestamp, RuleTitle, Level, Computer, Channel, Provider, EventID, RecordID, MitreTactics, MitreTags,
//! OtherTags, Details, RuleFile, RuleID, EvtxFile, ...) and every field of the event behind the detection
//! (Hayabusa's Details and AllFieldInfo: TargetUserName, LogonType, CommandLine, ...) by its own name.
//!
//! Why Tantivy (and not SQLite FTS5 or DuckDB): the case already depends on it for the raw-event index; it
//! answers term, wildcard, phrase and range queries on any field in milliseconds over millions of documents,
//! and its fast fields give exact time histograms, top values and sorting without touching the case database.
//! A result set is collected once as a sorted list of document addresses and cached, so the results table can
//! scroll (virtually) to any row of a 650,000-row result without re-running the query.
//!
//! Every string field is indexed twice: `<Field>` holds the whole value in lower case (exact match, wildcards,
//! ranges; its fast column keeps the original text for top values and sorting) and `<Field>.t` holds its words
//! (word and phrase matches). A plain `Field:value` matches either the whole value or the words of it, so
//! `Computer:dc01` finds `DC01.corp.local` and `LogonType:10` finds `10 - REMOTE_INTERACTIVE`.

use crate::kql::{self, Lang, Node, Val};
use anyhow::{anyhow, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound as RB;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tantivy::collector::{Count, TopDocs};
use tantivy::query::{AllQuery, BooleanQuery, EmptyQuery, ExistsQuery, Occur, PhraseQuery, Query, RangeQuery, RegexQuery, TermQuery, TermSetQuery};
use tantivy::schema::{Field, IndexRecordOption, JsonObjectOptions, NumericOptions, OwnedValue, Schema, TextFieldIndexing, TextOptions, Value as TValue, FAST, INDEXED, STORED};
use tantivy::tokenizer::{LowerCaser, RawTokenizer, RemoveLongFilter, SimpleTokenizer, TextAnalyzer, TokenStream};
use tantivy::{DocAddress, Index, IndexReader, IndexWriter, Order, ReloadPolicy, TantivyDocument, Term};

/// Bumped whenever the schema or the document layout changes: older indexes are rebuilt.
pub const INDEX_VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    String,
    Number,
    Date,
    /// analyst marks (phase, verdict, note, timeline): live values from the case database
    Mark,
}

/// The core fields, under Hayabusa's column names.
struct Core {
    name: &'static str,
    kind: Kind,
    multi: bool,
    /// shown in the field list's description
    help: &'static str,
}

const CORE: &[Core] = &[
    Core { name: "Timestamp", kind: Kind::Date, multi: false, help: "When the event happened (UTC in the index; shown in the time zone you chose)" },
    Core { name: "Level", kind: Kind::String, multi: false, help: "Severity Hayabusa assigned: critical (crit), high, medium (med), low, informational (info). Ranges work: Level >= high" },
    Core { name: "RuleTitle", kind: Kind::String, multi: false, help: "Title of the Hayabusa / Sigma rule that matched" },
    Core { name: "Computer", kind: Kind::String, multi: false, help: "Computer name written in the event" },
    Core { name: "Host", kind: Kind::String, multi: false, help: "Host name used in this case (short, upper case)" },
    Core { name: "Channel", kind: Kind::String, multi: false, help: "Event log channel (Security, System, Microsoft-Windows-Sysmon/Operational, ...)" },
    Core { name: "Provider", kind: Kind::String, multi: false, help: "Event provider" },
    Core { name: "EventID", kind: Kind::Number, multi: false, help: "Windows event ID" },
    Core { name: "RecordID", kind: Kind::Number, multi: false, help: "EventRecordID of the event in its .evtx file" },
    Core { name: "MitreTactics", kind: Kind::String, multi: true, help: "ATT&CK tactics of the rule (Hayabusa abbreviations; full names match too: MitreTactics:*Lateral*)" },
    Core { name: "MitreTags", kind: Kind::String, multi: true, help: "ATT&CK technique IDs of the rule (T1059.001 ...)" },
    Core { name: "OtherTags", kind: Kind::String, multi: true, help: "Other tags of the rule" },
    Core { name: "Details", kind: Kind::String, multi: false, help: "Hayabusa's Details: the event fields the rule author chose to show (words)" },
    Core { name: "RuleFile", kind: Kind::String, multi: false, help: "Rule file name" },
    Core { name: "RuleID", kind: Kind::String, multi: false, help: "Rule ID" },
    Core { name: "EvtxFile", kind: Kind::String, multi: false, help: "The .evtx file the event came from" },
    Core { name: "RuleAuthor", kind: Kind::String, multi: false, help: "Rule author" },
    Core { name: "Status", kind: Kind::String, multi: false, help: "Rule status (stable, test, experimental, ...)" },
    Core { name: "Source", kind: Kind::String, multi: false, help: "Where the rule came from: hayabusa, soc-tool, pack, custom, ioc" },
    Core { name: "Phase", kind: Kind::Mark, multi: false, help: "Attack phase you marked (Initial Access, Execution, ...). Phase:* = any phase" },
    Core { name: "Verdict", kind: Kind::Mark, multi: false, help: "Verdict you marked: malicious, suspicious, benign, false positive" },
    Core { name: "Note", kind: Kind::Mark, multi: false, help: "Your note on the detection (words). Note:* = has a note" },
    Core { name: "OnTimeline", kind: Kind::Mark, multi: false, help: "On the Hayabusa Timeline: OnTimeline:true / OnTimeline:false" },
];

/// Hayabusa's tactic abbreviations (config/mitre_tactics.txt) and their ATT&CK names; both are searchable.
pub const TACTICS: &[(&str, &str)] = &[
    ("Recon", "Reconnaissance"),
    ("ResDev", "Resource Development"),
    ("InitAccess", "Initial Access"),
    ("Exec", "Execution"),
    ("Persis", "Persistence"),
    ("PrivEsc", "Privilege Escalation"),
    ("Evas", "Defense Evasion"),
    ("Stealth", "Defense Evasion"),
    ("DefImpair", "Defense Impairment"),
    ("CredAccess", "Credential Access"),
    ("Disc", "Discovery"),
    ("LatMov", "Lateral Movement"),
    ("Collect", "Collection"),
    ("C2", "Command and Control"),
    ("Exfil", "Exfiltration"),
    ("Impact", "Impact"),
];

pub fn tactic_full(t: &str) -> Option<&'static str> {
    TACTICS.iter().find(|(a, _)| a.eq_ignore_ascii_case(t)).map(|(_, b)| *b)
}

fn alias(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "timestamp" | "@timestamp" | "time" | "ts" | "datetime" => "Timestamp",
        "level" | "severity" | "sev" => "Level",
        "ruletitle" | "rule_title" | "rule" | "title" | "rulename" | "rule.name" => "RuleTitle",
        "computer" | "computername" | "computer_name" => "Computer",
        "host" | "hostname" | "host.name" => "Host",
        "channel" | "log" | "winlog.channel" => "Channel",
        "provider" | "provider_name" | "winlog.provider_name" => "Provider",
        "eventid" | "event_id" | "eid" | "event.code" | "id" => "EventID",
        "recordid" | "record_id" | "eventrecordid" => "RecordID",
        "mitretactics" | "tactic" | "tactics" | "mitre_tactics" => "MitreTactics",
        "mitretags" | "technique" | "techniques" | "mitre_tags" | "tags" => "MitreTags",
        "othertags" | "other_tags" => "OtherTags",
        "details" => "Details",
        "rulefile" | "rule_file" => "RuleFile",
        "ruleid" | "rule_id" => "RuleID",
        "evtxfile" | "evtx_file" | "file" | "evtx" => "EvtxFile",
        "ruleauthor" | "author" => "RuleAuthor",
        "status" | "rulestatus" => "Status",
        "source" | "rulesource" => "Source",
        "phase" => "Phase",
        "verdict" => "Verdict",
        "note" | "notes" => "Note",
        "ontimeline" | "timeline" => "OnTimeline",
        _ => return None,
    })
}

/// Live analyst marks, joined into searches and results (they change too often to be indexed).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Mark {
    pub phase: Option<String>,
    pub verdict: Option<String>,
    pub note: Option<String>,
    pub on_timeline: bool,
}
pub type Marks = HashMap<u64, Mark>;

/// One filter pill (Kibana's filter bar): structured, so values never go through the query syntax.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pill {
    pub field: String,
    /// is | is_one_of | exists | between | contains | query (a KQL query of its own, `value`)
    pub op: String,
    pub value: String,
    pub values: Vec<String>,
    pub negate: bool,
    pub disabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverRequest {
    pub query: String,
    /// kql (default) | lucene
    pub lang: String,
    pub filters: Vec<Pill>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    /// only these detections (drill-downs from other pages)
    pub ids: Option<Vec<u64>>,
    pub sort_field: String,
    /// asc | desc (default desc for Timestamp)
    pub sort_dir: String,
    pub offset: usize,
    pub limit: usize,
    /// minutes east of UTC of the analyst's display zone: typed dates without a zone are read in it
    pub tz_offset_min: i32,
    pub histogram: bool,
    pub bins: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BuildState {
    pub running: bool,
    pub done: u64,
    pub total: u64,
    pub phase: String,
    pub error: Option<String>,
    pub started: Option<String>,
    pub finished: Option<String>,
    pub secs: f64,
}
pub type BuildHandle = Arc<Mutex<BuildState>>;

#[derive(Clone, Debug, Serialize)]
pub struct QueryError {
    pub message: String,
    pub pos: usize,
    pub len: usize,
    pub suggestion: Option<String>,
}

impl From<kql::ParseError> for QueryError {
    fn from(e: kql::ParseError) -> Self {
        QueryError { message: e.message, pos: e.pos, len: e.len, suggestion: e.suggestion }
    }
}

struct StrF {
    raw: Field,
    words: Field,
}

struct DF {
    id: Field,
    ts: Field,
    lv: Field,
    event_id: Field,
    event_id_s: Field,
    record_id: Field,
    strs: HashMap<&'static str, StrF>,
    tactic_names: Field,
    details_words: Field,
    f: Field,
    ft: Field,
    /// numbers of the event fields (fast: range queries on event fields)
    fnum: Field,
    all: Field,
    doc: Field,
}

/// What a field name in a query points at.
#[derive(Clone, Debug)]
enum Target {
    Ts,
    Level,
    Num(&'static str),
    Str(&'static str),
    DetailsWords,
    Json(String),
    Mark(&'static str),
}

#[derive(Clone)]
struct Sorted {
    addrs: Arc<Vec<DocAddress>>,
}

pub struct DiscoverIndex {
    pub dir: PathBuf,
    #[allow(dead_code)]
    index: Index,
    reader: IndexReader,
    f: DF,
    pub alerts: u64,
    cache: Mutex<Vec<(String, Sorted)>>,
    json_fields: RwLock<Option<Arc<Vec<(String, bool)>>>>,
    values_cache: Mutex<HashMap<String, Arc<Vec<(String, u64)>>>>,
}

fn build_schema() -> (Schema, DF) {
    let mut b = Schema::builder();
    let raw_idx = TextFieldIndexing::default().set_tokenizer("hg_raw").set_index_option(IndexRecordOption::Basic);
    let words_idx = TextFieldIndexing::default().set_tokenizer("hg_words").set_index_option(IndexRecordOption::WithFreqsAndPositions);
    let raw_fast = TextOptions::default().set_indexing_options(raw_idx.clone()).set_fast("raw");
    let words = TextOptions::default().set_indexing_options(words_idx.clone());
    let num = NumericOptions::default() | INDEXED | FAST;
    let mut strs = HashMap::new();
    for c in CORE.iter().filter(|c| c.kind == Kind::String && c.name != "Details") {
        let raw = b.add_text_field(c.name, raw_fast.clone());
        let w = b.add_text_field(&format!("{}.t", c.name), words.clone());
        strs.insert(c.name, StrF { raw, words: w });
    }
    let f = DF {
        id: b.add_u64_field("_id", num.clone() | STORED),
        ts: b.add_i64_field("_ts", num.clone()),
        lv: b.add_u64_field("_lv", num.clone()),
        event_id: b.add_u64_field("EventID", num.clone()),
        event_id_s: b.add_text_field("_eid_s", TextOptions::default().set_indexing_options(raw_idx.clone())),
        record_id: b.add_u64_field("RecordID", num),
        strs,
        tactic_names: b.add_text_field("_tactic_names", TextOptions::default().set_indexing_options(raw_idx.clone())),
        details_words: b.add_text_field("Details.t", words.clone()),
        f: b.add_json_field("_f", JsonObjectOptions::default().set_indexing_options(raw_idx)),
        ft: b.add_json_field("_ft", JsonObjectOptions::default().set_indexing_options(words_idx.clone())),
        fnum: b.add_json_field("_fn", JsonObjectOptions::default().set_fast("raw")),
        all: b.add_text_field("_all", TextOptions::default().set_indexing_options(words_idx)),
        doc: b.add_text_field("_doc", TextOptions::default().set_stored()),
    };
    (b.build(), f)
}

fn register(index: &Index) {
    // whole values: up to 8 KB stay matchable as one term (long command lines are still found by their words)
    index.tokenizers().register("hg_raw", TextAnalyzer::builder(RawTokenizer::default()).filter(RemoveLongFilter::limit(8192)).filter(LowerCaser).build());
    // words: hashes (64 characters) and long tokens up to 256 characters stay searchable
    index.tokenizers().register("hg_words", TextAnalyzer::builder(SimpleTokenizer::default()).filter(RemoveLongFilter::limit(256)).filter(LowerCaser).build());
}

fn words_of(s: &str) -> Vec<String> {
    let mut a = TextAnalyzer::builder(SimpleTokenizer::default()).filter(RemoveLongFilter::limit(256)).filter(LowerCaser).build();
    let mut out = Vec::new();
    let mut st = a.token_stream(s);
    while st.advance() {
        out.push(st.token().text.clone());
    }
    out
}

/// `*` (and Lucene `?`) to an anchored regular expression over lower-case terms.
fn wildcard_regex(v: &str, lucene: bool) -> String {
    let mut out = String::new();
    for c in v.to_lowercase().chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' if lucene => out.push('.'),
            c => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out
}

fn json_path_bytes(path: &str) -> String {
    regex::escape(&path.replace('.', "\u{1}"))
}

/// Parse a typed time: microseconds, `now`, `now-15m`, `YYYY-MM-DD[ HH:MM[:SS[.ffffff]]][Z|±HH:MM]`. Returns
/// the start of the period the text names and the end of it (exclusive): "2023-01-05" is the whole day.
pub fn parse_time_span(s: &str, tz_offset_min: i32) -> Option<(i64, i64)> {
    let s = s.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        // µs since 1970 (what the index stores); seconds and milliseconds by magnitude
        let us = if n.abs() < 100_000_000_000 { n * 1_000_000 } else if n.abs() < 100_000_000_000_000 { n * 1000 } else { n };
        return Some((us, us + 1));
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("now") {
        let now = chrono::Utc::now().timestamp_micros();
        if rest.is_empty() {
            return Some((now, now + 1));
        }
        let re = regex::Regex::new(r"^([+-])(\d+)([smhdwy])$").ok()?;
        let c = re.captures(rest)?;
        let n: i64 = c[2].parse().ok()?;
        let unit = match &c[3] {
            "s" => 1_000_000,
            "m" => 60_000_000,
            "h" => 3_600_000_000,
            "d" => 86_400_000_000,
            "w" => 604_800_000_000,
            _ => 31_536_000_000_000,
        };
        let t = if &c[1] == "-" { now - n * unit } else { now + n * unit };
        return Some((t, t + 1));
    }
    let re = regex::Regex::new(r"^(\d{4})(?:-(\d{1,2})(?:-(\d{1,2})(?:[ T](\d{1,2})(?::(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?)?)?)?)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?$").ok()?;
    let c = re.captures(s)?;
    let num = |i: usize| c.get(i).map(|m| m.as_str().parse::<u32>().unwrap_or(0));
    let y: i32 = c[1].parse().ok()?;
    let (mo, d, h, mi, se) = (num(2), num(3), num(4), num(5), num(6));
    let frac = c.get(7).map(|m| m.as_str().to_string());
    let micros: i64 = frac.as_deref().map(|f| format!("{:0<6}", &f[..f.len().min(6)]).parse().unwrap_or(0)).unwrap_or(0);
    let date = chrono::NaiveDate::from_ymd_opt(y, mo.unwrap_or(1), d.unwrap_or(1))?;
    let t = date.and_hms_opt(h.unwrap_or(0), mi.unwrap_or(0), se.unwrap_or(0))?;
    let off_min: i64 = match c.get(8).map(|m| m.as_str()) {
        Some("Z") | Some("UTC") => 0,
        Some(z) => {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            let digits: String = z.chars().filter(|c| c.is_ascii_digit()).collect();
            let hh: i64 = digits[..2].parse().ok()?;
            let mm: i64 = digits[2..].parse().ok()?;
            sign * (hh * 60 + mm)
        }
        None => tz_offset_min as i64,
    };
    let start = t.and_utc().timestamp_micros() - off_min * 60_000_000 + micros;
    // the length of the period the text names
    let len: i64 = if frac.is_some() {
        1
    } else if se.is_some() {
        1_000_000
    } else if mi.is_some() {
        60_000_000
    } else if h.is_some() {
        3_600_000_000
    } else if d.is_some() {
        86_400_000_000
    } else if let Some(m) = mo {
        let next = if m == 12 { chrono::NaiveDate::from_ymd_opt(y + 1, 1, 1)? } else { chrono::NaiveDate::from_ymd_opt(y, m + 1, 1)? };
        (next - date).num_days() * 86_400_000_000
    } else {
        let next = chrono::NaiveDate::from_ymd_opt(y + 1, 1, 1)?;
        (next - date).num_days() * 86_400_000_000
    };
    Some((start, start + len))
}

/// Sort direction of a request: newest / most severe first unless asked otherwise; text columns A to Z.
fn is_desc(req: &DiscoverRequest) -> bool {
    match req.sort_dir.as_str() {
        "asc" => false,
        "desc" => true,
        _ => matches!(req.sort_field.as_str(), "" | "Timestamp" | "Level"),
    }
}

/// A timestamp as exports write it: ISO UTC, or the analyst's local time with its offset.
fn ts_text(us: i64, local: bool, off_min: i32) -> String {
    if !local {
        return iso_us(us);
    }
    let off = off_min as i64;
    let d = chrono::DateTime::<chrono::Utc>::from_timestamp_micros(us + off * 60_000_000).map(|d| d.format("%Y-%m-%d %H:%M:%S%.6f").to_string()).unwrap_or_default();
    format!("{d} {}{:02}:{:02}", if off < 0 { '-' } else { '+' }, off.abs() / 60, off.abs() % 60)
}

pub fn iso_us(us: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_micros(us).map(|d| d.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()).unwrap_or_default()
}

fn json_arr(s: &Option<String>) -> Vec<String> {
    match s.as_deref() {
        None | Some("") => vec![],
        Some(t) => match serde_json::from_str::<Value>(t) {
            Ok(Value::Array(a)) => a.into_iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).filter(|x| !x.is_empty()).collect(),
            Ok(Value::String(s)) if !s.is_empty() => s.split(" ¦ ").map(String::from).collect(),
            _ => t.split(" ¦ ").filter(|x| !x.is_empty()).map(String::from).collect(),
        },
    }
}

fn obj_of(s: &Option<String>) -> Map<String, Value> {
    match s.as_deref().map(serde_json::from_str::<Value>) {
        Some(Ok(Value::Object(m))) => m,
        Some(Ok(Value::Null)) | None => Map::new(),
        Some(Ok(other)) => {
            let mut m = Map::new();
            m.insert("Details".into(), other);
            m
        }
        Some(Err(_)) => {
            let mut m = Map::new();
            if let Some(t) = s.as_deref().filter(|t| !t.is_empty()) {
                m.insert("Details".into(), Value::String(t.to_string()));
            }
            m
        }
    }
}

/// JSON values for the `_f` field: numbers are indexed both as numbers (ranges) and as text (wildcards).
fn index_value(v: &Value) -> OwnedValue {
    match v {
        Value::Number(n) => OwnedValue::Array(vec![OwnedValue::from(Value::Number(n.clone())), OwnedValue::Str(n.to_string())]),
        Value::Bool(b) => OwnedValue::Array(vec![OwnedValue::Bool(*b), OwnedValue::Str(b.to_string())]),
        Value::Array(a) => OwnedValue::Array(a.iter().map(index_value).collect()),
        Value::Object(o) => OwnedValue::Object(o.iter().map(|(k, v)| (k.clone(), index_value(v))).collect()),
        other => OwnedValue::from(other.clone()),
    }
}

fn text_of(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push(' ');
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push(' ');
        }
        Value::Bool(b) => {
            out.push_str(if *b { "true " } else { "false " });
        }
        Value::Array(a) => a.iter().for_each(|x| text_of(x, out)),
        Value::Object(o) => o.values().for_each(|x| text_of(x, out)),
        Value::Null => {}
    }
}

/// One detection row as read for indexing.
struct Row {
    id: i64,
    ts: i64,
    host: String,
    computer: String,
    channel: String,
    provider: Option<String>,
    event_id: Option<i64>,
    record_id: Option<i64>,
    rule_title: String,
    level: String,
    level_num: i64,
    tactics: Option<String>,
    tags: Option<String>,
    other: Option<String>,
    details: Option<String>,
    rule_file: Option<String>,
    rule_id: Option<String>,
    evtx_file: Option<String>,
    author: Option<String>,
    status: Option<String>,
    source: String,
    source_name: Option<String>,
    is_correlation: i64,
    uid: Option<i64>,
    all_fields: Option<String>,
    rule_created: Option<String>,
    rule_modified: Option<String>,
}

const ROW_SQL: &str = "SELECT a.id, a.ts, a.host, COALESCE(a.computer,''), COALESCE(a.channel,''), a.provider, a.event_id, a.record_id, a.rule_title, a.level, a.level_num, a.mitre_tactics, a.mitre_tags, a.other_tags, a.details, a.rule_file, a.rule_id, a.evtx_file, a.rule_author, a.rule_status, a.source, a.source_name, a.is_correlation, a.uid, f.all_fields, a.rule_created, a.rule_modified FROM alerts a LEFT JOIN alert_all_fields f ON f.id = a.id";

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        ts: r.get(1)?,
        host: r.get(2)?,
        computer: r.get(3)?,
        channel: r.get(4)?,
        provider: r.get(5)?,
        event_id: r.get(6)?,
        record_id: r.get(7)?,
        rule_title: r.get(8)?,
        level: r.get(9)?,
        level_num: r.get(10)?,
        tactics: r.get(11)?,
        tags: r.get(12)?,
        other: r.get(13)?,
        details: r.get(14)?,
        rule_file: r.get(15)?,
        rule_id: r.get(16)?,
        evtx_file: r.get(17)?,
        author: r.get(18)?,
        status: r.get(19)?,
        source: r.get(20)?,
        source_name: r.get(21)?,
        is_correlation: r.get(22)?,
        uid: r.get(23)?,
        all_fields: r.get(24)?,
        rule_created: r.get(25)?,
        rule_modified: r.get(26)?,
    })
}

fn make_doc(f: &DF, r: &Row) -> TantivyDocument {
    let mut d = TantivyDocument::default();
    d.add_u64(f.id, r.id as u64);
    d.add_i64(f.ts, r.ts);
    d.add_u64(f.lv, r.level_num.max(0) as u64);
    if let Some(e) = r.event_id {
        d.add_u64(f.event_id, e.max(0) as u64);
        d.add_text(f.event_id_s, e.to_string());
    }
    if let Some(e) = r.record_id {
        d.add_u64(f.record_id, e.max(0) as u64);
    }
    let tactics = json_arr(&r.tactics);
    let tags = json_arr(&r.tags);
    let other = json_arr(&r.other);
    let details = obj_of(&r.details);
    let all_fields = obj_of(&r.all_fields);
    let mut add = |name: &'static str, v: &str| {
        if v.is_empty() {
            return;
        }
        if let Some(s) = f.strs.get(name) {
            d.add_text(s.raw, v);
            d.add_text(s.words, v);
        }
    };
    add("Level", &r.level);
    add("RuleTitle", &r.rule_title);
    add("Computer", &r.computer);
    add("Host", &r.host);
    add("Channel", &r.channel);
    add("Provider", r.provider.as_deref().unwrap_or(""));
    for t in &tactics {
        add("MitreTactics", t);
    }
    for t in &tags {
        add("MitreTags", t);
    }
    for t in &other {
        add("OtherTags", t);
    }
    add("RuleFile", r.rule_file.as_deref().unwrap_or(""));
    add("RuleID", r.rule_id.as_deref().unwrap_or(""));
    add("EvtxFile", r.evtx_file.as_deref().unwrap_or(""));
    add("RuleAuthor", r.author.as_deref().unwrap_or(""));
    add("Status", r.status.as_deref().unwrap_or(""));
    add("Source", &r.source);
    for t in &tactics {
        if let Some(full) = tactic_full(t) {
            d.add_text(f.tactic_names, full);
        }
    }
    let mut dtext = String::new();
    for v in details.values() {
        text_of(v, &mut dtext);
    }
    d.add_text(f.details_words, &dtext);
    // event fields: Details first (Hayabusa's abbreviations), then AllFieldInfo (original names)
    let mut merged: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in details.iter().chain(all_fields.iter()) {
        match merged.get_mut(k) {
            Some(existing) if existing != v => {
                let prev = existing.take();
                *existing = Value::Array(vec![prev, v.clone()]);
            }
            Some(_) => {}
            None => {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    let fobj: Vec<(String, OwnedValue)> = merged.iter().map(|(k, v)| (k.clone(), index_value(v))).collect();
    let ftobj: Vec<(String, OwnedValue)> = merged.iter().map(|(k, v)| (k.clone(), OwnedValue::from(v.clone()))).collect();
    d.add_object(f.f, fobj.into_iter().collect());
    d.add_object(f.ft, ftobj.into_iter().collect());
    // numbers (and decimal text that is a number) for range queries
    let nums: Vec<(String, OwnedValue)> = merged
        .iter()
        .filter_map(|(k, v)| {
            let n = match v {
                Value::Number(n) => n.as_i64().map(OwnedValue::I64).or_else(|| n.as_f64().map(OwnedValue::F64)),
                Value::String(t) => t.trim().parse::<i64>().ok().map(OwnedValue::I64),
                _ => None,
            }?;
            Some((k.clone(), n))
        })
        .collect();
    if !nums.is_empty() {
        d.add_object(f.fnum, nums.into_iter().collect());
    }
    let mut all = format!("{} {} {} {} {} ", r.rule_title, r.computer, r.channel, r.level, r.event_id.map(|e| e.to_string()).unwrap_or_default());
    for t in tactics.iter().chain(tags.iter()).chain(other.iter()) {
        all.push_str(t);
        all.push(' ');
        if let Some(full) = tactic_full(t) {
            all.push_str(full);
            all.push(' ');
        }
    }
    all.push_str(r.rule_file.as_deref().unwrap_or(""));
    all.push(' ');
    all.push_str(r.evtx_file.as_deref().unwrap_or(""));
    all.push(' ');
    for v in merged.values() {
        text_of(v, &mut all);
    }
    d.add_text(f.all, &all);
    let doc = json!({
        "id": r.id, "ts": r.ts, "Timestamp": iso_us(r.ts), "RuleTitle": r.rule_title, "Level": r.level, "LevelNum": r.level_num,
        "Computer": r.computer, "Host": r.host, "Channel": r.channel, "Provider": r.provider, "EventID": r.event_id, "RecordID": r.record_id,
        "MitreTactics": tactics, "MitreTags": tags, "OtherTags": other, "Details": Value::Object(details), "AllFieldInfo": Value::Object(all_fields),
        "RuleFile": r.rule_file, "RuleID": r.rule_id, "EvtxFile": r.evtx_file, "RuleAuthor": r.author, "Status": r.status,
        "RuleCreationDate": r.rule_created, "RuleModifiedDate": r.rule_modified,
        "Source": r.source, "SourceName": r.source_name, "is_correlation": r.is_correlation != 0, "uid": r.uid,
    });
    d.add_text(f.doc, doc.to_string());
    d
}

/// `case/discover/<build>/` holds an index; `case/discover/CURRENT` names the one in use.
pub fn root_dir(case_dir: &Path) -> PathBuf {
    case_dir.join("discover")
}

#[derive(Serialize, Deserialize, Default)]
struct IndexMeta {
    version: u32,
    alerts: u64,
    max_id: i64,
    built: String,
    secs: f64,
}

fn db_signature(db: &rusqlite::Connection) -> Result<(u64, i64)> {
    Ok(db.query_row("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM alerts", [], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?)
}

impl DiscoverIndex {
    fn open_dir(dir: &Path, alerts: u64) -> Result<Self> {
        let index = Index::open_in_dir(dir).context("open detections index")?;
        register(&index);
        let (_, f) = build_schema();
        let reader = index.reader_builder().reload_policy(ReloadPolicy::Manual).try_into()?;
        Ok(DiscoverIndex { dir: dir.to_path_buf(), index, reader, f, alerts, cache: Mutex::new(Vec::new()), json_fields: RwLock::new(None), values_cache: Mutex::new(HashMap::new()) })
    }

    /// The case's detections index if it exists and matches the case database (same version, same detections).
    pub fn open_current(case_dir: &Path, db: &rusqlite::Connection) -> Result<Option<Self>> {
        let root = root_dir(case_dir);
        let Ok(cur) = std::fs::read_to_string(root.join("CURRENT")) else { return Ok(None) };
        let dir = root.join(cur.trim());
        let Ok(meta) = std::fs::read(dir.join("hg-meta.json")) else { return Ok(None) };
        let meta: IndexMeta = serde_json::from_slice(&meta).unwrap_or_default();
        let (n, max_id) = db_signature(db)?;
        if meta.version != INDEX_VERSION || meta.alerts != n || meta.max_id != max_id {
            return Ok(None);
        }
        // builds left over from earlier runs (best effort: an index still open elsewhere stays)
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                if e.path().is_dir() && e.file_name().to_string_lossy() != cur.trim() {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        Ok(Some(Self::open_dir(&dir, n)?))
    }

    /// Build the index from the case database (its own connection: the case stays usable meanwhile).
    pub fn build(case_dir: &Path, state: &BuildHandle) -> Result<Self> {
        let t0 = std::time::Instant::now();
        {
            let mut s = state.lock();
            *s = BuildState { running: true, phase: "reading detections".into(), started: Some(crate::util::now_iso()), ..Default::default() };
        }
        let r = Self::build_inner(case_dir, state, t0);
        if r.is_err() {
            // a failed build leaves nothing behind
            if let Ok(rd) = std::fs::read_dir(root_dir(case_dir)) {
                let cur = std::fs::read_to_string(root_dir(case_dir).join("CURRENT")).unwrap_or_default();
                for e in rd.flatten() {
                    if e.path().is_dir() && e.file_name().to_string_lossy() != cur.trim() && e.file_name().to_string_lossy().ends_with(&format!("-{}", std::process::id())) {
                        let _ = std::fs::remove_dir_all(e.path());
                    }
                }
            }
        }
        let mut s = state.lock();
        s.running = false;
        s.secs = t0.elapsed().as_secs_f64();
        s.finished = Some(crate::util::now_iso());
        match &r {
            Ok(_) => s.phase = "ready".into(),
            Err(e) => {
                s.phase = "failed".into();
                s.error = Some(format!("{e:#}"));
            }
        }
        r
    }

    fn build_inner(case_dir: &Path, state: &BuildHandle, t0: std::time::Instant) -> Result<Self> {
        let db = rusqlite::Connection::open_with_flags(case_dir.join("case.sqlite"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        db.busy_timeout(std::time::Duration::from_secs(30))?;
        let (n, max_id) = db_signature(&db)?;
        state.lock().total = n;
        let root = root_dir(case_dir);
        std::fs::create_dir_all(&root)?;
        let name = format!("b{}-{}", chrono::Utc::now().format("%Y%m%d%H%M%S"), std::process::id());
        let dir = root.join(&name);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        std::fs::create_dir_all(&dir)?;
        let (schema, f) = build_schema();
        let index = Index::create_in_dir(&dir, schema)?;
        register(&index);
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8);
        let mut writer: IndexWriter = index.writer_with_num_threads(threads, (threads * 150_000_000).min(1_200_000_000))?;
        // no merges in the background while building: one explicit merge at the end
        writer.set_merge_policy(Box::new(tantivy::indexer::NoMergePolicy));
        // rows are read on this thread and turned into documents in parallel, in chunks
        let mut st = db.prepare(&format!("{ROW_SQL} ORDER BY a.id"))?;
        let mut rows = st.query([])?;
        let mut chunk: Vec<Row> = Vec::with_capacity(4096);
        let mut done = 0u64;
        let flush = |chunk: &mut Vec<Row>, writer: &IndexWriter| -> Result<()> {
            use rayon::prelude::*;
            let docs: Vec<TantivyDocument> = chunk.par_iter().map(|r| make_doc(&f, r)).collect();
            for d in docs {
                writer.add_document(d)?;
            }
            chunk.clear();
            Ok(())
        };
        state.lock().phase = "indexing detections".into();
        while let Some(r) = rows.next()? {
            chunk.push(row_from(r)?);
            if chunk.len() == 4096 {
                done += chunk.len() as u64;
                flush(&mut chunk, &writer)?;
                state.lock().done = done;
            }
        }
        done += chunk.len() as u64;
        flush(&mut chunk, &writer)?;
        state.lock().done = done;
        state.lock().phase = "writing the index".into();
        writer.commit()?;
        // one segment: string ordinals then sort the same way across the whole index
        let ids = index.searchable_segment_ids()?;
        if ids.len() > 1 {
            state.lock().phase = "merging".into();
            writer.merge(&ids).wait()?;
        }
        writer.wait_merging_threads()?;
        let meta = IndexMeta { version: INDEX_VERSION, alerts: n, max_id, built: crate::util::now_iso(), secs: t0.elapsed().as_secs_f64() };
        std::fs::write(dir.join("hg-meta.json"), serde_json::to_vec_pretty(&meta)?)?;
        std::fs::write(root.join("CURRENT"), &name)?;
        drop(rows);
        drop(st);
        let out = Self::open_dir(&dir, n)?;
        // the previous builds go once nothing reads them (a reader of the old one may still be open)
        if let Ok(rd) = std::fs::read_dir(&root) {
            for e in rd.flatten() {
                if e.path().is_dir() && e.file_name().to_string_lossy() != name {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------ fields

    /// Event field names (Details / AllFieldInfo keys) in the index, with whether they hold numbers.
    pub fn json_fields(&self) -> Arc<Vec<(String, bool)>> {
        if let Some(v) = self.json_fields.read().clone() {
            return v;
        }
        let mut map: BTreeMap<String, bool> = BTreeMap::new();
        let searcher = self.reader.searcher();
        for seg in searcher.segment_readers() {
            let Ok(inv) = seg.inverted_index(self.f.f) else { continue };
            let dict = inv.terms();
            let mut start: Vec<u8> = Vec::new();
            for _ in 0..50_000 {
                let Ok(mut st) = dict.range().ge(&start).into_stream() else { break };
                if !st.advance() {
                    break;
                }
                let k = st.key().to_vec();
                let end = k.iter().position(|&b| b == 0).unwrap_or(k.len());
                if end < k.len() {
                    let path = String::from_utf8_lossy(&k[..end]).replace('\u{1}', ".");
                    let typ = k.get(end + 1).copied().unwrap_or(b's');
                    let numeric = matches!(typ, b'i' | b'u' | b'f');
                    let e = map.entry(path).or_insert(false);
                    *e = *e || numeric;
                    // next type code of this path, then the next path
                    let mut next = k[..=end + 1].to_vec();
                    if let Some(last) = next.last_mut() {
                        *last = last.saturating_add(1);
                    }
                    if next.last() == Some(&0) {
                        next = k[..end].to_vec();
                        next.push(1);
                    }
                    start = next;
                } else {
                    start = k;
                    start.push(0);
                }
            }
        }
        let v = Arc::new(map.into_iter().collect::<Vec<_>>());
        *self.json_fields.write() = Some(v.clone());
        v
    }

    /// Every searchable field with its type, for the field list and autocomplete.
    pub fn fields(&self) -> Value {
        let mut out: Vec<Value> = CORE
            .iter()
            .map(|c| json!({"name": c.name, "type": c.kind, "source": if c.kind == Kind::Mark { "mark" } else { "hayabusa" }, "multi": c.multi, "help": c.help,
                            "sortable": matches!(c.kind, Kind::Date | Kind::Number) || (c.kind == Kind::String && c.name != "Details" && !c.multi), "aggregatable": c.kind != Kind::Date && c.name != "Details"}))
            .collect();
        let core: HashSet<String> = CORE.iter().map(|c| c.name.to_ascii_lowercase()).collect();
        for (name, numeric) in self.json_fields().iter() {
            if core.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            out.push(json!({"name": name, "type": if *numeric { Kind::Number } else { Kind::String }, "source": "event", "multi": false, "help": "Event field (Hayabusa Details / AllFieldInfo)", "sortable": false, "aggregatable": true}));
        }
        json!(out)
    }

    fn resolve(&self, name: &str) -> std::result::Result<Target, (String, Option<String>)> {
        let bare = name.strip_prefix("Details.").or_else(|| name.strip_prefix("AllFieldInfo.")).unwrap_or(name);
        let jf = self.json_fields();
        // an event field spelt exactly as in the event wins over an alias (Sysmon's "User", "Hashes")
        if let Some((p, _)) = jf.iter().find(|(p, _)| p == bare) {
            if CORE.iter().all(|c| c.name != bare) {
                return Ok(Target::Json(p.clone()));
            }
        }
        if let Some(c) = CORE.iter().find(|c| c.name == bare).map(|c| c.name).or_else(|| alias(bare)) {
            return Ok(match CORE.iter().find(|x| x.name == c).map(|x| x.kind).unwrap_or(Kind::String) {
                Kind::Date => Target::Ts,
                Kind::Mark => Target::Mark(c),
                Kind::Number => Target::Num(c),
                Kind::String if c == "Level" => Target::Level,
                Kind::String if c == "Details" => Target::DetailsWords,
                Kind::String => Target::Str(c),
            });
        }
        if let Some((p, _)) = jf.iter().find(|(p, _)| p.eq_ignore_ascii_case(bare)) {
            return Ok(Target::Json(p.clone()));
        }
        let mut names: Vec<&str> = CORE.iter().map(|c| c.name).collect();
        names.extend(jf.iter().map(|(p, _)| p.as_str()));
        let sugg = kql::did_you_mean(bare, names.iter().copied());
        Err((
            match &sugg {
                Some(s) => format!("Unknown field \"{name}\". Did you mean \"{s}\"?"),
                None => format!("Unknown field \"{name}\". Open the field list on the left to see every field of this case."),
            },
            sugg,
        ))
    }

    // ------------------------------------------------------------ compile

    fn term_q(&self, field: Field, text: &str) -> Box<dyn Query> {
        Box::new(TermQuery::new(Term::from_field_text(field, text), IndexRecordOption::Basic))
    }
    fn regex_q(&self, field: Field, pattern: &str) -> std::result::Result<Box<dyn Query>, String> {
        RegexQuery::from_pattern(pattern, field).map(|q| Box::new(q) as Box<dyn Query>).map_err(|e| format!("Invalid pattern: {e}"))
    }
    fn words_q(&self, field: Field, text: &str) -> Option<Box<dyn Query>> {
        let w = words_of(text);
        match w.len() {
            0 => None,
            1 => Some(Box::new(TermQuery::new(Term::from_field_text(field, &w[0]), IndexRecordOption::Basic))),
            _ => Some(Box::new(PhraseQuery::new(w.iter().map(|x| Term::from_field_text(field, x)).collect()))),
        }
    }
    fn json_term(&self, field: Field, path: &str, token: &str) -> Term {
        let mut t = Term::from_field_json_path(field, path, false);
        t.append_type_and_str(token);
        t
    }
    fn json_words_q(&self, path: &str, text: &str) -> Option<Box<dyn Query>> {
        let w = words_of(text);
        match w.len() {
            0 => None,
            1 => Some(Box::new(TermQuery::new(self.json_term(self.f.ft, path, &w[0]), IndexRecordOption::Basic))),
            _ => Some(Box::new(PhraseQuery::new(w.iter().map(|x| self.json_term(self.f.ft, path, x)).collect()))),
        }
    }
    fn any(&self, qs: Vec<Box<dyn Query>>) -> Box<dyn Query> {
        match qs.len() {
            0 => Box::new(EmptyQuery),
            1 => qs.into_iter().next().unwrap(),
            _ => Box::new(BooleanQuery::new(qs.into_iter().map(|q| (Occur::Should, q)).collect())),
        }
    }
    fn mark_ids(&self, marks: &Marks, f: impl Fn(&Mark) -> bool) -> Box<dyn Query> {
        let terms: Vec<Term> = marks.iter().filter(|(_, m)| f(m)).map(|(id, _)| Term::from_field_u64(self.f.id, *id)).collect();
        if terms.is_empty() {
            Box::new(EmptyQuery)
        } else {
            Box::new(TermSetQuery::new(terms))
        }
    }

    /// The query for `field:value` (or free text when `field` is None).
    fn match_q(&self, field: Option<&str>, val: &Val, lucene: bool, marks: &Marks, tz: i32) -> std::result::Result<Box<dyn Query>, (String, Option<String>)> {
        let e = |m: String| (m, None);
        let Some(name) = field else {
            // free text over every value of the detection
            return Ok(match val {
                Val::Term(v) | Val::Phrase(v) => self.words_q(self.f.all, v).unwrap_or_else(|| Box::new(AllQuery)),
                Val::Wildcard(v) => {
                    let parts: Vec<String> = v.split(|c: char| !(c.is_alphanumeric() || c == '*' || c == '?' || c == '_')).filter(|p| !p.is_empty() && p.chars().any(|c| c != '*' && c != '?')).map(String::from).collect();
                    if parts.is_empty() {
                        return Ok(Box::new(AllQuery));
                    }
                    let mut must = Vec::new();
                    for p in parts {
                        must.push((Occur::Must, self.regex_q(self.f.all, &wildcard_regex(&p, lucene)).map_err(e)?));
                    }
                    Box::new(BooleanQuery::new(must))
                }
                Val::Regex(r) => self.regex_q(self.f.all, r).map_err(e)?,
            });
        };
        let target = self.resolve(name)?;
        Ok(match (&target, val) {
            (Target::Ts, v) => {
                let text = v.text();
                if let Val::Wildcard(w) = v {
                    let prefix = w.trim_end_matches('*').trim_end_matches(['T', ' ', '-', ':']);
                    let (a, b) = parse_time_span(prefix, tz).ok_or_else(|| e(format!("\"{w}\" is not a date or time (use YYYY-MM-DD HH:MM:SS)")))?;
                    return Ok(Box::new(RangeQuery::new(RB::Included(Term::from_field_i64(self.f.ts, a)), RB::Excluded(Term::from_field_i64(self.f.ts, b)))));
                }
                let (a, b) = parse_time_span(text, tz).ok_or_else(|| e(format!("\"{text}\" is not a date or time (use YYYY-MM-DD HH:MM:SS)")))?;
                Box::new(RangeQuery::new(RB::Included(Term::from_field_i64(self.f.ts, a)), RB::Excluded(Term::from_field_i64(self.f.ts, b))))
            }
            (Target::Level, Val::Term(v) | Val::Phrase(v)) => {
                let n = crate::level_num(v);
                let n = if n > 0 { n as u64 } else { v.parse::<u64>().map_err(|_| (format!("\"{v}\" is not a level. Levels: critical (crit), high, medium (med), low, informational (info)"), kql::did_you_mean(v, ["critical", "high", "medium", "low", "informational"]).map(|s| format!("Level:{s}"))))? };
                Box::new(TermQuery::new(Term::from_field_u64(self.f.lv, n), IndexRecordOption::Basic))
            }
            (Target::Level, Val::Wildcard(v)) => {
                // crit* / *med* match both the short and the long level names
                let re = regex::Regex::new(&format!("^{}$", wildcard_regex(v, lucene))).map_err(|x| e(x.to_string()))?;
                let terms: Vec<Term> = [(5u64, "critical", "crit"), (4, "high", "high"), (3, "medium", "med"), (2, "low", "low"), (1, "informational", "info")]
                    .iter()
                    .filter(|(_, a, b)| re.is_match(a) || re.is_match(b))
                    .map(|(n, _, _)| Term::from_field_u64(self.f.lv, *n))
                    .collect();
                if terms.is_empty() {
                    Box::new(EmptyQuery)
                } else {
                    Box::new(TermSetQuery::new(terms))
                }
            }
            (Target::Level, Val::Regex(r)) => self.regex_q(self.f.strs["Level"].raw, r).map_err(e)?,
            (Target::Num(n), v) => {
                let fld = if *n == "EventID" { self.f.event_id } else { self.f.record_id };
                match v {
                    Val::Term(x) | Val::Phrase(x) => {
                        let num: u64 = x.trim().parse().map_err(|_| e(format!("{n} is a number: \"{x}\" is not")))?;
                        Box::new(TermQuery::new(Term::from_field_u64(fld, num), IndexRecordOption::Basic))
                    }
                    Val::Wildcard(x) if *n == "EventID" => self.regex_q(self.f.event_id_s, &wildcard_regex(x, lucene)).map_err(e)?,
                    Val::Regex(r) if *n == "EventID" => self.regex_q(self.f.event_id_s, r).map_err(e)?,
                    _ => return Err(e(format!("{n} is a number: use {n}:4624 or a range like {n} >= 4624"))),
                }
            }
            (Target::Str(n), v) => {
                let s = &self.f.strs[n];
                let mut qs: Vec<Box<dyn Query>> = Vec::new();
                match v {
                    Val::Term(x) | Val::Phrase(x) => {
                        qs.push(self.term_q(s.raw, &x.to_lowercase()));
                        if let Some(w) = self.words_q(s.words, x) {
                            qs.push(w);
                        }
                        if *n == "MitreTactics" {
                            qs.push(self.term_q(self.f.tactic_names, &x.to_lowercase()));
                            if let Some(full) = tactic_full(x) {
                                qs.push(self.term_q(self.f.tactic_names, &full.to_lowercase()));
                            }
                        }
                    }
                    Val::Wildcard(x) => {
                        let re = wildcard_regex(x, lucene);
                        qs.push(self.regex_q(s.raw, &re).map_err(e)?);
                        // the pattern may also name one word of the value (RuleTitle:mimi*)
                        if !x.chars().any(|c| c.is_whitespace() || (!c.is_alphanumeric() && c != '*' && c != '?' && c != '_')) {
                            qs.push(self.regex_q(s.words, &re).map_err(e)?);
                        }
                        if *n == "MitreTactics" {
                            qs.push(self.regex_q(self.f.tactic_names, &re).map_err(e)?);
                        }
                    }
                    Val::Regex(r) => qs.push(self.regex_q(s.raw, &format!("(?i){r}")).map_err(e)?),
                }
                self.any(qs)
            }
            (Target::DetailsWords, v) => match v {
                Val::Term(x) | Val::Phrase(x) => self.words_q(self.f.details_words, x).unwrap_or_else(|| Box::new(AllQuery)),
                Val::Wildcard(x) => self.regex_q(self.f.details_words, &wildcard_regex(x, lucene)).map_err(e)?,
                Val::Regex(r) => self.regex_q(self.f.details_words, r).map_err(e)?,
            },
            (Target::Json(p), v) => {
                let mut qs: Vec<Box<dyn Query>> = Vec::new();
                match v {
                    Val::Term(x) | Val::Phrase(x) => {
                        qs.push(Box::new(TermQuery::new(self.json_term(self.f.f, p, &x.to_lowercase()), IndexRecordOption::Basic)));
                        if let Some(w) = self.json_words_q(p, x) {
                            qs.push(w);
                        }
                        if let Some(t) = tantivy::json_utils::convert_to_fast_value_and_append_to_json_term(&Term::from_field_json_path(self.f.f, p, false), x.trim(), true) {
                            qs.push(Box::new(TermQuery::new(t, IndexRecordOption::Basic)));
                        }
                    }
                    Val::Wildcard(x) => qs.push(self.regex_q(self.f.f, &format!("{}\\x00s{}", json_path_bytes(p), wildcard_regex(x, lucene))).map_err(e)?),
                    Val::Regex(r) => qs.push(self.regex_q(self.f.f, &format!("{}\\x00s(?i:{})", json_path_bytes(p), r)).map_err(e)?),
                }
                self.any(qs)
            }
            (Target::Mark(m), v) => {
                let text = v.text().to_lowercase();
                let matches = |s: &Option<String>| -> bool {
                    let Some(s) = s else { return false };
                    let s = s.to_lowercase();
                    match v {
                        Val::Wildcard(w) => regex::Regex::new(&format!("^{}$", wildcard_regex(w, lucene))).map(|re| re.is_match(&s)).unwrap_or(false),
                        Val::Regex(r) => regex::Regex::new(&format!("(?i){r}")).map(|re| re.is_match(&s)).unwrap_or(false),
                        _ => s == text || s.replace(['-', '_'], " ") == text.replace(['-', '_'], " ") || (*m == "Note" && words_of(&s).iter().any(|w| words_of(&text).contains(w))),
                    }
                };
                match *m {
                    "Phase" => self.mark_ids(marks, |x| matches(&x.phase)),
                    "Verdict" => self.mark_ids(marks, |x| matches(&x.verdict)),
                    "Note" => self.mark_ids(marks, |x| matches(&x.note)),
                    _ => {
                        let want = matches!(text.as_str(), "true" | "yes" | "1");
                        if want {
                            self.mark_ids(marks, |x| x.on_timeline)
                        } else {
                            let inner = self.mark_ids(marks, |x| x.on_timeline);
                            Box::new(BooleanQuery::new(vec![(Occur::Must, Box::new(AllQuery)), (Occur::MustNot, inner)]))
                        }
                    }
                }
            }
        })
    }

    fn exists_q(&self, name: &str, marks: &Marks) -> std::result::Result<Box<dyn Query>, (String, Option<String>)> {
        let e = |m: String| (m, None);
        Ok(match self.resolve(name)? {
            Target::Ts => Box::new(AllQuery),
            Target::Level => Box::new(AllQuery),
            Target::Num(n) => Box::new(ExistsQuery::new(n.to_string(), false)),
            Target::Str(n) => Box::new(ExistsQuery::new(n.to_string(), false)),
            Target::DetailsWords => self.regex_q(self.f.details_words, ".+").map_err(e)?,
            Target::Json(p) => self.regex_q(self.f.f, &format!("{}\\x00.*", json_path_bytes(&p))).map_err(e)?,
            Target::Mark(m) => match m {
                "Phase" => self.mark_ids(marks, |x| x.phase.is_some()),
                "Verdict" => self.mark_ids(marks, |x| x.verdict.is_some()),
                "Note" => self.mark_ids(marks, |x| x.note.as_deref().is_some_and(|n| !n.trim().is_empty())),
                _ => self.mark_ids(marks, |x| x.on_timeline),
            },
        })
    }

    fn range_q(&self, name: &str, lo: &Option<kql::Bound>, hi: &Option<kql::Bound>, tz: i32) -> std::result::Result<Box<dyn Query>, (String, Option<String>)> {
        let e = |m: String| (m, None);
        let target = self.resolve(name)?;
        let num_bound = |b: &Option<kql::Bound>, f: &dyn Fn(&str) -> Option<u64>, field: Field| -> std::result::Result<RB<Term>, (String, Option<String>)> {
            Ok(match b {
                None => RB::Unbounded,
                Some(b) => {
                    let v = f(&b.value).ok_or_else(|| e(format!("\"{}\" is not a number", b.value)))?;
                    if b.inclusive {
                        RB::Included(Term::from_field_u64(field, v))
                    } else {
                        RB::Excluded(Term::from_field_u64(field, v))
                    }
                }
            })
        };
        Ok(match target {
            Target::Ts => {
                // a date names a period: "> 2023-01-05" starts after that day, ">= 2023-01-05" at its start
                let lo_b = match lo {
                    None => RB::Unbounded,
                    Some(b) => {
                        let (a, z) = parse_time_span(&b.value, tz).ok_or_else(|| e(format!("\"{}\" is not a date or time (use YYYY-MM-DD HH:MM:SS)", b.value)))?;
                        if b.inclusive {
                            RB::Included(Term::from_field_i64(self.f.ts, a))
                        } else {
                            RB::Included(Term::from_field_i64(self.f.ts, z))
                        }
                    }
                };
                let hi_b = match hi {
                    None => RB::Unbounded,
                    Some(b) => {
                        let (a, z) = parse_time_span(&b.value, tz).ok_or_else(|| e(format!("\"{}\" is not a date or time (use YYYY-MM-DD HH:MM:SS)", b.value)))?;
                        if b.inclusive {
                            RB::Excluded(Term::from_field_i64(self.f.ts, z))
                        } else {
                            RB::Excluded(Term::from_field_i64(self.f.ts, a))
                        }
                    }
                };
                Box::new(RangeQuery::new(lo_b, hi_b))
            }
            Target::Level => {
                let lf = |s: &str| -> Option<u64> {
                    let n = crate::level_num(s);
                    if n > 0 {
                        Some(n as u64)
                    } else {
                        s.parse().ok()
                    }
                };
                Box::new(RangeQuery::new(num_bound(lo, &lf, self.f.lv)?, num_bound(hi, &lf, self.f.lv)?))
            }
            Target::Num(n) => {
                let fld = if n == "EventID" { self.f.event_id } else { self.f.record_id };
                let pf = |s: &str| s.trim().parse::<u64>().ok();
                Box::new(RangeQuery::new(num_bound(lo, &pf, fld)?, num_bound(hi, &pf, fld)?))
            }
            Target::Str(n) => {
                let s = &self.f.strs[n];
                let b = |x: &Option<kql::Bound>| match x {
                    None => RB::Unbounded,
                    Some(b) if b.inclusive => RB::Included(Term::from_field_text(s.raw, &b.value.to_lowercase())),
                    Some(b) => RB::Excluded(Term::from_field_text(s.raw, &b.value.to_lowercase())),
                };
                Box::new(RangeQuery::new(b(lo), b(hi)))
            }
            Target::Json(p) => {
                // numbers compare as numbers when both ends are numbers, else as text
                let numeric = [lo, hi].iter().all(|b| b.as_ref().map(|b| b.value.trim().parse::<f64>().is_ok()).unwrap_or(true));
                if !numeric {
                    return Err(e(format!("{name} can only be compared with < or > to numbers")));
                }
                let mk = |b: &Option<kql::Bound>| -> RB<Term> {
                    match b {
                        None => RB::Unbounded,
                        Some(b) => {
                            let mut t = Term::from_field_json_path(self.f.fnum, &p, false);
                            if numeric {
                                let v = b.value.trim();
                                if let Ok(i) = v.parse::<i64>() {
                                    t.append_type_and_fast_value(i);
                                } else {
                                    t.append_type_and_fast_value(v.parse::<f64>().unwrap_or(0.0));
                                }
                            } else {
                                t.append_type_and_str(&b.value.to_lowercase());
                            }
                            if b.inclusive {
                                RB::Included(t)
                            } else {
                                RB::Excluded(t)
                            }
                        }
                    }
                };
                Box::new(RangeQuery::new(mk(lo), mk(hi)))
            }
            Target::DetailsWords | Target::Mark(_) => return Err(e(format!("{name} cannot be compared with < or >"))),
        })
    }

    fn compile(&self, n: &Node, lucene: bool, marks: &Marks, tz: i32, src: &str) -> std::result::Result<Box<dyn Query>, QueryError> {
        let wrap = |span: (usize, usize), (message, sugg): (String, Option<String>), field: Option<&str>| -> QueryError {
            let suggestion = match (sugg, field) {
                (Some(s), Some(f)) if !s.contains(':') => {
                    // replace the field name inside the span
                    let s16: Vec<u16> = src.encode_utf16().collect();
                    let seg = String::from_utf16_lossy(&s16[span.0.min(s16.len())..span.1.min(s16.len())]);
                    seg.find(f).map(|i| kql::replace_utf16(src, span.0 + seg[..i].encode_utf16().count(), f.encode_utf16().count(), &s))
                }
                (Some(s), _) => Some(kql::replace_utf16(src, span.0, span.1 - span.0, &s)),
                _ => None,
            };
            QueryError { message, pos: span.0, len: (span.1 - span.0).max(1), suggestion }
        };
        Ok(match n {
            Node::All => Box::new(AllQuery),
            Node::And { items } => {
                let mut c = Vec::new();
                let mut positive = false;
                for it in items {
                    if let Node::Not { item } = it {
                        c.push((Occur::MustNot, self.compile(item, lucene, marks, tz, src)?));
                    } else {
                        positive = true;
                        c.push((Occur::Must, self.compile(it, lucene, marks, tz, src)?));
                    }
                }
                if !positive {
                    c.push((Occur::Must, Box::new(AllQuery)));
                }
                Box::new(BooleanQuery::new(c))
            }
            Node::Or { items } => {
                let mut c = Vec::new();
                for it in items {
                    c.push((Occur::Should, self.compile(it, lucene, marks, tz, src)?));
                }
                Box::new(BooleanQuery::new(c))
            }
            Node::Not { item } => Box::new(BooleanQuery::new(vec![(Occur::Must, Box::new(AllQuery)), (Occur::MustNot, self.compile(item, lucene, marks, tz, src)?)])),
            Node::Match { field, value, span } => {
                // "C:\Windows" / "http://x" typed without quotes: the "field" is part of the text
                if let (Some(f), Val::Term(v)) = (field, value) {
                    if (v.starts_with('\\') || v.starts_with('/')) && self.resolve(f).is_err() {
                        return Ok(self.words_q(self.f.all, &format!("{f}:{v}")).unwrap_or_else(|| Box::new(AllQuery)));
                    }
                }
                self.match_q(field.as_deref(), value, lucene, marks, tz).map_err(|x| wrap(*span, x, field.as_deref()))?
            }
            Node::Range { field, lo, hi, span } => self.range_q(field, lo, hi, tz).map_err(|x| wrap(*span, x, Some(field)))?,
            Node::Exists { field, span } => self.exists_q(field, marks).map_err(|x| wrap(*span, x, Some(field)))?,
        })
    }

    fn pill_q(&self, p: &Pill, marks: &Marks, tz: i32) -> std::result::Result<Option<Box<dyn Query>>, QueryError> {
        if p.disabled {
            return Ok(None);
        }
        let err = |(message, suggestion): (String, Option<String>)| QueryError { message: format!("Filter \"{}\": {message}", p.field), pos: 0, len: 0, suggestion };
        let exact = |v: &str| -> std::result::Result<Box<dyn Query>, QueryError> {
            // a pill value is exact: quoted, so it matches the whole value or the phrase of its words
            self.match_q(Some(&p.field), &Val::Phrase(v.to_string()), false, marks, tz).map_err(err)
        };
        let q: Box<dyn Query> = match p.op.as_str() {
            "exists" => self.exists_q(&p.field, marks).map_err(err)?,
            "is_one_of" | "one_of" => {
                let vals: Vec<&String> = p.values.iter().filter(|v| !v.is_empty()).collect();
                if vals.is_empty() {
                    return Ok(None);
                }
                let mut qs = Vec::new();
                for v in vals {
                    qs.push(exact(v)?);
                }
                self.any(qs)
            }
            "between" => {
                let lo = p.values.first().filter(|v| !v.is_empty()).map(|v| kql::Bound { value: v.clone(), inclusive: true });
                let hi = p.values.get(1).filter(|v| !v.is_empty()).map(|v| kql::Bound { value: v.clone(), inclusive: true });
                if lo.is_none() && hi.is_none() {
                    return Ok(None);
                }
                self.range_q(&p.field, &lo, &hi, tz).map_err(err)?
            }
            "contains" => self.match_q(Some(&p.field), &Val::Wildcard(format!("*{}*", p.value.replace('*', ""))), false, marks, tz).map_err(err)?,
            "query" => {
                let n = kql::parse(&p.value, Lang::Kql).map_err(|e| QueryError { message: format!("Filter: {}", e.message), pos: 0, len: 0, suggestion: None })?;
                self.compile(&n, false, marks, tz, &p.value)?
            }
            _ => exact(&p.value)?,
        };
        Ok(Some(if p.negate { Box::new(BooleanQuery::new(vec![(Occur::Must, Box::new(AllQuery)), (Occur::MustNot, q)])) } else { q }))
    }

    /// The whole query of a request (query bar, pills, time range, id restriction).
    fn request_query(&self, req: &DiscoverRequest, marks: &Marks) -> std::result::Result<(Box<dyn Query>, Option<Node>), QueryError> {
        let lang = Lang::parse(&req.lang);
        let node = kql::parse(&req.query, lang)?;
        let mut must: Vec<(Occur, Box<dyn Query>)> = vec![(Occur::Must, self.compile(&node, lang == Lang::Lucene, marks, req.tz_offset_min, &req.query)?)];
        for p in &req.filters {
            if let Some(q) = self.pill_q(p, marks, req.tz_offset_min)? {
                must.push((Occur::Must, q));
            }
        }
        if req.from_ts.is_some() || req.to_ts.is_some() {
            must.push((Occur::Must, Box::new(RangeQuery::new(RB::Included(Term::from_field_i64(self.f.ts, req.from_ts.unwrap_or(i64::MIN))), RB::Included(Term::from_field_i64(self.f.ts, req.to_ts.unwrap_or(i64::MAX)))))));
        }
        if let Some(ids) = &req.ids {
            must.push((Occur::Must, Box::new(TermSetQuery::new(ids.iter().map(|i| Term::from_field_u64(self.f.id, *i))))));
        }
        Ok((Box::new(BooleanQuery::new(must)), Some(node)))
    }

    // ------------------------------------------------------------ run

    /// Every matching document, sorted, cached per (query, sort).
    fn sorted(&self, q: &dyn Query, key: &str, sort_field: &str, desc: bool) -> Result<Sorted> {
        if let Some((_, s)) = self.cache.lock().iter().find(|(k, _)| k == key) {
            return Ok(s.clone());
        }
        let searcher = self.reader.searcher();
        enum SK {
            I64(&'static str),
            U64(&'static str),
            Str(String),
        }
        let sk = match sort_field {
            "" | "Timestamp" => SK::I64("_ts"),
            "Level" => SK::U64("_lv"),
            "EventID" => SK::U64("EventID"),
            "RecordID" => SK::U64("RecordID"),
            "_id" => SK::U64("_id"),
            other if CORE.iter().any(|c| c.name == other && c.kind == Kind::String && c.name != "Details") => SK::Str(other.to_string()),
            _ => SK::I64("_ts"),
        };
        let mut hits: Vec<(i128, u64, DocAddress)> = Vec::new();
        let multi_seg = searcher.segment_readers().len() > 1;
        let mut str_keys: HashMap<(u32, u64), String> = HashMap::new();
        for (ord, seg) in searcher.segment_readers().iter().enumerate() {
            let weight = q.weight(tantivy::query::EnableScoring::disabled_from_searcher(&searcher))?;
            let ids = seg.fast_fields().u64("_id")?;
            let mut docs: Vec<u32> = Vec::new();
            weight.for_each_no_score(seg, &mut |batch: &[u32]| docs.extend_from_slice(batch))?;
            let alive = seg.alive_bitset();
            match &sk {
                SK::I64(name) => {
                    let col = seg.fast_fields().i64(name)?;
                    for d in docs {
                        if alive.is_some_and(|a| !a.is_alive(d)) {
                            continue;
                        }
                        hits.push((col.first(d).unwrap_or(i64::MIN) as i128, ids.first(d).unwrap_or(0), DocAddress::new(ord as u32, d)));
                    }
                }
                SK::U64(name) => {
                    let col = seg.fast_fields().u64(name)?;
                    for d in docs {
                        if alive.is_some_and(|a| !a.is_alive(d)) {
                            continue;
                        }
                        hits.push((col.first(d).map(|v| v as i128).unwrap_or(-1), ids.first(d).unwrap_or(0), DocAddress::new(ord as u32, d)));
                    }
                }
                SK::Str(name) => {
                    let col = seg.fast_fields().str(name)?;
                    for d in docs {
                        if alive.is_some_and(|a| !a.is_alive(d)) {
                            continue;
                        }
                        let o = col.as_ref().and_then(|c| c.ords().first(d)).map(|v| v as i128).unwrap_or(-1);
                        if multi_seg && o >= 0 {
                            let mut s = String::new();
                            if let Some(c) = &col {
                                let _ = c.ord_to_str(o as u64, &mut s);
                            }
                            str_keys.insert((ord as u32, d as u64), s);
                        }
                        hits.push((o, ids.first(d).unwrap_or(0), DocAddress::new(ord as u32, d)));
                    }
                }
            }
        }
        if multi_seg && matches!(sk, SK::Str(_)) {
            hits.sort_by(|a, b| {
                let ka = str_keys.get(&(a.2.segment_ord, a.2.doc_id as u64)).map(|s| s.to_lowercase());
                let kb = str_keys.get(&(b.2.segment_ord, b.2.doc_id as u64)).map(|s| s.to_lowercase());
                ka.cmp(&kb).then(a.1.cmp(&b.1))
            });
        } else {
            hits.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        }
        if desc {
            hits.reverse();
        }
        let s = Sorted { addrs: Arc::new(hits.into_iter().map(|h| h.2).collect()) };
        let mut c = self.cache.lock();
        c.retain(|(k, _)| k != key);
        c.insert(0, (key.to_string(), s.clone()));
        c.truncate(6);
        Ok(s)
    }

    fn doc_json(&self, searcher: &tantivy::Searcher, addr: DocAddress) -> Result<Value> {
        let d: TantivyDocument = searcher.doc(addr)?;
        let s = d.get_first(self.f.doc).and_then(|v| v.as_str()).unwrap_or("{}");
        Ok(serde_json::from_str(s)?)
    }

    fn with_marks(v: &mut Value, marks: &Marks) {
        let id = v["id"].as_u64().unwrap_or(0);
        if let Some(m) = marks.get(&id) {
            v["mark"] = json!(m);
        }
    }

    fn cache_key(req: &DiscoverRequest, marks_rev: u64, uses_marks: bool) -> String {
        // all of the ids count: two selections of the same size can begin with the same detections
        let ids = req.ids.as_ref().map(|v| {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            v.hash(&mut h);
            h.finish()
        });
        format!(
            "{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{}|{}|{}",
            req.lang,
            req.query,
            serde_json::to_string(&req.filters).unwrap_or_default(),
            req.from_ts,
            req.to_ts,
            req.ids.as_ref().map(|v| v.len()),
            ids,
            req.sort_field,
            req.sort_dir,
            if uses_marks { marks_rev } else { 0 }
        ) + &format!("|{}", req.tz_offset_min)
    }

    fn uses_marks(req: &DiscoverRequest) -> bool {
        let names = ["phase", "verdict", "note", "ontimeline", "timeline", "notes"];
        let q = req.query.to_lowercase();
        names.iter().any(|n| q.contains(n)) || req.filters.iter().any(|p| names.iter().any(|n| p.field.to_lowercase() == *n) || p.value.to_lowercase().contains("phase") || p.value.to_lowercase().contains("verdict"))
    }

    /// The Search page: total, one page of rows, the histogram, terms to highlight, problems with the query.
    pub fn search(&self, req: &DiscoverRequest, marks: &Marks, marks_rev: u64) -> Result<Value> {
        let t0 = std::time::Instant::now();
        let (q, node) = match self.request_query(req, marks) {
            Ok(x) => x,
            Err(e) => return Ok(json!({"error": e, "total": null, "rows": [], "took_ms": t0.elapsed().as_millis() as u64})),
        };
        let desc = is_desc(req);
        let key = Self::cache_key(req, marks_rev, Self::uses_marks(req));
        let sorted = self.sorted(&*q, &key, &req.sort_field, desc)?;
        let total = sorted.addrs.len();
        let searcher = self.reader.searcher();
        let limit = if req.limit == 0 { 100 } else { req.limit.min(2000) };
        let mut rows = Vec::new();
        for addr in sorted.addrs.iter().skip(req.offset).take(limit) {
            let mut v = self.doc_json(&searcher, *addr)?;
            Self::with_marks(&mut v, marks);
            rows.push(v);
        }
        let mut out = json!({"total": total, "offset": req.offset, "rows": rows, "error": null});
        if req.histogram {
            out["histogram"] = self.histogram(&*q, req)?;
        }
        let terms: Vec<Value> = node.as_ref().map(kql::highlight_terms).unwrap_or_default().into_iter().map(|(f, v)| json!({"field": f, "value": v})).collect();
        out["highlight"] = json!(terms);
        if total == 0 {
            if let Some(n) = &node {
                out["hints"] = json!(self.zero_hints(n, &req.query));
            }
        }
        out["took_ms"] = json!(t0.elapsed().as_millis() as u64);
        Ok(out)
    }

    /// Every match in the requested order, and the column that says which detection each of them is.
    fn in_order(&self, req: &DiscoverRequest, marks: &Marks, marks_rev: u64) -> Result<(Sorted, Vec<tantivy::columnar::Column<u64>>)> {
        let (q, _) = self.request_query(req, marks).map_err(|e| anyhow!("{}", e.message))?;
        let sorted = self.sorted(&*q, &Self::cache_key(req, marks_rev, Self::uses_marks(req)), &req.sort_field, is_desc(req))?;
        let cols = self.reader.searcher().segment_readers().iter().map(|s| s.fast_fields().u64("_id")).collect::<std::result::Result<_, _>>()?;
        Ok((sorted, cols))
    }

    /// Ids of every match, in the requested order (bulk marking, timeline list).
    pub fn ids(&self, req: &DiscoverRequest, marks: &Marks, marks_rev: u64, cap: usize) -> Result<Vec<u64>> {
        let (sorted, cols) = self.in_order(req, marks, marks_rev)?;
        Ok(sorted.addrs.iter().take(cap).filter_map(|a| cols[a.segment_ord as usize].first(a.doc_id)).collect())
    }

    /// Where a detection stands among the matches (0 is the first row), None when it is not one of them. A list goes on from
    /// there when the detection was opened somewhere else, on the chart for example.
    pub fn place(&self, req: &DiscoverRequest, marks: &Marks, marks_rev: u64, id: u64) -> Result<Option<usize>> {
        let (sorted, cols) = self.in_order(req, marks, marks_rev)?;
        Ok(sorted.addrs.iter().position(|a| cols[a.segment_ord as usize].first(a.doc_id) == Some(id)))
    }

    /// Counts per time bucket, stacked by level, with a "nice" interval (Kibana's auto interval).
    fn histogram(&self, q: &dyn Query, req: &DiscoverRequest) -> Result<Value> {
        let searcher = self.reader.searcher();
        let first = searcher.search(q, &TopDocs::with_limit(1).order_by_fast_field::<i64>("_ts", Order::Asc))?;
        let last = searcher.search(q, &TopDocs::with_limit(1).order_by_fast_field::<i64>("_ts", Order::Desc))?;
        let (Some((Some(dlo), _)), Some((Some(dhi), _))) = (first.first(), last.first()) else {
            return Ok(json!({"buckets": [], "interval_us": 0, "lo": req.from_ts, "hi": req.to_ts, "data_lo": null, "data_hi": null}));
        };
        let lo = req.from_ts.unwrap_or(*dlo);
        let hi = req.to_ts.unwrap_or(*dhi).max(lo + 1);
        let target = if req.bins == 0 { 80 } else { req.bins.clamp(10, 400) } as i64;
        const S: i64 = 1_000_000;
        let nice: [(i64, &str); 23] = [
            (1_000, "1 millisecond"), (10_000, "10 milliseconds"), (100_000, "100 milliseconds"), (S, "1 second"), (5 * S, "5 seconds"), (10 * S, "10 seconds"), (30 * S, "30 seconds"),
            (60 * S, "1 minute"), (5 * 60 * S, "5 minutes"), (10 * 60 * S, "10 minutes"), (30 * 60 * S, "30 minutes"), (3600 * S, "1 hour"), (3 * 3600 * S, "3 hours"),
            (6 * 3600 * S, "6 hours"), (12 * 3600 * S, "12 hours"), (86400 * S, "1 day"), (2 * 86400 * S, "2 days"), (7 * 86400 * S, "1 week"), (14 * 86400 * S, "2 weeks"),
            (30 * 86400 * S, "30 days"), (90 * 86400 * S, "90 days"), (365 * 86400 * S, "1 year"), (5 * 365 * 86400 * S, "5 years"),
        ];
        let span = hi - lo;
        let (w, label) = nice.iter().find(|(w, _)| span / w <= target).copied().unwrap_or(nice[nice.len() - 1]);
        // buckets start on whole units of the display zone (days at local midnight, hours on the hour)
        let tz_us = req.tz_offset_min as i64 * 60 * S;
        let offset = (-tz_us).rem_euclid(w);
        let agg: tantivy::aggregation::agg_req::Aggregations = serde_json::from_value(json!({
            "h": {"histogram": {"field": "_ts", "interval": w as f64, "offset": offset as f64, "min_doc_count": 1},
                  "aggs": {"l": {"terms": {"field": "_lv", "size": 6}}}}
        }))?;
        let coll = tantivy::aggregation::AggregationCollector::from_aggs(agg, Default::default());
        let res = serde_json::to_value(searcher.search(q, &coll)?)?;
        let mut buckets = Vec::new();
        if let Some(b) = res["h"]["buckets"].as_array() {
            for x in b {
                let key = x["key"].as_f64().unwrap_or(0.0) as i64;
                let n = x["doc_count"].as_u64().unwrap_or(0);
                let mut lv = [0u64; 6];
                if let Some(lb) = x["l"]["buckets"].as_array() {
                    for y in lb {
                        let k = y["key"].as_f64().unwrap_or(0.0) as usize;
                        if k < 6 {
                            lv[k] = y["doc_count"].as_u64().unwrap_or(0);
                        }
                    }
                }
                buckets.push(json!([key, n, lv]));
            }
        }
        Ok(json!({"buckets": buckets, "interval_us": w, "interval": label, "lo": lo, "hi": hi, "data_lo": dlo, "data_hi": dhi}))
    }

    /// Suggestions when a query finds nothing: a value that does not exist, but a close one does.
    fn zero_hints(&self, n: &Node, src: &str) -> Vec<Value> {
        let mut out = Vec::new();
        let searcher = self.reader.searcher();
        fn walk<'a>(n: &'a Node, v: &mut Vec<&'a Node>) {
            match n {
                Node::And { items } | Node::Or { items } => items.iter().for_each(|x| walk(x, v)),
                Node::Not { .. } => {}
                m @ Node::Match { field: Some(_), value: Val::Term(_) | Val::Phrase(_), .. } => v.push(m),
                _ => {}
            }
        }
        let mut ms = Vec::new();
        walk(n, &mut ms);
        for m in ms.into_iter().take(4) {
            let Node::Match { field: Some(f), value, span } = m else { continue };
            let Ok(Target::Str(name)) = self.resolve(f) else { continue };
            let (raw, words) = (self.f.strs[name].raw, self.f.strs[name].words);
            let want = value.text().to_lowercase();
            let mut best: Option<(usize, String)> = None;
            for (seg, fld) in searcher.segment_readers().iter().flat_map(|s| [(s, raw), (s, words)]) {
                let Ok(inv) = seg.inverted_index(fld) else { continue };
                let Ok(mut st) = inv.terms().stream() else { continue };
                let mut seen = 0;
                while st.advance() && seen < 30_000 {
                    seen += 1;
                    let k = String::from_utf8_lossy(st.key()).to_string();
                    let d = if k.contains(&want) { 1 } else { kql::edit_distance(&want, &k) };
                    if d <= 3 && best.as_ref().map(|(bd, _)| d < *bd).unwrap_or(true) {
                        best = Some((d, k));
                    }
                }
            }
            if let Some((_, val)) = best {
                // show the value as the data has it (original case) when the field's top values know it
                let shown = self.values_for(name).iter().find(|(v, _)| v.to_lowercase() == val).map(|(v, _)| v.clone()).unwrap_or(val);
                let q = if shown.contains(' ') || shown.contains(':') { format!("{f}:\"{shown}\"") } else { format!("{f}:{shown}") };
                out.push(json!({"message": format!("No {name} is \"{}\". Did you mean {q}?", value.text()), "suggestion": kql::replace_utf16(src, span.0, span.1 - span.0, &q)}));
            }
        }
        out
    }

    /// Top values of a core field over every detection (autocomplete, original letter case).
    fn values_for(&self, name: &str) -> Arc<Vec<(String, u64)>> {
        if let Some(v) = self.values_cache.lock().get(name) {
            return v.clone();
        }
        let field = match name {
            "Level" => "Level",
            other => other,
        };
        let agg = json!({"t": {"terms": {"field": field, "size": 1000}}});
        let r = (|| -> Result<Vec<(String, u64)>> {
            let searcher = self.reader.searcher();
            let a: tantivy::aggregation::agg_req::Aggregations = serde_json::from_value(agg)?;
            let coll = tantivy::aggregation::AggregationCollector::from_aggs(a, Default::default());
            let v = serde_json::to_value(searcher.search(&AllQuery, &coll)?)?;
            Ok(v["t"]["buckets"].as_array().map(|b| b.iter().map(|x| (x["key"].as_str().map(String::from).unwrap_or_else(|| x["key"].to_string()), x["doc_count"].as_u64().unwrap_or(0))).collect()).unwrap_or_default())
        })()
        .unwrap_or_default();
        let v = Arc::new(r);
        self.values_cache.lock().insert(name.to_string(), v.clone());
        v
    }

    /// Autocomplete: values of a field that start with (then contain) `prefix`, most frequent first.
    pub fn values(&self, field: &str, prefix: &str, limit: usize, marks: &Marks, phases: &[String]) -> Result<Value> {
        // autocomplete asks for a dozen; filter dropdowns (computers, rules, tactics) need every value
        let limit = limit.clamp(1, 5000);
        let p = prefix.to_lowercase();
        let t = match self.resolve(field) {
            Ok(t) => t,
            Err(_) => return Ok(json!({"field": field, "values": []})),
        };
        let pick = |all: &[(String, u64)]| -> Vec<Value> {
            let mut starts: Vec<&(String, u64)> = all.iter().filter(|(v, _)| v.to_lowercase().starts_with(&p)).collect();
            let mut contains: Vec<&(String, u64)> = all.iter().filter(|(v, _)| !v.to_lowercase().starts_with(&p) && v.to_lowercase().contains(&p)).collect();
            starts.sort_by(|a, b| b.1.cmp(&a.1));
            contains.sort_by(|a, b| b.1.cmp(&a.1));
            starts.into_iter().chain(contains).take(limit).map(|(v, n)| json!({"value": v, "count": n})).collect()
        };
        let values: Vec<Value> = match t {
            Target::Level => pick(&self.values_for("Level")),
            Target::Str(n) => pick(&self.values_for(n)),
            Target::Num(n) => pick(&self.values_for(n)),
            Target::Ts | Target::DetailsWords => vec![],
            Target::Mark(m) => {
                let mut counts: HashMap<String, u64> = HashMap::new();
                for mk in marks.values() {
                    let v = match m {
                        "Phase" => mk.phase.clone(),
                        "Verdict" => mk.verdict.clone(),
                        _ => None,
                    };
                    if let Some(v) = v {
                        *counts.entry(v).or_default() += 1;
                    }
                }
                let base: Vec<String> = match m {
                    "Phase" => phases.to_vec(),
                    "Verdict" => vec!["malicious".into(), "suspicious".into(), "benign".into(), "false positive".into()],
                    "OnTimeline" => vec!["true".into(), "false".into()],
                    _ => vec![],
                };
                let all: Vec<(String, u64)> = base.into_iter().map(|b| (b.clone(), counts.get(&b).copied().unwrap_or(0))).collect();
                pick(&all)
            }
            Target::Json(path) => {
                // the term dictionary of the event field, from the typed prefix on (lower case)
                let searcher = self.reader.searcher();
                let mut out: Vec<(String, u64)> = Vec::new();
                let mut key = path.replace('.', "\u{1}").into_bytes();
                key.push(0);
                key.push(b's');
                let base_len = key.len();
                key.extend_from_slice(p.as_bytes());
                for seg in searcher.segment_readers() {
                    let Ok(inv) = seg.inverted_index(self.f.f) else { continue };
                    let Ok(mut st) = inv.terms().range().ge(&key).into_stream() else { continue };
                    let mut n = 0;
                    while st.advance() && n < 400 {
                        let k = st.key();
                        if !k.starts_with(&key) {
                            break;
                        }
                        n += 1;
                        out.push((String::from_utf8_lossy(&k[base_len..]).to_string(), st.value().doc_freq as u64));
                    }
                }
                out.sort_by(|a, b| b.1.cmp(&a.1));
                out.into_iter().take(limit).map(|(v, n)| json!({"value": v, "count": n})).collect()
            }
        };
        Ok(json!({"field": field, "values": values}))
    }

    /// Top values of one field in the current result (exact counts for Hayabusa's columns; a sample of the
    /// first 500 results for event fields, like Kibana).
    pub fn field_stats(&self, req: &DiscoverRequest, field: &str, marks: &Marks, marks_rev: u64, top: usize) -> Result<Value> {
        let top = top.clamp(1, 50);
        let (q, _) = match self.request_query(req, marks) {
            Ok(x) => x,
            Err(e) => return Ok(json!({"error": e})),
        };
        let searcher = self.reader.searcher();
        let total = searcher.search(&*q, &Count)? as u64;
        let target = self.resolve(field).map_err(|(m, _)| anyhow!(m))?;
        let pct = |n: u64| if total == 0 { 0.0 } else { (n as f64 * 1000.0 / total as f64).round() / 10.0 };
        let agg_field = match &target {
            Target::Level => Some("Level".to_string()),
            Target::Str(n) => Some(n.to_string()),
            Target::Num(n) => Some(n.to_string()),
            _ => None,
        };
        if let Some(af) = agg_field {
            let a: tantivy::aggregation::agg_req::Aggregations = serde_json::from_value(json!({"t": {"terms": {"field": af, "size": top}}}))?;
            let coll = tantivy::aggregation::AggregationCollector::from_aggs(a, Default::default());
            let v = serde_json::to_value(searcher.search(&*q, &coll)?)?;
            let buckets: Vec<Value> = v["t"]["buckets"].as_array().map(|b| b.iter().map(|x| {
                let n = x["doc_count"].as_u64().unwrap_or(0);
                json!({"value": x["key"].as_str().map(String::from).unwrap_or_else(|| x["key"].to_string()), "count": n, "pct": pct(n)})
            }).collect()).unwrap_or_default();
            let with = searcher.search(&BooleanQuery::new(vec![(Occur::Must, q.box_clone()), (Occur::Must, Box::new(ExistsQuery::new(af.clone(), false)))]), &Count)? as u64;
            return Ok(json!({"field": field, "total": total, "method": "exact", "examined": total, "missing": total.saturating_sub(with), "top": buckets}));
        }
        if let Target::Mark(m) = target {
            let ids: HashSet<u64> = self.ids(req, marks, marks_rev, usize::MAX)?.into_iter().collect();
            let mut counts: HashMap<String, u64> = HashMap::new();
            for (id, mk) in marks {
                if !ids.contains(id) {
                    continue;
                }
                let v = match m {
                    "Phase" => mk.phase.clone(),
                    "Verdict" => mk.verdict.clone(),
                    "Note" => mk.note.as_ref().map(|_| "(has a note)".to_string()),
                    _ => Some(mk.on_timeline.to_string()),
                };
                if let Some(v) = v {
                    *counts.entry(v).or_default() += 1;
                }
            }
            let mut v: Vec<(String, u64)> = counts.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1));
            let with: u64 = v.iter().map(|x| x.1).sum();
            return Ok(json!({"field": field, "total": total, "method": "exact", "examined": total, "missing": total.saturating_sub(with), "top": v.into_iter().take(top).map(|(k, n)| json!({"value": k, "count": n, "pct": pct(n)})).collect::<Vec<_>>()}));
        }
        if let Target::Ts = target {
            let h = self.histogram(&*q, req)?;
            return Ok(json!({"field": field, "total": total, "method": "exact", "min": h["data_lo"], "max": h["data_hi"], "top": []}));
        }
        // event fields: values of the first 500 results in the current order
        let desc = is_desc(req);
        let sorted = self.sorted(&*q, &Self::cache_key(req, marks_rev, Self::uses_marks(req)), &req.sort_field, desc)?;
        let mut counts: HashMap<String, u64> = HashMap::new();
        let mut examined = 0u64;
        let mut present = 0u64;
        let key = match &target {
            Target::Json(p) => p.clone(),
            _ => "Details".into(),
        };
        for a in sorted.addrs.iter().take(500) {
            examined += 1;
            let d = self.doc_json(&searcher, *a)?;
            let mut seen = HashSet::new();
            for src in ["Details", "AllFieldInfo"] {
                if let Some(v) = d[src].get(&key) {
                    let s = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    seen.insert(s);
                }
            }
            if !seen.is_empty() {
                present += 1;
            }
            for s in seen {
                *counts.entry(s).or_default() += 1;
            }
        }
        let mut v: Vec<(String, u64)> = counts.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        let pe = |n: u64| if examined == 0 { 0.0 } else { (n as f64 * 1000.0 / examined as f64).round() / 10.0 };
        Ok(json!({"field": field, "total": total, "method": "sample", "examined": examined, "missing": examined - present,
                  "top": v.into_iter().take(top).map(|(k, n)| json!({"value": k, "count": n, "pct": pe(n)})).collect::<Vec<_>>()}))
    }

    pub fn get(&self, id: u64, marks: &Marks) -> Result<Option<Value>> {
        let searcher = self.reader.searcher();
        let top = searcher.search(&TermQuery::new(Term::from_field_u64(self.f.id, id), IndexRecordOption::Basic), &TopDocs::with_limit(1).order_by_score())?;
        Ok(match top.first() {
            Some((_, a)) => {
                let mut v = self.doc_json(&searcher, *a)?;
                Self::with_marks(&mut v, marks);
                Some(v)
            }
            None => None,
        })
    }

    /// Several detections by id, in the given order (timeline entries, selections).
    pub fn get_many(&self, ids: &[u64], marks: &Marks) -> Result<Vec<Value>> {
        let searcher = self.reader.searcher();
        let q = TermSetQuery::new(ids.iter().map(|i| Term::from_field_u64(self.f.id, *i)));
        let docs = searcher.search(&q, &TopDocs::with_limit(ids.len().max(1)).order_by_fast_field::<i64>("_ts", Order::Asc))?;
        let mut by: HashMap<u64, Value> = HashMap::new();
        for (_, a) in docs {
            let mut v = self.doc_json(&searcher, a)?;
            Self::with_marks(&mut v, marks);
            by.insert(v["id"].as_u64().unwrap_or(0), v);
        }
        Ok(ids.iter().filter_map(|i| by.remove(i)).collect())
    }

    /// Detections around one, by time (Kibana's "surrounding documents"), optionally on the same computer.
    pub fn surrounding(&self, id: u64, before: usize, after: usize, same_host: bool, marks: &Marks) -> Result<Value> {
        let Some(anchor) = self.get(id, marks)? else { return Err(anyhow!("detection {id} not found")) };
        let ts = anchor["ts"].as_i64().unwrap_or(0);
        let host = anchor["Host"].as_str().unwrap_or("").to_string();
        let searcher = self.reader.searcher();
        let restrict = |q: Box<dyn Query>| -> Box<dyn Query> {
            if same_host && !host.is_empty() {
                Box::new(BooleanQuery::new(vec![(Occur::Must, q), (Occur::Must, self.term_q(self.f.strs["Host"].raw, &host.to_lowercase()))]))
            } else {
                q
            }
        };
        let range = |lo: RB<i64>, hi: RB<i64>| -> Box<dyn Query> {
            let m = |b: RB<i64>| match b {
                RB::Included(v) => RB::Included(Term::from_field_i64(self.f.ts, v)),
                RB::Excluded(v) => RB::Excluded(Term::from_field_i64(self.f.ts, v)),
                RB::Unbounded => RB::Unbounded,
            };
            restrict(Box::new(RangeQuery::new(m(lo), m(hi))))
        };
        let ties_q = range(RB::Included(ts), RB::Included(ts));
        let mut ties: Vec<Value> = Vec::new();
        for (_, a) in searcher.search(&*ties_q, &TopDocs::with_limit(5000).order_by_score())? {
            ties.push(self.doc_json(&searcher, a)?);
        }
        ties.sort_by_key(|v| v["id"].as_u64().unwrap_or(0));
        let pos = ties.iter().position(|v| v["id"].as_u64() == Some(id)).unwrap_or(0);
        let mut older: Vec<Value> = ties[..pos].iter().rev().cloned().collect();
        let mut newer: Vec<Value> = ties[pos + 1..].to_vec();
        if older.len() < before {
            let q = range(RB::Unbounded, RB::Excluded(ts));
            for (_, a) in searcher.search(&*q, &TopDocs::with_limit(before - older.len()).order_by_fast_field::<i64>("_ts", Order::Desc))? {
                older.push(self.doc_json(&searcher, a)?);
            }
        }
        if newer.len() < after {
            let q = range(RB::Excluded(ts), RB::Unbounded);
            for (_, a) in searcher.search(&*q, &TopDocs::with_limit(after - newer.len()).order_by_fast_field::<i64>("_ts", Order::Asc))? {
                newer.push(self.doc_json(&searcher, a)?);
            }
        }
        older.truncate(before);
        newer.truncate(after);
        older.reverse();
        let mut rows = older;
        let anchor_index = rows.len();
        rows.push(anchor);
        rows.extend(newer);
        for r in rows.iter_mut() {
            Self::with_marks(r, marks);
        }
        Ok(json!({"rows": rows, "anchor": anchor_index}))
    }

    /// Every value of one column in the current result, for the clipboard: one per result in the order shown, or each
    /// distinct value once with its count (`unique`, most frequent first; lists such as MitreTags count per item).
    /// Results without a value are left out. Hayabusa's own columns are read from the index's columns; event fields
    /// from the stored detections, of which at most COLUMN_DOCS are read (`examined` < `total` says so).
    pub fn column(&self, req: &DiscoverRequest, field: &str, unique: bool, marks: &Marks, marks_rev: u64, local: bool) -> Result<Value> {
        const COLUMN_DOCS: usize = 200_000;
        const MAX_BYTES: usize = 64 << 20;
        let (q, _) = self.request_query(req, marks).map_err(|e| anyhow!("{}", e.message))?;
        let target = self.resolve(field).map_err(|(m, _)| anyhow!(m))?;
        let sorted = self.sorted(&*q, &Self::cache_key(req, marks_rev, Self::uses_marks(req)), &req.sort_field, is_desc(req))?;
        let searcher = self.reader.searcher();
        let total = sorted.addrs.len();
        let (mut out, mut bytes, mut examined, mut with) = (Vec::<String>::new(), 0usize, 0usize, 0usize);
        let mut counts: HashMap<String, u64> = HashMap::new();
        // false = enough for one clipboard
        let mut take = |vals: Vec<String>| -> bool {
            examined += 1;
            let vals: Vec<String> = vals.into_iter().filter(|v| !v.is_empty() && v != "-").collect();
            if vals.is_empty() {
                return true;
            }
            with += 1;
            if unique {
                for v in vals.into_iter().collect::<HashSet<_>>() {
                    if !counts.contains_key(&v) {
                        bytes += v.len();
                    }
                    *counts.entry(v).or_default() += 1;
                }
            } else {
                let v = vals.join(", ");
                bytes += v.len() + 2;
                out.push(v);
            }
            bytes < MAX_BYTES
        };
        let multi = |n: &str| CORE.iter().any(|c| c.name == n && c.multi);
        let segs = searcher.segment_readers();
        match &target {
            Target::Ts => {
                let cols: Vec<_> = segs.iter().map(|s| s.fast_fields().i64("_ts")).collect::<std::result::Result<_, _>>()?;
                for a in sorted.addrs.iter() {
                    let v = cols[a.segment_ord as usize].first(a.doc_id).map(|us| ts_text(us, local, req.tz_offset_min));
                    if !take(v.into_iter().collect()) {
                        break;
                    }
                }
            }
            Target::Num(n) => {
                let cols: Vec<_> = segs.iter().map(|s| s.fast_fields().u64(n)).collect::<std::result::Result<_, _>>()?;
                for a in sorted.addrs.iter() {
                    if !take(cols[a.segment_ord as usize].first(a.doc_id).map(|v| v.to_string()).into_iter().collect()) {
                        break;
                    }
                }
            }
            Target::Level | Target::Str(_) if !matches!(&target, Target::Str(n) if multi(n)) => {
                let name = if let Target::Str(n) = &target { *n } else { "Level" };
                let cols: Vec<_> = segs.iter().map(|s| s.fast_fields().str(name)).collect::<std::result::Result<_, _>>()?;
                for a in sorted.addrs.iter() {
                    let mut v = String::new();
                    if let Some(c) = &cols[a.segment_ord as usize] {
                        if let Some(o) = c.ords().first(a.doc_id) {
                            c.ord_to_str(o, &mut v)?;
                        }
                    }
                    if !take(vec![v]) {
                        break;
                    }
                }
            }
            _ => {
                let text = |v: &Value| -> Vec<String> {
                    match v {
                        Value::Null => vec![],
                        Value::String(s) => vec![s.clone()],
                        Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect(),
                        Value::Object(o) => vec![o.iter().map(|(k, v)| format!("{k}: {}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect::<Vec<_>>().join(" ¦ ")],
                        other => vec![other.to_string()],
                    }
                };
                for a in sorted.addrs.iter().take(COLUMN_DOCS) {
                    let mut d = self.doc_json(&searcher, *a)?;
                    let vals = match &target {
                        Target::Mark(m) => {
                            Self::with_marks(&mut d, marks);
                            let key = match *m { "Phase" => "phase", "Verdict" => "verdict", "Note" => "note", _ => "on_timeline" };
                            text(&d["mark"][key])
                        }
                        // the same field the results table shows: the event's own value before Hayabusa's Details
                        Target::Json(p) => d["AllFieldInfo"].get(p).or_else(|| d["Details"].get(p)).map(text).unwrap_or_default(),
                        Target::Str(n) => text(&d[*n]),
                        _ => text(&d["Details"]),
                    };
                    if !take(vals) {
                        break;
                    }
                }
            }
        }
        let values = if unique {
            let mut v: Vec<(String, u64)> = counts.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            json!(v.into_iter().map(|(value, count)| json!({"value": value, "count": count})).collect::<Vec<_>>())
        } else {
            json!(out)
        };
        Ok(json!({"field": field, "total": total, "examined": examined, "with_value": with, "unique": unique, "values": values}))
    }

    /// Write the whole current result to a file in the case's exports folder: CSV in Hayabusa's column style
    /// (lists joined with " ¦ ", Details as "Key: value ¦ ...") or JSON Lines.
    pub fn export(&self, req: &DiscoverRequest, marks: &Marks, marks_rev: u64, format: &str, columns: &[String], dest: &Path, local: bool) -> Result<Value> {
        let (q, _) = self.request_query(req, marks).map_err(|e| anyhow!("{}", e.message))?;
        let desc = is_desc(req);
        let sorted = self.sorted(&*q, &Self::cache_key(req, marks_rev, Self::uses_marks(req)), &req.sort_field, desc)?;
        let searcher = self.reader.searcher();
        std::fs::create_dir_all(dest.parent().unwrap_or(Path::new(".")))?;
        let file = std::fs::File::create(dest).with_context(|| format!("create {}", dest.display()))?;
        let mut w = std::io::BufWriter::new(file);
        use std::io::Write;
        let cols: Vec<String> = if columns.is_empty() {
            ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RecordID", "MitreTactics", "MitreTags", "Details", "RuleFile", "EvtxFile"].iter().map(|s| s.to_string()).collect()
        } else {
            let mut c = columns.to_vec();
            if !c.iter().any(|x| x == "Timestamp") {
                c.insert(0, "Timestamp".into());
            }
            c
        };
        let fmt_ts = |us: i64| -> String { ts_text(us, local, req.tz_offset_min) };
        let cell = |d: &Value, c: &str| -> String {
            let v = match c {
                "Timestamp" => return fmt_ts(d["ts"].as_i64().unwrap_or(0)),
                "Phase" => d["mark"]["phase"].clone(),
                "Verdict" => d["mark"]["verdict"].clone(),
                "Note" => d["mark"]["note"].clone(),
                other if !d[other].is_null() => d[other].clone(),
                other => d["AllFieldInfo"].get(other).or_else(|| d["Details"].get(other)).cloned().unwrap_or(Value::Null),
            };
            match v {
                Value::Null => String::new(),
                Value::String(s) => s,
                Value::Array(a) => a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(" ¦ "),
                Value::Object(o) => o.iter().map(|(k, v)| format!("{k}: {}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect::<Vec<_>>().join(" ¦ "),
                other => other.to_string(),
            }
        };
        let mut n = 0u64;
        if format == "json" || format == "jsonl" {
            for a in sorted.addrs.iter() {
                let mut d = self.doc_json(&searcher, *a)?;
                Self::with_marks(&mut d, marks);
                serde_json::to_writer(&mut w, &d)?;
                w.write_all(b"\n")?;
                n += 1;
            }
        } else {
            let mut cw = csv::WriterBuilder::new().from_writer(&mut w);
            cw.write_record(&cols)?;
            for a in sorted.addrs.iter() {
                let mut d = self.doc_json(&searcher, *a)?;
                Self::with_marks(&mut d, marks);
                cw.write_record(cols.iter().map(|c| cell(&d, c)))?;
                n += 1;
            }
            cw.flush()?;
        }
        w.flush()?;
        Ok(json!({"path": dest.to_string_lossy(), "rows": n, "format": if format == "json" || format == "jsonl" { "jsonl" } else { "csv" }}))
    }

    /// Check a query without running it (the query bar's live hints).
    pub fn validate(&self, query: &str, lang: &str, marks: &Marks, tz: i32) -> Value {
        let l = Lang::parse(lang);
        match kql::parse(query, l) {
            Err(e) => json!({"ok": false, "error": QueryError::from(e)}),
            Ok(n) => match self.compile(&n, l == Lang::Lucene, marks, tz, query) {
                Err(e) => json!({"ok": false, "error": e}),
                Ok(_) => {
                    let mut warnings = Vec::new();
                    // field=value is not KQL: offer field:value
                    fn free_words(n: &Node, out: &mut Vec<(String, (usize, usize))>) {
                        match n {
                            Node::And { items } | Node::Or { items } => items.iter().for_each(|x| free_words(x, out)),
                            Node::Not { item } => free_words(item, out),
                            Node::Match { field: None, value: Val::Term(v), span } => out.push((v.clone(), *span)),
                            _ => {}
                        }
                    }
                    let mut fw = Vec::new();
                    free_words(&n, &mut fw);
                    for (w, span) in fw {
                        if let Some(i) = w.find('=') {
                            let (f, v) = (&w[..i], &w[i + 1..]);
                            if !f.is_empty() && self.resolve(f).is_ok() {
                                warnings.push(json!({"message": format!("\"{w}\" is searched as text. To match the field, write {f}:{v}"), "pos": span.0, "len": span.1 - span.0, "suggestion": kql::replace_utf16(query, span.0, span.1 - span.0, &format!("{f}:{v}"))}));
                            }
                        }
                    }
                    json!({"ok": true, "warnings": warnings})
                }
            },
        }
    }
}

/// The case's detections index, built in the background when it is missing or out of date.
pub fn ensure(case: &crate::case::Case, publish: Option<crate::events::Publish>) -> Option<Arc<DiscoverIndex>> {
    if let Some(d) = case.discover.read().clone() {
        return Some(d);
    }
    {
        let s = case.discover_state.lock();
        // building, or failed: a failed build is not retried by itself (discover.rebuild does)
        if s.running || (s.error.is_some() && s.phase == "failed") {
            return None;
        }
    }
    // up to date on disk?
    let current = {
        let db = case.own.lock(); // not behind a page that is still calculating
        DiscoverIndex::open_current(&case.dir, &db)
    };
    match current {
        Ok(Some(d)) => {
            let d = Arc::new(d);
            *case.discover.write() = Some(d.clone());
            return Some(d);
        }
        Ok(None) => {}
        Err(e) => log::warn!("detections index: {e:#}"),
    }
    {
        let mut s = case.discover_state.lock();
        if s.running {
            return None;
        }
        s.running = true;
        s.phase = "starting".into();
        s.error = None;
    }
    let dir = case.dir.clone();
    let state = case.discover_state.clone();
    let slot = case.discover.clone();
    std::thread::Builder::new()
        .name("discover-index".into())
        .spawn(move || {
            match DiscoverIndex::build(&dir, &state) {
                Ok(d) => {
                    *slot.write() = Some(Arc::new(d));
                }
                Err(e) => log::error!("detections index build failed: {e:#}"),
            }
            if let Some(b) = &publish {
                b(json!({"type": "discover.index", "state": &*state.lock()}));
            }
        })
        .ok();
    None
}

#[cfg(test)]
mod tempdir_lite {
    /// A folder under the system temp directory, removed when dropped.
    pub struct Dir {
        pub path: std::path::PathBuf,
    }
    impl Dir {
        pub fn new(name: &str) -> Self {
            let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let path = std::env::temp_dir().join(format!("hg-{name}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Dir { path }
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_spans() {
        let (a, b) = parse_time_span("2023-01-05", 0).unwrap();
        assert_eq!(b - a, 86_400_000_000);
        assert_eq!(iso_us(a), "2023-01-05T00:00:00.000000Z");
        let (a, b) = parse_time_span("2023-01-05 10:30", 120).unwrap();
        assert_eq!(iso_us(a), "2023-01-05T08:30:00.000000Z");
        assert_eq!(b - a, 60_000_000);
        let (a, _) = parse_time_span("2019-03-18T22:15:49.645889Z", 0).unwrap();
        assert_eq!(iso_us(a), "2019-03-18T22:15:49.645889Z");
        let (a, _) = parse_time_span("2021-11-09 06:36:45.123 +09:00", 0).unwrap();
        assert_eq!(iso_us(a), "2021-11-08T21:36:45.123000Z");
        assert!(parse_time_span("yesterday-ish", 0).is_none());
        let (a, b) = parse_time_span("2024-02", 0).unwrap();
        assert_eq!((b - a) / 86_400_000_000, 29);
    }

    fn mk_case() -> (tempdir_lite::Dir, DiscoverIndex) {
        let dir = tempdir_lite::Dir::new("discover-test");
        let db = crate::store::open(&dir.path.join("case.sqlite")).unwrap();
        let rows = [
            (1, "2019-03-18T22:15:49.645889Z", "DC01", "DC01.corp.local", "Security", 4624, "Logon (Network)", "informational", 1, "[]", "[]", r#"{"LogonType":"3 - NETWORK","TargetUserName":"alice","IpAddress":"10.0.0.5"}"#),
            (2, "2019-03-18T22:16:00.000000Z", "DC01", "DC01.corp.local", "Security", 4624, "Logon (RDP)", "low", 2, r#"["LatMov"]"#, r#"["T1021.001"]"#, r#"{"LogonType":"10 - REMOTE_INTERACTIVE","TargetUserName":"Administrator","IpAddress":"10.0.0.9"}"#),
            (3, "2019-03-19T01:00:00.000000Z", "WS7", "ws7.corp.local", "Microsoft-Windows-Sysmon/Operational", 1, "Mimikatz Use", "critical", 5, r#"["CredAccess"]"#, r#"["T1003.001"]"#, r#"{"CommandLine":"C:\\Temp\\mimikatz.exe sekurlsa::logonpasswords","Image":"C:\\Temp\\mimikatz.exe","ProcessId":4242}"#),
            (4, "2019-03-19T01:00:00.000000Z", "WS7", "ws7.corp.local", "Security", 4688, "Proc Exec \u{0645}\u{0631}\u{062d}\u{0628}\u{0627}", "high", 4, r#"["Exec"]"#, "[]", r#"{"NewProcessName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c whoami"}"#),
        ];
        for (id, ts, host, comp, ch, eid, title, lv, ln, tac, tags, af) in rows {
            let us = parse_time_span(ts, 0).unwrap().0;
            db.execute(
                "INSERT INTO alerts(id, ts, host, level_num, computer, channel, event_id, record_id, rule_title, level, mitre_tactics, mitre_tags, details, raw_sha256, source, rule_file, evtx_file) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'x','hayabusa','r.yml','C:\\logs\\Security.evtx')",
                rusqlite::params![id, us, host, ln, comp, ch, eid, 1000 + id, title, lv, tac, tags, af],
            )
            .unwrap();
            db.execute("INSERT INTO alert_fields(id, all_fields) VALUES (?1, ?2)", rusqlite::params![id, af]).unwrap();
        }
        drop(db);
        let st: BuildHandle = Default::default();
        let ix = DiscoverIndex::build(&dir.path, &st).unwrap();
        (dir, ix)
    }

    fn q(ix: &DiscoverIndex, s: &str) -> Vec<u64> {
        let mut v = ix.ids(&DiscoverRequest { query: s.into(), sort_field: "_id".into(), sort_dir: "asc".into(), ..Default::default() }, &Marks::new(), 0, 100).unwrap_or_else(|e| panic!("{s}: {e}"));
        v.sort();
        v
    }
    #[test]
    fn two_selections_that_begin_alike_are_two_answers() {
        let (_d, ix) = mk_case();
        let of = |last: u64| {
            let mut ids: Vec<u64> = (1000..1064).collect();
            ids.push(last);
            let r = ix.search(&DiscoverRequest { ids: Some(ids), ..Default::default() }, &Marks::new(), 0).unwrap();
            r["rows"].as_array().unwrap().iter().map(|x| x["id"].as_u64().unwrap()).collect::<Vec<_>>()
        };
        assert_eq!((of(1), of(2), of(1)), (vec![1], vec![2], vec![1]));
    }

    fn ql(ix: &DiscoverIndex, s: &str) -> Vec<u64> {
        let mut v = ix.ids(&DiscoverRequest { query: s.into(), lang: "lucene".into(), sort_field: "_id".into(), ..Default::default() }, &Marks::new(), 0, 100).unwrap();
        v.sort();
        v
    }

    #[test]
    fn queries_on_a_small_case() {
        let (_d, ix) = mk_case();
        assert_eq!(q(&ix, ""), vec![1, 2, 3, 4]);
        assert_eq!(q(&ix, "Level:crit"), vec![3]);
        assert_eq!(q(&ix, "Level:critical"), vec![3]);
        assert_eq!(q(&ix, "Level >= high"), vec![3, 4]);
        assert_eq!(q(&ix, "EventID:4624 AND LogonType:10"), vec![2]);
        assert_eq!(q(&ix, "LogonType:3"), vec![1]);
        assert_eq!(q(&ix, "MitreTactics:*Lateral*"), vec![2]);
        assert_eq!(q(&ix, "MitreTactics:LatMov"), vec![2]);
        assert_eq!(q(&ix, "tactic:\"Lateral Movement\""), vec![2]);
        assert_eq!(q(&ix, "Computer:dc01"), vec![1, 2]);
        assert_eq!(q(&ix, "Computer:dc01.corp.local"), vec![1, 2]);
        assert_eq!(q(&ix, "host:WS7"), vec![3, 4]);
        assert_eq!(q(&ix, "RuleTitle:mimi*"), vec![3]);
        assert_eq!(q(&ix, "RuleTitle:\"Mimikatz Use\""), vec![3]);
        assert_eq!(q(&ix, "mimikatz"), vec![3]);
        assert_eq!(q(&ix, "*katz*"), vec![3]);
        assert_eq!(q(&ix, "CommandLine:*sekurlsa*"), vec![3]);
        assert_eq!(q(&ix, "CommandLine:whoami"), vec![4]);
        assert_eq!(q(&ix, "TargetUserName:administrator"), vec![2]);
        assert_eq!(q(&ix, "TargetUserName:*"), vec![1, 2]);
        assert_eq!(q(&ix, "not TargetUserName:*"), vec![3, 4]);
        assert_eq!(q(&ix, "ProcessId:4242"), vec![3]);
        assert_eq!(q(&ix, "ProcessId >= 4000"), vec![3]);
        assert_eq!(q(&ix, "EventID >= 4624 and EventID < 4688"), vec![1, 2]);
        assert_eq!(q(&ix, "Channel:Security and not EventID:4688"), vec![1, 2]);
        assert_eq!(q(&ix, "Computer:(dc01 or ws7) and Level:high"), vec![4]);
        assert_eq!(q(&ix, "Timestamp:2019-03-19"), vec![3, 4]);
        assert_eq!(q(&ix, "Timestamp < \"2019-03-18 22:16\""), vec![1]);
        assert_eq!(q(&ix, "EventID:46*"), vec![1, 2, 4]);
        assert_eq!(q(&ix, "\u{0645}\u{0631}\u{062d}\u{0628}\u{0627}"), vec![4]);
        assert_eq!(q(&ix, r#""C:\Windows\System32\cmd.exe""#), vec![4]);
        assert_eq!(q(&ix, r"NewProcessName:C\:\Windows\System32\cmd.exe"), vec![4]);
        assert_eq!(ql(&ix, "EventID:[4624 TO 4688] AND NOT Level:informational"), vec![2, 4]);
        assert_eq!(ql(&ix, "+mimikatz -lsass"), vec![3]);
        assert_eq!(ql(&ix, "RuleTitle:/mimi.*/"), vec![3]);
        assert_eq!(ql(&ix, "_exists_:IpAddress"), vec![1, 2]);
    }

    #[test]
    fn errors_hints_marks_and_stats() {
        let (_d, ix) = mk_case();
        let r = ix.search(&DiscoverRequest { query: "Computr:dc01".into(), ..Default::default() }, &Marks::new(), 0).unwrap();
        assert!(r["error"]["message"].as_str().unwrap().contains("Did you mean \"Computer\""), "{r}");
        assert_eq!(r["error"]["suggestion"], "Computer:dc01");
        let r = ix.search(&DiscoverRequest { query: "Computer:dc011".into(), ..Default::default() }, &Marks::new(), 0).unwrap();
        assert_eq!(r["total"], 0);
        assert!(r["hints"][0]["suggestion"].as_str().unwrap().contains("dc01"), "{r}");
        let r = ix.search(&DiscoverRequest { query: "Level:hgh".into(), ..Default::default() }, &Marks::new(), 0).unwrap();
        assert_eq!(r["error"]["suggestion"], "Level:high");
        let mut marks = Marks::new();
        marks.insert(2, Mark { phase: Some("Lateral Movement".into()), verdict: Some("malicious".into()), note: Some("RDP from jump host".into()), on_timeline: true });
        let ids = |s: &str| ix.ids(&DiscoverRequest { query: s.into(), ..Default::default() }, &marks, 1, 100).unwrap();
        assert_eq!(ids("Phase:\"Lateral Movement\""), vec![2]);
        assert_eq!(ids("Verdict:malicious"), vec![2]);
        assert_eq!(ids("Note:jump"), vec![2]);
        assert_eq!(ids("OnTimeline:false").len(), 3);
        let s = ix.field_stats(&DiscoverRequest::default(), "Computer", &marks, 1, 5).unwrap();
        assert_eq!(s["top"][0]["count"], 2);
        assert_eq!(s["method"], "exact");
        let s = ix.field_stats(&DiscoverRequest::default(), "TargetUserName", &marks, 1, 5).unwrap();
        assert_eq!(s["method"], "sample");
        assert_eq!(s["missing"], 2);
        let v = ix.values("Computer", "ws", 10, &marks, &[]).unwrap();
        assert_eq!(v["values"][0]["value"], "ws7.corp.local");
        let v = ix.values("TargetUserName", "adm", 10, &marks, &[]).unwrap();
        assert_eq!(v["values"][0]["value"], "administrator");
        let h = ix.search(&DiscoverRequest { histogram: true, ..Default::default() }, &marks, 1).unwrap();
        let total: u64 = h["histogram"]["buckets"].as_array().unwrap().iter().map(|b| b[1].as_u64().unwrap()).sum();
        assert_eq!(total, 4);
        let s = ix.surrounding(3, 2, 2, false, &marks).unwrap();
        assert_eq!(s["rows"].as_array().unwrap().len(), 4);
        // sorting by a string column and by level
        let by_title = ix.ids(&DiscoverRequest { sort_field: "RuleTitle".into(), sort_dir: "asc".into(), ..Default::default() }, &marks, 1, 10).unwrap();
        assert_eq!(by_title, vec![1, 2, 3, 4]);
        let by_level = ix.ids(&DiscoverRequest { sort_field: "Level".into(), ..Default::default() }, &marks, 1, 10).unwrap();
        assert_eq!(by_level[0], 3);
        // the place of each one is its row in the same order; what the search does not find has none
        for (order, dir) in [("RuleTitle", "asc"), ("Level", "desc"), ("", "asc"), ("", "desc")] {
            let r = DiscoverRequest { sort_field: order.into(), sort_dir: dir.into(), ..Default::default() };
            for (row, id) in ix.ids(&r, &marks, 1, 10).unwrap().into_iter().enumerate() {
                assert_eq!(ix.place(&r, &marks, 1, id).unwrap(), Some(row), "{order} {dir}: {id}");
            }
        }
        let crit = DiscoverRequest { query: "Level:crit".into(), ..Default::default() };
        assert_eq!((ix.place(&crit, &marks, 1, 3).unwrap(), ix.place(&crit, &marks, 1, 1).unwrap(), ix.place(&crit, &marks, 1, 999).unwrap()), (Some(0), None, None));
        let fields = ix.fields();
        assert!(fields.as_array().unwrap().iter().any(|f| f["name"] == "ProcessId" && f["type"] == "number"));
        let v = ix.validate("EventID=4624", "kql", &marks, 0);
        assert_eq!(v["warnings"][0]["suggestion"], "EventID:4624");
    }

    #[test]
    fn a_whole_column_for_the_clipboard() {
        let (_d, ix) = mk_case();
        let mut marks = Marks::new();
        marks.insert(2, Mark { phase: Some("Lateral Movement".into()), verdict: None, note: None, on_timeline: true });
        let asc = DiscoverRequest { sort_dir: "asc".into(), ..Default::default() };
        let col = |f: &str, unique: bool| ix.column(&asc, f, unique, &marks, 1, false).unwrap();
        // Hayabusa's columns, in the order shown and in their original letter case
        assert_eq!(col("Computer", false)["values"], json!(["DC01.corp.local", "DC01.corp.local", "ws7.corp.local", "ws7.corp.local"]));
        assert_eq!(col("Computer", true)["values"], json!([{"value": "DC01.corp.local", "count": 2}, {"value": "ws7.corp.local", "count": 2}]));
        assert_eq!(col("EventID", false)["values"], json!(["4624", "4624", "1", "4688"]));
        assert_eq!(col("Level", false)["values"][2], "critical");
        assert_eq!(col("Timestamp", false)["values"][0], "2019-03-18T22:15:49.645889Z");
        // event fields: results without a value are left out and reported
        let ip = col("IpAddress", false);
        assert_eq!(ip["values"], json!(["10.0.0.5", "10.0.0.9"]));
        assert_eq!((ip["total"].as_u64(), ip["with_value"].as_u64()), (Some(4), Some(2)));
        assert_eq!(col("MitreTags", true)["values"].as_array().unwrap().len(), 2);
        assert_eq!(col("Phase", false)["values"], json!(["Lateral Movement"]));
        // only the results of the search
        let one = DiscoverRequest { query: "EventID:4688".into(), ..Default::default() };
        assert_eq!(ix.column(&one, "CommandLine", false, &marks, 1, false).unwrap()["values"], json!(["cmd /c whoami"]));
        assert!(ix.column(&asc, "NoSuchField", false, &marks, 1, false).is_err());
    }
}
