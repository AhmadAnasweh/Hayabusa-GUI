//! SQLite case store: alerts (verbatim Hayabusa rows), entities, edges, analyst-view links, processes,
//! annotations, per-host time offsets. Raw events live in the Tantivy index (see `search`).

use anyhow::Result;
use rusqlite::{params, Connection, OpenFlags};
use std::path::Path;

pub const SCHEMA_VERSION: i64 = 2;

pub fn open(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
         PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA busy_timeout=10000;
         PRAGMA journal_size_limit=67108864;",
    )?;
    init(&conn)?;
    Ok(conn)
}

/// Start a change of the case database. It takes the write lock at once, and waits for it if need be. Several connections write
/// to a case (the analysis, the pages, the analyst's marks): SQLite refuses a transaction that has read and asks for the lock
/// later when another connection wrote in between, at once and whatever the timeout ("database is locked"), and one mark made
/// at the wrong moment ended a whole analysis.
pub fn begin(c: &Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(rusqlite::Transaction::new_unchecked(c, rusqlite::TransactionBehavior::Immediate)?)
}

/// Fold the write-ahead log back into the database file and truncate it. An analysis leaves gigabytes in
/// the log, and while they are there every page read of every view first looks through the log's index.
/// First a passive pass (never blocks a reader or writer: it copies everything it can), then a truncating
/// pass that waits at most `wait_ms` for readers to let go. Returns (busy, log frames, frames copied).
pub fn compact_wal(c: &Connection, wait_ms: u64) -> Result<(i64, i64, i64)> {
    let q = |mode: &str| -> Result<(i64, i64, i64)> {
        Ok(c.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?)
    };
    q("PASSIVE")?;
    c.busy_timeout(std::time::Duration::from_millis(wait_ms))?;
    let r = q("TRUNCATE");
    c.busy_timeout(std::time::Duration::from_millis(10_000))?;
    r
}

/// Size of the case database's write-ahead log in bytes (0 when there is none).
pub fn wal_bytes(db: &Path) -> u64 {
    let mut p = db.as_os_str().to_owned();
    p.push("-wal");
    std::fs::metadata(std::path::PathBuf::from(p)).map(|m| m.len()).unwrap_or(0)
}

/// Work done in the background when a case opens, at background CPU and disk priority so the pages'
/// own queries always go first, and stopped when the case is closed (`stop`):
///  1. a large log left behind (the app was ended with the case open, or a reader held it during an
///     analysis) is folded back into the database;
///  2. warm-up: the database file is read once from start to end, so the pages' first queries find it in
///     Windows' file cache instead of collecting it from the disk in thousands of scattered reads (a hard
///     disk manages about a hundred of those a second, but reads 100+ MB/s in one straight pass). Skipped
///     when the file is larger than half of the free memory: the cache would only push itself out.
///     On a hard disk a file of up to 1 GB is read at once and at normal priority: the first page is faster when
///     it does not have to collect the same data piece by piece.
pub fn background_maintenance(db: &Path, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<()> {
    use std::sync::atomic::Ordering;
    let db = db.to_path_buf();
    std::thread::spawn(move || {
        background_priority(true);
        if wal_bytes(&db) >= 64 << 20 {
            let t = std::time::Instant::now();
            let before = wal_bytes(&db);
            match open(&db).and_then(|c| compact_wal(&c, 2_000)) {
                Ok((busy, frames, done)) => log::info!("journal compaction of {}: {} MB, busy={busy} frames={frames} copied={done}, {:?}", db.display(), before >> 20, t.elapsed()),
                Err(e) => log::warn!("journal compaction of {} failed: {e:#}", db.display()),
            }
        }
        let size = std::fs::metadata(&db).map(|m| m.len()).unwrap_or(0);
        if size <= 1 << 30 && db.parent().and_then(crate::drive::info).is_some_and(|d| d.kind == "hdd") {
            background_priority(false);
        } else {
            // let the first page's query reach the disk first
            for _ in 0..15 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        let avail = crate::drive::memory().available_bytes;
        if size == 0 || (avail > 0 && size > avail / 2) {
            log::info!("warm-up skipped: database {} MB, {} MB memory available", size >> 20, avail >> 20);
            return;
        }
        let t = std::time::Instant::now();
        let mut read = 0u64;
        if let Ok(mut f) = std::fs::File::open(&db) {
            use std::io::Read;
            let mut buf = vec![0u8; 8 << 20];
            while !stop.load(Ordering::Relaxed) {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read += n as u64,
                }
            }
        }
        background_priority(false);
        log::info!("warm-up read {} MB in {:?}", read >> 20, t.elapsed());
    })
}

/// Read a file once from start to end, so that queries jumping around in it find it in Windows' file cache. On a hard disk
/// 300,000 scattered reads take many minutes, the straight pass a few seconds. Skipped when it would not fit.
pub fn read_ahead(p: &Path) {
    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let avail = crate::drive::memory().available_bytes;
    if size == 0 || (avail > 0 && size > avail / 10 * 7) {
        return;
    }
    let t = std::time::Instant::now();
    if let Ok(mut f) = std::fs::File::open(p) {
        use std::io::Read;
        let mut buf = vec![0u8; 8 << 20];
        while matches!(f.read(&mut buf), Ok(n) if n > 0) {}
    }
    log::info!("read ahead {} MB in {:?}", size >> 20, t.elapsed());
}

/// Background mode for the current thread: lower CPU and disk priority (Windows), or back to normal.
fn background_priority(on: bool) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END};
        SetThreadPriority(GetCurrentThread(), if on { THREAD_MODE_BACKGROUND_BEGIN } else { THREAD_MODE_BACKGROUND_END });
    }
    #[cfg(not(windows))]
    let _ = on;
}

fn init(c: &Connection) -> Result<()> {
    c.execute_batch(crate::intel::SCHEMA)?;
    c.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS files (
  id INTEGER PRIMARY KEY, path TEXT NOT NULL, norm_path TEXT NOT NULL UNIQUE, sha256 TEXT NOT NULL,
  size INTEGER NOT NULL, host TEXT, host_source TEXT, channel TEXT, records INTEGER DEFAULT 0,
  parse_errors INTEGER DEFAULT 0, first_ts INTEGER, last_ts INTEGER, input_root TEXT
);

-- One row per Hayabusa output line. The exact line stays in Hayabusa's output file in hayabusa/ (kept as
-- evidence); raw_off / raw_len point at it in the run's file and raw_sha256 proves it unchanged.
-- Small columns first and the two JSON texts last: SQLite reads a row's columns in order, so queries on
-- time, host, rule and level never step through the large text. (Cases from older builds also keep the
-- line itself in a raw_line column.)
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, uid INTEGER, file_id INTEGER, record_id INTEGER, ts INTEGER NOT NULL,
  host TEXT NOT NULL, level_num INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'hayabusa', source_name TEXT,
  computer TEXT, channel TEXT, provider TEXT, event_id INTEGER, rule_id TEXT, rule_title TEXT NOT NULL, level TEXT NOT NULL,
  rule_file TEXT, rule_status TEXT, rule_author TEXT, rule_created TEXT, rule_modified TEXT,
  mitre_tactics TEXT, mitre_tags TEXT, other_tags TEXT, evtx_file TEXT, is_correlation INTEGER NOT NULL DEFAULT 0,
  process_guid TEXT, users TEXT, ips TEXT, run_id INTEGER, raw_off INTEGER, raw_len INTEGER, raw_sha256 TEXT NOT NULL,
  details TEXT
);
-- All fields of the event behind a detection (Hayabusa's AllFieldInfo), apart from the alerts so that the
-- list queries do not read them; the detail drawer, cross-host links and the attack summary do, through the
-- alert_all_fields view (which reads alerts.all_fields instead in cases from older builds).
CREATE TABLE IF NOT EXISTS alert_fields (id INTEGER PRIMARY KEY, all_fields TEXT);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS alerts_uid ON alerts(uid);
CREATE INDEX IF NOT EXISTS alerts_host_ts ON alerts(host, ts);
CREATE INDEX IF NOT EXISTS alerts_rule ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS alerts_level ON alerts(level_num, ts);
CREATE INDEX IF NOT EXISTS alerts_pguid ON alerts(process_guid);

CREATE TABLE IF NOT EXISTS hayabusa_runs (
  id INTEGER PRIMARY KEY, started TEXT, finished TEXT, args TEXT, exit_code INTEGER,
  output_path TEXT, output_sha256 TEXT, rows INTEGER, stderr_tail TEXT,
  rule_parse_errors INTEGER DEFAULT 0, rules_loaded INTEGER
);

CREATE TABLE IF NOT EXISTS rules (
  rule_id TEXT PRIMARY KEY, title TEXT, rule_file TEXT, rule_path TEXT, sha256 TEXT, yaml TEXT,
  modified TEXT, status TEXT, level TEXT, referenced_fields TEXT, correlation TEXT
);

CREATE TABLE IF NOT EXISTS entities (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, label TEXT NOT NULL,
  host TEXT, first_ts INTEGER, last_ts INTEGER, count INTEGER DEFAULT 0, max_level INTEGER DEFAULT 0,
  UNIQUE(kind, key)
);

-- style: detection (a Hayabusa alert exists on this event), observed (raw event only)
CREATE TABLE IF NOT EXISTS edges (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, src INTEGER NOT NULL, dst INTEGER NOT NULL,
  ts INTEGER NOT NULL, uid INTEGER NOT NULL, host TEXT, event_id INTEGER, channel TEXT,
  user TEXT, ip TEXT, logon_type TEXT, label TEXT, style TEXT NOT NULL DEFAULT 'observed',
  max_level INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS edges_ts ON edges(ts);
CREATE INDEX IF NOT EXISTS edges_uid ON edges(uid);
CREATE INDEX IF NOT EXISTS edges_src ON edges(src);
CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst);

-- Analyst-view links: relationships the tool infers by joining events. Never a detection.
CREATE TABLE IF NOT EXISTS links (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, ts INTEGER NOT NULL, src_host TEXT, dst_host TEXT,
  user TEXT, ip TEXT, condition TEXT NOT NULL, fields TEXT NOT NULL, confidence TEXT NOT NULL,
  evidence TEXT NOT NULL, skew_dependent INTEGER NOT NULL DEFAULT 0, delta_us INTEGER,
  backing_alert_ids TEXT, label TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS links_ts ON links(ts);

CREATE TABLE IF NOT EXISTS processes (
  pkey TEXT PRIMARY KEY, uid INTEGER, host TEXT, guid TEXT, pid INTEGER, parent_key TEXT,
  parent_guid TEXT, ppid INTEGER, image TEXT, cmdline TEXT, parent_image TEXT, user TEXT,
  logon_id TEXT, integrity TEXT, hashes TEXT, ts INTEGER, source TEXT
);
CREATE INDEX IF NOT EXISTS proc_parent ON processes(parent_key);
CREATE INDEX IF NOT EXISTS proc_host_pid ON processes(host, pid, ts);
CREATE INDEX IF NOT EXISTS proc_guid ON processes(guid);

CREATE TABLE IF NOT EXISTS net_conns (
  id INTEGER PRIMARY KEY, uid INTEGER, host TEXT, process_guid TEXT, image TEXT, src_ip TEXT,
  src_port TEXT, dst_ip TEXT, dst_port TEXT, dst_host TEXT, protocol TEXT, initiated TEXT, ts INTEGER
);
CREATE INDEX IF NOT EXISTS net_pguid ON net_conns(process_guid);
CREATE INDEX IF NOT EXISTS net_host ON net_conns(host, process_guid);
CREATE INDEX IF NOT EXISTS proc_uid ON processes(uid);
CREATE INDEX IF NOT EXISTS proc_host_ts ON processes(host, ts);

-- Events used for linking and narratives (small subset of raw events, typed columns).
CREATE TABLE IF NOT EXISTS key_events (
  uid INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT, event_id INTEGER, channel TEXT,
  kind TEXT, user TEXT, ip TEXT, workstation TEXT, logon_type TEXT, logon_id TEXT,
  target_server TEXT, process_guid TEXT, image TEXT, cmdline TEXT, service TEXT, extra TEXT,
  record_id INTEGER
);
CREATE INDEX IF NOT EXISTS ke_ts ON key_events(ts);
CREATE INDEX IF NOT EXISTS ke_kind ON key_events(kind, ts);

-- Records whose <EventRecordID> differs from the EVTX record header number (exported, re-saved or
-- merged logs). The event uid is built from the header number (unique per file); Hayabusa reports
-- EventRecordID, so alerts are joined through this table (by file, EventRecordID and timestamp).
CREATE TABLE IF NOT EXISTS erid_map (file_id INTEGER NOT NULL, erid INTEGER NOT NULL, ts INTEGER NOT NULL, uid INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS erid_map_k ON erid_map(file_id, erid);

CREATE TABLE IF NOT EXISTS host_ips (
  host TEXT NOT NULL, ip TEXT NOT NULL, evidence_uid INTEGER, source TEXT, PRIMARY KEY(host, ip)
);

CREATE TABLE IF NOT EXISTS host_offsets (host TEXT PRIMARY KEY, offset_us INTEGER NOT NULL, note TEXT, set_at TEXT);
CREATE TABLE IF NOT EXISTS skew (
  host_a TEXT, host_b TEXT, median_delta_us INTEGER, samples INTEGER, method TEXT, evidence TEXT,
  PRIMARY KEY(host_a, host_b, method)
);
CREATE TABLE IF NOT EXISTS time_changes (uid INTEGER PRIMARY KEY, host TEXT, ts INTEGER, old_time TEXT, new_time TEXT, source TEXT);

CREATE TABLE IF NOT EXISTS correlation_candidates (alert_id INTEGER, uid INTEGER, alert_ref INTEGER, PRIMARY KEY(alert_id, uid));

CREATE TABLE IF NOT EXISTS annotations (
  id INTEGER PRIMARY KEY, target_kind TEXT NOT NULL, target_id TEXT NOT NULL, tag TEXT,
  note TEXT, created TEXT NOT NULL, updated TEXT NOT NULL, UNIQUE(target_kind, target_id)
);

-- Which rule set every non-pinned rule came from (pack / custom / ioc / soc-tool). Pinned rules are absent.
CREATE TABLE IF NOT EXISTS rule_sources (rule_id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, file TEXT);

-- One row per observed connection or authentication between two endpoints (built after ingest from
-- logon, RDP, share, NTLM, Kerberos, Sysmon 3 and Security 5156 events). Field mapping only.
CREATE TABLE IF NOT EXISTS conns (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, src TEXT NOT NULL, src_kind TEXT NOT NULL, src_ip TEXT,
  dst TEXT NOT NULL, dst_kind TEXT NOT NULL, observed_on TEXT, proto TEXT NOT NULL, port TEXT,
  outcome TEXT NOT NULL, user TEXT, logon_type TEXT, event_id INTEGER, uid INTEGER, level INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS conns_ts ON conns(ts);
CREATE INDEX IF NOT EXISTS conns_dst ON conns(dst, ts);
CREATE INDEX IF NOT EXISTS conns_src ON conns(src, ts);
CREATE INDEX IF NOT EXISTS conns_pair ON conns(src, dst, proto);

-- Findings of the built-in baseline (anomaly) rules. Computed by this tool from statistics over the
-- case; they are NOT Hayabusa detections and are always shown as "baseline anomaly".
CREATE TABLE IF NOT EXISTS anomalies (
  id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, rule_title TEXT NOT NULL, category TEXT NOT NULL,
  level_num INTEGER NOT NULL, host TEXT, ts INTEGER NOT NULL, first_ts INTEGER, last_ts INTEGER,
  entity TEXT, observed REAL, baseline REAL, score REAL, description TEXT NOT NULL, details TEXT, uids TEXT
);
CREATE INDEX IF NOT EXISTS anomalies_ts ON anomalies(ts);
CREATE INDEX IF NOT EXISTS anomalies_host ON anomalies(host, ts);

-- One row per (source, rule, host): what the Alerts page lists. Built after each analysis so the page
-- reads ~100 small rows instead of hundreds of thousands of large alert rows.
CREATE TABLE IF NOT EXISTS alert_groups (
  source TEXT NOT NULL, source_name TEXT, rule_id TEXT, host TEXT, level INTEGER, n INTEGER, first_ts INTEGER,
  last_ts INTEGER, files TEXT, mitre_tags TEXT, rule_file TEXT, sample_id INTEGER, details TEXT, channel TEXT,
  event_id INTEGER, rule_title TEXT
);
CREATE INDEX IF NOT EXISTS alert_groups_k ON alert_groups(source, level);

CREATE TABLE IF NOT EXISTS alert_triage (group_key TEXT PRIMARY KEY, status TEXT NOT NULL, note TEXT, updated TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS saved_views (id INTEGER PRIMARY KEY, name TEXT NOT NULL, state TEXT NOT NULL, created TEXT);
"#,
    )?;
    // v2 columns on cases created by older builds
    let cols: Vec<String> = c.prepare("PRAGMA table_info(alerts)")?.query_map([], |r| r.get::<_, String>(1))?.collect::<Result<_, _>>()?;
    if !cols.iter().any(|x| x == "source") {
        c.execute_batch("ALTER TABLE alerts ADD COLUMN source TEXT NOT NULL DEFAULT 'hayabusa'; ALTER TABLE alerts ADD COLUMN source_name TEXT;")?;
    }
    if !cols.iter().any(|x| x == "raw_off") {
        c.execute_batch("ALTER TABLE alerts ADD COLUMN raw_off INTEGER; ALTER TABLE alerts ADD COLUMN raw_len INTEGER;")?;
    }
    // 2.2: whether a file's raw events are really in the case ('pending' until its events are written and indexed, then
    // 'done'; 'failed' + the reason when it cannot be read; NULL in cases from older builds)
    for (table, col, def) in [("files", "state", "TEXT"), ("files", "error", "TEXT"), ("hayabusa_runs", "duplicates", "INTEGER DEFAULT 0"), ("processes", "twin", "TEXT")] {
        if !has_column(c, table, col)? {
            c.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {def};"))?;
        }
    }
    // one way to read a detection's event fields in either layout
    let src = if cols.iter().any(|x| x == "all_fields") { "alerts" } else { "alert_fields" };
    c.execute_batch(&format!("CREATE VIEW IF NOT EXISTS alert_all_fields AS SELECT id, all_fields FROM {src};"))?;
    // covering indexes for the per-host / per-level counts of the device, topology and alert pages (the
    // alerts table rows are large because they keep the raw Hayabusa line)
    c.execute_batch(
        "CREATE INDEX IF NOT EXISTS alerts_source ON alerts(source, ts);
         CREATE INDEX IF NOT EXISTS alerts_host_src_lv ON alerts(host, source, level_num);
         CREATE INDEX IF NOT EXISTS alerts_lv_host ON alerts(level_num, host, source, rule_id);
         CREATE INDEX IF NOT EXISTS alerts_src_rule_host ON alerts(source, rule_id, host, level_num, ts);
         CREATE INDEX IF NOT EXISTS alerts_host_ts_lv ON alerts(host, ts, level_num, source);
         CREATE INDEX IF NOT EXISTS alerts_host_rule ON alerts(host, rule_id, source, level_num, ts);",
    )?;
    // query-planner statistics: without them SQLite picks the source/ts index for rule or level lookups
    // and walks every Hayabusa row. Cases from older builds get them once here; ingest refreshes them.
    let has_stats: bool = c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='sqlite_stat1'", [], |r| r.get::<_, i64>(0)).map(|n| n > 0).unwrap_or(false);
    let has_alerts: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM alerts)", [], |r| r.get::<_, i64>(0)).map(|n| n > 0).unwrap_or(false);
    if has_alerts && !has_stats {
        c.execute_batch("PRAGMA analysis_limit=2000; ANALYZE;")?;
    }
    c.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES ('schema_version', ?1)",
        params![SCHEMA_VERSION.to_string()],
    )?;
    Ok(())
}

/// Whether `table` has a column `col` (cases from older builds have a different alerts layout).
pub fn has_column(c: &Connection, table: &str, col: &str) -> Result<bool> {
    let mut st = c.prepare(&format!("PRAGMA table_info({table})"))?;
    let found = st.query_map([], |r| r.get::<_, String>(1))?.filter_map(|r| r.ok()).any(|n| n == col);
    Ok(found)
}

pub fn set_meta(c: &Connection, k: &str, v: &str) -> Result<()> {
    c.execute("INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![k, v])?;
    Ok(())
}
pub fn get_meta(c: &Connection, k: &str) -> Result<Option<String>> {
    let mut st = c.prepare_cached("SELECT value FROM meta WHERE key=?1")?;
    let mut rows = st.query(params![k])?;
    Ok(match rows.next()? {
        Some(r) => Some(r.get(0)?),
        None => None,
    })
}

/// Offsets the analyst set, per host key, in microseconds (added to that host's timestamps).
pub fn host_offsets(c: &Connection) -> Result<std::collections::HashMap<String, i64>> {
    let mut st = c.prepare("SELECT host, offset_us FROM host_offsets")?;
    let m = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(m)
}

/// Collect a query into JSON objects keyed by column name.
pub fn query_json(c: &Connection, sql: &str, p: &[&dyn rusqlite::ToSql]) -> Result<Vec<serde_json::Value>> {
    let mut st = c.prepare(sql)?;
    let names: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
    let rows = st.query_map(p, |r| {
        let mut m = serde_json::Map::new();
        for (i, n) in names.iter().enumerate() {
            let v: rusqlite::types::Value = r.get(i)?;
            let j = match v {
                rusqlite::types::Value::Null => serde_json::Value::Null,
                rusqlite::types::Value::Integer(i) => serde_json::Value::from(i),
                rusqlite::types::Value::Real(f) => serde_json::Value::from(f),
                rusqlite::types::Value::Text(t) => serde_json::Value::from(t),
                rusqlite::types::Value::Blob(b) => serde_json::Value::from(hex::encode(b)),
            };
            m.insert(n.clone(), j);
        }
        Ok(serde_json::Value::Object(m))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Rebuild `alert_groups` from `alerts` (one pass over the table).
pub fn build_alert_groups(c: &Connection) -> Result<usize> {
    let tx = begin(c)?;
    tx.execute("DELETE FROM alert_groups", [])?;
    let n = tx.execute(
        "INSERT INTO alert_groups(source, source_name, rule_id, host, level, n, first_ts, last_ts, files, mitre_tags, rule_file, sample_id, details, channel, event_id, rule_title)
         SELECT source, COALESCE(source_name,''), rule_id, host, MAX(level_num), COUNT(*), MIN(ts), MAX(ts), GROUP_CONCAT(DISTINCT evtx_file),
                MIN(mitre_tags), MIN(rule_file), MIN(id), MIN(details), MIN(channel), MIN(event_id), MIN(rule_title)
         FROM alerts GROUP BY source, rule_id, host",
        [],
    )?;
    tx.commit()?;
    Ok(n)
}
