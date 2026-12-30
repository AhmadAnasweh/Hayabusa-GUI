//! A case is a folder (`<name>.case`):
//!   case.json      manifest: tool + Hayabusa versions, rules commit and hash, inputs, runs
//!   case.sqlite    alerts, entities, edges, links, annotations, offsets, saved views
//!   index/         Tantivy index of raw events and alerts
//!   hayabusa/      Hayabusa JSONL output and logs, kept as evidence of what Hayabusa produced
//!   rules/         the exact rule set used (pinned rules + custom + IOC-generated)
//!   evidence/live/ copies of live-collected logs (originals are never modified)
//!   exports/       reports

use crate::search::SearchIndex;
use crate::store;
use anyhow::{bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct HayabusaProvenance {
    pub version: String,
    pub exe_sha256: String,
    pub release_zip_sha256: String,
    pub rules_commit: String,
    pub rule_files: usize,
    pub rules_hash: String,
    pub profile: String,
    pub options: crate::hayabusa::RuleSetOptions,
    pub custom_rule_sources: Vec<String>,
    pub ioc_sources: Vec<String>,
    /// rule files that did not run: the antivirus (or Windows) refused access to them
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_rules: Vec<crate::hayabusa::BlockedRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputRecord {
    pub path: String,
    pub kind: String,
    pub files: usize,
    pub bytes: u64,
    pub added: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub name: String,
    pub created: String,
    pub updated: String,
    pub tool: String,
    pub tool_version: String,
    pub hayabusa: HayabusaProvenance,
    pub inputs: Vec<InputRecord>,
    pub host_from: String,
    pub notes: String,
}

pub struct Case {
    pub dir: PathBuf,
    /// what the data pages read from: one query at a time, and on a large case one can take many seconds
    pub db: Mutex<Connection>,
    /// The analyst's own work (marks, the timeline, view settings) on a connection of its own: adding to the timeline, the
    /// alert lists and the settings never wait for a page that is still calculating.
    pub own: Mutex<Connection>,
    pub index: SearchIndex,
    pub manifest: RwLock<Manifest>,
    /// the detections index of the Search page and the Hayabusa Timeline (built in the background when missing)
    pub discover: std::sync::Arc<RwLock<Option<std::sync::Arc<crate::discover::DiscoverIndex>>>>,
    pub discover_state: crate::discover::BuildHandle,
    /// whether the raw events of every evidence file are in the case (shown on every page when they are not)
    pub health: RwLock<serde_json::Value>,
    /// one computation of the baseline rules at a time
    pub anomaly_lock: Mutex<()>,
    /// stops the background maintenance (journal folding, warm-up) when the case is closed
    stop_background: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// that maintenance, until somebody waits for it (`after_warm_up`)
    warm_up: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// when the journal was folded back last (`tidy_journal`)
    tidied: Mutex<Option<std::time::Instant>>,
}

impl Drop for Case {
    fn drop(&mut self) {
        self.stop_background.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Case {
    pub fn create(dir: &Path, name: &str) -> Result<Self> {
        if dir.join("case.json").exists() {
            bail!("A case already exists at {}", dir.display());
        }
        for sub in ["hayabusa", "rules", "evidence", "exports", "index", "discover"] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        let now = crate::util::now_iso();
        let m = Manifest {
            format: "soc-tool-case/1".into(),
            name: name.to_string(),
            created: now.clone(),
            updated: now,
            tool: crate::TOOL_NAME.into(),
            tool_version: crate::TOOL_VERSION.into(),
            hayabusa: HayabusaProvenance { version: crate::HAYABUSA_VERSION.into(), release_zip_sha256: crate::HAYABUSA_ZIP_SHA256.into(), profile: crate::HAYABUSA_PROFILE.into(), ..Default::default() },
            inputs: vec![],
            host_from: "computer".into(),
            notes: String::new(),
        };
        std::fs::write(dir.join("case.json"), serde_json::to_vec_pretty(&m)?)?;
        Self::open(dir)
    }

    pub fn open(dir: &Path) -> Result<Self> {
        let mpath = dir.join("case.json");
        let m: Manifest = serde_json::from_slice(&std::fs::read(&mpath).with_context(|| format!("read {}", mpath.display()))?)
            .context("case.json is not a valid case manifest")?;
        let db = store::open(&dir.join("case.sqlite"))?;
        // Memory-mapped reads on local drives: pages come straight from Windows' file cache instead of being
        // copied into SQLite's own cache as well. Not on network or removable drives, where a read error
        // would end the program instead of failing one query.
        let local = crate::drive::info(dir).map(|d| matches!(d.kind.as_str(), "nvme" | "ssd" | "hdd" | "unknown")).unwrap_or(false);
        if local {
            db.execute_batch("PRAGMA mmap_size=4294967296;")?;
        }
        let stop_background = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let warm_up = store::background_maintenance(&dir.join("case.sqlite"), stop_background.clone());
        crate::inv::init(&db)?;
        let own = store::open(&dir.join("case.sqlite"))?;
        if local {
            own.execute_batch("PRAGMA mmap_size=4294967296; PRAGMA cache_size=-16384;")?;
        }
        // see `tidy_journal`; and a mark rather waits for a long step of an analysis than being refused
        own.execute_batch("PRAGMA wal_autocheckpoint=0; PRAGMA busy_timeout=20000;")?;
        let index = SearchIndex::open_or_create(&dir.join("index"))?;
        index.reload()?;
        let c = Self {
            dir: dir.to_path_buf(),
            db: Mutex::new(db),
            own: Mutex::new(own),
            index,
            manifest: RwLock::new(m),
            discover: Default::default(),
            discover_state: Default::default(),
            health: RwLock::new(serde_json::Value::Null),
            anomaly_lock: Mutex::new(()),
            stop_background,
            warm_up: Mutex::new(Some(warm_up)),
            tidied: Mutex::new(None),
        };
        c.check_health();
        Ok(c)
    }

    /// Look again at which evidence files have their raw events in the case (after opening it and after every analysis).
    pub fn check_health(&self) {
        match crate::ingest::health(self) {
            Ok(h) => *self.health.write() = h,
            Err(e) => log::warn!("case check: {e:#}"),
        }
    }

    /// Work that can wait: done once the database is in Windows' file cache. Started right away it would fight the first page for
    /// a hard disk (measured: the first timeline of a case from an older version took 22 s instead of 14 s). Closing the case
    /// before ends the wait, and nothing is done.
    pub fn after_warm_up(self: &std::sync::Arc<Self>, work: impl FnOnce(&Case) + Send + 'static) {
        let warm_up = self.warm_up.lock().take();
        let case = std::sync::Arc::downgrade(self);
        std::thread::spawn(move || {
            if let Some(h) = warm_up {
                let _ = h.join();
            }
            if let Some(c) = case.upgrade() {
                work(&c);
            }
        });
    }

    /// Fold the journal (SQLite's write-ahead log) back into the database when it has grown, in the background. By default whoever
    /// commits next does that, and after an analysis it is hundreds of megabytes: on a hard disk a mark took seven seconds. `own`
    /// never does it, and calls this after a change instead.
    pub fn tidy_journal(&self) {
        let db = self.dir.join("case.sqlite");
        let mut last = self.tidied.lock();
        if store::wal_bytes(&db) < 48 << 20 || last.is_some_and(|t| t.elapsed().as_secs() < 60) {
            return;
        }
        *last = Some(std::time::Instant::now());
        std::thread::spawn(move || {
            if let Err(e) = store::open(&db).and_then(|c| store::compact_wal(&c, 50)) {
                log::warn!("journal of {}: {e:#}", db.display());
            }
        });
    }

    /// Between two steps of long work that writes to the case: when the analyst is saving something (`own` is in use), it goes first.
    /// SQLite gives the write lock to whoever asks at the right moment, and somebody who has to wait asks only every 100 ms: work
    /// that takes the lock again at once would keep it for minutes.
    pub fn give_way(&self) {
        let t = std::time::Instant::now();
        while self.own.is_locked() && t.elapsed().as_millis() < 500 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Stop the warm-up (an analysis is starting: it writes the database, reading it now only costs disk time).
    pub fn stop_background(&self) {
        self.stop_background.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn save_manifest(&self) -> Result<()> {
        let mut m = self.manifest.write();
        m.updated = crate::util::now_iso();
        // written beside the file, then renamed over it; repeated for a moment while a scanner holds the file
        crate::uistate::write_atomic(&self.dir.join("case.json"), &serde_json::to_vec_pretty(&*m)?).context("save case.json")
    }

    /// Provenance block embedded in every export.
    pub fn provenance(&self) -> Result<serde_json::Value> {
        let m = self.manifest.read().clone();
        let db = self.db.lock();
        let files = store::query_json(&db, "SELECT path, sha256, size, host, records FROM files ORDER BY path", &[])?;
        let runs = store::query_json(&db, "SELECT id, started, finished, args, exit_code, output_sha256, rows FROM hayabusa_runs ORDER BY id", &[])?;
        Ok(serde_json::json!({
            "tool": m.tool, "tool_version": m.tool_version, "case": m.name, "generated": crate::util::now_iso(),
            "hayabusa": m.hayabusa, "inputs": m.inputs, "input_files": files, "hayabusa_runs": runs,
            "detection_engine": "Hayabusa only. Analyst-view links are inferred by this tool and are not detections.",
        }))
    }
}
