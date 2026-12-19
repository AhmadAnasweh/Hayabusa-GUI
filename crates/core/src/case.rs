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
    pub db: Mutex<Connection>,
    pub index: SearchIndex,
    pub manifest: RwLock<Manifest>,
    /// the detections index of the Search page and the Hayabusa Timeline (built in the background when missing)
    pub discover: std::sync::Arc<RwLock<Option<std::sync::Arc<crate::discover::DiscoverIndex>>>>,
    pub discover_state: crate::discover::BuildHandle,
    /// stops the background maintenance (journal folding, warm-up) when the case is closed
    stop_background: std::sync::Arc<std::sync::atomic::AtomicBool>,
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
        store::background_maintenance(&dir.join("case.sqlite"), stop_background.clone());
        crate::inv::init(&db)?;
        let index = SearchIndex::open_or_create(&dir.join("index"))?;
        index.reload()?;
        Ok(Self {
            dir: dir.to_path_buf(),
            db: Mutex::new(db),
            index,
            manifest: RwLock::new(m),
            discover: Default::default(),
            discover_state: Default::default(),
            stop_background,
        })
    }

    /// Stop the warm-up (an analysis is starting: it writes the database, reading it now only costs disk time).
    pub fn stop_background(&self) {
        self.stop_background.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn save_manifest(&self) -> Result<()> {
        let mut m = self.manifest.write();
        m.updated = crate::util::now_iso();
        let tmp = self.dir.join("case.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&*m)?)?;
        std::fs::rename(&tmp, self.dir.join("case.json"))?;
        Ok(())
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
