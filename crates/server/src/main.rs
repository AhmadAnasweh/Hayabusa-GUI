//! soc-server: the Hayabusa GUI web server without the launcher (development, tests, scripts), and a
//! headless command line over the same core:
//!   soc-server serve  [--port 0] [--hayabusa DIR] [--static DIR] [--case DIR] [--url-file FILE] [--idle-exit-min N]
//!   soc-server ingest --case DIR [--name N] --input PATH [--input PATH ...] [--ioc FILE] [--rules DIR] [--host-from folder]
//!   soc-server ingest --case DIR --events-only                                 (read the events an earlier analysis did not)
//!   soc-server import --case DIR [--name N] --file PATH [--file PATH ...]      (Hayabusa CSV / JSON results)
//!   soc-server ioc-gen --input FILE --out DIR
//!   soc-server call --case DIR --method M [--params JSON]
//! `serve` prints a one-time sign-in URL (and writes it to --url-file): open it in a browser.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use soc_core::api::{dispatch, AppState};
use soc_server::{settings_dir, Assets, Options};
use std::path::PathBuf;
use std::sync::Arc;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.iter().enumerate().filter(|(_, a)| *a == name).filter_map(|(i, _)| args.get(i + 1).cloned()).collect()
}

fn default_hayabusa_dir() -> PathBuf {
    if let Ok(d) = std::env::var("SOC_HAYABUSA_DIR") {
        return PathBuf::from(d);
    }
    let exe = std::env::current_exe().unwrap_or_default();
    for anc in exe.ancestors() {
        let c = anc.join("vendor").join("hayabusa");
        if c.is_dir() {
            return c;
        }
    }
    PathBuf::from("vendor/hayabusa")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
    let hb = arg(&args, "--hayabusa").map(PathBuf::from).unwrap_or_else(default_hayabusa_dir);
    match cmd {
        "serve" => serve(&args, hb).await,
        "ingest" => tokio::task::spawn_blocking(move || ingest_cli(&args, hb)).await?,
        "import" => tokio::task::spawn_blocking(move || import_cli(&args, hb)).await?,
        "ioc-gen" => {
            let input = arg(&args, "--input").ok_or_else(|| anyhow!("--input required"))?;
            let out = arg(&args, "--out").ok_or_else(|| anyhow!("--out required"))?;
            std::fs::create_dir_all(&out)?;
            let n = soc_core::ioc::generate_from_file(std::path::Path::new(&input), std::path::Path::new(&out))?;
            println!("generated {n} rule file(s) in {out}");
            Ok(())
        }
        "call" => {
            let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
            let case = arg(&args, "--case").ok_or_else(|| anyhow!("--case required"))?;
            dispatch(&st, "case.open", &json!({"dir": case}))?;
            let m = arg(&args, "--method").ok_or_else(|| anyhow!("--method required"))?;
            let p: Value = arg(&args, "--params").map(|s| serde_json::from_str(&s)).transpose()?.unwrap_or(Value::Null);
            // a method on the detections index waits for it to be built
            let out = tokio::task::spawn_blocking(move || loop {
                match dispatch(&st, &m, &p) {
                    Err(e) if e.to_string().starts_with("indexing:") => std::thread::sleep(std::time::Duration::from_millis(500)),
                    other => break other,
                }
            })
            .await??;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        other => Err(anyhow!("unknown command {other}")),
    }
}

fn open_or_create(st: &Arc<AppState>, case: &str, name: &str) -> Result<()> {
    if std::path::Path::new(case).join("case.json").exists() {
        dispatch(st, "case.open", &json!({"dir": case}))?;
    } else {
        dispatch(st, "case.create", &json!({"dir": case, "name": name}))?;
    }
    Ok(())
}

fn wait_progress(st: &Arc<AppState>) -> Result<()> {
    let mut last = String::new();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let pr = st.progress.lock().clone();
        let steps: Vec<String> = pr.steps.iter().filter(|s| s.state == "running").map(|s| format!("{} {:.0}%", s.id, s.frac * 100.0)).collect();
        let line = format!(
            "{:>6.1}s {:>5.1}% eta {:>6} [{}] {} | events {} alerts {}",
            pr.elapsed_s, pr.pct, pr.eta_s.map(|e| format!("{e:.0}s")).unwrap_or_else(|| "-".into()), steps.join(", "), pr.message.chars().take(70).collect::<String>(), pr.events, pr.alerts
        );
        if line != last {
            eprintln!("{line}");
            last = line;
        }
        if !pr.running {
            if let Some(e) = pr.error {
                return Err(anyhow!(e));
            }
            return Ok(());
        }
    }
}

fn ingest_cli(args: &[String], hb: PathBuf) -> Result<()> {
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
    let case = arg(args, "--case").ok_or_else(|| anyhow!("--case required"))?;
    open_or_create(&st, &case, &arg(args, "--name").unwrap_or_else(|| "case".into()))?;
    let req = json!({"events_only": args.iter().any(|a| a == "--events-only"), "inputs": args_all(args, "--input"), "ioc_files": args_all(args, "--ioc"), "custom_rule_dirs": args_all(args, "--rules"), "rule_packs": args_all(args, "--pack"), "host_from": arg(args, "--host-from").unwrap_or_default()});
    dispatch(&st, "ingest.start", &req)?;
    wait_progress(&st)?;
    let pr = st.progress.lock().clone();
    for s in &pr.steps {
        eprintln!("step {:<10} {:>8.1}s  expected {:>8.1}s  {}", s.id, s.secs, s.weight, s.detail);
    }
    let ov = dispatch(&st, "case.overview", &Value::Null)?;
    println!("{}", serde_json::to_string_pretty(&ov["counts"])?);
    Ok(())
}

fn import_cli(args: &[String], hb: PathBuf) -> Result<()> {
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
    let case = arg(args, "--case").ok_or_else(|| anyhow!("--case required"))?;
    let name = arg(args, "--name").unwrap_or_else(|| "Imported Hayabusa results".into());
    dispatch(&st, "case.import", &json!({"dir": case, "name": name, "files": args_all(args, "--file")}))?;
    wait_progress(&st)?;
    let rep = dispatch(&st, "case.import_report", &Value::Null)?;
    println!("{}", serde_json::to_string_pretty(&rep)?);
    // build the detections index before exiting, so the case opens ready
    loop {
        let s = dispatch(&st, "discover.status", &Value::Null)?;
        if s["ready"].as_bool() == Some(true) {
            eprintln!("detections index ready");
            break;
        }
        if s["state"]["error"].is_string() && s["state"]["running"] == false {
            return Err(anyhow!("index: {}", s["state"]["error"]));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    Ok(())
}

async fn serve(args: &[String], hb: PathBuf) -> Result<()> {
    let port: u16 = arg(args, "--port").and_then(|p| p.parse().ok()).unwrap_or(0);
    soc_server::init_logging(&soc_server::data_dir().join("logs"));
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "browser"));
    if let Some(c) = arg(args, "--case") {
        dispatch(&st, "case.open", &json!({"dir": c}))?;
    }
    let assets = match arg(args, "--static") {
        Some(d) => Assets::Dir(PathBuf::from(d)),
        None => Assets::None,
    };
    let idle_exit = arg(args, "--idle-exit-min").and_then(|m| m.parse::<u64>().ok()).filter(|m| *m > 0).map(|m| std::time::Duration::from_secs(m * 60));
    let listener = soc_server::bind(port).await?;
    let url_file = arg(args, "--url-file");
    let opts = Options { port, assets, idle_exit, control_secret: soc_server::random_hex(32) };
    soc_server::serve(st, opts, listener, move |sv| {
        let url = sv.launch_url("/");
        // only the port on stderr: the sign-in URL goes to stdout / the file for the test harness
        eprintln!("soc-server listening on http://127.0.0.1:{}", sv.port);
        println!("{url}");
        if let Some(f) = url_file {
            let _ = std::fs::write(f, format!("{url}\n{}\n", sv.port));
        }
        // more sign-in URLs for tests on request: one per line written to stdin
        let sv2 = sv.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                println!("{}", sv2.launch_url(line.trim()));
                line.clear();
            }
        });
    })
    .await
}
