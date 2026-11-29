//! soc-server: the same core as 1.exe, served over HTTP on 127.0.0.1 so the frontend can run in a
//! normal browser (Playwright tests). Also a headless CLI for test scripts:
//!   soc-server serve  [--port 8765] [--hayabusa DIR] [--static DIR] [--case DIR]
//!   soc-server ingest --case DIR [--name N] --input PATH [--input PATH ...] [--ioc FILE] [--rules DIR] [--host-from folder]
//!   soc-server ioc-gen --input FILE --out DIR
//!   soc-server call --case DIR --method M [--params JSON]

use anyhow::{anyhow, Result};
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};
use soc_core::api::{dispatch, AppState};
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

fn settings_dir() -> PathBuf {
    PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("soc-tool")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
    let hb = arg(&args, "--hayabusa").map(PathBuf::from).unwrap_or_else(default_hayabusa_dir);
    match cmd {
        "serve" => serve(&args, hb).await,
        "ingest" => tokio::task::spawn_blocking(move || ingest_cli(&args, hb)).await?,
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
            let out = tokio::task::spawn_blocking(move || dispatch(&st, &m, &p)).await??;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        other => Err(anyhow!("unknown command {other}")),
    }
}

fn ingest_cli(args: &[String], hb: PathBuf) -> Result<()> {
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "cli"));
    let case = arg(args, "--case").ok_or_else(|| anyhow!("--case required"))?;
    let name = arg(args, "--name").unwrap_or_else(|| "case".into());
    if std::path::Path::new(&case).join("case.json").exists() {
        dispatch(&st, "case.open", &json!({"dir": case}))?;
    } else {
        dispatch(&st, "case.create", &json!({"dir": case, "name": name}))?;
    }
    let req = json!({"inputs": args_all(args, "--input"), "ioc_files": args_all(args, "--ioc"), "custom_rule_dirs": args_all(args, "--rules"), "rule_packs": args_all(args, "--pack"), "host_from": arg(args, "--host-from").unwrap_or_default()});
    dispatch(&st, "ingest.start", &req)?;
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
            break;
        }
    }
    let pr = st.progress.lock().clone();
    for s in &pr.steps {
        eprintln!("step {:<10} {:>8.1}s  expected {:>8.1}s  {}", s.id, s.secs, s.weight, s.detail);
    }
    let ov = dispatch(&st, "case.overview", &Value::Null)?;
    println!("{}", serde_json::to_string_pretty(&ov["counts"])?);
    Ok(())
}

struct ApiError(anyhow::Error);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let msg = format!("{:#}", self.0);
        let code = msg.split(':').next().unwrap_or("error").to_string();
        (StatusCode::BAD_REQUEST, Json(json!({"error": msg, "code": code}))).into_response()
    }
}

async fn api(State(st): State<Arc<AppState>>, AxPath(method): AxPath<String>, body: Option<Json<Value>>) -> Result<Json<Value>, ApiError> {
    let params = body.map(|b| b.0).unwrap_or(Value::Null);
    let r = tokio::task::spawn_blocking(move || dispatch(&st, &method, &params)).await.map_err(|e| ApiError(anyhow!(e)))?;
    r.map(Json).map_err(ApiError)
}

async fn serve(args: &[String], hb: PathBuf) -> Result<()> {
    let port: u16 = arg(args, "--port").and_then(|p| p.parse().ok()).unwrap_or(8765);
    let st = Arc::new(AppState::new(Some(hb), settings_dir(), "browser"));
    if let Some(c) = arg(args, "--case") {
        dispatch(&st, "case.open", &json!({"dir": c}))?;
    }
    let mut app = Router::new().route("/api/{method}", post(api)).with_state(st);
    if let Some(dir) = arg(args, "--static") {
        app = app.fallback_service(tower_http::services::ServeDir::new(&dir).fallback(tower_http::services::ServeFile::new(PathBuf::from(&dir).join("index.html"))));
    }
    // Loopback only: the dev server must never be reachable from the network.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!("soc-server listening on http://127.0.0.1:{port}");
    axum::serve(listener, app).await?;
    Ok(())
}
