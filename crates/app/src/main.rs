// Hayabusa GUI (Hayabusa-GUI.exe): Tauri window around soc-core. The frontend calls one command, `api(method, params)`,
// which is the same dispatcher soc-server exposes over HTTP.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use soc_core::api::{dispatch, AppState};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

static HAYABUSA_BUNDLE: &[u8] = include_bytes!(env!("SOC_HAYABUSA_BUNDLE_PATH"));
const HAYABUSA_BUNDLE_SHA256: &str = env!("SOC_HAYABUSA_BUNDLE_SHA256");

struct Shared(Arc<AppState>);

#[tauri::command]
async fn api(state: tauri::State<'_, Shared>, method: String, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let st = state.0.clone();
    let trace = std::env::var("SOC_API_TRACE").ok();
    let t0 = std::time::Instant::now();
    let m = method.clone();
    let r = tauri::async_runtime::spawn_blocking(move || dispatch(&st, &method, &params))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("{e:#}"));
    // diagnostics only when asked for: one line per call (method, duration, bytes or error)
    if let Some(path) = trace {
        use std::io::Write;
        let what = match &r {
            Ok(v) => format!("ok {} bytes", v.to_string().len()),
            Err(e) => format!("ERROR {}", e.chars().take(300).collect::<String>()),
        };
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{} {:<22} {:>7} ms {}", chrono_now(), m, t0.elapsed().as_millis(), what);
        }
    }
    r
}

fn chrono_now() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    format!("{}.{:03}", d.as_secs() % 100000, d.subsec_millis())
}

/// Restart Hayabusa GUI elevated (UAC prompt) for live collection.
#[tauri::command]
fn relaunch_elevated(app: tauri::AppHandle) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let status = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display().to_string().replace('\'', "''"))])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW: only the UAC prompt appears
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        app.exit(0);
        Ok(())
    } else {
        Err("Elevation was cancelled".into())
    }
}

fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into())).join("soc-tool")
}

/// Extract the embedded Hayabusa bundle once per bundle hash; re-extract if anything was altered.
fn ensure_hayabusa() -> Result<PathBuf> {
    let actual = hex::encode(Sha256::digest(HAYABUSA_BUNDLE));
    if actual != HAYABUSA_BUNDLE_SHA256 {
        bail!("embedded Hayabusa bundle is corrupt (hash mismatch)");
    }
    let dir = data_dir().join(format!("hayabusa-{}-{}", soc_core::HAYABUSA_VERSION, &actual[..12]));
    let marker = dir.join(".extracted-ok");
    if marker.exists() && soc_core::hayabusa::HayabusaDist::open(&dir).is_ok() {
        return Ok(dir);
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir).ok();
    }
    std::fs::create_dir_all(&dir)?;
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(HAYABUSA_BUNDLE))?;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let Some(rel) = f.enclosed_name() else { continue };
        let out = dir.join(rel);
        if f.is_dir() {
            std::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut buf = Vec::with_capacity(f.size() as usize);
        f.read_to_end(&mut buf)?;
        std::fs::write(&out, &buf).with_context(|| format!("write {}", out.display()))?;
    }
    soc_core::hayabusa::HayabusaDist::open(&dir).context("verify extracted Hayabusa")?;
    std::fs::write(marker, actual)?;
    Ok(dir)
}

fn webview2_installed() -> bool {
    let keys = [
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        r"HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        r"HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    ];
    use std::os::windows::process::CommandExt;
    keys.iter().any(|k| {
        std::process::Command::new("reg")
            .args(["query", k, "/v", "pv"])
            .creation_flags(0x0800_0000)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

fn message_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let w = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    unsafe {
        MessageBoxW(std::ptr::null_mut(), w(text).as_ptr(), w(title).as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn main() {
    if !webview2_installed() {
        message_box(
            "Hayabusa GUI",
            "Microsoft Edge WebView2 Runtime is required and was not found.\n\nInstall the Evergreen WebView2 Runtime (standalone installer) from Microsoft, then start Hayabusa GUI again.",
        );
        std::process::exit(2);
    }
    let settings = PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| ".".into())).join("soc-tool");
    let dist = match std::env::var("SOC_HAYABUSA_DIR") {
        Ok(d) => Ok(PathBuf::from(d)),
        Err(_) => ensure_hayabusa(),
    };
    let state = match dist {
        Ok(d) => AppState::new(Some(d), settings, "desktop"),
        Err(e) => {
            let st = AppState::new(None, settings, "desktop");
            *st.dist_error.write() = Some(format!("{e:#}"));
            st
        }
    };
    let state = Arc::new(state);
    let on_exit = state.clone();
    // `Hayabusa-GUI.exe --case <dir>` opens a case at start (used by the GUI test).
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--case") {
        if let Some(dir) = args.get(i + 1) {
            if Path::new(dir).join("case.json").exists() {
                let _ = dispatch(&state, "case.open", &serde_json::json!({"dir": dir}));
            }
        }
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Shared(state))
        .setup(|app| {
            // Default WebView2 arguments used by Tauri; remote debugging only when explicitly requested for the
            // GUI test (SOC_REMOTE_DEBUG_PORT). The DevTools endpoint listens on 127.0.0.1 only.
            let mut args = String::from("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection");
            if let Ok(p) = std::env::var("SOC_REMOTE_DEBUG_PORT") {
                if p.parse::<u16>().is_ok() {
                    args.push_str(&format!(" --remote-debugging-port={p} --remote-debugging-address=127.0.0.1"));
                }
            }
            tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
                .title("Hayabusa GUI")
                .inner_size(1600.0, 950.0)
                .min_inner_size(1100.0, 700.0)
                .maximized(true)
                .additional_browser_args(&args)
                .build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![api, relaunch_elevated])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            message_box("Hayabusa GUI", &format!("Hayabusa GUI could not start: {e}"));
            std::process::exit(1);
        })
        .run(move |_app, event| {
            // Close the case when the window closes: SQLite then folds the database journal back and
            // removes it. Ending the process with the case open leaves the journal for the next open.
            if let tauri::RunEvent::Exit = event {
                *on_exit.case.write() = None;
            }
        });
}
