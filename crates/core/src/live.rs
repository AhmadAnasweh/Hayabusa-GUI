//! Live collection from the local machine. Logs are exported with `wevtutil epl` into the case's
//! evidence/live folder and analysed from those copies; the live log files are never opened for
//! writing. Requires an elevated process (the Security log is admin-only).

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

/// True when this process runs elevated (administrator token).
/// Asked once through the process token (no child process: the old `whoami /groups` probe ran on every
/// status poll and flashed a console window each time). Elevation cannot change while a process runs,
/// so the answer is cached.
pub fn is_elevated() -> bool {
    static ELEVATED: once_cell::sync::OnceCell<bool> = once_cell::sync::OnceCell::new();
    *ELEVATED.get_or_init(token_is_elevated)
}

#[cfg(windows)]
fn token_is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, &mut el as *mut _ as *mut _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len);
        CloseHandle(token);
        ok != 0 && el.TokenIsElevated != 0
    }
}
#[cfg(not(windows))]
fn token_is_elevated() -> bool {
    false
}

fn channel_from_file(name: &str) -> String {
    name.trim_end_matches(".evtx").replace("%4", "/")
}

/// Export every non-empty local event log. Returns the folder that now holds the copies.
pub fn collect(case_dir: &Path, mut on_progress: impl FnMut(&str)) -> Result<PathBuf> {
    if !is_elevated() {
        bail!("needs_admin: live collection reads the Security log, which requires running Hayabusa GUI as administrator");
    }
    let src = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())).join("System32\\winevt\\Logs");
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "LOCALHOST".into());
    let dest = case_dir.join("evidence").join("live").join(format!("{host}-{stamp}"));
    std::fs::create_dir_all(&dest)?;
    let mut entries: Vec<_> = std::fs::read_dir(&src)?.filter_map(Result::ok).filter(|e| e.path().extension().map(|x| x.eq_ignore_ascii_case("evtx")).unwrap_or(false)).collect();
    entries.sort_by_key(|e| e.file_name());
    let mut exported = 0;
    for e in entries {
        let size = e.metadata().map(|m| m.len()).unwrap_or(0);
        if size <= 69_632 {
            continue; // empty log (header + one empty chunk)
        }
        let fname = e.file_name().to_string_lossy().into_owned();
        let ch = channel_from_file(&fname);
        let out = dest.join(&fname);
        let mut cmd = Command::new("wevtutil");
        cmd.args(["epl", &ch, &out.to_string_lossy(), "/ow:true"]);
        crate::util::no_window(&mut cmd);
        match cmd.output() {
            Ok(o) if o.status.success() => {
                exported += 1;
                on_progress(&format!("Exported {ch}"));
            }
            Ok(o) => on_progress(&format!("Skipped {ch}: {}", String::from_utf8_lossy(&o.stderr).trim())),
            Err(err) => on_progress(&format!("Skipped {ch}: {err}")),
        }
    }
    if exported == 0 {
        bail!("No event logs could be exported");
    }
    std::fs::write(dest.join("COLLECTION.txt"), format!("Live collection from {host} at {stamp} UTC by {} {} using wevtutil epl. {exported} logs exported.\n", crate::TOOL_NAME, crate::TOOL_VERSION))?;
    Ok(dest)
}
