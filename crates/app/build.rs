// Build of the launcher (Hayabusa-GUI.exe):
//  1. the pinned Hayabusa distribution (exe + rules + config + licenses), zipped by scripts/build.ps1
//     (target/hayabusa-bundle.zip); its SHA-256 is compiled in to verify the extracted copy at runtime;
//  2. the web UI (frontend/dist, built by Vite) compiled into the executable, so it serves itself offline;
//  3. the Windows icon, version information and manifest (app.rc, compiled with windres).
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.path());
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            walk(&p, base, out);
        } else {
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            out.push((rel, p));
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.parent().unwrap().parent().unwrap().to_path_buf();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    // 1. Hayabusa
    let bundle = std::env::var("SOC_HAYABUSA_BUNDLE").map(PathBuf::from).unwrap_or_else(|_| root.join("target").join("hayabusa-bundle.zip"));
    if !bundle.exists() {
        panic!("Hayabusa bundle not found at {}. Run scripts/build.ps1 (it stages vendor/hayabusa and zips it).", bundle.display());
    }
    let bytes = std::fs::read(&bundle).unwrap();
    let sha = hex::encode(Sha256::digest(&bytes));
    println!("cargo:rustc-env=SOC_HAYABUSA_BUNDLE_PATH={}", bundle.display());
    println!("cargo:rustc-env=SOC_HAYABUSA_BUNDLE_SHA256={sha}");
    println!("cargo:rerun-if-changed={}", bundle.display());
    println!("cargo:rerun-if-env-changed=SOC_HAYABUSA_BUNDLE");

    // 2. web UI
    let dist = root.join("frontend").join("dist");
    let mut files = Vec::new();
    walk(&dist, &dist, &mut files);
    if !files.iter().any(|(r, _)| r == "index.html") {
        println!("cargo:warning=frontend/dist has no index.html: the launcher will have no user interface (run the frontend build first)");
    }
    let mut code = String::from("/// The web UI (frontend/dist) compiled in: (path, bytes).\npub static ASSETS: &[(&str, &[u8])] = &[\n");
    for (rel, p) in &files {
        code.push_str(&format!("    ({rel:?}, include_bytes!({:?})),\n", p.to_string_lossy()));
        println!("cargo:rerun-if-changed={}", p.display());
    }
    code.push_str("];\n");
    std::fs::write(out_dir.join("assets.rs"), code).unwrap();
    println!("cargo:rerun-if-changed={}", dist.display());

    // 3. icon, version information, manifest
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows") && target.contains("gnu") {
        let res = out_dir.join("app_res.o");
        let ok = std::process::Command::new("windres")
            .args(["--input", "app.rc", "--output"])
            .arg(&res)
            .args(["--output-format=coff", "--include-dir"])
            .arg(&manifest)
            .current_dir(&manifest)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            println!("cargo:rustc-link-arg-bins={}", res.display());
        } else {
            println!("cargo:warning=windres not found or failed: Hayabusa-GUI.exe will have no icon");
        }
    }
}
