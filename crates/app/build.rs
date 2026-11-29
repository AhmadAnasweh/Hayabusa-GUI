// Embeds the pinned Hayabusa distribution (exe + rules + config + licenses) as a zip produced by
// scripts/build.ps1 (target/hayabusa-bundle.zip). Its SHA-256 is compiled in so the extracted copy can be
// verified at runtime.
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.parent().unwrap().parent().unwrap().to_path_buf();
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
    tauri_build::build();
}
