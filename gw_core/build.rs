use sha2::{Digest, Sha256};
use std::{env, fs, path::Path};

fn rust_sources(dir: &Path, files: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read Rust sources") {
        let entry = entry.expect("read Rust source entry");
        let kind = entry.file_type().expect("source metadata");
        let path = entry.path();
        assert!(!kind.is_symlink(), "symlink in Rust sources: {path:?}");
        if kind.is_dir() {
            rust_sources(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path.to_str().expect("UTF-8 source name").replace('\\', "/"));
        }
    }
}

fn main() {
    // Match native_build.py. Include the build script and include_str! input too.
    let mut files: Vec<String> = ["Cargo.toml", "Cargo.lock", "build.rs", "shared_rules.json"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    rust_sources(Path::new("src"), &mut files);
    files.sort();
    println!("cargo:rerun-if-changed=src");
    let mut hash = Sha256::new();
    for name in files {
        println!("cargo:rerun-if-changed={name}");
        let data = fs::read(&name).expect("read build input");
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update((data.len() as u64).to_be_bytes());
        hash.update(data);
    }
    let digest = format!("{:x}", hash.finalize());
    let py = pyo3_build_config::get();
    let profile = env::var("PROFILE").expect("Cargo PROFILE");
    println!("cargo:rustc-env=GW_CORE_SRC_HASH={}", &digest[..16]);
    println!("cargo:rustc-env=GW_CORE_PY_ABI=cp{}{}", py.version.major, py.version.minor);
    println!("cargo:rustc-env=GW_CORE_PROFILE={profile}");
}
