//! Offline comparison of stable, read-only ESP copies.
mod policy;
mod pcr;
mod trust;

use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Parser)]
enum Cli {
    /// Compare SHA-256 PCRs 4 and 7 with the current firmware event log.
    Pcr {
        /// Read a binary event log from this boot on stdin.
        #[arg(long)]
        log_stdin: bool,
    },
    /// Inventory visible runtime EFI signature lists on this Linux host.
    Trust {
        /// Include SHA-256 fingerprints of individual X.509 entries.
        #[arg(long)]
        details: bool,
        /// Show source availability and dbx counts without fingerprints.
        #[arg(long, conflicts_with = "details")]
        summary: bool,
    },
    /// Report read-only Linux policy observations for the running host.
    Policy {
        /// Opt in to evaluation against a named policy.
        #[arg(long, value_enum)]
        profile: Option<policy::Profile>,
    },
    /// Print a candidate inventory to stdout. Never approves a baseline.
    Inventory {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Compare a stable offline directory against a pinned manifest.
    Scan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
        #[arg(long)]
        source: String,
        #[arg(long)]
        collected_at: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    id: String,
    files: Vec<Entry>,
}

type Index = BTreeMap<String, Entry>;

fn key(path: &str) -> Option<String> {
    if path.contains(['\\', ':']) || path.split('/').any(|p| {
        p.is_empty() || p.ends_with([' ', '.']) || !p.is_ascii()
            || p.bytes().any(|b| b.is_ascii_control())
    }) {
        return None;
    }
    Some(path.to_ascii_lowercase())
}

fn measure(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut size = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hash.update(&buf[..n]);
        size += n as u64;
    }
    Ok((size, format!("{:x}", hash.finalize())))
}

fn manifest_path(relative: &Path) -> String {
    // Normalize only separators supplied by the host filesystem.
    relative.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>().join("/")
}

#[test]
fn nested_paths_use_manifest_separators() {
    let path = Path::new("EFI").join("Boot").join("sample.efi");
    let rel = manifest_path(&path);
    assert_eq!(rel, "EFI/Boot/sample.efi");
    assert_eq!(key(&rel).as_deref(), Some("efi/boot/sample.efi"));
    assert!(key(r"EFI\Boot\sample.efi").is_none());
}

fn collect(root: &Path) -> (Index, Vec<String>) {
    let mut files = Index::new();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    let mut walk = WalkDir::new(root).follow_root_links(false).follow_links(false)
        .sort_by_file_name().into_iter();
    while let Some(item) = walk.next() {
        let entry = match item {
            Ok(e) => e,
            Err(e) => { errors.push(e.to_string()); continue; }
        };
        let kind = entry.file_type();
        if entry.depth() == 0 {
            if !kind.is_dir() { errors.push("expected a directory root".into()); }
            continue;
        }
        let rel = manifest_path(entry.path().strip_prefix(root).unwrap());
        let Some(k) = key(&rel) else {
            errors.push(format!("unsupported path: {rel}"));
            if kind.is_dir() { walk.skip_current_dir(); }
            continue;
        };
        if !seen.insert(k.clone()) {
            errors.push(format!("ambiguous path: {rel}"));
            blocked.insert(k);
            if kind.is_dir() { walk.skip_current_dir(); }
            continue;
        }
        if kind.is_dir() { continue; }
        if !kind.is_file() {
            errors.push(format!("link or special file: {rel}"));
            continue;
        }
        if !k.ends_with(".efi") { continue; }
        match measure(entry.path()) {
            Ok((size, sha256)) => { files.insert(k, Entry { path: rel, size, sha256 }); }
            Err(e) => errors.push(format!("{rel}: {e}")),
        }
    }
    files.retain(|k, _| !Path::new(k).ancestors()
        .any(|p| blocked.contains(p.to_str().unwrap())));
    if files.is_empty() { errors.push("no readable EFI files".into()); }
    (files, errors)
}

fn reference(bytes: &[u8], pin: &str) -> Result<(String, Index), String> {
    if !format!("{:x}", Sha256::digest(bytes)).eq_ignore_ascii_case(pin) {
        return Err("manifest digest mismatch".into());
    }
    let m: Manifest = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if m.schema != 1 || m.files.is_empty() || m.id.trim().is_empty() {
        return Err("invalid or empty manifest".into());
    }
    let mut index = Index::new();
    for file in m.files {
        let k = key(&file.path).ok_or("invalid manifest path")?;
        if !k.ends_with(".efi") || file.sha256.len() != 64
            || !file.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || index.insert(k, file).is_some() {
            return Err("invalid or duplicate manifest entry".into());
        }
    }
    Ok((m.id, index))
}

fn run(cli: Cli) -> Result<(u8, Value), String> {
    match cli {
        Cli::Pcr { log_stdin } => Ok(pcr::report(log_stdin)),
        Cli::Trust { details, summary } => Ok(trust::report(details, summary)),
        Cli::Policy { profile } => Ok(policy::report(profile)),
        Cli::Inventory { root, id } => {
            if id.trim().is_empty() { return Err("empty inventory ID".into()); }
            let (index, errors) = collect(&root);
            if !errors.is_empty() { return Err(errors.join("; ")); }
            let files: Vec<_> = index.into_values().collect();
            Ok((0, json!(Manifest { schema: 1, id, files })))
        }
        Cli::Scan { root, manifest, manifest_sha256, source, collected_at } => {
            let bytes = fs::read(manifest).map_err(|e| e.to_string())?;
            let (id, expected) = reference(&bytes, &manifest_sha256)?;
            let (observed, errors) = collect(&root);
            let mut findings = Vec::new();
            let mut code = if errors.is_empty() { 0 } else { 2 };
            for k in expected.keys().chain(observed.keys()).collect::<BTreeSet<_>>() {
                let a = expected.get(k);
                let b = observed.get(k);
                let (verdict, reason) = match (a, b) {
                    (Some(x), Some(y)) if x.size == y.size && x.sha256.eq_ignore_ascii_case(&y.sha256)
                        => ("MATCH", "size and SHA-256 agree"),
                    (Some(_), Some(_)) => ("CHANGED", "size or SHA-256 differs"),
                    (None, Some(_)) => ("ADDED", "outside approved inventory"),
                    (Some(_), None) if errors.is_empty() => ("MISSING", "absent from complete scan"),
                    _ => ("UNKNOWN", "incomplete scan"),
                };
                if code == 0 && verdict != "MATCH" { code = 1; }
                findings.push(json!({"path": b.or(a).unwrap().path, "verdict": verdict,
                    "reason": reason, "expected": a, "observed": b}));
            }
            Ok((code, json!({"schema": 1, "source": source, "collected_at": collected_at,
                "scan_unix": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                "baseline": id, "manifest_sha256": manifest_sha256,
                "coverage": if errors.is_empty() {"complete"} else {"incomplete"},
                "errors": errors, "findings": findings})))
        }
    }
}

fn main() -> ExitCode {
    let (code, report) = run(Cli::parse()).unwrap_or_else(|e|
        (2, json!({"schema":1,"coverage":"incomplete","errors":[e],"findings":[]})));
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    ExitCode::from(code)
}
