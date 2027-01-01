mod baseline;
mod inspect;
mod pe;
mod policy;
mod pcr;
mod sbat;
mod signature;
mod status;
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
#[command(version)]
enum Cli {
    #[command(about = "Summarize Linux host policy, visible EFI stores and PCR 4/7 consistency")]
    Status {
        #[arg(long, value_enum)]
        profile: Option<policy::Profile>,
        #[arg(long, help = "Read the binary event log from this running boot on stdin")]
        log_stdin: bool,
        #[arg(long, help = "Print a concise terminal report instead of JSON")]
        text: bool,
    },
    #[command(about = "Inspect an offline EFI image or directory without executing it")]
    Inspect(inspect::Options),
    #[command(about = "Compare SHA-256 PCRs 4 and 7 with a live or saved firmware event log")]
    Pcr {
        #[arg(long, help = "Read a binary event log from this boot on stdin")]
        log_stdin: bool,
        #[arg(long, value_name = "DIR", conflicts_with = "log_stdin",
              help = "Read binary_bios_measurements, pcr4.sha256 and pcr7.sha256 from one directory")]
        offline: Option<PathBuf>,
    },
    #[command(about = "Inventory visible runtime EFI signature lists on this Linux host")]
    Trust {
        #[arg(long, help = "Include SHA-256 fingerprints of individual X.509 entries")]
        details: bool,
        #[arg(long, conflicts_with = "details", help = "Show source availability and dbx counts without fingerprints")]
        summary: bool,
    },
    #[command(about = "Report read-only Linux policy observations for the running host")]
    Policy {
        #[arg(long, value_enum, help = "Opt in to evaluation against a named policy")]
        profile: Option<policy::Profile>,
    },
    #[command(about = "Print a candidate inventory to stdout. Never approves a baseline")]
    Inventory {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        id: String,
    },
    #[command(about = "Compare a candidate inventory with a pinned manifest without approving it.")]
    Review {
        #[command(flatten)]
        baseline: baseline::Baseline,
        #[arg(long)]
        candidate: PathBuf,
    },
    #[command(about = "Compare a stable offline directory against a pinned manifest")]
    Scan {
        #[arg(long)]
        root: PathBuf,
        #[command(flatten)]
        baseline: baseline::Baseline,
        #[arg(long)]
        source: String,
        #[arg(long)]
        collected_at: String,
        #[arg(long, help = "Include PE structure and per-section digests in this scan")]
        inspect: bool,
        #[arg(long, requires = "inspect", value_name = "PEM",
              help = "Check EFI signatures against one trusted public certificate on Linux")]
        cert: Option<PathBuf>,
        #[arg(long, requires = "inspect", value_name = "NAME=GENERATION",
              help = "Require this SBAT minimum on each image, repeat for more components")]
        sbat_min: Vec<String>,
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

fn discover(root: &Path) -> (BTreeMap<String, String>, Vec<String>) {
    let mut files = BTreeMap::new();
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
        files.insert(k, rel);
    }
    files.retain(|k, _| !Path::new(k).ancestors()
        .any(|p| blocked.contains(p.to_str().unwrap())));
    (files, errors)
}

fn collect(root: &Path) -> (Index, Vec<String>) {
    let (paths, mut errors) = discover(root);
    let mut files = Index::new();
    for (k, path) in paths {
        match measure(&root.join(&path)) {
            Ok((size, sha256)) => { files.insert(k, Entry { path, size, sha256 }); }
            Err(e) => errors.push(format!("{path}: {e}")),
        }
    }
    if files.is_empty() { errors.push("no readable EFI files".into()); }
    (files, errors)
}

fn parse_manifest(bytes: &[u8]) -> Result<(String, Index), String> {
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
    for path in index.keys() {
        for (slash, _) in path.match_indices('/') {
            if index.contains_key(&path[..slash]) {
                return Err("manifest path is both a file and a directory".into());
            }
        }
    }
    Ok((m.id, index))
}

enum Evidence {
    Candidate,
    CompleteScan,
    PartialScan,
}

fn compare(expected: &Index, observed: &Index, evidence: Evidence) -> (u8, Vec<Value>) {
    let mut findings = Vec::new();
    let mut code = if matches!(evidence, Evidence::PartialScan) { 2 } else { 0 };
    for k in expected.keys().chain(observed.keys()).collect::<BTreeSet<_>>() {
        let a = expected.get(k);
        let b = observed.get(k);
        let (verdict, reason) = match (a, b) {
            (Some(x), Some(y)) if x.size == y.size && x.sha256.eq_ignore_ascii_case(&y.sha256)
                => ("MATCH", "size and SHA-256 agree"),
            (Some(_), Some(_)) => ("CHANGED", "size or SHA-256 differs"),
            (None, Some(_)) => ("ADDED", "outside approved inventory"),
            (_, None) => match evidence {
                Evidence::Candidate => ("MISSING", "absent from candidate inventory"),
                Evidence::CompleteScan => ("MISSING", "absent from complete scan"),
                Evidence::PartialScan => ("UNKNOWN", "incomplete scan"),
            },
        };
        if code == 0 && verdict != "MATCH" { code = 1; }
        findings.push(json!({"path": b.or(a).unwrap().path, "verdict": verdict,
            "reason": reason, "expected": a, "observed": b}));
    }
    (code, findings)
}

fn run(cli: Cli) -> Result<(u8, Value), String> {
    match cli {
        Cli::Status { profile, log_stdin, .. } => Ok(status::report(profile, log_stdin)),
        Cli::Inspect(options) => inspect::report(options),
        Cli::Pcr { log_stdin, offline } => Ok(pcr::report(log_stdin, offline.as_deref())),
        Cli::Trust { details, summary } => Ok(trust::report(details, summary)),
        Cli::Policy { profile } => Ok(policy::report(profile)),
        Cli::Inventory { root, id } => {
            if id.trim().is_empty() { return Err("empty inventory ID".into()); }
            let (index, errors) = collect(&root);
            if !errors.is_empty() { return Err(errors.join("; ")); }
            let files: Vec<_> = index.into_values().collect();
            Ok((0, json!(Manifest { schema: 1, id, files })))
        }
        Cli::Review { baseline, candidate } => {
            let verified = baseline.verify()?;
            let bytes = fs::read(candidate).map_err(|e| format!("candidate: {e}"))?;
            let (candidate_id, proposed) = parse_manifest(&bytes)
                .map_err(|e| format!("candidate: {e}"))?;
            let (code, findings) = compare(&verified.files, &proposed, Evidence::Candidate);
            let mut report = json!({"schema": 1, "operation": "review",
                "candidate": candidate_id, "candidate_sha256": format!("{:x}", Sha256::digest(&bytes)),
                "coverage": "complete", "errors": [], "findings": findings});
            verified.record(&mut report);
            Ok((code, report))
        }
        Cli::Scan { root, baseline, source, collected_at, inspect, cert, sbat_min } => {
            let verified = baseline.verify()?;
            let (observed, errors, inspection) = if inspect {
                let batch = inspect::analyze(&root, false, cert.as_deref(), true, &sbat_min)?;
                (batch.index, batch.read_errors, Some((batch.code, batch.report)))
            } else {
                let (index, errors) = collect(&root);
                (index, errors, None)
            };
            let evidence = if errors.is_empty() { Evidence::CompleteScan } else { Evidence::PartialScan };
            let (mut code, findings) = compare(&verified.files, &observed, evidence);
            let mut report = json!({"schema": 1, "source": source, "collected_at": collected_at,
                "scan_unix": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
                "coverage": if errors.is_empty() {"complete"} else {"incomplete"},
                "errors": errors, "findings": findings});
            if let Some((status, details)) = inspection {
                report["file_coverage"] = report["coverage"].clone();
                if status == 2 {
                    report["coverage"] = json!("incomplete");
                    report["errors"] = details["errors"].clone();
                }
                report["inspection"] = details;
                code = code.max(status);
            }
            verified.record(&mut report);
            Ok((code, report))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let text = matches!(cli, Cli::Status { text: true, .. });
    let (code, report) = run(cli).unwrap_or_else(|e|
        (2, json!({"schema":1,"coverage":"incomplete","errors":[e],"findings":[]})));
    if text {
        print!("{}", status::render(&report));
    } else {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
    ExitCode::from(code)
}
