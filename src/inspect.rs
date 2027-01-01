use crate::{discover, pe, sbat, signature::Verifier, Entry, Index};
use clap::Args;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const IMAGE_LIMIT: u64 = 64 * 1024 * 1024;
const FILE_LIMIT: usize = 1024;

#[derive(Args)]
pub struct Options {
    #[arg(value_name = "FILE_OR_DIRECTORY")]
    path: PathBuf,
    #[arg(long, help = "Omit per-section details and section digests")]
    summary: bool,
    #[arg(
        long,
        value_name = "PEM",
        help = "Check signatures against one trusted public certificate on Linux"
    )]
    cert: Option<PathBuf>,
    #[arg(
        long,
        value_name = "NAME=GENERATION",
        help = "Require this SBAT minimum on each image, repeat for more components"
    )]
    sbat_min: Vec<String>,
}

pub struct Batch {
    pub index: Index,
    pub read_errors: Vec<String>,
    pub code: u8,
    pub report: Value,
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("expected a regular file, links are not followed".into());
    }
    if meta.len() > limit {
        return Err(format!("file exceeds {limit} bytes"));
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != meta.len() {
        return Err("file size changed during inspection".into());
    }
    Ok(bytes)
}

fn inspect(
    path: &Path,
    label: &str,
    summary: bool,
    verifier: Option<&Verifier>,
    rules: &sbat::Minimums,
    index: &mut Index,
) -> Value {
    let verification = if verifier.is_some() {
        "UNKNOWN"
    } else {
        "NOT_REQUESTED"
    };
    let mut record = json!({"path": label, "status": "UNKNOWN", "verification": verification});
    let data = match read_bounded(path, IMAGE_LIMIT) {
        Ok(data) => data,
        Err(e) => {
            record["error"] = json!(e);
            return record;
        }
    };
    let sha256 = pe::hash(&data);
    record["sha256"] = json!(sha256);
    record["size"] = json!(data.len());
    index.insert(
        label.to_ascii_lowercase(),
        Entry {
            path: label.into(),
            size: data.len() as u64,
            sha256,
        },
    );
    match pe::parse(&data, summary) {
        Ok(mut image) => {
            let (below, missing) = sbat::evaluate(&mut image.sbat, rules);
            if below {
                image.warnings.push("SBAT_BELOW_MINIMUM");
            }
            let mut review = !image.warnings.is_empty();
            record["image"] = json!(image);
            if let Some(verifier) = verifier {
                let result = if image.certificates.pkcs7_entries == 0 {
                    "NO_PKCS7"
                } else {
                    match verifier.verify(&data) {
                        Ok(true) => "VERIFIED",
                        Ok(false) => "NOT_VERIFIED",
                        Err(e) => {
                            record["error"] = json!(e);
                            return record;
                        }
                    }
                };
                record["verification"] = json!(result);
                review |= result != "VERIFIED";
            }
            if let Some(reason) = image.sbat_error {
                record["error"] = json!(reason);
            } else if !missing.is_empty() {
                record["error"] = json!(format!(
                    "missing required SBAT components: {}",
                    missing.join(", ")
                ));
            } else {
                record["status"] = json!(if review { "REVIEW" } else { "OK" });
            }
        }
        Err(e) => record["error"] = json!(e),
    }
    record
}

pub fn report(options: Options) -> Result<(u8, Value), String> {
    let batch = analyze(
        &options.path,
        options.summary,
        options.cert.as_deref(),
        false,
        &options.sbat_min,
    )?;
    Ok((batch.code, batch.report))
}

pub fn analyze(
    root: &Path,
    summary: bool,
    cert: Option<&Path>,
    directory: bool,
    minimums: &[String],
) -> Result<Batch, String> {
    let rules = sbat::minimums(minimums)?;
    let verifier = cert
        .map(|path| {
            let bytes = read_bounded(path, 1024 * 1024).map_err(|e| format!("certificate: {e}"))?;
            Verifier::new(&bytes)
        })
        .transpose()?;
    let mut index = Index::new();
    let mut errors = Vec::new();
    let mut files = Vec::new();
    if directory || fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        let (paths, problems) = discover(root);
        errors = problems;
        if paths.is_empty() {
            errors.push("no EFI files to inspect".into());
        }
        if paths.len() > FILE_LIMIT {
            errors.push(format!("inspection limited to {FILE_LIMIT} files"));
        }
        for label in paths.into_values().take(FILE_LIMIT) {
            files.push(inspect(
                &root.join(&label),
                &label,
                summary,
                verifier.as_ref(),
                &rules,
                &mut index,
            ));
        }
    } else {
        let label = root.file_name().unwrap_or_default().to_string_lossy();
        files.push(inspect(
            root,
            &label,
            summary,
            verifier.as_ref(),
            &rules,
            &mut index,
        ));
    }
    let mut review = 0;
    let mut unknown = 0;
    let mut read_errors = errors.clone();
    for file in &files {
        if file["status"] == "REVIEW" {
            review += 1;
        } else if file["status"] == "UNKNOWN" {
            unknown += 1;
            let problem = format!(
                "{}: {}",
                file["path"].as_str().unwrap(),
                file["error"].as_str().unwrap()
            );
            if file.get("sha256").is_none() {
                read_errors.push(problem.clone());
            }
            errors.push(problem);
        }
    }
    let code = if !errors.is_empty() {
        2
    } else if review > 0 {
        1
    } else {
        0
    };
    Ok(Batch {
        code,
        index,
        read_errors,
        report: json!({
            "schema": 1, "component": "BW-PE",
            "certificate_sha256": verifier.as_ref().map(|v| &v.certificate_sha256),
            "sbat_minimums": rules,
            "coverage": if code == 2 { "incomplete" } else { "complete" },
            "counts": {"total": files.len(), "review": review, "unknown": unknown,
                       "ok": files.len() - review - unknown},
            "files": files, "errors": errors
        }),
    })
}
