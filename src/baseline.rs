use crate::{parse_manifest, Index};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Baseline {
    #[arg(long)]
    manifest: PathBuf,
    #[arg(
        long,
        required_unless_present = "approvals",
        conflicts_with = "approvals"
    )]
    manifest_sha256: Option<String>,
    #[arg(long, requires_all = ["approvals_sha256", "baseline_id"],
          help = "Select a version from a pinned JSON catalog")]
    approvals: Option<PathBuf>,
    #[arg(
        long,
        requires = "approvals",
        help = "Independently supplied SHA-256 of the catalog"
    )]
    approvals_sha256: Option<String>,
    #[arg(long, requires = "approvals", help = "Exact approved manifest ID")]
    baseline_id: Option<String>,
    #[arg(
        long,
        requires = "approvals",
        value_name = "N",
        help = "Require a schema 2 catalog at or above this trusted generation"
    )]
    min_catalog_generation: Option<NonZeroU64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    schema: u8,
    #[serde(default, deserialize_with = "read_generation")]
    generation: Option<NonZeroU64>,
    baselines: Vec<Approval>,
}

fn read_generation<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<NonZeroU64>, D::Error> {
    NonZeroU64::deserialize(input).map(Some)
}

struct GenerationCheck {
    actual: NonZeroU64,
    minimum: NonZeroU64,
}

impl Catalog {
    fn check_generation(
        &self,
        minimum: Option<NonZeroU64>,
    ) -> Result<Option<GenerationCheck>, String> {
        match (self.schema, self.generation, minimum) {
            (1, None, None) => Ok(None),
            (1, None, Some(_)) => Err("schema 1 catalog has no generation".into()),
            (2, Some(_), None) => Err("schema 2 catalog requires --min-catalog-generation".into()),
            (2, Some(actual), Some(minimum)) if actual < minimum => Err(format!(
                "catalog generation {actual} is below minimum {minimum}"
            )),
            (2, Some(actual), Some(minimum)) => Ok(Some(GenerationCheck { actual, minimum })),
            _ => Err("invalid approval catalog schema or generation".into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    id: String,
    manifest_sha256: String,
}

pub struct Verified {
    id: String,
    pub files: Index,
    manifest_sha256: String,
    approvals_sha256: Option<String>,
    generation: Option<GenerationCheck>,
}

impl Verified {
    pub fn record(self, report: &mut Value) {
        report["baseline"] = self.id.into();
        report["manifest_sha256"] = self.manifest_sha256.into();
        if let Some(digest) = self.approvals_sha256 {
            report["approvals_sha256"] = digest.into();
        }
        if let Some(check) = self.generation {
            report["catalog_generation"] = check.actual.get().into();
            report["min_catalog_generation"] = check.minimum.get().into();
        }
    }
}

fn approved_pin(
    path: &Path,
    digest: &str,
    id: &str,
    minimum: Option<NonZeroU64>,
) -> Result<(String, Option<GenerationCheck>), String> {
    const LIMIT: u64 = 1024 * 1024;
    let read_error = |e| format!("approval catalog: {e}");
    if !fs::symlink_metadata(path).map_err(read_error)?.is_file() {
        return Err("expected a regular approval catalog file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(read_error)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() as u64 > LIMIT {
        return Err("approval catalog exceeds 1 MiB".into());
    }
    if !format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(digest) {
        return Err("approval catalog digest mismatch".into());
    }
    let catalog: Catalog =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid approval catalog: {e}"))?;
    if catalog.baselines.is_empty() {
        return Err("invalid or empty approval catalog".into());
    }
    let generation = catalog.check_generation(minimum)?;
    let mut pins = BTreeMap::new();
    for entry in catalog.baselines {
        if entry.id.is_empty()
            || entry.id.trim() != entry.id
            || entry.id.chars().any(char::is_control)
            || entry.manifest_sha256.len() != 64
            || !entry.manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid approval entry".into());
        }
        if pins.insert(entry.id, entry.manifest_sha256).is_some() {
            return Err("duplicate approved baseline ID".into());
        }
    }
    pins.remove(id)
        .map(|pin| (pin, generation))
        .ok_or_else(|| "baseline ID is not approved".into())
}

impl Baseline {
    pub fn verify(self) -> Result<Verified, String> {
        let (pin, generation) = match (
            self.manifest_sha256,
            self.approvals,
            &self.approvals_sha256,
            &self.baseline_id,
        ) {
            (Some(pin), None, None, None) if self.min_catalog_generation.is_none() => (pin, None),
            (None, Some(path), Some(digest), Some(id)) => {
                approved_pin(&path, digest, id, self.min_catalog_generation)?
            }
            _ => return Err("select one complete baseline verification method".into()),
        };
        let bytes = fs::read(self.manifest).map_err(|e| e.to_string())?;
        if !format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(&pin) {
            return Err("manifest digest mismatch".into());
        }
        let (id, files) = parse_manifest(&bytes)?;
        if self.baseline_id.is_some_and(|selected| selected != id) {
            return Err("manifest ID differs from approved baseline ID".into());
        }
        Ok(Verified {
            id,
            files,
            manifest_sha256: pin,
            approvals_sha256: self.approvals_sha256,
            generation,
        })
    }
}
