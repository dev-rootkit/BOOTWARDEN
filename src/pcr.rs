use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

const LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
const LIMIT: u64 = 32 * 1024 * 1024;
const SHA256: u16 = 0x000b;
const NO_ACTION: u32 = 3;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if n > self.0.len() {
            return Err("truncated event log");
        }
        let (part, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(part)
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn sized(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

#[derive(Default)]
struct Register {
    value: [u8; 32],
    count: usize,
    missing_sha256: usize,
}

fn replay(bytes: &[u8]) -> Result<[Register; 2], &'static str> {
    let mut log = Cursor(bytes);
    if log.u32()? != 0 || log.u32()? != NO_ACTION || log.take(20)? != [0; 20] {
        return Err("expected TPM 2.0 Spec ID event");
    }
    let mut spec = Cursor(log.sized()?);
    if spec.take(16)? != b"Spec ID Event03\0" {
        return Err("unsupported event log format");
    }
    spec.take(8)?;
    let algorithms = spec.u32()?;
    if !(1..=64).contains(&algorithms) {
        return Err("invalid algorithm count");
    }
    let mut sizes = BTreeMap::new();
    for _ in 0..algorithms {
        let id = spec.u16()?;
        let len = spec.u16()? as usize;
        if len == 0 || sizes.insert(id, len).is_some() {
            return Err("invalid algorithm table");
        }
    }
    let vendor = spec.take(1)?[0] as usize;
    spec.take(vendor)?;
    if !spec.0.is_empty() {
        return Err("unexpected trailing data in Spec ID");
    }
    if sizes.get(&SHA256) != Some(&32) {
        return Err("log does not declare a 32-byte SHA-256 bank");
    }

    let mut registers = [Register::default(), Register::default()];
    while !log.0.is_empty() {
        let index = log.u32()?;
        let event = log.u32()?;
        let n = log.u32()?;
        if n > algorithms || (n == 0 && event != NO_ACTION) {
            return Err("invalid digest count");
        }
        let mut digest = None;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..n {
            let id = log.u16()?;
            if !seen.insert(id) {
                return Err("duplicate event digest");
            }
            let data = log.take(*sizes.get(&id).ok_or("undeclared algorithm")?)?;
            if id == SHA256 {
                digest = Some(data);
            }
        }
        log.sized()?;
        if event == NO_ACTION {
            continue;
        }
        let slot = match index {
            4 => &mut registers[0],
            7 => &mut registers[1],
            _ => continue,
        };
        if let Some(data) = digest {
            let next = Sha256::new().chain_update(slot.value).chain_update(data).finalize();
            slot.value.copy_from_slice(&next);
            slot.count += 1;
        } else {
            slot.missing_sha256 += 1;
        }
    }
    Ok(registers)
}

fn load(input: impl Read) -> Result<[Register; 2], String> {
    let mut data = Vec::new();
    input.take(LIMIT + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.is_empty() {
        return Err("empty event log input; check the source or pipe".into());
    }
    if data.len() as u64 > LIMIT {
        return Err("event log exceeds 32 MiB".into());
    }
    replay(&data).map_err(str::to_owned)
}

fn open_saved(dir: &Path, name: &str) -> Result<fs::File, String> {
    let path = dir.join(name);
    let metadata = fs::symlink_metadata(&path).map_err(|e| format!("{name}: {e}"))?;
    if !metadata.is_file() {
        return Err(format!("{name}: expected a regular file"));
    }
    fs::File::open(path).map_err(|e| format!("{name}: {e}"))
}

fn read_pcr(index: u8, offline: Option<&Path>) -> Result<String, String> {
    let (path, file) = if let Some(dir) = offline {
        let name = format!("pcr{index}.sha256");
        let file = open_saved(dir, &name)?;
        (name, file)
    } else {
        let path = format!("/sys/class/tpm/tpm0/pcr-sha256/{index}");
        let file = fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        (path, file)
    };
    let mut text = String::new();
    file.take(129).read_to_string(&mut text).map_err(|e| format!("{path}: {e}"))?;
    let hex = text.trim();
    if text.len() > 128 || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{path}: unexpected PCR format"));
    }
    Ok(hex.to_ascii_lowercase())
}

fn availability(path: &str) -> &'static str {
    match fs::metadata(path) {
        Ok(_) => "VISIBLE",
        Err(e) if e.kind() == io::ErrorKind::NotFound => "NOT_VISIBLE",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(_) => "UNKNOWN",
    }
}

fn diagnostics() -> Value {
    let version = fs::read_to_string("/sys/class/tpm/tpm0/tpm_version_major")
        .ok().and_then(|v| v.trim().parse::<u8>().ok());
    json!({
        "tpm0": availability("/sys/class/tpm/tpm0"),
        "tpm_version": version,
        "sha256_bank": availability("/sys/class/tpm/tpm0/pcr-sha256"),
        "securityfs_tpm0": availability("/sys/kernel/security/tpm0"),
        "log_path": availability(LOG),
    })
}

fn open_error(error: io::Error) -> String {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return format!("{LOG}: {error}. Read the same-boot log with sudo cat and pipe it to unprivileged bootwarden pcr --log-stdin");
    }
    format!("{LOG}: {error}")
}

pub fn report(log_stdin: bool, offline: Option<&Path>) -> (u8, Value) {
    let (source, replayed) = if let Some(dir) = offline {
        ("offline", open_saved(dir, "binary_bios_measurements").and_then(load))
    } else if log_stdin {
        ("stdin", load(io::stdin().lock()))
    } else {
        (LOG, fs::File::open(LOG).map_err(open_error).and_then(load))
    };
    let mut code = 0u8;
    let mut checks = Vec::new();
    for (pos, index) in [4u8, 7].into_iter().enumerate() {
        let observed = read_pcr(index, offline);
        let mut check = json!({"pcr": index, "verdict": "UNKNOWN", "pcr_read": observed.is_ok()});
        if let Err(e) = &observed {
            check["read_error"] = json!(e);
        }
        if let Ok(regs) = &replayed {
            let reg = &regs[pos];
            check["extensions"] = json!(reg.count);
            check["missing_sha256"] = json!(reg.missing_sha256);
            if reg.missing_sha256 > 0 {
                check["reason"] = json!("event missing SHA-256 digest");
            } else if reg.count == 0 {
                check["reason"] = json!("no extending events for this PCR");
            } else if let Ok(actual) = observed {
                let expected = reg.value.iter().map(|b| format!("{b:02x}")).collect::<String>();
                if expected == actual {
                    check["verdict"] = json!("MATCH");
                } else {
                    check["verdict"] = json!("MISMATCH");
                    code = code.max(1);
                }
            }
        }
        if check["verdict"] == "UNKNOWN" {
            if replayed.is_err() {
                check["reason"] = json!("event log unavailable or invalid; see log_error");
            } else if check["reason"].is_null() {
                check["reason"] = json!("PCR value unavailable; see read_error");
            }
            code = 2;
        }
        checks.push(check);
    }
    (code, json!({
        "schema": 1, "component": "BW-PCR", "bank": "sha256",
        "interfaces": if offline.is_some() { Value::Null } else { diagnostics() },
        "log_source": source,
        "log_error": replayed.err(), "checks": checks,
        "coverage": if code == 2 { "incomplete" } else { "complete" }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_permission_errors_suggest_a_privileged_reader() {
        let denied = open_error(io::Error::from(io::ErrorKind::PermissionDenied));
        let absent = open_error(io::Error::from(io::ErrorKind::NotFound));
        assert!(denied.contains("--log-stdin"));
        assert!(!absent.contains("--log-stdin"));
    }

    fn sample() -> Vec<u8> {
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend([0, 0, 0, 0, 0, 2, 0, 2]);
        spec.extend([1, 0, 0, 0, 11, 0, 32, 0, 0]);
        let mut log = vec![0; 28];
        log[4] = 3;
        log.extend((spec.len() as u32).to_le_bytes());
        log.extend(spec);
        for (index, kind) in [(4u32, 1u32), (4, NO_ACTION), (7, 1), (7, 1)] {
            log.extend(index.to_le_bytes());
            log.extend(kind.to_le_bytes());
            log.extend(1u32.to_le_bytes());
            log.extend(SHA256.to_le_bytes());
            log.extend([0; 32]);
            log.extend(0u32.to_le_bytes());
        }
        log
    }

    #[test]
    fn replay_keeps_registers_separate() {
        let regs = replay(&sample()).unwrap();
        assert_eq!(regs[0].count, 1);
        assert_eq!(regs[1].count, 2);
        let first = Sha256::digest([0u8; 64]);
        assert_eq!(regs[0].value[..], first[..]);
        let second = Sha256::new().chain_update(first).chain_update([0u8; 32]).finalize();
        assert_eq!(regs[1].value[..], second[..]);
    }

    #[test]
    fn incomplete_record_cannot_match() {
        assert!(load(io::empty()).err().unwrap().contains("empty event log"));
        let mut log = sample();
        log.pop();
        assert!(replay(&log).is_err());
        assert!(replay(&[]).is_err());
        assert!(replay(&[0; 32]).is_err());
    }
}
