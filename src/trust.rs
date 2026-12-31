//! Local inventory of visible EFI signature lists. No enrollment or trust decisions.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::ErrorKind;
use std::time::{SystemTime, UNIX_EPOCH};

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const DATABASE: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
const SHIM: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";
// EFI GUIDs as stored on little-endian x86-64.
const X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a,
    0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40,
    0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn inventory(mut data: &[u8], details: bool) -> Result<Value, &'static str> {
    let mut result = json!({"payload_sha256": digest(data), "bytes": data.len()});
    let (mut certs, mut hashes, mut other) = (0usize, 0usize, 0usize);
    let mut fingerprints = Vec::new();
    while !data.is_empty() {
        let header = data.get(..28).ok_or("truncated list header")?;
        let size = |i: usize| {
            u32::from_le_bytes(header[i..i + 4].try_into().unwrap()) as usize
        };
        let (length, extra, stride) = (size(16), size(20), size(24));
        if length < 28 || length > data.len() || extra > length - 28 || stride <= 16 {
            return Err("invalid signature list dimensions");
        }
        let entries = &data[28 + extra..length];
        if entries.len() % stride != 0 {
            return Err("partial signature entry");
        }
        let kind = &header[..16];
        if kind == SHA256 && stride != 48 {
            return Err("invalid SHA-256 entry length");
        }
        for entry in entries.chunks_exact(stride) {
            if kind == X509 {
                certs += 1;
                if details {
                    // Exclude the owner GUID from the certificate fingerprint.
                    fingerprints.push(digest(&entry[16..]));
                }
            } else if kind == SHA256 {
                hashes += 1;
            } else {
                other += 1;
            }
        }
        data = &data[length..];
    }
    result["entries"] = json!({"x509": certs, "sha256": hashes, "other": other});
    result["state"] = json!(if certs + hashes + other == 0 { "EMPTY" } else { "READ" });
    if details {
        result["x509_sha256"] = json!(fingerprints);
    }
    Ok(result)
}

fn read_store(name: &str, guid: &str, details: bool) -> Value {
    let mut path = format!("/sys/firmware/efi/efivars/{name}-{guid}");
    let mut prefix = 4;
    if name == "MokListRT" {
        let table = "/sys/firmware/efi/mok-variables/MokListRT";
        if std::path::Path::new(table).is_file() {
            path = table.to_owned();
            prefix = 0;
        }
    }
    let bytes = match fs::read(&path) {
        Ok(data) => data,
        Err(e) => {
            let state = match e.kind() {
                ErrorKind::NotFound => "NOT_VISIBLE",
                ErrorKind::PermissionDenied => "DENIED",
                _ => "UNKNOWN",
            };
            return json!({"state": state, "path": path, "reason": e.to_string()});
        }
    };
    let parsed = bytes.get(prefix..).ok_or("missing efivarfs attributes")
        .and_then(|data| inventory(data, details));
    let mut result = parsed.unwrap_or_else(|e| json!({"state":"UNKNOWN","reason":e}));
    result["path"] = json!(path);
    result
}

pub fn report(details: bool) -> (u8, Value) {
    let mut stores = json!({});
    let mut incomplete = false;
    for (name, guid) in [
        ("PK", GLOBAL), ("KEK", GLOBAL), ("db", DATABASE), ("dbx", DATABASE),
        ("MokListRT", SHIM),
    ] {
        let store = read_store(name, guid, details);
        incomplete |= store["state"] != "READ" && store["state"] != "EMPTY";
        stores[name] = store;
    }
    let report = json!({
        "schema": 1, "component": "BW-TRUST", "scope": "visible-runtime-stores",
        "collected_unix": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        "coverage": if incomplete { "incomplete" } else { "complete" },
        "stores": stores
    });
    (if incomplete { 2 } else { 0 }, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(kind: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let mut bytes = kind.to_vec();
        for n in [44 + payload.len(), 0, 16 + payload.len()] {
            bytes.extend_from_slice(&(n as u32).to_le_bytes());
        }
        bytes.extend_from_slice(&[42; 16]);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn mixed_lists_exclude_owner_from_fingerprint() {
        let mut bytes = list(X509, b"fixture");
        bytes.extend(list(SHA256, &[0; 32]));
        let result = inventory(&bytes, true).unwrap();
        assert_eq!(result["entries"], json!({"x509":1,"sha256":1,"other":0}));
        assert_eq!(result["x509_sha256"], json!([digest(b"fixture")]));
        assert!(inventory(&bytes, false).unwrap().get("x509_sha256").is_none());
    }

    #[test]
    fn reject_invalid_dimensions_and_truncation() {
        let bytes = list(SHA256, &[0; 32]);
        for n in 1..bytes.len() {
            assert!(inventory(&bytes[..n], false).is_err());
        }
        assert!(inventory(&[0; 28], false).is_err());
        assert!(inventory(&list(SHA256, &[0; 31]), false).is_err());
        assert_eq!(inventory(&[], false).unwrap()["state"], "EMPTY");
    }
}
