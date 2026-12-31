//! Read-only policy observations for the running Linux host.
use serde_json::{json, Value};
use std::fs;

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

fn efi_flag(bytes: &[u8]) -> Option<&'static str> {
    // efivarfs prepends four attribute bytes to the UINT8 payload.
    match bytes {
        [_, _, _, _, 0] => Some("disabled"),
        [_, _, _, _, 1] => Some("enabled"),
        _ => None,
    }
}

fn lockdown(bytes: &[u8]) -> Option<&'static str> {
    let mut selected = None;
    for word in std::str::from_utf8(bytes).ok()?.split_whitespace() {
        let mode = match word {
            "[none]" => "none",
            "[integrity]" => "integrity",
            "[confidentiality]" => "confidentiality",
            "none" | "integrity" | "confidentiality" => continue,
            _ => return None,
        };
        if selected.replace(mode).is_some() {
            return None;
        }
    }
    selected
}

fn flag(bytes: &[u8]) -> Option<&'static str> {
    match std::str::from_utf8(bytes).ok()?.trim() {
        "Y" | "1" => Some("enabled"),
        "N" | "0" => Some("disabled"),
        _ => None,
    }
}

fn observe(path: &str, parse: fn(&[u8]) -> Option<&'static str>) -> Value {
    let reason = match fs::read(path) {
        Ok(bytes) => match parse(&bytes) {
            Some(state) => return json!({"path": path, "state": state}),
            None => "unexpected data format".to_owned(),
        },
        Err(error) => error.to_string(),
    };
    json!({"path": path, "state": "UNKNOWN", "reason": reason})
}

pub fn report() -> (u8, Value) {
    let efi = |name: &str| {
        observe(&format!("/sys/firmware/efi/efivars/{name}-{GLOBAL}"), efi_flag)
    };
    let checks = json!({
        "secure_boot": efi("SecureBoot"),
        "setup_mode": efi("SetupMode"),
        "lockdown": observe("/sys/kernel/security/lockdown", lockdown),
        "module_sig_enforce": observe("/sys/module/module/parameters/sig_enforce", flag),
        "modules_disabled": observe("/proc/sys/kernel/modules_disabled", flag)
    });
    let incomplete = checks.as_object().unwrap().values().any(|v| v["state"] == "UNKNOWN");
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    let result = json!({
        "schema": 1, "component": "BW-POL", "scope": "running-kernel",
        "kernel": kernel.as_deref().map(str::trim),
        "coverage": if incomplete { "incomplete" } else { "complete" },
        "checks": checks
    });
    (if incomplete { 2 } else { 0 }, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn efi_requires_one_payload_byte() {
        assert_eq!(efi_flag(&[7, 0, 0, 0, 1]), Some("enabled"));
        assert_eq!(efi_flag(&[7, 0, 0, 0, 0]), Some("disabled"));
        assert_eq!(efi_flag(&[7, 0, 0, 0]), None);
        assert_eq!(efi_flag(&[7, 0, 0, 0, 2]), None);
    }

    #[test]
    fn selected_mode_and_flags() {
        assert_eq!(lockdown(b"none [integrity] confidentiality\n"), Some("integrity"));
        assert_eq!(lockdown(b"[none] [integrity]"), None);
        assert_eq!(lockdown(b"none integrity"), None);
        assert_eq!(flag(b"N\n"), Some("disabled"));
        assert_eq!(flag(b"1\n"), Some("enabled"));
        assert_eq!(flag(b""), None);
    }
}
