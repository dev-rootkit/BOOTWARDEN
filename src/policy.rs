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

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Profile {
    /// Require Secure Boot, lockdown and explicit module restrictions.
    Hardened,
}

fn state<'a>(checks: &'a Value, field: &str) -> &'a str {
    checks[field]["state"].as_str().unwrap_or("UNKNOWN")
}

fn evaluate(checks: &Value) -> (u8, Value) {
    let modules = (
        state(checks, "module_sig_enforce"),
        state(checks, "modules_disabled"),
    );
    let restriction = match modules {
        ("enabled", _) | (_, "enabled") => "enabled",
        ("disabled", "disabled") => "disabled",
        _ => "UNKNOWN",
    };
    let rules = [
        ("secure_boot", state(checks, "secure_boot"), "enabled"),
        ("setup_mode", state(checks, "setup_mode"), "disabled"),
        ("lockdown", state(checks, "lockdown"), "integrity or confidentiality"),
        ("explicit_module_restriction", restriction, "enabled"),
    ];
    let mut failures = 0;
    let mut unknown = 0;
    let mut findings = Vec::new();
    for (name, observed, expected) in rules {
        let verdict = if observed == "UNKNOWN" {
            unknown += 1;
            "UNKNOWN"
        } else if observed == expected
            || (name == "lockdown" && matches!(observed, "integrity" | "confidentiality"))
        {
            "PASS"
        } else {
            failures += 1;
            "DEVIATION"
        };
        findings.push(json!({
            "rule": name, "observed": observed, "expected": expected, "verdict": verdict
        }));
    }
    let code = if unknown > 0 { 2 } else if failures > 0 { 1 } else { 0 };
    (code, json!({"profile": "hardened", "deviations": failures,
                  "unknown_rules": unknown, "rules": findings}))
}

pub fn report(profile: Option<Profile>) -> (u8, Value) {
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
    let mut result = json!({
        "schema": 1, "component": "BW-POL", "scope": "running-kernel",
        "kernel": kernel.as_deref().map(str::trim),
        "coverage": if incomplete { "incomplete" } else { "complete" },
        "checks": checks
    });
    let mut code = 0;
    if let Some(Profile::Hardened) = profile {
        let (status, assessment) = evaluate(&result["checks"]);
        result["assessment"] = assessment;
        code = status;
    }
    (if incomplete { 2 } else { code }, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_profile_keeps_missing_evidence_separate() {
        let mut checks = json!({
            "secure_boot": {"state":"disabled"}, "setup_mode": {"state":"enabled"},
            "lockdown": {"state":"none"}, "module_sig_enforce": {"state":"disabled"},
            "modules_disabled": {"state":"disabled"}
        });
        let (code, assessment) = evaluate(&checks);
        assert_eq!(code, 1);
        assert_eq!(assessment["deviations"], 4);
        checks["lockdown"]["state"] = json!("UNKNOWN");
        let (code, assessment) = evaluate(&checks);
        assert_eq!(code, 2);
        assert_eq!(assessment["deviations"], 3);
        assert_eq!(assessment["unknown_rules"], 1);
        checks["secure_boot"]["state"] = json!("enabled");
        checks["setup_mode"]["state"] = json!("disabled");
        checks["lockdown"]["state"] = json!("confidentiality");
        checks["modules_disabled"]["state"] = json!("enabled");
        assert_eq!(evaluate(&checks).0, 0);
        checks["modules_disabled"]["state"] = json!("disabled");
        checks["module_sig_enforce"]["state"] = json!("enabled");
        checks["lockdown"]["state"] = json!("integrity");
        assert_eq!(evaluate(&checks).0, 0);
    }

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
