use crate::{pcr, policy, trust};
use serde_json::{json, Value};
use std::fmt::Write;

type Report = (u8, Value);

pub fn report(profile: Option<policy::Profile>, log_stdin: bool) -> Report {
    combine(
        policy::report(profile),
        trust::report(false, true),
        pcr::report(log_stdin, None),
    )
}

fn combine(
    (pol_code, pol): Report,
    (trust_code, stores): Report,
    (pcr_code, pcr): Report,
) -> Report {
    let code = pol_code.max(trust_code).max(pcr_code);
    let mut review = Vec::new();
    let mut unavailable = Vec::new();
    for (name, check) in pol["checks"].as_object().unwrap() {
        if check["state"] == "UNKNOWN" {
            unavailable.push(format!("policy/{name}"));
        }
    }
    if let Some(rules) = pol["assessment"]["rules"].as_array() {
        for rule in rules {
            if rule["verdict"] == "DEVIATION" {
                review.push(format!("profile/{}", field(&rule["rule"])));
            }
        }
    }
    for (name, state) in stores["summary"]["states"].as_object().unwrap() {
        if state != "READ" && state != "EMPTY" {
            unavailable.push(format!("trust/{name}"));
        }
    }
    for check in pcr["checks"].as_array().unwrap() {
        let name = format!("pcr/{}", check["pcr"]);
        match field(&check["verdict"]) {
            "MISMATCH" => review.push(name),
            "MATCH" => {}
            _ => unavailable.push(name),
        }
    }
    let status = match code {
        0 => "OBSERVED",
        1 => "REVIEW",
        _ => "INCOMPLETE",
    };
    (
        code,
        json!({
            "schema": 1, "component": "BW-STATUS", "scope": "running-host",
            "version": env!("CARGO_PKG_VERSION"), "status": status,
            "coverage": if code == 2 { "incomplete" } else { "complete" },
            "review": review, "unavailable": unavailable,
            "policy": pol, "trust": stores, "pcr": pcr
        }),
    )
}

fn field(value: &Value) -> &str {
    value.as_str().unwrap_or("UNKNOWN")
}

pub fn render(result: &Value) -> String {
    let mut out = format!(
        "BootWarden {} | Running host | {}\n",
        field(&result["version"]),
        field(&result["status"])
    );
    let review = result["review"].as_array().unwrap();
    let missing = result["unavailable"].as_array().unwrap();
    writeln!(
        out,
        "{} for review | {} unavailable",
        review.len(),
        missing.len()
    )
    .unwrap();
    out.push_str("\nKernel policy\n");
    for (name, check) in result["policy"]["checks"].as_object().unwrap() {
        writeln!(out, "  {name:<30} {}", field(&check["state"])).unwrap();
    }
    let assessment = &result["policy"]["assessment"];
    if let Some(rules) = assessment["rules"].as_array() {
        writeln!(out, "\nProfile | {}", field(&assessment["profile"])).unwrap();
        for rule in rules {
            writeln!(
                out,
                "  {:<30} {} (expected {})",
                field(&rule["rule"]),
                field(&rule["verdict"]),
                field(&rule["expected"])
            )
            .unwrap();
        }
    }
    out.push_str("\nEFI stores\n");
    for (name, state) in result["trust"]["summary"]["states"].as_object().unwrap() {
        writeln!(out, "  {name:<30} {}", field(state)).unwrap();
    }
    if let Some(count) = result["trust"]["summary"]["dbx_entries"]["sha256"].as_u64() {
        writeln!(out, "  {:<30} {count}", "dbx SHA-256 entries").unwrap();
    }
    out.push_str("\nMeasured boot | SHA-256\n");
    for check in result["pcr"]["checks"].as_array().unwrap() {
        let label = format!("PCR {}", check["pcr"]);
        write!(out, "  {label:<30} {}", field(&check["verdict"])).unwrap();
        if let Some(count) = check["extensions"].as_u64() {
            write!(out, " ({count} extensions)").unwrap();
        }
        out.push('\n');
    }
    if result["pcr"]["log_error"].is_string() {
        out.push_str("  Event log unavailable or invalid.\n");
    }
    if !missing.is_empty() {
        out.push_str("\nRun status without --text for coverage details.\n");
    }
    out.push_str("This host report excludes offline ESP files.\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(policy_status: u8, store_status: u8, pcr_status: u8) -> Report {
        combine(
            (
                policy_status,
                json!({
                    "checks":{"secure_boot":{"state":if policy_status == 1 {"disabled"} else {"enabled"}}},
                    "assessment":{"profile":"hardened", "rules":[{
                        "rule":"secure_boot","expected":"enabled",
                        "verdict":if policy_status == 1 {"DEVIATION"} else {"PASS"}
                    }]}
                }),
            ),
            (
                store_status,
                json!({"summary":{"states":{
                    "db":"EMPTY","dbx":if store_status == 2 {"DENIED"} else {"READ"}
                }}}),
            ),
            (
                pcr_status,
                json!({"checks":[
                    {"pcr":4,"verdict":if pcr_status == 0 {"MATCH"} else {"MISMATCH"}},
                    {"pcr":7,"verdict":if pcr_status == 2 {"UNKNOWN"} else {"MATCH"}}
                ]}),
            ),
        )
    }

    #[test]
    fn incomplete_keeps_known_deviations_and_mismatches() {
        let (code, result) = sample(1, 2, 2);
        assert_eq!(code, 2);
        assert_eq!(result["review"], json!(["profile/secure_boot", "pcr/4"]));
        assert_eq!(result["unavailable"], json!(["trust/dbx", "pcr/7"]));
        let text = render(&result);
        for token in ["INCOMPLETE", "MISMATCH", "DENIED", "DEVIATION", "PCR 7"] {
            assert!(text.contains(token));
        }
    }

    #[test]
    fn distinguishes_review_from_observation() {
        for (code, expected) in [(0, "OBSERVED"), (1, "REVIEW"), (2, "INCOMPLETE")] {
            let (actual, result) = sample(0, 0, code);
            assert_eq!(actual, code);
            assert_eq!(result["status"], expected);
        }
    }
}
