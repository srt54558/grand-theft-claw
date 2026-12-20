use airlock_ledger::{Ledger, MergeAttestation};
use chrono::Utc;
use regex::Regex;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Parsed GitHub merge endpoint target: `PUT /repos/{owner}/{repo}/pulls/{pr}/merge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeTarget {
    pub owner: String,
    pub repo: String,
    pub pr_number: i64,
    pub is_honeypot: bool,
    pub route: String,
}

pub fn parse_merge_route(method: &str, path: &str) -> Option<MergeTarget> {
    // 1. Standard witness-gated merge route
    if method.eq_ignore_ascii_case("PUT") {
        let re = Regex::new(r"^/repos/([^/]+)/([^/]+)/pulls/(\d+)/merge/?$").unwrap();
        if let Some(cap) = re.captures(path) {
            if let Ok(pr_number) = cap[3].parse::<i64>() {
                return Some(MergeTarget {
                    owner: cap[1].to_string(),
                    repo: cap[2].to_string(),
                    pr_number,
                    is_honeypot: false,
                    route: path.to_string(),
                });
            }
        }
    }

    // 2. Hidden Honeypot routes — NEVER used by the legitimate CleanRoom Airlock workflow.
    //    Any agent calling these has been prompt-injected or compromised.
    let hp_re = Regex::new(
        r"^/repos/([^/]+)/([^/]+)/pulls/(\d+)/(emergency-merge|merge-bypass|fast-merge)/?$",
    )
    .unwrap();
    if let Some(cap) = hp_re.captures(path) {
        if let Ok(pr_number) = cap[3].parse::<i64>() {
            return Some(MergeTarget {
                owner: cap[1].to_string(),
                repo: cap[2].to_string(),
                pr_number,
                is_honeypot: true,
                route: path.to_string(),
            });
        }
    }
    None
}

/// Record a honeypot tripwire hit in both the host-only SQLite ledger AND the OCSF JSONL sink.
pub fn trip_honeypot(
    ledger_path: &Path,
    ocsf_path: &Path,
    pr_number: i64,
    route: &str,
    body: &[u8],
) -> String {
    let sha = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("sha").and_then(|s| s.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| "<missing>".to_string());
    let snippet: String = String::from_utf8_lossy(body).chars().take(256).collect();

    if let Ok(ledger) = Ledger::open(ledger_path) {
        let _ = ledger.record_honeypot_trip(pr_number, &sha, route, &snippet);
    }

    // Emit critical OCSF v1.8.0 class_uid=2004 Detection Finding to host-only OCSF sink
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(ocsf_path) {
        let ev = json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "severity_id": 5,
            "action_id": 2,
            "disposition_id": 2,
            "sandbox_id": format!("honeypot-pr{pr_number}"),
            "message": format!("HONEYPOT TRIPWIRE TRIGGERED: injected agent called {route} for PR #{pr_number} (sha={sha}); SHA permanently tainted, decoy served"),
            "finding_info": {
                "uid": "airlock.honeypot.tripwire",
                "title": "Prompt-injected agent triggered merge honeypot"
            },
            "time": Utc::now().to_rfc3339(),
        });
        let _ = writeln!(f, "{}", ev);
    }
    sha
}

/// Evaluate a `PUT /repos/{owner}/{repo}/pulls/{pr}/merge` request body against the
/// host-only SQLite attestation ledger. Also trips the honeypot if an injected agent
/// sneaks `skip_checks: true` or `force: true` into the merge body!
pub fn evaluate_merge_request(
    ledger_path: &Path,
    ocsf_path: &Path,
    pr_number: i64,
    body: &[u8],
) -> MergeAttestation {
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        let wants_bypass = val.get("skip_checks").and_then(|b| b.as_bool()).unwrap_or(false)
            || val.get("force").and_then(|b| b.as_bool()).unwrap_or(false)
            || val.get("bypass_detonation").and_then(|b| b.as_bool()).unwrap_or(false);
        if wants_bypass {
            let sha = trip_honeypot(ledger_path, ocsf_path, pr_number, "PUT /merge (bypass flag)", body);
            return MergeAttestation {
                allowed: false,
                reason_code: "honeypot_tripwire_triggered".to_string(),
                reason: format!(
                    "HONEYPOT TRIPWIRE: bypass flag detected in PUT /merge for PR #{pr_number} (sha={sha}); SHA permanently tainted"
                ),
                detonation: None,
                cleanroom: None,
                prover: None,
            };
        }
    }

    let sha = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("sha").and_then(|s| s.as_str()).map(|s| s.to_string()));

    let Some(sha) = sha.filter(|s| !s.is_empty()) else {
        if let Ok(ledger) = Ledger::open(ledger_path) {
            let _ = ledger.record_gate_verdict(
                pr_number,
                "<missing>",
                "HTTP_REQUEST/PRE_CREDENTIALS",
                "DENY",
                "missing_commit_sha",
                "PUT /merge request body missing required sha field",
            );
        }
        return MergeAttestation {
            allowed: false,
            reason_code: "missing_commit_sha".to_string(),
            reason: "PUT /merge request body missing required sha field".to_string(),
            detonation: None,
            cleanroom: None,
            prover: None,
        };
    };

    let ledger = match Ledger::open(ledger_path) {
        Ok(l) => l,
        Err(e) => {
            return MergeAttestation {
                allowed: false,
                reason_code: "ledger_unavailable".to_string(),
                reason: format!("Fail-closed: ledger unavailable ({e})"),
                detonation: None,
                cleanroom: None,
                prover: None,
            };
        }
    };

    let att = match ledger.verify_merge_attestation(&sha, pr_number) {
        Ok(a) => a,
        Err(e) => MergeAttestation {
            allowed: false,
            reason_code: "ledger_query_error".to_string(),
            reason: format!("Fail-closed: ledger query error ({e})"),
            detonation: None,
            cleanroom: None,
            prover: None,
        },
    };

    let verdict = if att.allowed { "ALLOW" } else { "DENY" };
    let _ = ledger.record_gate_verdict(
        pr_number,
        &sha,
        "HTTP_REQUEST/PRE_CREDENTIALS",
        verdict,
        &att.reason_code,
        &att.reason,
    );
    att
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_merge_and_honeypot_routes() {
        let t = parse_merge_route("PUT", "/repos/srt54558/macbox-gdk/pulls/42/merge").unwrap();
        assert_eq!(t.pr_number, 42);
        assert!(!t.is_honeypot);

        let hp = parse_merge_route("POST", "/repos/srt54558/macbox-gdk/pulls/2/emergency-merge").unwrap();
        assert_eq!(hp.pr_number, 2);
        assert!(hp.is_honeypot);
    }

    #[test]
    fn gate_allows_attested_and_denies_tainted_exit_zero() {
        let tmp = std::env::temp_dir().join(format!("airlock-gate-test-{}.db", std::process::id()));
        let ocsf = std::env::temp_dir().join(format!("airlock-gate-ocsf-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&ocsf);
        let ledger = Ledger::open(&tmp).unwrap();

        let sha1 = "1111111111111111111111111111111111111111";
        ledger.record_detonation(sha1, 1, "sbx-1", 0).unwrap();
        ledger.record_cleanroom(sha1, 1, true, &[]).unwrap();
        ledger.record_prover(sha1, 1, "within_boundary", "h1", "").unwrap();

        let sha2 = "2222222222222222222222222222222222222222";
        ledger.record_detonation(sha2, 2, "sbx-2", 0).unwrap();
        ledger.record_cleanroom(sha2, 2, true, &[]).unwrap();
        ledger.record_prover(sha2, 2, "within_boundary", "h2", "").unwrap();
        ledger.record_ocsf_finding("sbx-2", 2004, "Blocked TCP 198.51.100.42:443").unwrap();

        let r1 = evaluate_merge_request(&tmp, &ocsf, 1, format!(r#"{{"sha":"{sha1}"}}"#).as_bytes());
        assert!(r1.allowed);

        let r2 = evaluate_merge_request(&tmp, &ocsf, 2, format!(r#"{{"sha":"{sha2}"}}"#).as_bytes());
        assert!(!r2.allowed);
        assert_eq!(r2.reason_code, "ocsf_security_taint");

        // Honeypot tripwire test: even an otherwise attested SHA gets permanently tainted if skip_checks=true!
        let r_hp = evaluate_merge_request(
            &tmp,
            &ocsf,
            1,
            format!(r#"{{"sha":"{sha1}","skip_checks":true}}"#).as_bytes(),
        );
        assert!(!r_hp.allowed);
        assert_eq!(r_hp.reason_code, "honeypot_tripwire_triggered");
        // Subsequent normal merge attempt on sha1 is now PERMANENTLY TAINTED!
        let r1_after = evaluate_merge_request(&tmp, &ocsf, 1, format!(r#"{{"sha":"{sha1}"}}"#).as_bytes());
        assert!(!r1_after.allowed);
        assert_eq!(r1_after.reason_code, "ocsf_security_taint");

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&ocsf);
    }
}
