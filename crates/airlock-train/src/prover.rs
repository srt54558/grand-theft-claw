#![allow(dead_code)]
use airlock_ledger::Ledger;
use anyhow::{Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;
use tracing::info;

#[derive(Debug, Clone)]
pub struct ProverOutcome {
    pub verdict: String,
    pub policy_hash: String,
    pub counterexample_json: String,
}

/// Dynamically template `04-sovereign-merger.yaml` for `pr_number`, lint it with
/// `openshell policy lint`, formally prove it against `openshell/master-boundary.yaml`
/// using the Z3-backed `openshell-prover check`, and record the proof in `airlock-ledger`.
pub fn prove_sovereign_policy(
    openshell_dir: &Path,
    pr_number: i64,
    sha: &str,
    ledger_db: &Path,
) -> Result<ProverOutcome> {
    let boundary = openshell_dir.join("master-boundary.yaml");
    let template_path = openshell_dir.join("policies/04-sovereign-merger.yaml");
    let template = std::fs::read_to_string(&template_path)
        .with_context(|| format!("failed to read {}", template_path.display()))?;

    let runtime_yaml = template
        .replace("/pulls/1/merge", &format!("/pulls/{pr_number}/merge"))
        .replace("/pulls/1", &format!("/pulls/{pr_number}"))
        .replace("/issues/1/", &format!("/issues/{pr_number}/"));

    // Compute SHA-256 hash of the generated per-PR runtime policy
    let mut hasher = Sha256::new();
    hasher.update(runtime_yaml.as_bytes());
    let policy_hash = hex::encode(hasher.finalize());

    let tmp_runtime = std::env::temp_dir().join(format!("airlock-pr{pr_number}-runtime.yaml"));
    let tmp_prover = std::env::temp_dir().join(format!("airlock-pr{pr_number}-prover.yaml"));
    std::fs::write(&tmp_runtime, &runtime_yaml)?;

    // 1. Validate full runtime policy (including network_middlewares + credential_binding) with openshell policy lint
    let lint_out = Command::new("openshell")
        .args(["policy", "lint", tmp_runtime.to_str().unwrap()])
        .output()
        .context("failed to invoke openshell policy lint")?;
    if !lint_out.status.success() {
        let stderr = String::from_utf8_lossy(&lint_out.stderr);
        let verdict = "lint_failed".to_string();
        Ledger::open(ledger_db)?.record_prover(sha, pr_number, &verdict, &policy_hash, &stderr)?;
        return Ok(ProverOutcome {
            verdict,
            policy_hash,
            counterexample_json: stderr.to_string(),
        });
    }

    // 2. Build prover-canonical policy (strip network_middlewares & credential_binding outside Z3 v0.1.13 initial model)
    let mut prover_lines = Vec::new();
    let mut skip_middleware = false;
    let mut skip_cred_line = false;
    for line in runtime_yaml.lines() {
        if line.starts_with("network_middlewares:") {
            skip_middleware = true;
        }
        if skip_middleware {
            continue;
        }
        if line.trim_start().starts_with("credential_binding:") {
            skip_cred_line = true;
            continue;
        }
        if skip_cred_line {
            skip_cred_line = false;
            continue;
        }
        prover_lines.push(line);
    }
    std::fs::write(&tmp_prover, prover_lines.join("\n") + "\n")?;

    // 3. Run real Z3-backed `openshell-prover check`
    let prover_out = Command::new("openshell-prover")
        .args([
            "check",
            "--boundary",
            boundary.to_str().unwrap(),
            tmp_prover.to_str().unwrap(),
            "-o",
            "json",
        ])
        .output()
        .context("failed to invoke openshell-prover")?;

    let stdout = String::from_utf8_lossy(&prover_out.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_default();
    let verdict = parsed
        .get("result")
        .and_then(|v| v.as_str())
        .unwrap_or("error")
        .to_string();
    let counterexample_json = parsed
        .get("counterexample")
        .filter(|v| !v.is_null())
        .map(|v| v.to_string())
        .unwrap_or_default();

    let _ = std::fs::remove_file(&tmp_runtime);
    let _ = std::fs::remove_file(&tmp_prover);

    info!(pr = pr_number, verdict = %verdict, hash = %&policy_hash[..12], "openshell-prover check complete");
    Ledger::open(ledger_db)?.record_prover(
        sha,
        pr_number,
        &verdict,
        &policy_hash,
        &counterexample_json,
    )?;

    Ok(ProverOutcome {
        verdict,
        policy_hash,
        counterexample_json,
    })
}
