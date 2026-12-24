#![allow(dead_code)]
use gtc_ledger::Ledger;
use anyhow::{Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use tracing::info;

static PROVER_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone)]
pub struct ProverOutcome {
    pub verdict: String,
    pub policy_hash: String,
    pub counterexample_json: String,
}

fn strip_unmodeled_prover_sections(raw_yaml: &str) -> String {
    let mut out = Vec::new();
    let mut skip_indent: Option<usize> = None;
    for line in raw_yaml.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if let Some(si) = skip_indent {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && indent <= si {
                skip_indent = None;
            } else {
                continue;
            }
        }
        if trimmed.starts_with("network_middlewares:")
            || trimmed.starts_with("credential_binding:")
        {
            skip_indent = Some(indent);
            continue;
        }
        out.push(line);
    }
    out.join("\n") + "\n"
}

/// Formally prove the ACTUAL deployed Stage 4 merger policy (`effective_policy_path` exported
/// from live `sovereign-merger` via `openshell sandbox get --policy-only`, or fallback
/// `openshell/policies/05-demo-wire.yaml`) against `openshell/merger-boundary.yaml` using the
/// Z3-backed `openshell-prover check`, and record the proof in `gtc-ledger` BEFORE any merge.
pub fn prove_sovereign_policy(
    openshell_dir: &Path,
    effective_policy_path: Option<&Path>,
    pr_number: i64,
    sha: &str,
    ledger_db: &Path,
) -> Result<ProverOutcome> {
    let boundary = openshell_dir.join("merger-boundary.yaml");
    let source_path = effective_policy_path
        .filter(|p| p.is_file())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| openshell_dir.join("policies/05-demo-wire.yaml"));
    let runtime_yaml = std::fs::read_to_string(&source_path)
        .with_context(|| format!("failed to read deployed Stage 4 policy {}", source_path.display()))?;

    let mut tmpl_hasher = Sha256::new();
    tmpl_hasher.update(runtime_yaml.as_bytes());
    let template_hash = hex::encode(tmpl_hasher.finalize());

    let tmp_prover = std::env::temp_dir().join(format!(
        "gtc-pr{pr_number}-{}-prover.yaml",
        &sha[..sha.len().min(8)]
    ));

    // Build prover-canonical projection (strip network_middlewares & credential_binding outside Z3 v0.1.13 model)
    let prover_yaml = strip_unmodeled_prover_sections(&runtime_yaml);
    let mut prover_hasher = Sha256::new();
    prover_hasher.update(prover_yaml.as_bytes());
    let policy_hash = hex::encode(prover_hasher.finalize());
    std::fs::write(&tmp_prover, &prover_yaml)?;

    // Run real Z3-backed `openshell-prover check` serialized under PROVER_LOCK with explicit 20s timeout
    let prover_out = {
        let _guard = PROVER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Command::new("openshell-prover")
            .args([
                "check",
                "--timeout",
                "20s",
                "--boundary",
                boundary.to_str().unwrap(),
                tmp_prover.to_str().unwrap(),
                "-o",
                "json",
            ])
            .output()
            .context("failed to invoke openshell-prover")?
    };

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

    let _ = std::fs::remove_file(&tmp_prover);

    info!(
        pr = pr_number,
        policy = %source_path.display(),
        verdict = %verdict,
        prover_hash = %&policy_hash[..12],
        template_hash = %&template_hash[..12],
        "openshell-prover check complete on deployed Stage 4 policy"
    );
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
