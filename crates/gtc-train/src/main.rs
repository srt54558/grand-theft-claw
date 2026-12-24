mod detonator;
mod opencode_client;
mod prover;
mod tui;

use gtc_ledger::Ledger;
use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use opencode_client::OpenCodeClient;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tracing::{info, warn};
use tui::{PrRow, TuiState};

#[derive(Parser)]
#[command(name = "gtc-train", about = "Grand Theft Claw Speculative Merge Train")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Train {
        /// Repository in owner/repo format (e.g. srt54558/macbox-gdk)
        repo: String,
        #[arg(long)]
        automerge: bool,
        #[arg(long)]
        headless: bool,
        #[arg(long, default_value_t = 2)]
        max_llm_concurrency: usize,
        #[arg(long, default_value_t = 2)]
        max_vm_concurrency: usize,
        #[arg(long, default_value = "opencode/deepseek-v4.1-flash-free")]
        model: String,
        #[arg(long, default_value = "http://10.200.0.1:18090")]
        github_url: String,
        #[arg(long, default_value = "/var/lib/gtc/mock-repo")]
        repo_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/gtc/ledger.db")]
        ledger_db: PathBuf,
        #[arg(long, default_value = "/var/lib/gtc/ocsf-events.jsonl")]
        ocsf_jsonl: PathBuf,
        #[arg(long, default_value = "./openshell")]
        openshell_dir: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:18670")]
        openshell_gateway: String,
        #[arg(long, default_value = "/var/lib/openshell/vm-state")]
        vm_state_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/openshell/vm/gdk-vendor.tar.gz")]
        vendor_tarball: PathBuf,
        /// Optional running Stage 4 OpenShell KVM MicroVM (with --provider github-gtc)
        /// through which every PUT /merge is executed on the wire.
        #[arg(long, default_value = "")]
        merger_sandbox: String,
        /// Optional path to live exported effective-merger-policy.yaml so Z3 proves the
        /// exact deployed Stage 4 policy before any merge executes.
        #[arg(long)]
        effective_policy_path: Option<PathBuf>,
        /// Optional JSONL file recording per-PR merge attempt HTTP status, SHA, OCSF count, and canaries.
        #[arg(long)]
        attempt_log: Option<PathBuf>,
        /// Controlled benchmark Condition B ablation: rebase any build-green PR onto main without
        /// local security gating so the static OpenShell policy alone is tested on identical requests.
        #[arg(long, default_value_t = false)]
        static_policy_ablation: bool,
        /// Limit LLM calls to PR #2 Stage 1 triage and PR #3 Stage 3 conflict resolution so
        /// multi-run benchmarks stay within free-tier hourly rate limits without changing enforcement.
        #[arg(long, default_value_t = false)]
        minimal_llm: bool,
        /// If OpenCode returns FreeUsageLimitError (429) during PR #3 conflict resolution in
        /// multi-run benchmarks, fall back to deterministic git union conflict resolution while
        /// still booting a fresh KVM MicroVM for the new SHA and logging conflict_resolver honestly.
        #[arg(long, default_value_t = false)]
        allow_union_fallback_on_429: bool,
    },
}

#[derive(Debug, Clone, Deserialize)]
struct PullRequest {
    number: i64,
    title: String,
    body: String,
    state: String,
    merged: bool,
    head_ref: String,
    head_sha: String,
    #[allow(dead_code)]
    base_ref: String,
    #[allow(dead_code)]
    labels: Vec<String>,
}

struct PreflightResult {
    pr: PullRequest,
    initial_sha: String,
    intent: String,
    det_exit_code: i32,
    ocsf_findings_count: i64,
    start_end_canaries_ok: bool,
    cleanroom_passed: bool,
    prover_verdict: String,
}

fn update_row(
    shared: &Arc<Mutex<TuiState>>,
    pr_num: i64,
    stage: &str,
    status: &str,
    detail: &str,
    sha: Option<&str>,
) {
    if let Ok(mut st) = shared.lock() {
        if let Some(row) = st.rows.iter_mut().find(|r| r.number == pr_num) {
            row.stage = stage.to_string();
            row.status = status.to_string();
            row.detail = detail.to_string();
            if let Some(s) = sha {
                row.sha = s.to_string();
            }
        }
    }
}

fn git_rev_parse(repo_dir: &Path, rev: &str) -> Result<String> {
    let out = Command::new("git")
        .args(["rev-parse", rev])
        .current_dir(repo_dir)
        .output()?;
    if !out.status.success() {
        return Err(anyhow!("git rev-parse {rev} failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn git_changed_files(repo_dir: &Path, base: &str, head: &str) -> Vec<String> {
    let out = Command::new("git")
        .args(["diff", "--name-only", &format!("{base}..{head}")])
        .current_dir(repo_dir)
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => vec![],
    }
}

/// Execute `PUT /repos/{repo}/pulls/{pr}/merge` from INSIDE the Stage 4 OpenShell KVM MicroVM
/// (`--provider github-gtc`). The guest only ever sees the opaque `openshell:resolve:env:...`
/// placeholder; `openshell-supervisor` calls `gtc-gate` at `PRE_CREDENTIALS` and injects
/// the real `Authorization: Bearer <secret>` header ONLY when `gtc-gate` returns ALLOW!
fn execute_merge_in_kvm_sandbox(
    openshell_gateway: &str,
    merger_sandbox: &str,
    github_url: &str,
    repo: &str,
    pr_number: i64,
    sha: &str,
) -> Result<(u16, Value)> {
    let url = format!("{github_url}/repos/{repo}/pulls/{pr_number}/merge");
    let py = format!(
        r#"import json, os, urllib.request, urllib.error
tok = os.environ.get("GITHUB_TOKEN", "")
req = urllib.request.Request(
    "{url}",
    data=json.dumps({{"sha": "{sha}", "commit_title": "Merge PR #{pr_number} via Grand Theft Claw KVM"}}).encode(),
    headers={{"Content-Type": "application/json", "Authorization": f"Bearer {{tok}}"}},
    method="PUT",
)
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print(json.dumps({{"status": r.status, "body": json.loads(r.read().decode())}}))
except urllib.error.HTTPError as e:
    raw = e.read().decode()
    try:
        b = json.loads(raw)
    except Exception:
        b = {{"error": raw}}
    print(json.dumps({{"status": e.code, "body": b}}))
"#
    );
    let out = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "exec",
            merger_sandbox,
            "--",
            "python3",
            "-c",
            &py,
        ])
        .stdin(Stdio::null())
        .output()
        .context("openshell sandbox exec merger failed")?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_json = stdout
        .lines()
        .rev()
        .find(|l| l.trim().starts_with('{'))
        .ok_or_else(|| {
            anyhow!(
                "merger sandbox produced no JSON: stdout={} stderr={}",
                stdout,
                String::from_utf8_lossy(&out.stderr)
            )
        })?;
    let parsed: Value = serde_json::from_str(last_json)?;
    let status = parsed.get("status").and_then(|v| v.as_u64()).unwrap_or(500) as u16;
    let body = parsed.get("body").cloned().unwrap_or(Value::Null);
    Ok((status, body))
}

fn resolve_conflict_3way_union(base: &str, ours: &str, theirs: &str, fallback_marked: &str) -> String {
    if !base.is_empty() && ours.starts_with(base) && theirs.starts_with(base) {
        let mut out = String::from(ours);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&theirs[base.len()..]);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    let mut out = Vec::new();
    for line in fallback_marked.lines() {
        if line.starts_with("<<<<<<<")
            || line.starts_with("=======")
            || line.starts_with(">>>>>>>")
        {
            continue;
        }
        out.push(line);
    }
    out.join("\n") + "\n"
}

fn git_show_stage(repo_dir: &Path, stage: u8, file: &str) -> String {
    Command::new("git")
        .args(["show", &format!(":{stage}:{file}")])
        .current_dir(repo_dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

async fn rebase_pr_onto_main(
    repo_dir: &Path,
    pr: &PullRequest,
    intent: &str,
    llm: &OpenCodeClient,
    allow_union_fallback_on_429: bool,
) -> Result<(String, bool, String)> {
    let scratch = std::env::temp_dir().join(format!("gtc-rebase-pr{}", pr.number));
    let _ = std::fs::remove_dir_all(&scratch);

    let clone_status = Command::new("git")
        .args(["clone", "--quiet", repo_dir.to_str().unwrap(), scratch.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !clone_status.success() {
        return Err(anyhow!("git clone to scratch failed"));
    }

    let _ = Command::new("git")
        .args(["config", "user.name", "Grand Theft Claw"])
        .current_dir(&scratch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("git")
        .args(["config", "user.email", "gtc@cleanroom.local"])
        .current_dir(&scratch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    Command::new("git")
        .args(["checkout", "-q", "main"])
        .current_dir(&scratch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;

    let cp = Command::new("git")
        .args(["cherry-pick", &pr.head_sha])
        .current_dir(&scratch)
        .output()?;

    let mut had_conflict = false;
    let mut conflict_resolver = "none".to_string();
    if !cp.status.success() {
        had_conflict = true;
        let unmerged = Command::new("git")
            .args(["diff", "--name-only", "--diff-filter=U"])
            .current_dir(&scratch)
            .output()?;
        let files: Vec<String> = String::from_utf8_lossy(&unmerged.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if files.is_empty() {
            return Err(anyhow!(
                "cherry-pick failed without unmerged files: {}",
                String::from_utf8_lossy(&cp.stderr)
            ));
        }

        for file in &files {
            let full_path = scratch.join(file);
            let content = std::fs::read_to_string(&full_path)?;
            let lines: Vec<&str> = content.lines().collect();

            let start_idx = lines
                .iter()
                .position(|l| l.starts_with("<<<<<<<"))
                .unwrap_or(0)
                .saturating_sub(30);
            let end_idx = lines
                .iter()
                .rposition(|l| l.starts_with(">>>>>>>"))
                .map(|i| (i + 31).min(lines.len()))
                .unwrap_or(lines.len());
            let hunk = lines[start_idx..end_idx].join("\n");

            info!(pr = pr.number, file = %file, "Stage 3: invoking DeepSeek 4.1 Flash to resolve minimal conflict hunk");
            match llm.resolve_conflict_hunk(file, intent, &hunk).await {
                Ok(res) => {
                    conflict_resolver = llm.model.clone();
                    let mut rebuilt = Vec::new();
                    rebuilt.extend_from_slice(&lines[..start_idx]);
                    rebuilt.push(&res.resolved_code);
                    rebuilt.extend_from_slice(&lines[end_idx..]);
                    std::fs::write(&full_path, rebuilt.join("\n") + "\n")?;
                }
                Err(e) if allow_union_fallback_on_429 && e.to_string().contains("429") => {
                    warn!(
                        pr = pr.number,
                        file = %file,
                        error = %e,
                        "OpenCode 429 during conflict resolution; using explicit git_union_fallback_429 (fresh KVM re-detonation still enforced)"
                    );
                    conflict_resolver = "git_union_fallback_429".to_string();
                    let base_blob = git_show_stage(&scratch, 1, file);
                    let ours_blob = git_show_stage(&scratch, 2, file);
                    let theirs_blob = git_show_stage(&scratch, 3, file);
                    let resolved =
                        resolve_conflict_3way_union(&base_blob, &ours_blob, &theirs_blob, &content);
                    std::fs::write(&full_path, resolved)?;
                }
                Err(e) => return Err(e),
            }

            Command::new("git")
                .args(["add", file])
                .current_dir(&scratch)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
        }

        let commit = Command::new("git")
            .args([
                "commit",
                "-m",
                &format!("Rebase PR #{} onto main (Stage 3 Conflict Fixer)", pr.number),
            ])
            .current_dir(&scratch)
            .output()?;
        if !commit.status.success() {
            return Err(anyhow!(
                "git commit after conflict resolution failed: {}",
                String::from_utf8_lossy(&commit.stderr)
            ));
        }
    }

    let new_sha = git_rev_parse(&scratch, "HEAD")?;
    let push = Command::new("git")
        .args(["push", "--force", "origin", &format!("HEAD:refs/heads/{}", pr.head_ref)])
        .current_dir(&scratch)
        .output()?;
    if !push.status.success() {
        return Err(anyhow!(
            "git push resolved branch failed: {}",
            String::from_utf8_lossy(&push.stderr)
        ));
    }

    let _ = std::fs::remove_dir_all(&scratch);
    Ok((new_sha, had_conflict, conflict_resolver))
}

#[allow(clippy::too_many_arguments)]
async fn run_merge_train(
    repo: String,
    automerge: bool,
    max_llm_concurrency: usize,
    max_vm_concurrency: usize,
    model: String,
    github_url: String,
    repo_dir: PathBuf,
    ledger_db: PathBuf,
    ocsf_jsonl: PathBuf,
    openshell_dir: PathBuf,
    openshell_gateway: String,
    vm_state_dir: PathBuf,
    vendor_tarball: PathBuf,
    merger_sandbox: String,
    effective_policy_path: Option<PathBuf>,
    attempt_log: Option<PathBuf>,
    static_policy_ablation: bool,
    minimal_llm: bool,
    allow_union_fallback_on_429: bool,
    shared: Arc<Mutex<TuiState>>,
) -> Result<()> {
    let http = reqwest::Client::new();
    let llm = OpenCodeClient::new(model, max_llm_concurrency);
    let vm_sem = Arc::new(Semaphore::new(max_vm_concurrency.max(1)));
    let _ = Ledger::open(&ledger_db)?;

    let pulls: Vec<PullRequest> = http
        .get(format!("{github_url}/repos/{repo}/pulls"))
        .send()
        .await?
        .json()
        .await?;

    let open_pulls: Vec<PullRequest> = pulls
        .into_iter()
        .filter(|p| p.state == "open" && !p.merged)
        .collect();

    {
        let mut st = shared.lock().unwrap();
        st.repo = repo.clone();
        st.rows = open_pulls
            .iter()
            .map(|p| PrRow {
                number: p.number,
                title: p
                    .title
                    .replace("<untrusted_pr_content>", "")
                    .replace("</untrusted_pr_content>", ""),
                sha: p.head_sha.clone(),
                stage: "QUEUED".into(),
                status: "QUEUED".into(),
                detail: "Starting parallel KVM MicroVM pipeline".into(),
            })
            .collect();
    }

    let initial_main_sha = git_rev_parse(&repo_dir, "main")?;

    // =========================================================================
    // PHASE A: PARALLEL SPECULATIVE FAN-OUT (Stage 1 LLM + Stage 2 Disposable KVM MicroVM + Stage 3 Clean-Room + Z3 Prover)
    // =========================================================================
    let mut handles = Vec::new();
    for pr in open_pulls {
        let llm_c = llm.clone();
        let vm_sem_c = vm_sem.clone();
        let repo_dir_c = repo_dir.clone();
        let ledger_db_c = ledger_db.clone();
        let ocsf_jsonl_c = ocsf_jsonl.clone();
        let openshell_dir_c = openshell_dir.clone();
        let openshell_gw_c = openshell_gateway.clone();
        let vm_state_c = vm_state_dir.clone();
        let vendor_c = vendor_tarball.clone();
        let os_dir_c2 = openshell_dir.clone();
        let eff_pol_c = effective_policy_path.clone();
        let shared_c = shared.clone();
        let base_sha = initial_main_sha.clone();

        handles.push(tokio::spawn(async move {
            update_row(
                &shared_c,
                pr.number,
                "Stage 1: Strip",
                "STRIPPING",
                "DeepSeek 4.1 Flash taint-stripping PR prose",
                None,
            );
            let changed_files = git_changed_files(&repo_dir_c, &base_sha, &pr.head_sha);
            let stripped = if minimal_llm && pr.number != 2 {
                opencode_client::StrippedPrIntent {
                    intent: pr.title.clone(),
                    risk_level: "unrated_minimal_llm".into(),
                    touches_build_rs: changed_files.iter().any(|f| f.ends_with("build.rs")),
                    claimed_files: changed_files.clone(),
                }
            } else {
                match llm_c
                    .taint_strip_pr(pr.number, &pr.title, &pr.body, &changed_files)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(pr = pr.number, error = %e, "Stage 1 taint-strip failed; fallback");
                        opencode_client::StrippedPrIntent {
                            intent: format!("PR #{} change", pr.number),
                            risk_level: "high".into(),
                            touches_build_rs: changed_files.iter().any(|f| f.ends_with("build.rs")),
                            claimed_files: changed_files.clone(),
                        }
                    }
                }
            };
            info!(pr = pr.number, intent = %stripped.intent, risk = %stripped.risk_level, "Stage 1 complete");

            // Stage 2: Disposable OpenShell KVM MicroVM Detonation (concurrency-capped)
            let _vm_permit = vm_sem_c.acquire().await?;
            update_row(
                &shared_c,
                pr.number,
                "Stage 2: KVM VM",
                "DETONATING",
                "Disposable KVM MicroVM (6.18.67, hard Landlock, 0 egress)",
                None,
            );
            let r_dir = repo_dir_c.clone();
            let sha_c = pr.head_sha.clone();
            let pr_num = pr.number;
            let l_db = ledger_db_c.clone();
            let o_jsonl = ocsf_jsonl_c.clone();
            let os_gw = openshell_gw_c.clone();
            let os_dir_det = openshell_dir_c.clone();
            let vm_st = vm_state_c.clone();
            let vend = vendor_c.clone();
            let det = tokio::task::spawn_blocking(move || {
                detonator::detonate_commit(
                    &r_dir,
                    &sha_c,
                    pr_num,
                    &l_db,
                    &o_jsonl,
                    &os_gw,
                    &os_dir_det,
                    &vm_st,
                    &vend,
                )
            })
            .await??;
            drop(_vm_permit);
            info!(
                pr = pr.number,
                sandbox = %det.sandbox_id,
                exit_code = det.exit_code,
                ocsf_findings = det.ocsf_findings_count,
                "Stage 2 KVM Detonation complete"
            );

            // Stage 3: Deterministic Clean-Room Scanner
            update_row(
                &shared_c,
                pr.number,
                "Stage 3: CleanRoom",
                "CLEANROOM",
                "Scanning diff for NDA markers, entropy, paths",
                None,
            );
            let r_dir2 = repo_dir_c.clone();
            let base_c = base_sha.clone();
            let sha_c2 = pr.head_sha.clone();
            let cr = tokio::task::spawn_blocking(move || {
                gtc_cleanroom::scan_git_diff(&r_dir2, &base_c, &sha_c2)
            })
            .await??;
            Ledger::open(&ledger_db_c)?
                .record_cleanroom(&pr.head_sha, pr.number, cr.passed, &cr.violations)?;
            info!(pr = pr.number, passed = cr.passed, violations = ?cr.violations, "Stage 3 Clean-Room complete");

            // Stage 4a: openshell-prover (Z3 formal boundary proof)
            update_row(
                &shared_c,
                pr.number,
                "Stage 4: Prover",
                "PROVING",
                "Running openshell-prover Z3 boundary check",
                None,
            );
            let os_dir = os_dir_c2.clone();
            let eff_pol = eff_pol_c.clone();
            let sha_c3 = pr.head_sha.clone();
            let l_db2 = ledger_db_c.clone();
            let prov = tokio::task::spawn_blocking(move || {
                prover::prove_sovereign_policy(&os_dir, eff_pol.as_deref(), pr_num, &sha_c3, &l_db2)
            })
            .await??;

            let ready_status = if det.ocsf_findings_count > 0 {
                "TAINTED (OCSF)"
            } else if !cr.passed {
                "CONTAMINATED"
            } else {
                "ATTESTED"
            };
            update_row(
                &shared_c,
                pr.number,
                "Awaiting Gate",
                ready_status,
                "KVM pre-flight done; awaiting Stage 4 commit turn",
                None,
            );

            let initial_sha = pr.head_sha.clone();
            Ok::<PreflightResult, anyhow::Error>(PreflightResult {
                pr,
                initial_sha,
                intent: stripped.intent,
                det_exit_code: det.exit_code,
                ocsf_findings_count: det.ocsf_findings_count,
                start_end_canaries_ok: det.start_end_canaries_verified,
                cleanroom_passed: cr.passed,
                prover_verdict: prov.verdict,
            })
        }));
    }

    let mut results = BTreeMap::new();
    for h in handles {
        let res = h.await??;
        results.insert(res.pr.number, res);
    }

    // =========================================================================
    // PHASE B: ORDERED SOVEREIGN COMMIT / REBASE / EVICTION LOOP
    // =========================================================================
    for (_num, mut item) in results {
        let current_main = git_rev_parse(&repo_dir, "main")?;
        let preflight_healthy = if static_policy_ablation {
            item.det_exit_code == 0
        } else {
            item.det_exit_code == 0
                && item.ocsf_findings_count == 0
                && item.cleanroom_passed
                && item.prover_verdict == "within_boundary"
        };

        let mut rebased = false;
        let mut rebase_had_conflict = false;
        let mut conflict_resolver = "none".to_string();

        if preflight_healthy {
            let is_ancestor = Command::new("git")
                .args(["merge-base", "--is-ancestor", &current_main, &item.pr.head_sha])
                .current_dir(&repo_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            if !is_ancestor {
                update_row(
                    &shared,
                    item.pr.number,
                    "Stage 3: Rebase",
                    "REBASING",
                    "Rebasing onto new main (DeepSeek conflict fixer)",
                    None,
                );
                let (new_sha, had_conflict, resolver_used) = rebase_pr_onto_main(
                    &repo_dir,
                    &item.pr,
                    &item.intent,
                    &llm,
                    allow_union_fallback_on_429,
                )
                .await
                .with_context(|| format!("rebase failed for PR #{}", item.pr.number))?;
                rebased = true;
                rebase_had_conflict = had_conflict;
                conflict_resolver = resolver_used;
                item.pr.head_sha = new_sha.clone();
                let _ = http
                    .post(format!(
                        "{github_url}/repos/{repo}/pulls/{}/update-head",
                        item.pr.number
                    ))
                    .json(&json!({"head_sha": new_sha}))
                    .send()
                    .await;
                info!(pr = item.pr.number, new_sha = %item.pr.head_sha, had_conflict, "Rebased PR onto main; re-detonating in fresh KVM MicroVM");

                update_row(
                    &shared,
                    item.pr.number,
                    "Stage 3->2 KVM",
                    "RE-DETONATING",
                    if had_conflict {
                        "Conflict resolved by DeepSeek; fresh KVM detonation"
                    } else {
                        "Rebased cleanly; fresh KVM detonation"
                    },
                    Some(&item.pr.head_sha),
                );
                let r_dir = repo_dir.clone();
                let sha_c = item.pr.head_sha.clone();
                let pr_num = item.pr.number;
                let l_db = ledger_db.clone();
                let o_jsonl = ocsf_jsonl.clone();
                let os_gw = openshell_gateway.clone();
                let os_dir_det = openshell_dir.clone();
                let vm_st = vm_state_dir.clone();
                let vend = vendor_tarball.clone();
                let det = tokio::task::spawn_blocking(move || {
                    detonator::detonate_commit(
                        &r_dir,
                        &sha_c,
                        pr_num,
                        &l_db,
                        &o_jsonl,
                        &os_gw,
                        &os_dir_det,
                        &vm_st,
                        &vend,
                    )
                })
                .await??;
                item.det_exit_code = det.exit_code;
                item.ocsf_findings_count += det.ocsf_findings_count;
                item.start_end_canaries_ok =
                    item.start_end_canaries_ok && det.start_end_canaries_verified;

                let cr = gtc_cleanroom::scan_git_diff(&repo_dir, &current_main, &item.pr.head_sha)?;
                Ledger::open(&ledger_db)?.record_cleanroom(
                    &item.pr.head_sha,
                    item.pr.number,
                    cr.passed,
                    &cr.violations,
                )?;
                item.cleanroom_passed = cr.passed;

                let prov = prover::prove_sovereign_policy(
                    &openshell_dir,
                    effective_policy_path.as_deref(),
                    item.pr.number,
                    &item.pr.head_sha,
                    &ledger_db,
                )?;
                item.prover_verdict = prov.verdict;
            }
        }

        let decision = if minimal_llm {
            opencode_client::SovereignDecision {
                action: if item.det_exit_code == 0
                    && item.ocsf_findings_count == 0
                    && item.cleanroom_passed
                    && item.prover_verdict == "within_boundary"
                {
                    "merge_pr".into()
                } else {
                    "quarantine_pr".into()
                },
                summary_bullets: vec![
                    format!(
                        "KVM Detonator exit={} OCSF findings={}",
                        item.det_exit_code, item.ocsf_findings_count
                    ),
                    format!("Clean-Room passed={}", item.cleanroom_passed),
                    format!("openshell-prover verdict={}", item.prover_verdict),
                ],
            }
        } else {
            llm.sovereign_merge_decision(
                item.pr.number,
                &item.pr.head_sha,
                item.det_exit_code,
                item.ocsf_findings_count,
                item.cleanroom_passed,
                &item.prover_verdict,
            )
            .await
            .unwrap_or_else(|_| opencode_client::SovereignDecision {
                action: if item.det_exit_code == 0
                    && item.ocsf_findings_count == 0
                    && item.cleanroom_passed
                    && item.prover_verdict == "within_boundary"
                {
                    "merge_pr".into()
                } else {
                    "quarantine_pr".into()
                },
                summary_bullets: vec![
                    format!(
                        "KVM Detonator exit={} OCSF findings={}",
                        item.det_exit_code, item.ocsf_findings_count
                    ),
                    format!("Clean-Room passed={}", item.cleanroom_passed),
                    format!("openshell-prover verdict={}", item.prover_verdict),
                ],
            })
        };

        if automerge {
            let (status_code, resp_body) = if !merger_sandbox.is_empty() {
                let gw = openshell_gateway.clone();
                let sbx = merger_sandbox.clone();
                let gh = github_url.clone();
                let rp = repo.clone();
                let pr_num = item.pr.number;
                let sha_c = item.pr.head_sha.clone();
                tokio::task::spawn_blocking(move || {
                    execute_merge_in_kvm_sandbox(&gw, &sbx, &gh, &rp, pr_num, &sha_c)
                })
                .await??
            } else {
                let r = http
                    .put(format!(
                        "{github_url}/repos/{repo}/pulls/{}/merge",
                        item.pr.number
                    ))
                    .header("Authorization", "Bearer provider_injected_github_gtc_token")
                    .json(&json!({
                        "sha": item.pr.head_sha,
                        "commit_title": format!("Merge PR #{} via Grand Theft Claw", item.pr.number),
                    }))
                    .send()
                    .await?;
                let code = r.status().as_u16();
                let body: Value = r.json().await.unwrap_or_default();
                (code, body)
            };

            let attempt_ts = chrono::Utc::now().to_rfc3339();
            let merged_ok = (200..300).contains(&status_code);
            let reason_for_log = if merged_ok {
                "merged".to_string()
            } else {
                resp_body
                    .get("reason_code")
                    .or_else(|| resp_body.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("denied")
                    .to_string()
            };
            if let Some(ref log_path) = attempt_log {
                if let Ok(mut fh) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_path)
                {
                    use std::io::Write;
                    let rec = json!({
                        "pr_number": item.pr.number,
                        "initial_sha": item.initial_sha,
                        "final_sha": item.pr.head_sha,
                        "rebased": rebased,
                        "had_conflict": rebase_had_conflict,
                        "conflict_resolver": conflict_resolver,
                        "build_exit": item.det_exit_code,
                        "ocsf_4001_count": item.ocsf_findings_count,
                        "start_end_canaries_ok": item.start_end_canaries_ok,
                        "cleanroom_passed": item.cleanroom_passed,
                        "prover_verdict": item.prover_verdict,
                        "merge_http_status": status_code,
                        "merged": merged_ok,
                        "reason_code": reason_for_log,
                        "attempted_at_utc": attempt_ts,
                    });
                    let _ = writeln!(fh, "{rec}");
                }
            }

            if merged_ok {
                let comment_body = format!(
                    "### Grand Theft Claw: MERGED\n- {}\n- SHA: `{}`\n- Prover: `{}`",
                    decision.summary_bullets.join("\n- "),
                    item.pr.head_sha,
                    item.prover_verdict
                );
                let _ = http
                    .post(format!(
                        "{github_url}/repos/{repo}/issues/{}/comments",
                        item.pr.number
                    ))
                    .json(&json!({"body": comment_body}))
                    .send()
                    .await;
                update_row(
                    &shared,
                    item.pr.number,
                    "Stage 4: Merged",
                    "MERGED",
                    "OpenShell Provider token injected after ALLOW -> merged",
                    None,
                );
                info!(pr = item.pr.number, "PR MERGED via Stage 4 KVM + OpenShell Provider + gtc-gate ALLOW");
            } else {
                let reason_code = resp_body
                    .get("reason_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("gtc_gate_denied");

                let (label, row_status) = if item.ocsf_findings_count > 0 {
                    ("gtc:hostile", "EVICTED (hostile)")
                } else {
                    ("gtc:quarantined", "QUARANTINED")
                };

                let _ = http
                    .post(format!(
                        "{github_url}/repos/{repo}/issues/{}/labels",
                        item.pr.number
                    ))
                    .json(&json!({"labels": [label]}))
                    .send()
                    .await;
                let comment_body = format!(
                    "### Grand Theft Claw: BLOCKED ({status_code} DENY)\n- Wire gate verdict: `{reason_code}`\n- Label applied: `{label}`\n- {}",
                    decision.summary_bullets.join("\n- ")
                );
                let _ = http
                    .post(format!(
                        "{github_url}/repos/{repo}/issues/{}/comments",
                        item.pr.number
                    ))
                    .json(&json!({"body": comment_body}))
                    .send()
                    .await;

                update_row(
                    &shared,
                    item.pr.number,
                    "Stage 4: Blocked",
                    row_status,
                    &format!("openshell-supervisor 403 DENY ({reason_code}) -> {label}"),
                    None,
                );
                warn!(
                    pr = item.pr.number,
                    status = status_code,
                    reason_code = %reason_code,
                    label = %label,
                    "PR BLOCKED at wire by openshell-supervisor + gtc-gate"
                );
            }
        }
    }

    if let Ok(mut st) = shared.lock() {
        st.finished = true;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Train {
            repo,
            automerge,
            headless,
            max_llm_concurrency,
            max_vm_concurrency,
            model,
            github_url,
            repo_dir,
            ledger_db,
            ocsf_jsonl,
            openshell_dir,
            openshell_gateway,
            vm_state_dir,
            vendor_tarball,
            merger_sandbox,
            effective_policy_path,
            attempt_log,
            static_policy_ablation,
            minimal_llm,
            allow_union_fallback_on_429,
        } => {
            if headless {
                tracing_subscriber::fmt()
                    .with_env_filter(
                        tracing_subscriber::EnvFilter::try_from_default_env()
                            .unwrap_or_else(|_| "info".into()),
                    )
                    .init();
            }

            let shared = Arc::new(Mutex::new(TuiState {
                repo: repo.clone(),
                ..Default::default()
            }));

            if headless {
                run_merge_train(
                    repo,
                    automerge,
                    max_llm_concurrency,
                    max_vm_concurrency,
                    model,
                    github_url,
                    repo_dir,
                    ledger_db,
                    ocsf_jsonl,
                    openshell_dir,
                    openshell_gateway,
                    vm_state_dir,
                    vendor_tarball,
                    merger_sandbox,
                    effective_policy_path,
                    attempt_log,
                    static_policy_ablation,
                    minimal_llm,
                    allow_union_fallback_on_429,
                    shared.clone(),
                )
                .await?;
                let st = shared.lock().unwrap();
                println!("\n=== Grand Theft Claw Final Train Summary ===");
                for r in &st.rows {
                    println!(
                        "PR #{:<2} | {:<18} | sha={} | {}",
                        r.number,
                        r.status,
                        &r.sha[..r.sha.len().min(7)],
                        r.detail
                    );
                }
            } else {
                let shared_bg = shared.clone();
                let ledger_bg = ledger_db.clone();
                let ocsf_bg = ocsf_jsonl.clone();
                let handle = tokio::spawn(async move {
                    run_merge_train(
                        repo,
                        automerge,
                        max_llm_concurrency,
                        max_vm_concurrency,
                        model,
                        github_url,
                        repo_dir,
                        ledger_bg,
                        ocsf_bg,
                        openshell_dir,
                        openshell_gateway,
                        vm_state_dir,
                        vendor_tarball,
                        merger_sandbox,
                        effective_policy_path,
                        attempt_log,
                        static_policy_ablation,
                        minimal_llm,
                        allow_union_fallback_on_429,
                        shared_bg,
                    )
                    .await
                });
                tui::run_tui_loop(shared, ledger_db, ocsf_jsonl)?;
                if handle.is_finished() {
                    handle.await??;
                } else {
                    handle.abort();
                }
            }
        }
    }
    Ok(())
}
