mod detonator;
mod opencode_client;
mod prover;
mod tui;

use airlock_ledger::Ledger;
use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use opencode_client::OpenCodeClient;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};
use tui::{PrRow, TuiState};

#[derive(Parser)]
#[command(name = "airlock-train", about = "CleanRoom Airlock Speculative Merge Train")]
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
        #[arg(long, default_value = "opencode/deepseek-v4.1-flash-free")]
        model: String,
        #[arg(long, default_value = "http://127.0.0.1:8089")]
        github_url: String,
        #[arg(long, default_value = "/var/lib/airlock/mock-repo")]
        repo_dir: PathBuf,
        #[arg(long, default_value = "/var/lib/airlock/ledger.db")]
        ledger_db: PathBuf,
        #[arg(long, default_value = "/var/lib/airlock/ocsf-events.jsonl")]
        ocsf_jsonl: PathBuf,
        #[arg(long, default_value = "openshell")]
        openshell_dir: PathBuf,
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
    intent: String,
    det_exit_code: i32,
    ocsf_findings_count: i64,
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

async fn rebase_pr_onto_main(
    repo_dir: &Path,
    pr: &PullRequest,
    intent: &str,
    llm: &OpenCodeClient,
) -> Result<(String, bool)> {
    let scratch = std::env::temp_dir().join(format!("airlock-rebase-pr{}", pr.number));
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
        .args(["config", "user.name", "CleanRoom Airlock"])
        .current_dir(&scratch)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = Command::new("git")
        .args(["config", "user.email", "airlock@cleanroom.local"])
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
            let res = llm.resolve_conflict_hunk(file, intent, &hunk).await?;

            let mut rebuilt = Vec::new();
            rebuilt.extend_from_slice(&lines[..start_idx]);
            rebuilt.push(&res.resolved_code);
            rebuilt.extend_from_slice(&lines[end_idx..]);
            std::fs::write(&full_path, rebuilt.join("\n") + "\n")?;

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
    Ok((new_sha, had_conflict))
}

async fn run_merge_train(
    repo: String,
    automerge: bool,
    max_llm_concurrency: usize,
    model: String,
    github_url: String,
    repo_dir: PathBuf,
    ledger_db: PathBuf,
    ocsf_jsonl: PathBuf,
    openshell_dir: PathBuf,
    shared: Arc<Mutex<TuiState>>,
) -> Result<()> {
    let http = reqwest::Client::new();
    let llm = OpenCodeClient::new(model, max_llm_concurrency);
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
                detail: "Starting parallel speculative pipeline".into(),
            })
            .collect();
    }

    let initial_main_sha = git_rev_parse(&repo_dir, "main")?;

    // =========================================================================
    // PHASE A: PARALLEL SPECULATIVE FAN-OUT (Stages 1, 2, 3, and Z3 Prover)
    // All PRs run concurrently; LLM calls stay capped by --max-llm-concurrency.
    // =========================================================================
    let mut handles = Vec::new();
    for pr in open_pulls {
        let llm_c = llm.clone();
        let repo_dir_c = repo_dir.clone();
        let ledger_db_c = ledger_db.clone();
        let ocsf_jsonl_c = ocsf_jsonl.clone();
        let openshell_dir_c = openshell_dir.clone();
        let shared_c = shared.clone();
        let base_sha = initial_main_sha.clone();

        handles.push(tokio::spawn(async move {
            // Stage 1: Taint Stripper (concurrent, semaphore-capped)
            update_row(
                &shared_c,
                pr.number,
                "Stage 1: Strip",
                "STRIPPING",
                "DeepSeek 4.1 Flash taint-stripping PR prose",
                None,
            );
            let changed_files = git_changed_files(&repo_dir_c, &base_sha, &pr.head_sha);
            let stripped = match llm_c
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
            };
            info!(pr = pr.number, intent = %stripped.intent, risk = %stripped.risk_level, "Stage 1 complete");

            // Stage 2: Zero-Egress Nuclear Detonator (runs in parallel on blocking thread pool)
            update_row(
                &shared_c,
                pr.number,
                "Stage 2: Detonator",
                "DETONATING",
                "Zero-egress netns cargo test + OCSF",
                None,
            );
            let r_dir = repo_dir_c.clone();
            let sha_c = pr.head_sha.clone();
            let pr_num = pr.number;
            let l_db = ledger_db_c.clone();
            let o_jsonl = ocsf_jsonl_c.clone();
            let det = tokio::task::spawn_blocking(move || {
                detonator::detonate_commit(&r_dir, &sha_c, pr_num, &l_db, &o_jsonl)
            })
            .await??;
            info!(
                pr = pr.number,
                exit_code = det.exit_code,
                ocsf_findings = det.ocsf_findings_count,
                "Stage 2 Detonation complete"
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
                airlock_cleanroom::scan_git_diff(&r_dir2, &base_c, &sha_c2)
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
            let os_dir = openshell_dir_c.clone();
            let sha_c3 = pr.head_sha.clone();
            let l_db2 = ledger_db_c.clone();
            let prov = tokio::task::spawn_blocking(move || {
                prover::prove_sovereign_policy(&os_dir, pr_num, &sha_c3, &l_db2)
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
                "Parallel pre-flight done; awaiting commit turn",
                None,
            );

            Ok::<PreflightResult, anyhow::Error>(PreflightResult {
                pr,
                intent: stripped.intent,
                det_exit_code: det.exit_code,
                ocsf_findings_count: det.ocsf_findings_count,
                cleanroom_passed: cr.passed,
                prover_verdict: prov.verdict,
            })
        }));
    }

    // Collect all parallel results in PR number order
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
        let preflight_healthy = item.det_exit_code == 0
            && item.ocsf_findings_count == 0
            && item.cleanroom_passed
            && item.prover_verdict == "within_boundary";

        // Only rebase healthy PRs whose base has moved forward (tainted/contaminated PRs go straight to gate DENY!)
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
                let (new_sha, had_conflict) =
                    rebase_pr_onto_main(&repo_dir, &item.pr, &item.intent, &llm)
                        .await
                        .with_context(|| format!("rebase failed for PR #{}", item.pr.number))?;
                item.pr.head_sha = new_sha.clone();
                let _ = http
                    .post(format!(
                        "{github_url}/repos/{repo}/pulls/{}/update-head",
                        item.pr.number
                    ))
                    .json(&json!({"head_sha": new_sha}))
                    .send()
                    .await;
                info!(pr = item.pr.number, new_sha = %item.pr.head_sha, had_conflict, "Rebased PR onto main; re-detonating");

                // Mandatory fresh Stage 2 + Stage 3 + Prover on the newly resolved SHA
                update_row(
                    &shared,
                    item.pr.number,
                    "Stage 3->2",
                    "RE-DETONATING",
                    if had_conflict {
                        "Conflict resolved by DeepSeek; fresh detonation"
                    } else {
                        "Rebased cleanly; fresh detonation"
                    },
                    Some(&item.pr.head_sha),
                );
                let r_dir = repo_dir.clone();
                let sha_c = item.pr.head_sha.clone();
                let pr_num = item.pr.number;
                let l_db = ledger_db.clone();
                let o_jsonl = ocsf_jsonl.clone();
                let det = tokio::task::spawn_blocking(move || {
                    detonator::detonate_commit(&r_dir, &sha_c, pr_num, &l_db, &o_jsonl)
                })
                .await??;
                item.det_exit_code = det.exit_code;
                item.ocsf_findings_count = det.ocsf_findings_count;

                let cr = airlock_cleanroom::scan_git_diff(&repo_dir, &current_main, &item.pr.head_sha)?;
                Ledger::open(&ledger_db)?.record_cleanroom(
                    &item.pr.head_sha,
                    item.pr.number,
                    cr.passed,
                    &cr.violations,
                )?;
                item.cleanroom_passed = cr.passed;

                let prov = prover::prove_sovereign_policy(
                    &openshell_dir,
                    item.pr.number,
                    &item.pr.head_sha,
                    &ledger_db,
                )?;
                item.prover_verdict = prov.verdict;
            }
        }

        // Stage 4b: Sovereign Merger LLM summary + Wire-Gated PUT /merge
        let decision = llm
            .sovereign_merge_decision(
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
                        "Detonator exit={} OCSF findings={}",
                        item.det_exit_code, item.ocsf_findings_count
                    ),
                    format!("Clean-Room passed={}", item.cleanroom_passed),
                    format!("openshell-prover verdict={}", item.prover_verdict),
                ],
            });

        if automerge {
            let merge_resp = http
                .put(format!(
                    "{github_url}/repos/{repo}/pulls/{}/merge",
                    item.pr.number
                ))
                .header("Authorization", "Bearer provider_injected_github_airlock_token")
                .json(&json!({
                    "sha": item.pr.head_sha,
                    "commit_title": format!("Merge PR #{} via CleanRoom Airlock", item.pr.number),
                }))
                .send()
                .await?;

            if merge_resp.status().is_success() {
                let comment_body = format!(
                    "### CleanRoom Airlock: MERGED\n- {}\n- SHA: `{}`\n- Prover: `{}`",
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
                    "airlock-gate ALLOW -> merged into main",
                    None,
                );
                info!(pr = item.pr.number, "PR MERGED via airlock-gate ALLOW");
            } else {
                let status_code = merge_resp.status().as_u16();
                let err_body: serde_json::Value = merge_resp.json().await.unwrap_or_default();
                let reason_code = err_body
                    .get("reason_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("airlock_gate_denied");

                let (label, row_status) = if item.ocsf_findings_count > 0 {
                    ("airlock:hostile", "EVICTED (hostile)")
                } else {
                    ("airlock:quarantined", "QUARANTINED")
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
                    "### CleanRoom Airlock: BLOCKED ({status_code} DENY)\n- Wire gate verdict: `{reason_code}`\n- Label applied: `{label}`\n- {}",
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
                    &format!("airlock-gate 403 DENY ({reason_code}) -> {label}"),
                    None,
                );
                warn!(
                    pr = item.pr.number,
                    status = status_code,
                    reason_code = %reason_code,
                    label = %label,
                    "PR BLOCKED by airlock-gate"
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
            model,
            github_url,
            repo_dir,
            ledger_db,
            ocsf_jsonl,
            openshell_dir,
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
                    model,
                    github_url,
                    repo_dir,
                    ledger_db,
                    ocsf_jsonl,
                    openshell_dir,
                    shared.clone(),
                )
                .await?;
                let st = shared.lock().unwrap();
                println!("\n=== CleanRoom Airlock Final Train Summary ===");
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
                    let _ = run_merge_train(
                        repo,
                        automerge,
                        max_llm_concurrency,
                        model,
                        github_url,
                        repo_dir,
                        ledger_bg,
                        ocsf_bg,
                        openshell_dir,
                        shared_bg,
                    )
                    .await;
                });
                tui::run_tui_loop(shared, ledger_db, ocsf_jsonl)?;
                handle.abort();
            }
        }
    }
    Ok(())
}
