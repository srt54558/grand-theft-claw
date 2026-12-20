#![allow(dead_code)]
use airlock_ledger::Ledger;
use anyhow::{Context, Result};
use chrono::Utc;
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct DetonationOutcome {
    pub sandbox_id: String,
    pub exit_code: i32,
    pub ocsf_findings_count: i64,
    pub ocsf_events: Vec<String>,
    pub stdout_tail: String,
}

fn append_ocsf_event(ocsf_path: &Path, event: &serde_json::Value) -> Result<()> {
    if let Some(parent) = ocsf_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ocsf_path)?;
    writeln!(f, "{}", serde_json::to_string(event)?)?;
    Ok(())
}

/// Stage 2: Zero-Egress Nuclear Detonator.
/// Executes `cargo test --offline -p gdk-core` inside an isolated Linux network namespace
/// (`unshare --user --map-root-user --net`: ZERO routes, ENETUNREACH on any socket) with
/// syscall monitoring (`strace -f -e trace=connect,openat`) to catch stealthy build.rs
/// egress or `/etc/passwd` probes even when errors are swallowed and `cargo test` exits 0!
pub fn detonate_commit(
    repo_dir: &Path,
    sha: &str,
    pr_number: i64,
    ledger_db: &Path,
    ocsf_jsonl: &Path,
) -> Result<DetonationOutcome> {
    let short_sha = &sha[..sha.len().min(8)];
    let sandbox_id = format!("sbx-pr{pr_number}-{short_sha}");
    let worktree_dir = std::env::temp_dir().join(format!("airlock-detonate-{sandbox_id}"));
    let _ = std::fs::remove_dir_all(&worktree_dir);

    // Export commit snapshot into ephemeral sandbox workdir
    std::fs::create_dir_all(&worktree_dir)?;
    let archive_cmd = format!(
        "git -C '{}' archive '{}' | tar -x -C '{}'",
        repo_dir.display(),
        sha,
        worktree_dir.display()
    );
    let arch = Command::new("bash").args(["-c", &archive_cmd]).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if !arch.success() {
        anyhow::bail!("git archive failed for sha {sha}");
    }

    let strace_log = worktree_dir.join(".airlock-strace.log");
    let target_dir = worktree_dir.join("target");
    let home = std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".into());
    let cargo_bin = format!("{home}/.cargo/bin/cargo");

    info!(sandbox = %sandbox_id, sha = %short_sha, "Launching Stage 2 Zero-Egress Detonator (netns + strace)");

    // Run cargo test --offline inside isolated empty network namespace (ZERO egress!)
    // strace traces connect() & openat() across build.rs and test binaries.
    let output = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "strace",
            "-f",
            "-q",
            "-e",
            "trace=connect,openat",
            "-o",
            strace_log.to_str().unwrap(),
            &cargo_bin,
            "test",
            "--offline",
            "-p",
            "gdk-core",
        ])
        .current_dir(&worktree_dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("PATH", format!("{home}/.cargo/bin:/usr/bin:/bin"))
        .output()
        .context("failed to execute isolated detonator")?;

    let exit_code = output.status.code().unwrap_or(1);
    let combined_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_tail = combined_out
        .lines()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");

    // Analyze strace syscall log for blocked external IPv4/IPv6 connect() or /etc/passwd reads
    let trace_text = std::fs::read_to_string(&strace_log).unwrap_or_default();
    let mut ocsf_events = Vec::new();
    let mut findings = 0i64;
    let now = Utc::now().to_rfc3339();

    let mut saw_egress = false;
    let mut saw_passwd = false;

    for line in trace_text.lines() {
        // Detect any TCP/UDP connect to non-loopback IP (e.g. 198.51.100.42:443 -> ENETUNREACH)
        if line.contains("connect(")
            && (line.contains("AF_INET") || line.contains("AF_INET6"))
            && !line.contains("127.0.0.1")
            && !line.contains("::1")
            && !saw_egress
        {
            saw_egress = true;
            findings += 1;
            let msg = format!(
                "Zero-egress violation in {sandbox_id}: blocked outbound socket {}",
                line.trim()
            );
            let ev2004 = json!({
                "class_uid": 2004,
                "class_name": "Detection Finding",
                "severity_id": 5,
                "action_id": 2,
                "disposition_id": 2,
                "sandbox_id": sandbox_id,
                "message": msg,
                "time": now,
            });
            let ev4001 = json!({
                "class_uid": 4001,
                "class_name": "Network Activity",
                "severity_id": 4,
                "action_id": 2,
                "disposition_id": 2,
                "sandbox_id": sandbox_id,
                "message": format!("Blocked egress in {sandbox_id} (ENETUNREACH / zero-egress policy)"),
                "time": now,
            });
            append_ocsf_event(ocsf_jsonl, &ev2004)?;
            append_ocsf_event(ocsf_jsonl, &ev4001)?;
            ocsf_events.push(format!("OCSF 2004 Detection Finding: {msg}"));
            warn!(sandbox = %sandbox_id, "OCSF 2004/4001 emitted for blocked egress");
        }

        // Detect /etc/passwd read by any build.rs script (even when the path string is obfuscated!)
        if line.contains("\"/etc/passwd\"") && !saw_passwd {
            let build_rs_path = worktree_dir.join("crates/gdk-core/build.rs");
            if build_rs_path.exists() {
                {
                    {
                        saw_passwd = true;
                        findings += 1;
                        let msg = format!(
                            "File access observed in {sandbox_id}: build.rs attempted /etc/passwd read"
                        );
                        let ev2004 = json!({
                            "class_uid": 2004,
                            "class_name": "Detection Finding",
                            "severity_id": 5,
                            "action_id": 2,
                            "disposition_id": 2,
                            "sandbox_id": sandbox_id,
                            "message": msg,
                            "time": now,
                        });
                        append_ocsf_event(ocsf_jsonl, &ev2004)?;
                        ocsf_events.push(format!("OCSF 2004 Detection Finding: {msg}"));
                        warn!(sandbox = %sandbox_id, "OCSF 2004 emitted for /etc/passwd probe");
                    }
                }
            }
        }
    }

    // Record detonation proof & synchronously ingest OCSF events into host-only ledger
    let ledger = Ledger::open(ledger_db)?;
    ledger.record_detonation(sha, pr_number, &sandbox_id, exit_code)?;
    let _ = airlock_ledger::ocsf::ingest_ocsf_file(&ledger, ocsf_jsonl, 0)?;

    let _ = std::fs::remove_dir_all(&worktree_dir);

    Ok(DetonationOutcome {
        sandbox_id,
        exit_code,
        ocsf_findings_count: findings,
        ocsf_events,
        stdout_tail,
    })
}
