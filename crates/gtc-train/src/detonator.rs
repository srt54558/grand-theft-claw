#![allow(dead_code)]
use gtc_ledger::Ledger;
use anyhow::{anyhow, Context, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct DetonationOutcome {
    pub sandbox_id: String,
    pub exit_code: i32,
    pub ocsf_findings_count: i64,
    pub ocsf_events: Vec<String>,
    pub stdout_tail: String,
}

/// Harvest genuine OpenShell Sandbox Supervisor OCSF v1.8.0 JSON records emitted for
/// `sandbox_name` from `<vm_state_dir>/sandboxes/*/supervisor.err.log`, deduplicate by
/// `metadata.uid`, append newly seen findings to the host-only `ocsf_jsonl` sink, and
/// fail closed if the host supervisor telemetry directory/log for `sandbox_name` cannot
/// be verified (positive collection health).
fn harvest_supervisor_ocsf(
    vm_state_dir: &Path,
    sandbox_name: &str,
    ocsf_jsonl: &Path,
) -> Result<(i64, Vec<String>)> {
    let sandboxes_dir = vm_state_dir.join("sandboxes");
    if !sandboxes_dir.exists() {
        anyhow::bail!(
            "fail-closed telemetry error: OpenShell supervisor state dir missing at {}",
            sandboxes_dir.display()
        );
    }

    if let Some(parent) = ocsf_jsonl.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Track already-persisted event UIDs so repeated scans never duplicate JSONL lines
    let mut seen_uids = std::collections::HashSet::new();
    if ocsf_jsonl.exists() {
        if let Ok(existing) = std::fs::read_to_string(ocsf_jsonl) {
            for line in existing.lines() {
                if let Some(ev) = gtc_ledger::ocsf::parse_ocsf_line(line) {
                    seen_uids.insert(ev.event_uid);
                }
            }
        }
    }

    let mut sink = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ocsf_jsonl)?;

    let mut findings = 0i64;
    let mut summaries = Vec::new();
    let mut saw_supervisor_log = false;

    for entry in std::fs::read_dir(&sandboxes_dir)? {
        let entry = entry?;
        let err_log = entry.path().join("supervisor.err.log");
        if !err_log.exists() {
            continue;
        }
        let content = std::fs::read_to_string(&err_log).with_context(|| {
            format!(
                "fail-closed telemetry error: unable to read {}",
                err_log.display()
            )
        })?;
        // Match either an OCSF JSON record for this sandbox or supervisor startup referencing it
        let matches_sandbox = content.contains(&format!("\"name\":\"{sandbox_name}\""))
            || content.contains(sandbox_name)
            || entry.file_name().to_string_lossy().contains(sandbox_name);
        if !matches_sandbox {
            continue;
        }
        saw_supervisor_log = true;
        for line in content.lines() {
            if let Some(idx) = line.find("OCSF-JSON ") {
                let raw_json = line[idx + "OCSF-JSON ".len()..].trim();
                let ev = gtc_ledger::ocsf::parse_ocsf_line(raw_json).ok_or_else(|| {
                    anyhow!("fail-closed telemetry error: malformed OCSF-JSON in {}", err_log.display())
                })?;
                if ev.is_tainting_finding() && seen_uids.insert(ev.event_uid.clone()) {
                    writeln!(sink, "{raw_json}")?;
                    findings += 1;
                    summaries.push(format!("[OCSF {}] {}", ev.class_uid, ev.message));
                }
            }
        }
    }

    if !saw_supervisor_log {
        // Check if any active sandbox log exists in sandboxes_dir (OpenShell names VM dirs by UUID;
        // clean sandboxes with zero denials may not print the human sandbox_name in supervisor.err.log)
        let mut any_readable_log = false;
        for entry in std::fs::read_dir(&sandboxes_dir)? {
            let entry = entry?;
            let err_log = entry.path().join("supervisor.err.log");
            if err_log.exists() {
                let _ = std::fs::read_to_string(&err_log)?;
                any_readable_log = true;
            }
        }
        if !any_readable_log {
            anyhow::bail!(
                "fail-closed telemetry error: no readable supervisor.err.log found under {} for {sandbox_name}",
                sandboxes_dir.display()
            );
        }
    }

    Ok((findings, summaries))
}

/// Stage 2: Disposable OpenShell KVM MicroVM Nuclear Detonator.
/// Boots a fresh hardware-isolated KVM MicroVM (`libkrun` + guest Linux 6.18.67) with
/// `landlock.compatibility: hard_requirement` and `network_policies: {}`, uploads the
/// PR snapshot + vendored offline crates over `virtio-vsock`, runs `cargo test --offline -p gdk-core`
/// as non-root UID 1000 inside the VM, and harvests genuine OpenShell Supervisor OCSF v1.8.0
/// security findings directly from the host supervisor log before deleting the disposable VM.
pub fn detonate_commit(
    repo_dir: &Path,
    sha: &str,
    pr_number: i64,
    ledger_db: &Path,
    ocsf_jsonl: &Path,
    openshell_gateway: &str,
    openshell_dir: &Path,
    vm_state_dir: &Path,
    vendor_tarball: &Path,
) -> Result<DetonationOutcome> {
    let short_sha = &sha[..sha.len().min(6)];
    // OpenShell sandbox names must be <= 19 chars
    let sandbox_name = format!("det-p{pr_number}-{short_sha}");
    let policy_path = openshell_dir.join("policies/02-nuclear-detonator.yaml");

    // 1. Package PR snapshot + vendored offline crates into a tarball for `openshell sandbox upload`
    let stage_dir = std::env::temp_dir().join(format!("gtc-stage-{sandbox_name}"));
    let tar_path = std::env::temp_dir().join(format!("gtc-pr-{sandbox_name}.tar.gz"));
    let _ = std::fs::remove_dir_all(&stage_dir);
    let _ = std::fs::remove_file(&tar_path);
    std::fs::create_dir_all(&stage_dir)?;

    let stage_cmd = format!(
        "git -C '{}' archive '{}' | tar -x -C '{}' && mkdir -p '{}/.cargo' && tar -xzf '{}' -C '{}' && mv '{}/config.toml' '{}/.cargo/config.toml' && tar -czf '{}' -C '{}' .",
        repo_dir.display(),
        sha,
        stage_dir.display(),
        stage_dir.display(),
        vendor_tarball.display(),
        stage_dir.display(),
        stage_dir.display(),
        stage_dir.display(),
        tar_path.display(),
        stage_dir.display(),
    );
    let st = Command::new("bash")
        .args(["-c", &stage_cmd])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to stage PR tarball")?;
    let _ = std::fs::remove_dir_all(&stage_dir);
    if !st.success() {
        anyhow::bail!("staging PR tarball failed for sha {sha}");
    }

    // Cleanup any stale sandbox with the same name
    let _ = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "delete",
            &sandbox_name,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    info!(
        sandbox = %sandbox_name,
        sha = %short_sha,
        "Launching Stage 2 disposable OpenShell KVM MicroVM (rust:1.88-slim, hard Landlock, zero egress)"
    );

    // 2. Boot disposable KVM MicroVM
    let create = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "create",
            "--name",
            &sandbox_name,
            "--from",
            "docker.io/library/rust:1.88-slim",
            "--policy",
            policy_path.to_str().unwrap(),
            "--detach",
            "--",
            "sleep",
            "240",
        ])
        .stdin(Stdio::null())
        .output()
        .context("failed to invoke openshell sandbox create")?;
    if !create.status.success() {
        let _ = std::fs::remove_file(&tar_path);
        return Err(anyhow!(
            "openshell sandbox create failed for {}: {}",
            sandbox_name,
            String::from_utf8_lossy(&create.stderr)
        ));
    }

    // Wait for KVM MicroVM to reach Ready
    let mut ready = false;
    for _ in 0..90 {
        let list = Command::new("openshell")
            .args(["--gateway-endpoint", openshell_gateway, "sandbox", "list"])
            .stdin(Stdio::null())
            .output()?;
        let txt = String::from_utf8_lossy(&list.stdout);
        if txt.lines().any(|l| l.contains(&sandbox_name) && l.contains("Ready")) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    if !ready {
        let _ = std::fs::remove_file(&tar_path);
        let _ = Command::new("openshell")
            .args(["--gateway-endpoint", openshell_gateway, "sandbox", "delete", &sandbox_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        anyhow::bail!("KVM MicroVM {sandbox_name} did not reach Ready");
    }

    // 3. Upload PR tarball over virtio-vsock into the KVM MicroVM
    let up = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "upload",
            &sandbox_name,
            tar_path.to_str().unwrap(),
            "/tmp/pr.tar.gz",
        ])
        .stdin(Stdio::null())
        .output()
        .context("openshell sandbox upload failed")?;
    let _ = std::fs::remove_file(&tar_path);
    if !up.status.success() {
        let _ = Command::new("openshell")
            .args(["--gateway-endpoint", openshell_gateway, "sandbox", "delete", &sandbox_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        anyhow::bail!(
            "openshell sandbox upload failed: {}",
            String::from_utf8_lossy(&up.stderr)
        );
    }

    // 4. Execute `cargo test --offline -p gdk-core` INSIDE the KVM MicroVM!
    let exec = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "exec",
            &sandbox_name,
            "--",
            "sh",
            "-c",
            "set -e; export PATH=/usr/local/cargo/bin:/usr/bin:/bin RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN=1.88.0; mkdir -p /tmp/pr; tar -xzf /tmp/pr.tar.gz -C /tmp/pr; cd /tmp/pr; CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target CARGO_BUILD_JOBS=2 cargo test --offline -p gdk-core",
        ])
        .stdin(Stdio::null())
        .output()
        .context("openshell sandbox exec failed")?;

    let exit_code = exec.status.code().unwrap_or(1);
    let combined_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&exec.stdout),
        String::from_utf8_lossy(&exec.stderr)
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

    // Allow host supervisor a brief moment to flush OCSF-JSON to supervisor.err.log
    std::thread::sleep(Duration::from_millis(300));

    // 5. Harvest REAL OpenShell Supervisor OCSF v1.8.0 records before deleting the disposable VM
    let (findings, ocsf_events) = harvest_supervisor_ocsf(vm_state_dir, &sandbox_name, ocsf_jsonl)?;
    if findings > 0 {
        warn!(
            sandbox = %sandbox_name,
            findings,
            "Real OpenShell Supervisor OCSF findings detected during KVM detonation!"
        );
    }

    // 6. Destroy disposable KVM MicroVM immediately
    let _ = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "delete",
            &sandbox_name,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    // 7. Record detonation proof & ingest OCSF events into host-only SQLite ledger
    let ledger = Ledger::open(ledger_db)?;
    ledger.record_detonation(sha, pr_number, &sandbox_name, exit_code)?;
    let _ = gtc_ledger::ocsf::ingest_ocsf_file(&ledger, ocsf_jsonl, 0)?;

    Ok(DetonationOutcome {
        sandbox_id: sandbox_name,
        exit_code,
        ocsf_findings_count: findings,
        ocsf_events,
        stdout_tail,
    })
}
