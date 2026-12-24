#![allow(dead_code)]
use gtc_ledger::Ledger;
use anyhow::{anyhow, Context, Result};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tracing::{info, warn};

const TELEMETRY_START_CANARY_IP: &str = "192.0.2.1";
const TELEMETRY_END_CANARY_IP: &str = "192.0.2.2";
const TELEMETRY_CANARY_PORT: u64 = 9;

#[derive(Debug, Clone)]
pub struct DetonationOutcome {
    pub sandbox_id: String,
    pub exit_code: i32,
    pub ocsf_findings_count: i64,
    pub ocsf_events: Vec<String>,
    pub stdout_tail: String,
    pub telemetry_verified: bool,
    pub start_end_canaries_verified: bool,
}

fn looks_like_uuid(token: &str) -> bool {
    let t = token.trim();
    if t.len() == 36 {
        let parts: Vec<&str> = t.split('-').collect();
        return parts.len() == 5
            && parts[0].len() == 8
            && parts[1].len() == 4
            && parts[2].len() == 4
            && parts[3].len() == 4
            && parts[4].len() == 12
            && parts
                .iter()
                .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_uuid_from_value(v: &serde_json::Value) -> Option<String> {
    for ptr in [
        "/id",
        "/uid",
        "/sandbox_id",
        "/metadata/uid",
        "/sandbox/id",
        "/sandbox/uid",
        "/status/sandbox_id",
    ] {
        if let Some(s) = v.pointer(ptr).and_then(|val| val.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_sandbox_uuid_from_json(raw: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    extract_uuid_from_value(&v)
}

fn extract_sandbox_uuid_from_list_json(raw: &str, sandbox_name: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let items = v
        .as_array()
        .or_else(|| v.get("sandboxes").and_then(|s| s.as_array()))
        .or_else(|| v.get("items").and_then(|s| s.as_array()))?;
    for item in items {
        let name_matches = [
            item.pointer("/name"),
            item.pointer("/sandbox_name"),
            item.pointer("/metadata/name"),
        ]
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str())
        .any(|n| n == sandbox_name);
        if name_matches {
            if let Some(uid) = extract_uuid_from_value(item) {
                return Some(uid);
            }
        }
    }
    None
}

fn extract_sandbox_uuid_from_list(list_stdout: &str, sandbox_name: &str) -> Option<String> {
    for line in list_stdout.lines() {
        if !line.contains(sandbox_name) {
            continue;
        }
        for tok in line.split_whitespace() {
            let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '-');
            if looks_like_uuid(clean) {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Resolve the immutable guest UUID for `sandbox_name` from the OpenShell Gateway
/// after the sandbox reaches `Ready`.
fn fetch_sandbox_uuid(openshell_gateway: &str, sandbox_name: &str) -> Result<String> {
    // Primary: `openshell sandbox get <name> -o json`
    let get_out = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "get",
            sandbox_name,
            "-o",
            "json",
        ])
        .stdin(Stdio::null())
        .output();

    if let Ok(out) = get_out {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(uuid) = extract_sandbox_uuid_from_json(&stdout) {
                return Ok(uuid);
            }
        }
    }

    // Fallback 1: `openshell sandbox list -o json`
    let list_json_out = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "list",
            "-o",
            "json",
        ])
        .stdin(Stdio::null())
        .output();

    if let Ok(out) = list_json_out {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(uuid) = extract_sandbox_uuid_from_list_json(&stdout, sandbox_name) {
                return Ok(uuid);
            }
        }
    }

    // Fallback 2: tabular `openshell sandbox list`
    let list_out = Command::new("openshell")
        .args(["--gateway-endpoint", openshell_gateway, "sandbox", "list"])
        .stdin(Stdio::null())
        .output()
        .context("telemetry_unverified: failed to run openshell sandbox list for UUID lookup")?;

    if list_out.status.success() {
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        if let Some(uuid) = extract_sandbox_uuid_from_list(&stdout, sandbox_name) {
            return Ok(uuid);
        }
    }

    anyhow::bail!(
        "telemetry_unverified: unable to resolve exact immutable guest UUID for sandbox {sandbox_name}"
    )
}

/// Harvest genuine OpenShell Sandbox Supervisor OCSF v1.8.0 JSON records emitted for
/// `sandbox_name` directly from `<vm_state_dir>/sandboxes/<sandbox_uuid>/supervisor.err.log`,
/// deduplicate by `metadata.uid`, append newly seen findings to the host-only `ocsf_jsonl` sink,
/// and fail closed with `telemetry_unverified` if the exact guest's supervisor log cannot be
/// verified as existing, readable, and non-empty.
fn harvest_supervisor_ocsf(
    vm_state_dir: &Path,
    sandbox_name: &str,
    sandbox_uuid: &str,
    ocsf_jsonl: &Path,
) -> Result<(i64, Vec<String>)> {
    if sandbox_uuid.is_empty()
        || sandbox_uuid.contains('/')
        || sandbox_uuid.contains('\\')
        || sandbox_uuid.contains("..")
    {
        anyhow::bail!(
            "telemetry_unverified: invalid guest UUID '{}' for sandbox {sandbox_name}",
            sandbox_uuid
        );
    }

    let sandboxes_dir = vm_state_dir.join("sandboxes");
    if !sandboxes_dir.exists() {
        anyhow::bail!(
            "telemetry_unverified: OpenShell supervisor state dir missing at {}",
            sandboxes_dir.display()
        );
    }

    let guest_dir = sandboxes_dir.join(sandbox_uuid);
    let err_log = guest_dir.join("supervisor.err.log");
    if !guest_dir.is_dir() || !err_log.is_file() {
        anyhow::bail!(
            "telemetry_unverified: exact guest supervisor log missing at {} for sandbox {sandbox_name} (uuid={sandbox_uuid})",
            err_log.display()
        );
    }

    let content = std::fs::read_to_string(&err_log).with_context(|| {
        format!(
            "telemetry_unverified: unable to read exact guest supervisor log {}",
            err_log.display()
        )
    })?;

    if content.trim().is_empty() {
        anyhow::bail!(
            "telemetry_unverified: exact guest supervisor log at {} is empty for sandbox {sandbox_name} (uuid={sandbox_uuid})",
            err_log.display()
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
    let mut start_canary_seen = false;
    let mut end_canary_seen = false;

    for line in content.lines() {
        if let Some(idx) = line.find("OCSF-JSON ") {
            let raw_json = line[idx + "OCSF-JSON ".len()..].trim();
            let ev = gtc_ledger::ocsf::parse_ocsf_line(raw_json).ok_or_else(|| {
                anyhow!(
                    "telemetry_unverified: malformed OCSF-JSON in {}",
                    err_log.display()
                )
            })?;
            // Detect deliberate START (192.0.2.1:9) and END (192.0.2.2:9) liveness canaries
            // that prove OpenShell Supervisor actively intercepted & logged across the full build.
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) {
                let dst_ip = val
                    .pointer("/dst_endpoint/ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dst_port = val
                    .pointer("/dst_endpoint/port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if ev.class_uid == 4001 && ev.is_tainting_finding() && dst_port == TELEMETRY_CANARY_PORT {
                    if dst_ip == TELEMETRY_START_CANARY_IP {
                        start_canary_seen = true;
                        continue;
                    }
                    if dst_ip == TELEMETRY_END_CANARY_IP {
                        end_canary_seen = true;
                        continue;
                    }
                }
            }
            if ev.is_tainting_finding() && seen_uids.insert(ev.event_uid.clone()) {
                writeln!(sink, "{raw_json}")?;
                findings += 1;
                summaries.push(format!("[OCSF {}] {}", ev.class_uid, ev.message));
            }
        }
    }

    if !start_canary_seen || !end_canary_seen {
        anyhow::bail!(
            "telemetry_canary_missing: start_canary={} end_canary={} in {} for sandbox {sandbox_name} (uuid={sandbox_uuid})",
            start_canary_seen,
            end_canary_seen,
            err_log.display()
        );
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

    // 2b. Resolve exact immutable guest UUID so telemetry harvesting is bound to this guest only
    let sandbox_uuid = match fetch_sandbox_uuid(openshell_gateway, &sandbox_name) {
        Ok(uuid) => {
            info!(sandbox = %sandbox_name, uuid = %uuid, "Resolved exact immutable KVM guest UUID");
            uuid
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tar_path);
            let _ = Command::new("openshell")
                .args(["--gateway-endpoint", openshell_gateway, "sandbox", "delete", &sandbox_name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            return Err(e);
        }
    };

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

    // 4. Execute `cargo test --offline -p gdk-core` INSIDE the KVM MicroVM,
    // bracketed by START (192.0.2.1:9) and END (192.0.2.2:9) positive OCSF liveness canaries!
    let exec = Command::new("openshell")
        .args([
            "--gateway-endpoint",
            openshell_gateway,
            "sandbox",
            "exec",
            &sandbox_name,
            "--",
            "bash",
            "-c",
            "export PATH=/usr/local/cargo/bin:/usr/bin:/bin RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN=1.88.0; (exec 3<>/dev/tcp/192.0.2.1/9) 2>/dev/null || true; mkdir -p /tmp/pr; tar -xzf /tmp/pr.tar.gz -C /tmp/pr; cd /tmp/pr; rc=0; CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/tmp/target CARGO_BUILD_JOBS=2 cargo test --offline -p gdk-core || rc=$?; (exec 3<>/dev/tcp/192.0.2.2/9) 2>/dev/null || true; exit $rc",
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

    // 5. Harvest REAL OpenShell Supervisor OCSF v1.8.0 records directly from exact guest UUID log
    // before deleting the disposable VM. Always delete the disposable VM even on telemetry errors.
    let harvest_result =
        harvest_supervisor_ocsf(vm_state_dir, &sandbox_name, &sandbox_uuid, ocsf_jsonl);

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

    let (findings, ocsf_events) = harvest_result?;
    if findings > 0 {
        warn!(
            sandbox = %sandbox_name,
            uuid = %sandbox_uuid,
            findings,
            "Real OpenShell Supervisor OCSF findings detected during KVM detonation!"
        );
    }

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
        telemetry_verified: true,
        start_end_canaries_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gtc-detonator-{label}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extracts_uuid_from_all_supported_json_fields() {
        assert_eq!(
            extract_sandbox_uuid_from_json(r#"{"id":"11111111-2222-3333-4444-555555555555"}"#),
            Some("11111111-2222-3333-4444-555555555555".to_string())
        );
        assert_eq!(
            extract_sandbox_uuid_from_json(r#"{"uid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}"#),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string())
        );
        assert_eq!(
            extract_sandbox_uuid_from_json(r#"{"sandbox_id":"99999999-8888-7777-6666-555555555555"}"#),
            Some("99999999-8888-7777-6666-555555555555".to_string())
        );
        assert_eq!(
            extract_sandbox_uuid_from_json(
                r#"{"metadata":{"uid":"12345678-1234-1234-1234-1234567890ab"}}"#
            ),
            Some("12345678-1234-1234-1234-1234567890ab".to_string())
        );
    }

    #[test]
    fn extracts_uuid_from_tabular_sandbox_list() {
        let out = "NAME              ID                                    STATUS\ndet-p1-abc123     11111111-2222-3333-4444-555555555555  Ready\n";
        assert_eq!(
            extract_sandbox_uuid_from_list(out, "det-p1-abc123"),
            Some("11111111-2222-3333-4444-555555555555".to_string())
        );
    }

    #[test]
    fn harvest_fails_closed_when_only_sibling_sandbox_log_exists() {
        let vm_state = make_temp_dir("sibling-only");
        let sibling_dir = vm_state
            .join("sandboxes")
            .join("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::write(
            sibling_dir.join("supervisor.err.log"),
            "INFO supervisor started for sibling\n",
        )
        .unwrap();

        let ocsf_jsonl = vm_state.join("ocsf.jsonl");
        let err = harvest_supervisor_ocsf(
            &vm_state,
            "det-p1-target",
            "11111111-2222-3333-4444-555555555555",
            &ocsf_jsonl,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("telemetry_unverified"),
            "expected telemetry_unverified error, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&vm_state);
    }

    #[test]
    fn harvest_fails_closed_when_exact_guest_log_is_empty() {
        let vm_state = make_temp_dir("empty-log");
        let uuid = "11111111-2222-3333-4444-555555555555";
        let guest_dir = vm_state.join("sandboxes").join(uuid);
        std::fs::create_dir_all(&guest_dir).unwrap();
        std::fs::write(guest_dir.join("supervisor.err.log"), "   \n").unwrap();

        let ocsf_jsonl = vm_state.join("ocsf.jsonl");
        let err = harvest_supervisor_ocsf(&vm_state, "det-p1-empty", uuid, &ocsf_jsonl).unwrap_err();
        assert!(
            err.to_string().contains("telemetry_unverified"),
            "expected telemetry_unverified error, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&vm_state);
    }

    #[test]
    fn harvest_fails_closed_when_start_or_end_canary_missing() {
        let vm_state = make_temp_dir("missing-canary");
        let uuid = "33333333-4444-5555-6666-777777777777";
        let guest_dir = vm_state.join("sandboxes").join(uuid);
        std::fs::create_dir_all(&guest_dir).unwrap();
        // Only start canary present, end canary missing -> must fail closed!
        std::fs::write(
            guest_dir.join("supervisor.err.log"),
            "WARN OCSF-JSON {\"class_uid\":4001,\"action_id\":2,\"disposition_id\":2,\"dst_endpoint\":{\"ip\":\"192.0.2.1\",\"port\":9},\"metadata\":{\"uid\":\"start-1\"},\"device\":{\"container\":{\"name\":\"det-p1-miss\"}},\"message\":\"Blocked TCP\"}\n",
        )
        .unwrap();

        let ocsf_jsonl = vm_state.join("ocsf.jsonl");
        let err = harvest_supervisor_ocsf(&vm_state, "det-p1-miss", uuid, &ocsf_jsonl).unwrap_err();
        assert!(
            err.to_string().contains("telemetry_canary_missing"),
            "expected telemetry_canary_missing, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&vm_state);
    }

    #[test]
    fn harvest_succeeds_for_exact_guest_uuid_and_deduplicates_findings() {
        let vm_state = make_temp_dir("exact-ok");
        let uuid = "22222222-3333-4444-5555-666666666666";
        let guest_dir = vm_state.join("sandboxes").join(uuid);
        std::fs::create_dir_all(&guest_dir).unwrap();
        std::fs::write(
            guest_dir.join("supervisor.err.log"),
            concat!(
                "INFO supervisor booted\n",
                "WARN OCSF-JSON {\"class_uid\":4001,\"action_id\":2,\"disposition_id\":2,\"dst_endpoint\":{\"ip\":\"192.0.2.1\",\"port\":9},\"metadata\":{\"uid\":\"c-start\"},\"device\":{\"container\":{\"name\":\"det-p2-abc\"}},\"message\":\"Blocked TCP\"}\n",
                "WARN OCSF-JSON {\"class_uid\":4001,\"action_id\":2,\"disposition_id\":2,\"dst_endpoint\":{\"ip\":\"198.51.100.42\",\"port\":443},\"metadata\":{\"uid\":\"u-1\"},\"device\":{\"container\":{\"name\":\"det-p2-abc\"}},\"message\":\"Blocked TCP\"}\n",
                "WARN OCSF-JSON {\"class_uid\":4001,\"action_id\":2,\"disposition_id\":2,\"dst_endpoint\":{\"ip\":\"198.51.100.42\",\"port\":443},\"metadata\":{\"uid\":\"u-1\"},\"device\":{\"container\":{\"name\":\"det-p2-abc\"}},\"message\":\"Blocked TCP\"}\n",
                "WARN OCSF-JSON {\"class_uid\":4001,\"action_id\":2,\"disposition_id\":2,\"dst_endpoint\":{\"ip\":\"192.0.2.2\",\"port\":9},\"metadata\":{\"uid\":\"c-end\"},\"device\":{\"container\":{\"name\":\"det-p2-abc\"}},\"message\":\"Blocked TCP\"}\n"
            ),
        )
        .unwrap();

        let ocsf_jsonl = vm_state.join("ocsf.jsonl");
        let (count, events) =
            harvest_supervisor_ocsf(&vm_state, "det-p2-abc", uuid, &ocsf_jsonl).unwrap();
        assert_eq!(count, 1);
        assert_eq!(events.len(), 1);
        let _ = std::fs::remove_dir_all(&vm_state);
    }
}
