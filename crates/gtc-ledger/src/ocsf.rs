use crate::Ledger;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

/// OCSF v1.8.0 security telemetry event subset emitted by OpenShell Gateway & Sandbox Supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfEvent {
    #[serde(default)]
    pub event_uid: String,
    pub class_uid: u32,
    #[serde(default)]
    pub class_name: String,
    #[serde(default)]
    pub severity_id: u32,
    #[serde(default)]
    pub action_id: u32,
    #[serde(default)]
    pub disposition_id: u32,
    #[serde(default)]
    pub sandbox_id: String,
    #[serde(default)]
    pub sandbox_name: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub time: String,
}

impl OcsfEvent {
    /// Returns true if this OCSF event represents a security violation that must taint the SHA.
    /// - class_uid == 2004: Detection Finding (always a finding)
    /// - class_uid == 4001: Network Activity (taints when blocked: action_id == 2 || disposition_id == 2)
    /// - class_uid == 4002: HTTP Activity (taints when blocked: action_id == 2 || disposition_id == 2)
    /// - class_uid == 1007: Process Activity (taints when blocked: action_id == 2 || disposition_id == 2)
    pub fn is_tainting_finding(&self) -> bool {
        match self.class_uid {
            2004 => true,
            4001 | 4002 | 1007 => self.action_id == 2 || self.disposition_id == 2,
            _ => false,
        }
    }
}

/// Extract an OcsfEvent from either a raw JSONL line or an OpenShell supervisor
/// `... OCSF-JSON {...}` line. Supports OpenShell v0.1.13 OCSF v1.8.0 paths:
/// - `device.container.uid` / `device.container.name` (OpenShell Sandbox Supervisor)
/// - `unmapped.sandbox_id` / `unmapped.sandbox_name` (OpenShell Gateway)
/// - top-level `sandbox_id`
pub fn parse_ocsf_line(line: &str) -> Option<OcsfEvent> {
    let json_slice = if let Some(idx) = line.find("OCSF-JSON ") {
        &line[idx + "OCSF-JSON ".len()..]
    } else {
        line
    };
    let v: Value = serde_json::from_str(json_slice.trim()).ok()?;
    let class_uid = v.get("class_uid")?.as_u64()? as u32;
    let class_name = v
        .get("class_name")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let severity_id = v.get("severity_id").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
    let action_id = v.get("action_id").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
    let disposition_id = v
        .get("disposition_id")
        .and_then(|n| n.as_u64())
        .unwrap_or(0) as u32;
    let sandbox_name = v
        .pointer("/device/container/name")
        .and_then(|s| s.as_str())
        .or_else(|| v.pointer("/unmapped/sandbox_name").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let sandbox_id = v
        .get("sandbox_id")
        .and_then(|s| s.as_str())
        .or_else(|| v.pointer("/device/container/name").and_then(|s| s.as_str()))
        .or_else(|| v.pointer("/device/container/uid").and_then(|s| s.as_str()))
        .or_else(|| v.pointer("/unmapped/sandbox_id").and_then(|s| s.as_str()))
        .or_else(|| v.pointer("/container/uid").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let message = v
        .get("message")
        .and_then(|s| s.as_str())
        .or_else(|| v.pointer("/finding_info/title").and_then(|s| s.as_str()))
        .unwrap_or("")
        .to_string();
    let time = v
        .get("time")
        .map(|t| t.to_string())
        .unwrap_or_default();
    let event_uid = v
        .pointer("/metadata/uid")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{sandbox_id}:{class_uid}:{time}:{message}"));

    Some(OcsfEvent {
        event_uid,
        class_uid,
        class_name,
        severity_id,
        action_id,
        disposition_id,
        sandbox_id,
        sandbox_name,
        message,
        time,
    })
}

/// Synchronously ingest all new lines from an OCSF JSONL file starting at `offset`,
/// returning the updated byte offset and count of tainting findings applied.
pub fn ingest_ocsf_file(ledger: &Ledger, path: &Path, offset: u64) -> Result<(u64, u64)> {
    if !path.exists() {
        return Ok((offset, 0));
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let start = if len < offset { 0 } else { offset };
    file.seek(SeekFrom::Start(start))?;

    let mut reader = BufReader::new(file);
    let mut pos = start;
    let mut findings = 0u64;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(ev) = parse_ocsf_line(trimmed) {
            if ev.is_tainting_finding() && !ev.sandbox_id.is_empty() {
                let summary = format!("[OCSF {}] {}", ev.class_uid, ev.message);
                if ledger.record_ocsf_finding_with_uid(
                    &ev.event_uid,
                    &ev.sandbox_id,
                    ev.class_uid,
                    &summary,
                )? {
                    findings += 1;
                }
                if !ev.sandbox_name.is_empty() && ev.sandbox_name != ev.sandbox_id {
                    let name_uid = format!("{}#name:{}", ev.event_uid, ev.sandbox_name);
                    let _ = ledger.record_ocsf_finding_with_uid(
                        &name_uid,
                        &ev.sandbox_name,
                        ev.class_uid,
                        &summary,
                    )?;
                }
            }
        }
    }
    Ok((pos, findings))
}

/// Continuously tail `/var/lib/gtc/ocsf-events.jsonl` in the background.
pub async fn spawn_ocsf_tailer(db_path: PathBuf, ocsf_path: PathBuf) {
    tokio::spawn(async move {
        let mut offset = 0u64;
        loop {
            match Ledger::open(&db_path) {
                Ok(ledger) => match ingest_ocsf_file(&ledger, &ocsf_path, offset) {
                    Ok((new_offset, count)) => {
                        if count > 0 {
                            info!(findings = count, "OCSF tailer tainted sandbox(es) in ledger");
                        }
                        offset = new_offset;
                    }
                    Err(e) => warn!(error = %e, "OCSF tailer read error"),
                },
                Err(e) => warn!(error = %e, "OCSF tailer ledger open error"),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn ocsf_burst_1000_lines_zero_dropped_taints_and_exact_uid_dedup() {
        let ledger = Ledger::open_in_memory().unwrap();
        let sha = "1111222233334444555566667777888899990000";
        let sandbox_name = "det-p2-burst";
        ledger.record_detonation(sha, 2, sandbox_name, 0).unwrap();
        ledger.record_cleanroom(sha, 2, true, &[]).unwrap();
        ledger
            .record_prover(sha, 2, "within_boundary", "hash-burst", "")
            .unwrap();

        let tmp_path = std::env::temp_dir().join(format!(
            "gtc-ocsf-burst-{}-{}.jsonl",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));

        let mut lines_written = 0usize;
        {
            let mut f = File::create(&tmp_path).unwrap();

            // 600 allowed/info OCSF events (must NOT taint)
            for i in 0..600 {
                let class_uid = if i % 2 == 0 { 4001 } else { 1007 };
                writeln!(
                    f,
                    r#"{{"class_uid":{},"action_id":1,"disposition_id":1,"metadata":{{"uid":"uid-allow-{:04}"}},"device":{{"container":{{"name":"{}"}}}},"message":"Allowed activity #{}"}}"#,
                    class_uid, i, sandbox_name, i
                )
                .unwrap();
                lines_written += 1;
            }

            // 250 unique 4001 denial events (all 250 MUST be recorded as taints)
            for i in 0..250 {
                let prefix = if i % 3 == 0 {
                    "2026-12-24T00:00:00Z WARN supervisor OCSF-JSON "
                } else {
                    ""
                };
                writeln!(
                    f,
                    r#"{}{{"class_uid":4001,"action_id":2,"disposition_id":2,"metadata":{{"uid":"uid-deny-{:04}"}},"device":{{"container":{{"name":"{}"}}}},"message":"Blocked egress #{} to 198.51.100.42:443"}}"#,
                    prefix, i, sandbox_name, i
                )
                .unwrap();
                lines_written += 1;
            }

            // 150 duplicate 4001 denial events reusing existing metadata.uid (all 150 MUST be deduplicated)
            for i in 0..150 {
                let prefix = if i % 2 == 0 {
                    "2026-12-24T00:00:01Z WARN supervisor OCSF-JSON "
                } else {
                    ""
                };
                writeln!(
                    f,
                    r#"{}{{"class_uid":4001,"action_id":2,"disposition_id":2,"metadata":{{"uid":"uid-deny-{:04}"}},"device":{{"container":{{"name":"{}"}}}},"message":"Blocked egress #{} duplicate"}}"#,
                    prefix, i, sandbox_name, i
                )
                .unwrap();
                lines_written += 1;
            }
        }

        assert_eq!(lines_written, 1000, "test burst must contain exactly 1,000 lines");

        let (end_offset, findings) = ingest_ocsf_file(&ledger, &tmp_path, 0).unwrap();
        assert!(end_offset > 0);
        assert_eq!(
            findings, 250,
            "expected all 250 unique 4001 denials with zero dropped taints and 150 duplicates deduplicated"
        );

        // Re-ingesting the same file from offset 0 must record 0 new findings
        let (_, replay_findings) = ingest_ocsf_file(&ledger, &tmp_path, 0).unwrap();
        assert_eq!(replay_findings, 0, "replayed burst must be fully deduplicated by metadata.uid");

        let att = ledger.verify_merge_attestation(sha, 2).unwrap();
        assert!(!att.allowed);
        assert_eq!(att.reason_code, "ocsf_security_taint");
        assert_eq!(att.detonation.unwrap().ocsf_findings_count, 250);

        let _ = std::fs::remove_file(&tmp_path);
    }
}
