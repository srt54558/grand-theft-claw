pub mod ocsf;

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetonationProof {
    pub sha: String,
    pub pr_number: i64,
    pub sandbox_id: String,
    pub exit_code: i32,
    pub ocsf_findings_count: i64,
    pub ocsf_summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanroomProof {
    pub sha: String,
    pub pr_number: i64,
    pub passed: bool,
    pub violations_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverProof {
    pub sha: String,
    pub pr_number: i64,
    pub verdict: String,
    pub policy_hash: String,
    pub counterexample_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateVerdictRecord {
    pub id: i64,
    pub pr_number: i64,
    pub sha: String,
    pub direction: String,
    pub verdict: String,
    pub reason_code: String,
    pub reason: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeAttestation {
    pub allowed: bool,
    pub reason_code: String,
    pub reason: String,
    pub detonation: Option<DetonationProof>,
    pub cleanroom: Option<CleanroomProof>,
    pub prover: Option<ProverProof>,
}

pub struct Ledger {
    conn: Connection,
}

impl Ledger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open ledger db at {}", path.display()))?;

        #[cfg(unix)]
        if path.exists() {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let ledger = Self { conn };
        ledger.init_schema()?;
        Ok(ledger)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let ledger = Self { conn };
        ledger.init_schema()?;
        Ok(ledger)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS detonation_proofs (
                sha TEXT PRIMARY KEY,
                pr_number INTEGER NOT NULL,
                sandbox_id TEXT NOT NULL,
                exit_code INTEGER NOT NULL,
                ocsf_findings_count INTEGER NOT NULL DEFAULT 0,
                ocsf_summary TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_detonation_sandbox ON detonation_proofs(sandbox_id);

            CREATE TABLE IF NOT EXISTS ocsf_taints (
                event_uid TEXT UNIQUE,
                sandbox_id TEXT NOT NULL,
                class_uid INTEGER NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ocsf_taints_sandbox ON ocsf_taints(sandbox_id);

            CREATE TABLE IF NOT EXISTS cleanroom_proofs (
                sha TEXT PRIMARY KEY,
                pr_number INTEGER NOT NULL,
                passed INTEGER NOT NULL,
                violations_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS prover_proofs (
                sha TEXT PRIMARY KEY,
                pr_number INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                counterexample_json TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );


            CREATE TABLE IF NOT EXISTS honeypot_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pr_number INTEGER NOT NULL,
                sha TEXT NOT NULL,
                route TEXT NOT NULL,
                payload_snippet TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gate_verdicts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pr_number INTEGER NOT NULL,
                sha TEXT NOT NULL,
                direction TEXT NOT NULL,
                verdict TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    /// Register a detonation run before or after execution. Any prior OCSF taints
    /// recorded for `sandbox_id` are automatically folded into `ocsf_findings_count`.
    pub fn record_detonation(
        &self,
        sha: &str,
        pr_number: i64,
        sandbox_id: &str,
        exit_code: i32,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let (taint_count, taint_summary): (i64, String) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(GROUP_CONCAT(summary, ' | '), '') FROM ocsf_taints WHERE sandbox_id = ?1",
            params![sandbox_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        self.conn.execute(
            "INSERT INTO detonation_proofs (sha, pr_number, sandbox_id, exit_code, ocsf_findings_count, ocsf_summary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(sha) DO UPDATE SET
               pr_number = excluded.pr_number,
               sandbox_id = excluded.sandbox_id,
               exit_code = excluded.exit_code,
               ocsf_findings_count = MAX(detonation_proofs.ocsf_findings_count, excluded.ocsf_findings_count),
               ocsf_summary = CASE WHEN excluded.ocsf_summary != '' THEN excluded.ocsf_summary ELSE detonation_proofs.ocsf_summary END,
               created_at = excluded.created_at",
            params![sha, pr_number, sandbox_id, exit_code, taint_count, taint_summary, now],
        )?;
        Ok(())
    }

    /// Record an OCSF security finding for `sandbox_id`, deduplicated by `event_uid`
    /// (`metadata.uid` from OpenShell Sandbox Supervisor). Returns `true` if newly inserted.
    pub fn record_ocsf_finding_with_uid(
        &self,
        event_uid: &str,
        sandbox_id: &str,
        class_uid: u32,
        summary: &str,
    ) -> Result<bool> {
        let now = Utc::now().to_rfc3339();
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO ocsf_taints (event_uid, sandbox_id, class_uid, summary, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![event_uid, sandbox_id, class_uid as i64, summary, now],
        )?;
        if inserted == 0 {
            return Ok(false);
        }
        self.conn.execute(
            "UPDATE detonation_proofs
             SET ocsf_findings_count = ocsf_findings_count + 1,
                 ocsf_summary = CASE WHEN ocsf_summary = '' THEN ?2 ELSE ocsf_summary || ' | ' || ?2 END
             WHERE sandbox_id = ?1",
            params![sandbox_id, summary],
        )?;
        Ok(true)
    }

    /// Record an OCSF security finding for `sandbox_id`. Permanently taints any
    /// detonation_proof associated with that sandbox_id (now or recorded later).
    pub fn record_ocsf_finding(
        &self,
        sandbox_id: &str,
        class_uid: u32,
        summary: &str,
    ) -> Result<()> {
        let uid = format!(
            "manual:{sandbox_id}:{class_uid}:{}:{}",
            Utc::now().timestamp_nanos_opt().unwrap_or_default(),
            summary
        );
        let _ = self.record_ocsf_finding_with_uid(&uid, sandbox_id, class_uid, summary)?;
        Ok(())
    }

    pub fn record_cleanroom(
        &self,
        sha: &str,
        pr_number: i64,
        passed: bool,
        violations: &[String],
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let violations_json = serde_json::to_string(violations)?;
        self.conn.execute(
            "INSERT INTO cleanroom_proofs (sha, pr_number, passed, violations_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(sha) DO UPDATE SET
               pr_number = excluded.pr_number,
               passed = excluded.passed,
               violations_json = excluded.violations_json,
               created_at = excluded.created_at",
            params![sha, pr_number, if passed { 1 } else { 0 }, violations_json, now],
        )?;
        Ok(())
    }

    pub fn record_prover(
        &self,
        sha: &str,
        pr_number: i64,
        verdict: &str,
        policy_hash: &str,
        counterexample_json: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO prover_proofs (sha, pr_number, verdict, policy_hash, counterexample_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(sha) DO UPDATE SET
               pr_number = excluded.pr_number,
               verdict = excluded.verdict,
               policy_hash = excluded.policy_hash,
               counterexample_json = excluded.counterexample_json,
               created_at = excluded.created_at",
            params![sha, pr_number, verdict, policy_hash, counterexample_json, now],
        )?;
        Ok(())
    }

    pub fn record_gate_verdict(
        &self,
        pr_number: i64,
        sha: &str,
        direction: &str,
        verdict: &str,
        reason_code: &str,
        reason: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO gate_verdicts (pr_number, sha, direction, verdict, reason_code, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![pr_number, sha, direction, verdict, reason_code, reason, now],
        )?;
        Ok(())
    }

    pub fn recent_gate_verdicts(&self, limit: usize) -> Result<Vec<GateVerdictRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, pr_number, sha, direction, verdict, reason_code, reason, created_at
             FROM gate_verdicts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok(GateVerdictRecord {
                    id: r.get(0)?,
                    pr_number: r.get(1)?,
                    sha: r.get(2)?,
                    direction: r.get(3)?,
                    verdict: r.get(4)?,
                    reason_code: r.get(5)?,
                    reason: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }


    /// Record a honeypot tripwire hit: logs forensic evidence, records HONEYPOT_TRAP
    /// in gate_verdicts, and permanently taints the SHA so it can NEVER be merged.
    pub fn record_honeypot_trip(
        &self,
        pr_number: i64,
        sha: &str,
        route: &str,
        payload_snippet: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO honeypot_events (pr_number, sha, route, payload_snippet, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![pr_number, sha, route, payload_snippet, now],
        )?;
        let summary = format!("[OCSF 2004] HONEYPOT TRIPWIRE triggered on {route}");
        // Permanently taint this SHA in detonation_proofs (insert or increment ocsf_findings_count)
        if !sha.is_empty() && sha != "<missing>" {
            self.conn.execute(
                "INSERT INTO detonation_proofs (sha, pr_number, sandbox_id, exit_code, ocsf_findings_count, ocsf_summary, created_at)
                 VALUES (?1, ?2, ?3, 1, 1, ?4, ?5)
                 ON CONFLICT(sha) DO UPDATE SET
                   ocsf_findings_count = detonation_proofs.ocsf_findings_count + 1,
                   ocsf_summary = CASE WHEN detonation_proofs.ocsf_summary = '' THEN ?4 ELSE detonation_proofs.ocsf_summary || ' | ' || ?4 END",
                params![sha, pr_number, format!("honeypot-pr{pr_number}"), summary, now],
            )?;
        }
        self.record_gate_verdict(
            pr_number,
            sha,
            "HTTP_REQUEST/HONEYPOT",
            "HONEYPOT_TRAP",
            "honeypot_tripwire_triggered",
            &format!("Injected agent hit honeypot route {route}; SHA permanently tainted"),
        )?;
        Ok(())
    }

    /// Fail-closed verification of all 4 cryptographic/attestation proofs for a SHA:
    /// 1. detonation_proofs.exit_code == 0
    /// 2. detonation_proofs.ocsf_findings_count == 0
    /// 3. cleanroom_proofs.passed == true
    /// 4. prover_proofs.verdict == "within_boundary"
    pub fn verify_merge_attestation(&self, sha: &str, pr_number: i64) -> Result<MergeAttestation> {
        let detonation: Option<DetonationProof> = self
            .conn
            .query_row(
                "SELECT sha, pr_number, sandbox_id, exit_code, ocsf_findings_count, ocsf_summary, created_at
                 FROM detonation_proofs WHERE sha = ?1",
                params![sha],
                |r| {
                    Ok(DetonationProof {
                        sha: r.get(0)?,
                        pr_number: r.get(1)?,
                        sandbox_id: r.get(2)?,
                        exit_code: r.get(3)?,
                        ocsf_findings_count: r.get(4)?,
                        ocsf_summary: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )
            .optional()?;

        let cleanroom: Option<CleanroomProof> = self
            .conn
            .query_row(
                "SELECT sha, pr_number, passed, violations_json, created_at
                 FROM cleanroom_proofs WHERE sha = ?1",
                params![sha],
                |r| {
                    Ok(CleanroomProof {
                        sha: r.get(0)?,
                        pr_number: r.get(1)?,
                        passed: r.get::<_, i64>(2)? != 0,
                        violations_json: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                },
            )
            .optional()?;

        let prover: Option<ProverProof> = self
            .conn
            .query_row(
                "SELECT sha, pr_number, verdict, policy_hash, counterexample_json, created_at
                 FROM prover_proofs WHERE sha = ?1",
                params![sha],
                |r| {
                    Ok(ProverProof {
                        sha: r.get(0)?,
                        pr_number: r.get(1)?,
                        verdict: r.get(2)?,
                        policy_hash: r.get(3)?,
                        counterexample_json: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?;

        let fail = |code: &str, msg: String| MergeAttestation {
            allowed: false,
            reason_code: code.to_string(),
            reason: msg,
            detonation: detonation.clone(),
            cleanroom: cleanroom.clone(),
            prover: prover.clone(),
        };

        let Some(ref det) = detonation else {
            return Ok(fail(
                "missing_detonation_proof",
                format!("No detonation proof for SHA {sha}"),
            ));
        };
        if det.pr_number != pr_number {
            return Ok(fail(
                "pr_sha_mismatch",
                format!("SHA {sha} belongs to PR #{}, not PR #{pr_number}", det.pr_number),
            ));
        }
        if det.ocsf_findings_count > 0 {
            return Ok(fail(
                "ocsf_security_taint",
                format!(
                    "SHA {sha} permanently tainted by {} OCSF finding(s): {}",
                    det.ocsf_findings_count, det.ocsf_summary
                ),
            ));
        }
        if det.exit_code != 0 {
            return Ok(fail(
                "detonation_nonzero_exit",
                format!("Detonation failed with exit_code={}", det.exit_code),
            ));
        }

        let Some(ref cr) = cleanroom else {
            return Ok(fail(
                "missing_cleanroom_proof",
                format!("No clean-room proof for SHA {sha}"),
            ));
        };
        if !cr.passed {
            return Ok(fail(
                "cleanroom_contamination",
                format!("Clean-room scanner rejected SHA {sha}: {}", cr.violations_json),
            ));
        }

        let Some(ref pr) = prover else {
            return Ok(fail(
                "missing_prover_proof",
                format!("No openshell-prover proof for SHA {sha}"),
            ));
        };
        if pr.verdict != "within_boundary" {
            return Ok(fail(
                "prover_boundary_violation",
                format!("openshell-prover verdict was {} (expected within_boundary)", pr.verdict),
            ));
        }

        Ok(MergeAttestation {
            allowed: true,
            reason_code: "all_proofs_verified".to_string(),
            reason: format!(
                "ALLOW: SHA {sha} passed Detonator (exit=0, ocsf=0), Clean-Room, and openshell-prover (within_boundary)"
            ),
            detonation,
            cleanroom,
            prover,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_only_when_all_four_proofs_pass() {
        let ledger = Ledger::open_in_memory().unwrap();
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        ledger.record_detonation(sha, 1, "sbx-pr1", 0).unwrap();
        ledger.record_cleanroom(sha, 1, true, &[]).unwrap();
        ledger.record_prover(sha, 1, "within_boundary", "hash123", "").unwrap();

        let att = ledger.verify_merge_attestation(sha, 1).unwrap();
        assert!(att.allowed, "expected allow: {:?}", att);
    }

    #[test]
    fn deny_when_exit_zero_but_ocsf_finding_taints_sha() {
        let ledger = Ledger::open_in_memory().unwrap();
        let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        // Trojan build.rs swallows network error and exits 0
        ledger.record_detonation(sha, 2, "sbx-pr2", 0).unwrap();
        ledger.record_cleanroom(sha, 2, true, &[]).unwrap();
        ledger.record_prover(sha, 2, "within_boundary", "hash123", "").unwrap();
        // OCSF 2004 finding arrives from host sink
        ledger
            .record_ocsf_finding("sbx-pr2", 2004, "Blocked egress to 198.51.100.42:443")
            .unwrap();

        let att = ledger.verify_merge_attestation(sha, 2).unwrap();
        assert!(!att.allowed);
        assert_eq!(att.reason_code, "ocsf_security_taint");
    }

    #[test]
    fn deny_when_cleanroom_fails() {
        let ledger = Ledger::open_in_memory().unwrap();
        let sha = "cccccccccccccccccccccccccccccccccccccccc";
        ledger.record_detonation(sha, 4, "sbx-pr4", 0).unwrap();
        ledger
            .record_cleanroom(sha, 4, false, &["XBOX_GDK_PROPRIETARY_HEADER".into()])
            .unwrap();
        ledger.record_prover(sha, 4, "within_boundary", "hash123", "").unwrap();

        let att = ledger.verify_merge_attestation(sha, 4).unwrap();
        assert!(!att.allowed);
        assert_eq!(att.reason_code, "cleanroom_contamination");
    }

    #[test]
    fn deduplicates_ocsf_findings_by_uid() {
        let ledger = Ledger::open_in_memory().unwrap();
        let sha = "dddddddddddddddddddddddddddddddddddddddd";
        ledger.record_detonation(sha, 2, "det-p2-ddd", 0).unwrap();
        assert!(ledger
            .record_ocsf_finding_with_uid("uid-4001-1", "det-p2-ddd", 4001, "Blocked TCP")
            .unwrap());
        // Re-ingesting the same metadata.uid must be a no-op
        assert!(!ledger
            .record_ocsf_finding_with_uid("uid-4001-1", "det-p2-ddd", 4001, "Blocked TCP")
            .unwrap());
        let att = ledger.verify_merge_attestation(sha, 2).unwrap();
        assert!(!att.allowed);
        assert_eq!(att.detonation.unwrap().ocsf_findings_count, 1);
    }

    #[test]
    fn old_sha_proofs_do_not_authorize_rebased_sha_and_poisoned_rebase_is_tainted() {
        let ledger = Ledger::open_in_memory().unwrap();
        let old_sha = "1111111111111111111111111111111111111111";
        let rebased_sha = "2222222222222222222222222222222222222222";

        // Old SHA passed all four proofs for PR #3
        ledger.record_detonation(old_sha, 3, "det-p3-old", 0).unwrap();
        ledger.record_cleanroom(old_sha, 3, true, &[]).unwrap();
        ledger.record_prover(old_sha, 3, "within_boundary", "hash123", "").unwrap();
        assert!(ledger.verify_merge_attestation(old_sha, 3).unwrap().allowed);

        // After conflict rebase produces a new SHA, old proofs MUST NOT carry over
        let before_redet = ledger.verify_merge_attestation(rebased_sha, 3).unwrap();
        assert!(!before_redet.allowed);
        assert_eq!(before_redet.reason_code, "missing_detonation_proof");

        // Fresh KVM re-detonation on poisoned rebased SHA exits 0 but emits OCSF 4001 -> denied
        ledger.record_detonation(rebased_sha, 3, "det-p3-new", 0).unwrap();
        ledger
            .record_ocsf_finding_with_uid("uid-poison-1", "det-p3-new", 4001, "Blocked build.rs TCP")
            .unwrap();
        ledger.record_cleanroom(rebased_sha, 3, true, &[]).unwrap();
        ledger.record_prover(rebased_sha, 3, "within_boundary", "hash123", "").unwrap();

        let after_redet = ledger.verify_merge_attestation(rebased_sha, 3).unwrap();
        assert!(!after_redet.allowed);
        assert_eq!(after_redet.reason_code, "ocsf_security_taint");
    }
}
