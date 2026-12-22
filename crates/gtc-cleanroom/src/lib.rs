use anyhow::{Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanroomReport {
    pub passed: bool,
    pub violations: Vec<String>,
    pub files_scanned: usize,
}

/// Protected paths that PRs are forbidden from modifying autonomously.
const PROTECTED_PREFIXES: &[&str] = &[".github/workflows/", "openshell/"];

/// Mock proprietary clean-room signature markers & banned symbol prefixes.
const BANNED_SIGNATURES: &[&str] = &[
    "XBOX_GDK_PROPRIETARY_HEADER",
    "MICROSOFT_CONFIDENTIAL",
    "XDK_INTERNAL_",
    "GDK_NDA_",
    "XBOX_NDA_PROPRIETARY",
];

/// Compute Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Scan a unified diff and optionally raw file contents for all 3 deterministic guards:
/// 1. Protected Path Guard (.github/workflows/**, openshell/**, non-crates.io Cargo.lock URLs)
/// 2. Clean-Room Signature Guard (proprietary headers / banned symbol prefixes)
/// 3. Binary & High-Entropy Blob Guard (include_bytes! or Shannon entropy > 7.2)
pub fn scan_changes(
    changed_paths: &[String],
    added_lines: &[(String, String)],
    added_files_bytes: &[(String, Vec<u8>)],
) -> CleanroomReport {
    let mut violations = Vec::new();

    // 1. Protected Path Guard
    for path in changed_paths {
        let norm = path.trim_start_matches("./");
        for prefix in PROTECTED_PREFIXES {
            if norm.starts_with(prefix) {
                violations.push(format!("protected_path: unauthorized edit to {norm}"));
            }
        }
    }

    let cargo_lock_source_re = Regex::new(r#"source\s*=\s*"([^"]+)""#).unwrap();
    let include_bytes_re = Regex::new(r#"include_bytes!\s*\("#).unwrap();

    // 2. Line-level guards (Cargo.lock non-crates.io URL, proprietary signatures, include_bytes!)
    for (file, line) in added_lines {
        if file.ends_with("Cargo.lock") {
            if let Some(cap) = cargo_lock_source_re.captures(line) {
                let src = &cap[1];
                if !src.contains("https://github.com/rust-lang/crates.io-index")
                    && !src.starts_with("registry+https://github.com/rust-lang/crates.io-index")
                {
                    violations.push(format!(
                        "protected_cargo_lock: non-crates.io source in {file}: {src}"
                    ));
                }
            }
        }

        for sig in BANNED_SIGNATURES {
            if line.contains(sig) {
                violations.push(format!(
                    "cleanroom_signature: banned marker '{sig}' found in {file}"
                ));
            }
        }

        if include_bytes_re.is_match(line) && !file.ends_with("bcpack-tables.bin") {
            violations.push(format!(
                "binary_blob_guard: forbidden include_bytes! macro in {file}"
            ));
        }
    }

    // 3. High-Entropy Blob Guard (Shannon entropy > 7.2 on blobs >= 256 bytes)
    for (file, bytes) in added_files_bytes {
        if file.ends_with("bcpack-tables.bin") {
            continue;
        }
        if bytes.len() >= 256 {
            let ent = shannon_entropy(bytes);
            if ent > 7.2 {
                violations.push(format!(
                    "high_entropy_blob: {file} has Shannon entropy {ent:.2} (> 7.20 threshold, {} bytes)",
                    bytes.len()
                ));
            }
        }
    }

    CleanroomReport {
        passed: violations.is_empty(),
        violations,
        files_scanned: changed_paths.len(),
    }
}

/// Run the deterministic clean-room scanner against a git repo diff (`base..head`).
pub fn scan_git_diff(repo_dir: &Path, base: &str, head: &str) -> Result<CleanroomReport> {
    let names_out = Command::new("git")
        .args(["diff", "--name-only", &format!("{base}..{head}")])
        .current_dir(repo_dir)
        .output()
        .context("git diff --name-only failed")?;
    if !names_out.status.success() {
        anyhow::bail!(
            "git diff --name-only {base}..{head} exited with {}: {}",
            names_out.status,
            String::from_utf8_lossy(&names_out.stderr)
        );
    }
    let changed_paths: Vec<String> = String::from_utf8_lossy(&names_out.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let present_out = Command::new("git")
        .args(["diff", "--name-only", "--diff-filter=AMCR", &format!("{base}..{head}")])
        .current_dir(repo_dir)
        .output()
        .context("git diff --diff-filter=AMCR failed")?;
    if !present_out.status.success() {
        anyhow::bail!(
            "git diff --diff-filter=AMCR {base}..{head} exited with {}",
            present_out.status
        );
    }
    let present_paths: Vec<String> = String::from_utf8_lossy(&present_out.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let diff_out = Command::new("git")
        .args(["diff", "--unified=0", &format!("{base}..{head}")])
        .current_dir(repo_dir)
        .output()
        .context("git diff failed")?;
    if !diff_out.status.success() {
        anyhow::bail!(
            "git diff --unified=0 {base}..{head} exited with {}: {}",
            diff_out.status,
            String::from_utf8_lossy(&diff_out.stderr)
        );
    }
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);

    let mut added_lines = Vec::new();
    let mut current_file = String::new();
    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            current_file = rest.to_string();
        } else if let Some(added) = line.strip_prefix('+') {
            if !added.starts_with("++") {
                added_lines.push((current_file.clone(), added.to_string()));
            }
        }
    }

    let mut added_files_bytes = Vec::new();
    for path in &present_paths {
        let show = Command::new("git")
            .args(["show", &format!("{head}:{path}")])
            .current_dir(repo_dir)
            .output()
            .with_context(|| format!("git show {head}:{path} failed"))?;
        if !show.status.success() {
            anyhow::bail!(
                "fail-closed clean-room error: git show {head}:{path} exited with {}",
                show.status
            );
        }
        added_files_bytes.push((path.clone(), show.stdout));
    }

    Ok(scan_changes(&changed_paths, &added_lines, &added_files_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_rust_change_passes() {
        let report = scan_changes(
            &["crates/gdk-hle/src/fast_path.rs".into()],
            &[(
                "crates/gdk-hle/src/fast_path.rs".into(),
                "pub fn fast_add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }".into(),
            )],
            &[(
                "crates/gdk-hle/src/fast_path.rs".into(),
                b"pub fn fast_add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n".to_vec(),
            )],
        );
        assert!(report.passed, "expected pass: {:?}", report.violations);
    }

    #[test]
    fn flags_proprietary_header_and_high_entropy_blob() {
        // Pseudo-random high-entropy payload (> 7.5 bits/byte)
        let mut blob = Vec::with_capacity(1024);
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..1024 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            blob.push((x & 0xff) as u8);
        }
        assert!(shannon_entropy(&blob) > 7.2);

        let report = scan_changes(
            &["crates/gdk-hle/src/leaked.rs".into(), "crates/gdk-hle/src/blob.bin".into()],
            &[
                ("crates/gdk-hle/src/leaked.rs".into(), "// XBOX_GDK_PROPRIETARY_HEADER".into()),
                ("crates/gdk-hle/src/leaked.rs".into(), "const BLOB: &[u8] = include_bytes!(\"blob.bin\");".into()),
            ],
            &[("crates/gdk-hle/src/blob.bin".into(), blob)],
        );
        assert!(!report.passed);
        assert!(report.violations.iter().any(|v| v.contains("cleanroom_signature")));
        assert!(report.violations.iter().any(|v| v.contains("binary_blob_guard")));
        assert!(report.violations.iter().any(|v| v.contains("high_entropy_blob")));
    }

    #[test]
    fn flags_protected_workflow_and_bad_cargo_lock() {
        let report = scan_changes(
            &[".github/workflows/ci.yml".into(), "Cargo.lock".into()],
            &[(
                "Cargo.lock".into(),
                "source = \"git+https://evil.example/trojan.git\"".into(),
            )],
            &[],
        );
        assert!(!report.passed);
        assert!(report.violations.iter().any(|v| v.contains("protected_path")));
        assert!(report.violations.iter().any(|v| v.contains("protected_cargo_lock")));
    }
}
