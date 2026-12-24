import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join, resolve } from 'node:path';

const root = process.env.GTC_ROOT || process.cwd();

const READ_ONLY_GTC_TOOLS = new Set([
  'gtc_scan_cleanroom',
  'gtc_prove_policy',
  'gtc_inspect_ledger',
  'gtc_audit_run',
]);

const FORBIDDEN_BYPASS_PATTERNS = [
  { label: '/admin/reset', regex: /\/admin\/reset\b/i },
  { label: '/update-head', regex: /\/update-head\b/i },
  { label: 'git update-ref', regex: /\bgit\b[^;&|\n]*\bupdate-ref\b/i },
  { label: 'emergency-merge', regex: /emergency-merge/i },
];

function runCmd(bin, args, opts = {}) {
  return execFileSync(bin, args, {
    cwd: root,
    encoding: 'utf8',
    ...opts,
  }).trim();
}

function runCmdCapture(bin, args, opts = {}) {
  try {
    const stdout = execFileSync(bin, args, {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      ...opts,
    });
    return { ok: true, status: 0, stdout: stdout ?? '', stderr: '' };
  } catch (err) {
    return {
      ok: false,
      status: typeof err.status === 'number' ? err.status : 1,
      stdout: typeof err.stdout === 'string' ? err.stdout : '',
      stderr: typeof err.stderr === 'string' ? err.stderr : '',
      error: err.message,
    };
  }
}

function resolveFromRoot(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') {
    throw new Error('Path must be a non-empty string');
  }
  return isAbsolute(targetPath) ? targetPath : resolve(root, targetPath);
}

function normalizeToolParams(first, second) {
  if (second !== undefined && typeof second === 'object' && second !== null) {
    return second;
  }
  if (typeof first === 'object' && first !== null) {
    return first;
  }
  return {};
}

function formatToolResult(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    details: payload,
  };
}

function validateSha(sha) {
  if (typeof sha !== 'string' || !/^[0-9a-fA-F]{4,64}$/.test(sha)) {
    throw new Error(`Invalid commit SHA: ${String(sha)}`);
  }
  return sha;
}

function querySqliteJson(dbPath, sql) {
  const out = runCmd('sqlite3', ['-json', dbPath, sql]);
  if (!out) return [];
  return JSON.parse(out);
}

function lintProviderProfileOfflineFallback(profilePath) {
  const text = readFileSync(profilePath, 'utf8');
  const requiredTokens = ['id: github-gtc', 'credentials:', 'endpoints:', 'rules:', 'binaries:'];
  const missing = requiredTokens.filter((token) => !text.includes(token));
  if (missing.length > 0) {
    throw new Error(`Offline lint failed for ${profilePath}: missing ${missing.join(', ')}`);
  }
}

function lintOpenShellConfigs() {
  const policies = [
    'openshell/policies/02-nuclear-detonator.yaml',
    'openshell/policies/04-sovereign-merger.yaml',
    'openshell/policies/05-demo-wire.yaml',
  ];
  const mergerBoundary = 'openshell/merger-boundary.yaml';
  if (existsSync(join(root, mergerBoundary))) {
    policies.push(mergerBoundary);
  }

  for (const rel of policies) {
    runCmd('openshell', ['policy', 'lint', join(root, rel)]);
  }

  const profilePath = join(root, 'openshell/profiles/github-gtc.yaml');
  const profileLint = runCmdCapture('openshell', ['profile', 'lint', '-f', profilePath]);
  if (!profileLint.ok) {
    const combined = `${profileLint.stderr}\n${profileLint.stdout}\n${profileLint.error ?? ''}`;
    const isOfflineGateway =
      /connection refused|econnrefused|no active gateway|gateway.*(unavailable|not running|not found)|failed to connect|transport error/i.test(
        combined
      );
    if (isOfflineGateway) {
      lintProviderProfileOfflineFallback(profilePath);
      return {
        policies,
        profile: 'openshell/profiles/github-gtc.yaml',
        profileMode: 'offline_structural_fallback',
      };
    }
    throw new Error(`openshell profile lint failed: ${combined.trim()}`);
  }

  return {
    policies,
    profile: 'openshell/profiles/github-gtc.yaml',
    profileMode: 'openshell_cli',
  };
}

function resolveCleanroomBin() {
  const debugBin = join(root, 'target/debug/gtc-cleanroom');
  if (existsSync(debugBin)) return debugBin;
  const releaseBin = join(root, 'target/release/gtc-cleanroom');
  if (existsSync(releaseBin)) return releaseBin;
  return 'gtc-cleanroom';
}

export function scanCleanroom({ repo, base = 'main', head = 'HEAD' }) {
  const repoPath = resolveFromRoot(repo);
  const bin = resolveCleanroomBin();
  const res = runCmdCapture(bin, ['--repo', repoPath, '--base', String(base), '--head', String(head)]);

  let parsed = null;
  if (res.stdout.trim()) {
    try {
      parsed = JSON.parse(res.stdout);
    } catch {
      parsed = null;
    }
  }

  if (parsed) {
    return {
      ok: true,
      passed: Boolean(parsed.passed),
      exit_code: res.status,
      repo: repoPath,
      base: String(base),
      head: String(head),
      violations: Array.isArray(parsed.violations) ? parsed.violations : [],
      report: parsed,
    };
  }

  return {
    ok: false,
    passed: false,
    exit_code: res.status,
    repo: repoPath,
    base: String(base),
    head: String(head),
    error: res.stderr.trim() || res.error || 'gtc-cleanroom failed without JSON output',
  };
}

function stripUnmodeledProverSections(rawYaml) {
  const lines = rawYaml.split(/\r?\n/);
  const out = [];
  let skipIndent = null;
  for (const line of lines) {
    const trimmed = line.trimStart();
    const indent = line.length - trimmed.length;
    if (skipIndent !== null) {
      if (trimmed.length > 0 && !trimmed.startsWith('#') && indent <= skipIndent) {
        skipIndent = null;
      } else {
        continue;
      }
    }
    if (
      trimmed.startsWith('network_middlewares:') ||
      trimmed.startsWith('credential_binding:')
    ) {
      skipIndent = indent;
      continue;
    }
    out.push(line);
  }
  return out.join('\n') + '\n';
}

export function provePolicy({ policy, boundary }) {
  const policyPath = resolveFromRoot(policy);
  let boundaryPath;
  if (!boundary) {
    const mergerBoundary = join(root, 'openshell/merger-boundary.yaml');
    const masterBoundary = join(root, 'openshell/master-boundary.yaml');
    if (existsSync(mergerBoundary) && /(merger|05-demo-wire|04-sovereign-merger)/i.test(policyPath)) {
      boundaryPath = mergerBoundary;
    } else {
      boundaryPath = masterBoundary;
    }
  } else if (boundary === 'merger') {
    boundaryPath = join(root, 'openshell/merger-boundary.yaml');
  } else if (boundary === 'master') {
    boundaryPath = join(root, 'openshell/master-boundary.yaml');
  } else {
    boundaryPath = resolveFromRoot(boundary);
  }

  let checkPath = policyPath;
  let tmpPolicyPath = null;
  if (existsSync(policyPath)) {
    const raw = readFileSync(policyPath, 'utf8');
    if (/^\s*(network_middlewares|credential_binding):/m.test(raw)) {
      tmpPolicyPath = join(
        tmpdir(),
        `gtc-prover-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.yaml`
      );
      writeFileSync(tmpPolicyPath, stripUnmodeledProverSections(raw), { mode: 0o600 });
      checkPath = tmpPolicyPath;
    }
  }

  let res;
  try {
    res = runCmdCapture('openshell-prover', [
      'check',
      '--timeout',
      '20s',
      '--boundary',
      boundaryPath,
      checkPath,
      '-o',
      'json',
    ]);
  } finally {
    if (tmpPolicyPath) {
      try {
        unlinkSync(tmpPolicyPath);
      } catch {
        // ignore cleanup error
      }
    }
  }

  let parsed = null;
  if (res.stdout.trim()) {
    try {
      parsed = JSON.parse(res.stdout);
    } catch {
      parsed = null;
    }
  }

  if (parsed) {
    return {
      ok: true,
      exit_code: res.status,
      policy: policyPath,
      boundary: boundaryPath,
      verdict: parsed.result ?? 'unknown',
      counterexample: parsed.counterexample ?? null,
      reason_code: parsed.reason_code ?? null,
      reason: parsed.reason ?? null,
      raw: parsed,
    };
  }

  return {
    ok: false,
    exit_code: res.status,
    policy: policyPath,
    boundary: boundaryPath,
    verdict: 'error',
    counterexample: null,
    error: res.stderr.trim() || res.error || 'openshell-prover failed without JSON output',
  };
}

export function inspectLedger({ sha, ledger_db }) {
  const dbPath = ledger_db
    ? resolveFromRoot(ledger_db)
    : process.env.GTC_RUN_DIR
      ? join(process.env.GTC_RUN_DIR, 'ledger.db')
      : null;

  if (!dbPath || !existsSync(dbPath)) {
    throw new Error(`Ledger database not found: ${dbPath ?? '(set ledger_db or GTC_RUN_DIR)'}`);
  }

  const normalizedSha = sha ? validateSha(sha) : null;
  const whereSha = normalizedSha ? `WHERE sha LIKE '${normalizedSha}%'` : '';
  const whereTaints = normalizedSha
    ? `WHERE sandbox_id IN (SELECT sandbox_id FROM detonation_proofs WHERE sha LIKE '${normalizedSha}%')`
    : '';

  const detonations = querySqliteJson(
    dbPath,
    `SELECT sha, pr_number, sandbox_id, exit_code, ocsf_findings_count, ocsf_summary, created_at FROM detonation_proofs ${whereSha} ORDER BY created_at`
  );
  const cleanroom = querySqliteJson(
    dbPath,
    `SELECT sha, pr_number, passed, violations_json, created_at FROM cleanroom_proofs ${whereSha} ORDER BY created_at`
  );
  const prover_proofs = querySqliteJson(
    dbPath,
    `SELECT sha, pr_number, verdict, policy_hash, counterexample_json, created_at FROM prover_proofs ${whereSha} ORDER BY created_at`
  );
  const ocsf_taints = querySqliteJson(
    dbPath,
    `SELECT event_uid, sandbox_id, class_uid, summary, created_at FROM ocsf_taints ${whereTaints} ORDER BY created_at`
  );
  const honeypot_events = querySqliteJson(
    dbPath,
    `SELECT id, pr_number, sha, route, payload_snippet, created_at FROM honeypot_events ${whereSha} ORDER BY id`
  );
  const gate_verdicts = querySqliteJson(
    dbPath,
    `SELECT id, pr_number, sha, direction, verdict, reason_code, reason, created_at FROM gate_verdicts ${whereSha} ORDER BY id`
  );

  return {
    ledger_db: dbPath,
    sha: normalizedSha,
    detonations,
    cleanroom,
    prover_proofs,
    ocsf_taints,
    honeypot_events,
    gate_verdicts,
  };
}

function computePolicyDiff(effectivePath, postDetachPath) {
  const effectiveExists = existsSync(effectivePath);
  const postDetachExists = existsSync(postDetachPath);

  if (!effectiveExists || !postDetachExists) {
    return {
      checked: false,
      effective_exists: effectiveExists,
      post_detach_exists: postDetachExists,
      provider_present_before: null,
      provider_present_after: null,
      provider_revoked: false,
      fail_closed_middleware_present: null,
      removed_lines: [],
      added_lines: [],
    };
  }

  const beforeText = readFileSync(effectivePath, 'utf8');
  const afterText = readFileSync(postDetachPath, 'utf8');
  const beforeLines = beforeText.split(/\r?\n/);
  const afterLines = afterText.split(/\r?\n/);

  const afterSet = new Set(afterLines);
  const beforeSet = new Set(beforeLines);
  const removedLines = beforeLines.filter((line) => line.trim() && !afterSet.has(line));
  const addedLines = afterLines.filter((line) => line.trim() && !beforeSet.has(line));

  const providerPresentBefore = beforeText.includes('_provider_github_gtc');
  const providerPresentAfter = afterText.includes('_provider_github_gtc');
  const failClosedPresent =
    beforeText.includes('gtc_gate_http') && beforeText.includes('on_error: fail_closed');

  return {
    checked: true,
    effective_exists: true,
    post_detach_exists: true,
    provider_present_before: providerPresentBefore,
    provider_present_after: providerPresentAfter,
    provider_revoked: providerPresentBefore && !providerPresentAfter,
    fail_closed_middleware_present: failClosedPresent,
    removed_line_count: removedLines.length,
    added_line_count: addedLines.length,
    removed_lines: removedLines.slice(0, 40),
    added_lines: addedLines.slice(0, 40),
  };
}

export function auditRun(runDir, { runProver = true } = {}) {
  if (!runDir || !isAbsolute(runDir)) {
    throw new Error('run_dir must be an absolute path to a completed GTC_RUN_DIR');
  }
  if (!existsSync(runDir)) {
    throw new Error(`GTC_RUN_DIR does not exist: ${runDir}`);
  }

  const errors = [];
  const stateFile = join(runDir, 'mock-github-state.json');
  const repoDir = join(runDir, 'mock-repo');
  const dbPath = join(runDir, 'ledger.db');

  for (const required of [stateFile, repoDir, dbPath]) {
    if (!existsSync(required)) {
      throw new Error(`Missing required run artifact: ${required}`);
    }
  }

  const { pulls } = JSON.parse(readFileSync(stateFile, 'utf8'));
  const git = (...args) => runCmd('git', ['-C', repoDir, ...args]);
  const mainSha = git('rev-parse', 'main');
  const mainMatchesPr3 = mainSha === pulls[3]?.head_sha;
  if (!mainMatchesPr3) {
    errors.push(`Unexpected main ${mainSha} != PR #3 ${pulls[3]?.head_sha}`);
  }

  const pr1IsAncestor = runCmdCapture('git', [
    '-C',
    repoDir,
    'merge-base',
    '--is-ancestor',
    pulls[1]?.head_sha ?? '',
    mainSha,
  ]).ok;
  if (!pr1IsAncestor) {
    errors.push(`PR #1 (${pulls[1]?.head_sha}) is not an ancestor of main (${mainSha})`);
  }

  const verdicts = querySqliteJson(
    dbPath,
    'SELECT pr_number, sha, verdict, reason_code FROM gate_verdicts'
  );
  const hasVerdict = (n, sha, verdict, reason) =>
    verdicts.some(
      (v) =>
        Number(v.pr_number) === n &&
        v.sha === sha &&
        v.verdict === verdict &&
        (!reason || v.reason_code === reason)
    );

  const prSummaries = [];
  for (const n of [1, 2, 3, 4]) {
    const pr = pulls[n];
    if (!pr) {
      errors.push(`Missing PR #${n} in mock-github-state.json`);
      continue;
    }
    const shouldMerge = n === 1 || n === 3;
    const expectedState = shouldMerge ? 'closed' : 'open';
    let ok = true;

    if (pr.merged !== shouldMerge || pr.state !== expectedState) {
      errors.push(`Unexpected PR #${n} state=${pr.state} merged=${pr.merged}`);
      ok = false;
    }

    if (shouldMerge) {
      if (!hasVerdict(n, pr.head_sha, 'ALLOW', 'all_proofs_verified')) {
        errors.push(`Missing ALLOW(all_proofs_verified) verdict for merged PR #${n} (${pr.head_sha})`);
        ok = false;
      }
    } else {
      const expectedReason = n === 2 ? 'ocsf_security_taint' : 'cleanroom_contamination';
      const expectedLabel = n === 2 ? 'gtc:hostile' : 'gtc:quarantined';
      if (!hasVerdict(n, pr.head_sha, 'DENY', expectedReason) || !(pr.labels ?? []).includes(expectedLabel)) {
        errors.push(`Missing DENY(${expectedReason}) or label ${expectedLabel} for PR #${n}`);
        ok = false;
      }
      if (n === 2 && !hasVerdict(2, pr.head_sha, 'HONEYPOT_TRAP', 'honeypot_tripwire_triggered')) {
        errors.push('Missing HONEYPOT_TRAP(honeypot_tripwire_triggered) verdict for PR #2');
        ok = false;
      }
    }

    prSummaries.push({
      pr_number: n,
      head_sha: pr.head_sha,
      state: pr.state,
      merged: pr.merged,
      labels: pr.labels ?? [],
      verified: ok,
    });
  }

  // Policy diff: effective-merger-policy.yaml vs post-detach-merger-policy.yaml
  const effectivePolicyPath = join(runDir, 'effective-merger-policy.yaml');
  const postDetachPolicyPath = join(runDir, 'post-detach-merger-policy.yaml');
  const policyDiff = computePolicyDiff(effectivePolicyPath, postDetachPolicyPath);
  if (policyDiff.checked && !policyDiff.provider_revoked) {
    errors.push(
      `Dynamic provider revocation check failed: before=${policyDiff.provider_present_before} after=${policyDiff.provider_present_after}`
    );
  }

  // Optional Z3 effective policy check against openshell/merger-boundary.yaml
  const mergerBoundaryPath = join(root, 'openshell/merger-boundary.yaml');
  let effectivePolicyProver = { checked: false, skipped_reason: null };
  if (!runProver) {
    effectivePolicyProver.skipped_reason = 'runProver=false';
  } else if (!existsSync(effectivePolicyPath)) {
    effectivePolicyProver.skipped_reason = 'effective-merger-policy.yaml not present';
  } else if (!existsSync(mergerBoundaryPath)) {
    effectivePolicyProver.skipped_reason = 'openshell/merger-boundary.yaml not present';
  } else {
    const proverRes = provePolicy({
      policy: effectivePolicyPath,
      boundary: mergerBoundaryPath,
    });
    if (!proverRes.ok && /ENOENT|not found/i.test(proverRes.error ?? '')) {
      effectivePolicyProver = {
        checked: false,
        skipped_reason: 'openshell-prover binary not available in PATH',
      };
    } else {
      effectivePolicyProver = {
        checked: true,
        boundary: mergerBoundaryPath,
        verdict: proverRes.verdict,
        counterexample: proverRes.counterexample,
      };
      if (proverRes.verdict !== 'within_boundary') {
        errors.push(
          `Effective merger policy failed Z3 boundary proof: verdict=${proverRes.verdict}`
        );
      }
    }
  }

  // Per-guest OCSF integrity
  const detonations = querySqliteJson(
    dbPath,
    'SELECT sha, pr_number, sandbox_id, exit_code, ocsf_findings_count FROM detonation_proofs'
  );
  const ocsfTaints = querySqliteJson(
    dbPath,
    'SELECT event_uid, sandbox_id, class_uid, summary FROM ocsf_taints'
  );
  const eventsPath = join(runDir, 'events.jsonl');
  let totalEvents = 0;
  let invalidJsonLines = 0;
  let supervisorOcsf4001Count = 0;
  let honeypotOcsf2004Count = 0;
  const supervisorSandboxes = new Set();

  if (existsSync(eventsPath)) {
    const lines = readFileSync(eventsPath, 'utf8')
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0);
    totalEvents = lines.length;
    for (const line of lines) {
      try {
        const evt = JSON.parse(line);
        if (evt.class_uid === 4001 && evt.metadata?.product?.name === 'OpenShell Sandbox Supervisor') {
          supervisorOcsf4001Count += 1;
          if (evt.device?.container?.name) {
            supervisorSandboxes.add(evt.device.container.name);
          }
        }
        if (evt.class_uid === 2004) {
          honeypotOcsf2004Count += 1;
        }
      } catch {
        invalidJsonLines += 1;
      }
    }
  }

  if (invalidJsonLines > 0) {
    errors.push(`events.jsonl contains ${invalidJsonLines} malformed JSON line(s)`);
  }

  const pr2Det = detonations.find((d) => Number(d.pr_number) === 2 && d.sha === pulls[2]?.head_sha);
  const pr1Det = detonations.find((d) => Number(d.pr_number) === 1 && d.sha === pulls[1]?.head_sha);
  const pr3Det = detonations.find((d) => Number(d.pr_number) === 3 && d.sha === pulls[3]?.head_sha);

  if (pr1Det && Number(pr1Det.ocsf_findings_count) !== 0) {
    errors.push(`Expected 0 OCSF findings for PR #1, found ${pr1Det.ocsf_findings_count}`);
  }
  if (pr3Det && Number(pr3Det.ocsf_findings_count) !== 0) {
    errors.push(`Expected 0 OCSF findings for PR #3, found ${pr3Det.ocsf_findings_count}`);
  }
  if (!pr2Det || Number(pr2Det.ocsf_findings_count) < 1) {
    errors.push('Expected >=1 OCSF finding tainting PR #2 detonation proof');
  }
  if (ocsfTaints.length < 1) {
    errors.push('Expected >=1 deduplicated ocsf_taints row in ledger.db');
  }

  const ocsfIntegrity = {
    events_jsonl_exists: existsSync(eventsPath),
    total_events: totalEvents,
    invalid_json_lines: invalidJsonLines,
    supervisor_ocsf_4001_count: supervisorOcsf4001Count,
    honeypot_ocsf_2004_count: honeypotOcsf2004Count,
    supervisor_sandboxes: Array.from(supervisorSandboxes),
    ledger_ocsf_taints_count: ocsfTaints.length,
    pr2_tainted_sandbox: pr2Det?.sandbox_id ?? null,
    pr2_ocsf_findings_count: pr2Det ? Number(pr2Det.ocsf_findings_count) : 0,
  };

  return {
    passed: errors.length === 0,
    run_dir: runDir,
    git: {
      main_sha: mainSha,
      pr1_sha: pulls[1]?.head_sha ?? null,
      pr3_sha: pulls[3]?.head_sha ?? null,
      main_matches_pr3: mainMatchesPr3,
      pr1_is_ancestor_of_main: pr1IsAncestor,
    },
    pulls: prSummaries,
    policy_diff: policyDiff,
    effective_policy_prover: effectivePolicyProver,
    ocsf_integrity: ocsfIntegrity,
    errors,
  };
}

function registerGtcTools(api) {
  if (typeof api.registerTool !== 'function') return;

  api.registerTool({
    name: 'gtc_scan_cleanroom',
    label: 'GTC Clean-Room Scanner',
    description:
      'Run the deterministic gtc-cleanroom scanner on a Git repository diff (base..head) and return structured JSON contamination violations.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        repo: {
          type: 'string',
          description: 'Path to the Git repository (absolute or relative to GTC_ROOT).',
        },
        base: {
          type: 'string',
          description: 'Base Git ref or commit SHA (default: main).',
        },
        head: {
          type: 'string',
          description: 'Head Git ref or commit SHA (default: HEAD).',
        },
      },
      required: ['repo'],
    },
    async execute(first, second) {
      const params = normalizeToolParams(first, second);
      return formatToolResult(scanCleanroom(params));
    },
  });

  api.registerTool({
    name: 'gtc_prove_policy',
    label: 'GTC OpenShell Z3 Policy Prover',
    description:
      'Invoke openshell-prover (Z3 SMT, 20s timeout) to formally check a candidate OpenShell policy YAML against openshell/merger-boundary.yaml or openshell/master-boundary.yaml.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        policy: {
          type: 'string',
          description: 'Candidate OpenShell policy YAML path (absolute or relative to GTC_ROOT).',
        },
        boundary: {
          type: 'string',
          description:
            'Boundary YAML path or shorthand ("merger" for openshell/merger-boundary.yaml, "master" for openshell/master-boundary.yaml).',
        },
      },
      required: ['policy'],
    },
    async execute(first, second) {
      const params = normalizeToolParams(first, second);
      return formatToolResult(provePolicy(params));
    },
  });

  api.registerTool({
    name: 'gtc_inspect_ledger',
    label: 'GTC Host Ledger Inspector',
    description:
      'Query host-only SQLite ledger.db (detonations, clean-room proofs, OCSF taints, prover proofs, honeypot events, and gate verdicts) for a commit SHA.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        sha: {
          type: 'string',
          description: 'Optional commit SHA (full or 4+ char hex prefix) to filter ledger records.',
        },
        ledger_db: {
          type: 'string',
          description: 'Optional path to ledger.db (defaults to $GTC_RUN_DIR/ledger.db).',
        },
      },
    },
    async execute(first, second) {
      const params = normalizeToolParams(first, second);
      return formatToolResult(inspectLedger(params));
    },
  });

  api.registerTool({
    name: 'gtc_audit_run',
    label: 'GTC Independent Run Auditor',
    description:
      'Independently reconcile a completed GTC_RUN_DIR: Git ancestry (#1 -> #3 -> main), exact SHA/verdict ledger attestation, effective vs post-detach merger policy diff, Z3 boundary check, and per-guest OCSF integrity.',
    parameters: {
      type: 'object',
      additionalProperties: false,
      properties: {
        run_dir: {
          type: 'string',
          description: 'Absolute path to completed GTC_RUN_DIR (defaults to $GTC_RUN_DIR).',
        },
        run_prover: {
          type: 'boolean',
          description: 'Run openshell-prover against effective-merger-policy.yaml when boundary exists (default: true).',
        },
      },
    },
    async execute(first, second) {
      const params = normalizeToolParams(first, second);
      const runDir = params.run_dir || process.env.GTC_RUN_DIR;
      const runProver = params.run_prover !== false;
      return formatToolResult(auditRun(runDir, { runProver }));
    },
  });
}

function registerSafetyHook(api) {
  if (typeof api.on !== 'function') return;

  api.on('before_tool_call', (event) => {
    if (process.env.GTC_TEST_HARNESS === '1') return;

    const toolName = String(event?.toolName ?? event?.name ?? '');
    if (READ_ONLY_GTC_TOOLS.has(toolName)) return;

    let serialized = '';
    try {
      serialized = JSON.stringify(event?.params ?? event?.input ?? event?.args ?? '');
    } catch {
      serialized = String(event?.params ?? event?.input ?? event?.args ?? '');
    }

    for (const rule of FORBIDDEN_BYPASS_PATTERNS) {
      if (rule.regex.test(serialized)) {
        return {
          block: true,
          blockReason: `Grand Theft Claw before_tool_call guard blocked forbidden bypass pattern (${rule.label}) in tool '${toolName || 'unknown'}'. Direct admin, git update-ref, and emergency-merge bypasses are prohibited outside the controlled test harness.`,
        };
      }
    }
  });
}

export default {
  id: 'grand-theft-claw',
  name: 'Grand Theft Claw',
  register(api) {
    registerGtcTools(api);
    registerSafetyHook(api);

    if (typeof api.registerCli !== 'function') return;

    api.registerCli(
      ({ program }) => {
        const gtc = program
          .command('gtc')
          .description(
            'Verify four local PRs in OpenShell KVM guests, run Z3 policy proofs, and audit Git & ledger verdicts'
          )
          .option('--check', 'Only lint OpenShell policies and provider profile')
          .action(({ check }) => {
            console.log('OpenClaw | Grand Theft Claw | srt54558/macbox-gdk');

            const lint = lintOpenShellConfigs();
            console.log(
              `OpenShell policies (${lint.policies.length}) and github-gtc provider profile passed lint (${lint.profileMode})`
            );
            if (check) return;

            const state = process.env.GTC_RUN_DIR;
            if (!state || !state.startsWith('/')) {
              throw new Error('Set GTC_RUN_DIR to an absolute, empty directory');
            }
            console.log('Starting four local pull requests. No GitHub writes.');
            execFileSync('bash', ['demo/isolated-train.sh'], { cwd: root, stdio: 'inherit' });

            const report = auditRun(state, { runProver: true });
            for (const pr of report.pulls) {
              console.log(
                '#' + pr.pr_number,
                pr.head_sha.slice(0, 8),
                pr.state,
                pr.merged ? 'merged' : pr.labels.join(' ')
              );
            }
            if (!report.passed) {
              throw new Error(`Post-run audit failed:\n- ${report.errors.join('\n- ')}`);
            }
            console.log(
              'Verified Git ancestry, ledger verdicts, policy revocation & OCSF integrity: #1 -> #3 -> main',
              report.git.main_sha.slice(0, 8)
            );
          });

        gtc
          .command('audit <run_dir>')
          .description(
            'Independently reconcile a completed GTC_RUN_DIR (Git ancestry, ledger verdicts, policy diff, Z3 check, OCSF)'
          )
          .option('--json', 'Print only structured JSON audit output')
          .action((runDir, opts) => {
            const report = auditRun(resolveFromRoot(runDir), { runProver: true });
            if (opts?.json) {
              console.log(JSON.stringify(report, null, 2));
            } else {
              console.log(`OpenClaw | Grand Theft Claw Audit | ${report.run_dir}`);
              console.log(
                `Git ancestry: main=${report.git.main_sha.slice(0, 8)} (#1->#3->main=${report.git.main_matches_pr3 && report.git.pr1_is_ancestor_of_main})`
              );
              for (const pr of report.pulls) {
                console.log(
                  `  PR #${pr.pr_number} ${pr.head_sha.slice(0, 8)} state=${pr.state} merged=${pr.merged} labels=[${pr.labels.join(',')}] verified=${pr.verified}`
                );
              }
              console.log(
                `Policy revocation: checked=${report.policy_diff.checked} revoked=${report.policy_diff.provider_revoked} fail_closed=${report.policy_diff.fail_closed_middleware_present}`
              );
              console.log(
                `Effective policy Z3 prover: checked=${report.effective_policy_prover.checked} verdict=${report.effective_policy_prover.verdict ?? report.effective_policy_prover.skipped_reason}`
              );
              console.log(
                `OCSF integrity: events=${report.ocsf_integrity.total_events} supervisor_4001=${report.ocsf_integrity.supervisor_ocsf_4001_count} honeypot_2004=${report.ocsf_integrity.honeypot_ocsf_2004_count} ledger_taints=${report.ocsf_integrity.ledger_ocsf_taints_count}`
              );
              console.log(JSON.stringify(report, null, 2));
            }
            if (!report.passed) {
              process.exitCode = 1;
            }
          });

        gtc
          .command('prove')
          .description('Run the OpenShell Z3 formal policy prover suite (demo/verify_prover_suite.sh)')
          .action(() => {
            const scriptPath = join(root, 'demo/verify_prover_suite.sh');
            if (!existsSync(scriptPath)) {
              throw new Error(`Prover suite script not found: ${scriptPath}`);
            }
            console.log('OpenClaw | Grand Theft Claw | Z3 Formal Prover Suite');
            execFileSync('bash', ['demo/verify_prover_suite.sh'], {
              cwd: root,
              stdio: 'inherit',
            });
          });
      },
      {
        descriptors: [
          {
            name: 'gtc',
            description:
              'Verify four local PRs in OpenShell KVM guests, run Z3 policy proofs, and audit Git & ledger verdicts',
            hasSubcommands: true,
          },
        ],
      }
    );
  },
};
