import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = process.env.GTC_ROOT || process.cwd();

export default {
  id: 'grand-theft-claw',
  name: 'Grand Theft Claw',
  register(api) {
    api.registerCli(({ program }) => {
      program
        .command('gtc')
        .description('Verify four local PRs in OpenShell KVM guests and reconcile Git & ledger verdicts')
        .option('--check', 'Only lint OpenShell policies and provider profile')
        .action(({ check }) => {
          const run = (bin, args) => execFileSync(bin, args, { cwd: root, encoding: 'utf8' }).trim();
          console.log('OpenClaw | Grand Theft Claw | srt54558/macbox-gdk');

          // Preflight: lint detonator, per-PR template, actual Stage 4 wire policy, and route-scoped provider profile
          run('openshell', ['policy', 'lint', join(root, 'openshell/policies/02-nuclear-detonator.yaml')]);
          run('openshell', ['policy', 'lint', join(root, 'openshell/policies/04-sovereign-merger.yaml')]);
          run('openshell', ['policy', 'lint', join(root, 'openshell/policies/05-demo-wire.yaml')]);
          run('openshell', ['profile', 'lint', '-f', join(root, 'openshell/profiles/github-gtc.yaml')]);
          console.log('OpenShell policies and github-gtc provider profile passed lint');
          if (check) return;

          const state = process.env.GTC_RUN_DIR;
          if (!state || !state.startsWith('/')) {
            throw Error('Set GTC_RUN_DIR to an absolute, empty directory');
          }
          console.log('Starting four local pull requests. No GitHub writes.');
          execFileSync('bash', ['demo/isolated-train.sh'], { cwd: root, stdio: 'inherit' });

          // Reconcile Git state + host-only SQLite ledger verdicts by exact PR, SHA, verdict, and reason_code
          const { pulls } = JSON.parse(readFileSync(join(state, 'mock-github-state.json'), 'utf8'));
          const git = (...args) => run('git', ['-C', join(state, 'mock-repo'), ...args]);
          const main = git('rev-parse', 'main');
          if (main !== pulls[3].head_sha) throw Error(`Unexpected main ${main} != PR #3 ${pulls[3].head_sha}`);
          git('merge-base', '--is-ancestor', pulls[1].head_sha, main);

          const verdicts = JSON.parse(
            run('sqlite3', [
              '-json',
              join(state, 'ledger.db'),
              'SELECT pr_number, sha, verdict, reason_code FROM gate_verdicts',
            ])
          );
          const hasVerdict = (n, sha, verdict, reason) =>
            verdicts.some(
              (v) =>
                Number(v.pr_number) === n &&
                v.sha === sha &&
                v.verdict === verdict &&
                (!reason || v.reason_code === reason)
            );

          for (const n of [1, 2, 3, 4]) {
            const pr = pulls[n];
            const shouldMerge = n === 1 || n === 3;
            if (pr.merged !== shouldMerge || pr.state !== (shouldMerge ? 'closed' : 'open')) {
              throw Error(`Unexpected PR #${n} state=${pr.state} merged=${pr.merged}`);
            }
            if (shouldMerge) {
              if (!hasVerdict(n, pr.head_sha, 'ALLOW', 'all_proofs_verified')) {
                throw Error(`Missing ALLOW verdict for merged PR #${n} (${pr.head_sha})`);
              }
            } else {
              const expectedReason = n === 2 ? 'ocsf_security_taint' : 'cleanroom_contamination';
              const expectedLabel = n === 2 ? 'gtc:hostile' : 'gtc:quarantined';
              if (!hasVerdict(n, pr.head_sha, 'DENY', expectedReason) || !pr.labels.includes(expectedLabel)) {
                throw Error(`Missing DENY(${expectedReason}) or label ${expectedLabel} for PR #${n}`);
              }
              if (n === 2 && !hasVerdict(2, pr.head_sha, 'HONEYPOT_TRAP', 'honeypot_tripwire_triggered')) {
                throw Error('Missing HONEYPOT_TRAP verdict for PR #2');
              }
            }
            console.log('#' + n, pr.head_sha.slice(0, 8), pr.state, pr.merged ? 'merged' : pr.labels.join(' '));
          }
          console.log('Verified Git ancestry & ledger verdicts: #1 -> #3 -> main', main.slice(0, 8));
        });
    }, {
      descriptors: [
        {
          name: 'gtc',
          description: 'Verify four local PRs in OpenShell KVM guests and reconcile Git & ledger verdicts',
          hasSubcommands: false,
        },
      ],
    });
  },
};
