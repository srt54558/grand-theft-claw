import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = process.cwd();
export default {
  id: 'cleanroom-airlock',
  name: 'CleanRoom Airlock',
  register(api) {
    api.registerCli(({program}) => {
      program.command('airlock').description('Verify four local PRs and reconcile the Git ref')
        .option('--check', 'Only check prerequisites')
        .option('--wire', 'Run the OpenShell KVM checks against a completed train')
        .action(({check,wire}) => {
          const run = (bin, args) => execFileSync(bin, args, {cwd: root, encoding:'utf8'}).trim();
          console.log('OpenClaw | CleanRoom Airlock | srt54558/macbox-gdk');
          run('openshell', ['policy','lint',join(root,'openshell/policies/02-nuclear-detonator.yaml')]);
          run('openshell', ['policy','lint',join(root,'openshell/policies/04-sovereign-merger.yaml')]);
          console.log('OpenShell merger policy passed lint');
          if (check) return;
          const state = process.env.AIRLOCK_RUN_DIR;
          if (!state || !state.startsWith('/')) throw Error('Set AIRLOCK_RUN_DIR to an absolute, empty directory');
          if (!wire) console.log('Starting four local pull requests. No GitHub writes.');
          if (!wire) execFileSync('bash',['demo/isolated-train.sh'], {cwd:root,stdio:'inherit'});
          const {pulls} = JSON.parse(readFileSync(join(state,'mock-github-state.json'),'utf8'));
          const git = (...args) => run('git',['-C',join(state,'mock-repo'),...args]);
          const main = git('rev-parse','main');
          if (main !== pulls[3].head_sha) throw Error('Unexpected main');
          git('merge-base','--is-ancestor',pulls[1].head_sha,main);
          const deniedPrs = new Set(
            run('sqlite3', [join(state,'ledger.db'), "SELECT DISTINCT pr_number FROM gate_verdicts WHERE verdict='DENY'"])
              .split(/\s+/).filter(Boolean).map(Number)
          );
          for (const n of [1,2,3,4]) {
            const pr = pulls[n];
            const expected = n===1 || n===3;
            if (pr.merged !== expected || pr.state !== (expected ? 'closed' : 'open') ||
                (!expected && (!deniedPrs.has(n) || !pr.labels.includes(n===2 ? 'airlock:hostile' : 'airlock:quarantined'))))
              throw Error('Unexpected result for PR '+n);
            console.log('#'+n, pr.head_sha.slice(0,8), pr.state, pr.merged ? 'merged' : pr.labels.join(' '));
          }
          console.log('Verified Git ancestry: #1 -> #3 -> main',main.slice(0,8));
          if (wire) execFileSync("bash",["demo/wire.sh"],{cwd:root,stdio:"inherit"});
        });
    }, {commands:['airlock']});
  }
};
