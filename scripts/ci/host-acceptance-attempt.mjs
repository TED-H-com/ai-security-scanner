#!/usr/bin/env node

// Record what happens when the skill bootstrap builds the core and prepares
// the real Gitleaks scan runtime on this host. Contacts no scan target.
// Each step's JSON result is copied to the evidence directory, success or not.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [evidence] = process.argv.slice(2);
if (!evidence || process.argv.length !== 3) {
  console.error('Usage: node scripts/ci/host-acceptance-attempt.mjs EVIDENCE_DIRECTORY');
  process.exit(2);
}
mkdirSync(evidence, { recursive: true });
const root = fileURLToPath(new URL('../../', import.meta.url));
// The bootstrap refuses symbolic links and, on Windows, ancestors other
// principals can modify; the user's own resolved temporary directory is safe.
const work = realpathSync(mkdtempSync(join(tmpdir(), 'host-acceptance-')));
const revision = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
const common = ['--revision', revision, '--cache-dir', join(work, 'core'), '--profile', 'release'];
const scan = ['--capability', 'scan', '--engine', 'gitleaks', '--data-dir', join(work, 'cases')];
const steps = [
  ['build-core', ['prepare', ...common, '--build-from-source']],
  ['doctor-scan', ['doctor', ...common, ...scan]],
  ['prepare-scan', ['prepare', ...common, ...scan]],
];
const summary = { schema_version: 'ai-security-scanner.host-acceptance-attempt/v1',
  platform: process.platform, arch: process.arch, revision, target_contact: false, steps: [] };
for (const [name, parameters] of steps) {
  const result = spawnSync(process.execPath, [join(root, 'scripts/skill/bootstrap.mjs'), ...parameters], {
    cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024,
  });
  process.stderr.write(result.stderr ?? '');
  writeFileSync(join(evidence, `${name}.json`), result.stdout ?? '');
  let outcome;
  try { outcome = JSON.parse(result.stdout); } catch { outcome = null; }
  const step = { name, exit_code: result.status, error: outcome?.error ?? null,
    message: outcome?.message ?? null, next_step: outcome?.next_step ?? null,
    ready: outcome?.ready ?? outcome?.runtime_preparation?.ready ?? outcome?.detail?.ready ?? null,
    image_errors: (outcome?.detail?.images ?? outcome?.runtime_preparation?.images ?? [])
      .filter(image => image.status !== 'ready').map(image => image.error) };
  summary.steps.push(step);
  console.log(JSON.stringify(step));
  if (name === 'build-core' && result.status !== 0) break;
}
summary.scan_runtime_ready = summary.steps.at(-1)?.name === 'prepare-scan' && summary.steps.at(-1).exit_code === 0;
writeFileSync(join(evidence, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
process.exit(summary.scan_runtime_ready ? 0 : 1);
