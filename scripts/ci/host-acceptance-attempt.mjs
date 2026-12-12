#!/usr/bin/env node

// Record what happens when the skill bootstrap builds the core and prepares
// the real Gitleaks scan runtime on this host. When preparation succeeds, scan
// a copy of the repository's own inert Gitleaks testdata and save a report.
// Contacts no other target. Each step's JSON result is copied to the evidence
// directory, success or not.
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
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
const bootstrap = join(root, 'scripts/skill/bootstrap.mjs');
const summary = { schema_version: 'ai-security-scanner.host-acceptance-attempt/v3',
  platform: process.platform, arch: process.arch, revision, target: 'owned synthetic fixture only', steps: [] };

function step(name, parameters) {
  const result = spawnSync(process.execPath, [bootstrap, ...parameters], {
    cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024,
  });
  writeFileSync(join(evidence, `${name}.stdout.json`), result.stdout ?? '');
  writeFileSync(join(evidence, `${name}.stderr.txt`), result.stderr ?? '');
  const parse = text => { try { return JSON.parse(text); } catch { return null; } };
  const lines = (result.stderr ?? '').trim().split(/\r?\n/u);
  const output = parse(result.stdout) ?? parse(lines.at(-1)) ?? null;
  const preparation = output?.runtime_preparation ?? output?.detail ?? null;
  const record = { name, exit_code: result.status, error: output?.error ?? output?.error_code ?? null, message: output?.message ?? null,
    core_source: output?.core_source ?? null, ready: output?.ready ?? preparation?.ready ?? null,
    runtime: preparation?.runtime ?? null, runtime_unavailable_reason: preparation?.runtime_unavailable_reason ?? null,
    images: (preparation?.images ?? []).map(image => ({ image: image.image, status: image.status, error: image.error ?? null })) };
  summary.steps.push(record);
  console.log(JSON.stringify(record));
  if (result.status !== 0) finish(1);
  return output;
}

function finish(code) {
  summary.completed = code === 0;
  writeFileSync(join(evidence, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
  console.log(JSON.stringify(summary, null, 2));
  process.exit(code);
}

const data = join(work, 'cases');
const common = ['--revision', revision, '--cache-dir', join(work, 'core'), '--profile', 'release'];
const scan = ['--capability', 'scan', '--engine', 'gitleaks', '--data-dir', data];
step('build-core', ['prepare', ...common, '--build-from-source']);
const doctor = spawnSync(process.execPath, [bootstrap, 'doctor', ...common, ...scan], { cwd: root, encoding: 'utf8' });
writeFileSync(join(evidence, 'doctor-scan.json'), doctor.stdout ?? '');
writeFileSync(join(evidence, 'doctor-scan.stderr.txt'), doctor.stderr ?? '');
// Keep the source-built core even when a published prebuilt core matches.
step('prepare-scan', ['prepare', ...common, '--build-from-source', ...scan]);

try {
  const fixture = join(work, 'owned-fixture');
  cpSync(join(root, 'engines/images/gitleaks/testdata'), fixture, { recursive: true });
  const cli = (name, ...parameters) => step(name, ['run', ...common, '--', '--json', '--data-dir', data, ...parameters]);
  const created = cli('create-case', 'case', 'create', '--title', 'Owned synthetic Gitleaks verification',
    '--organization', 'Synthetic development fixture', '--requested-activity', 'local-artifact-analysis');
  const attached = cli('attach-source', 'source', 'attach-workspace', '--case-id', created.id,
    '--label', 'Owned inert upstream testdata', '--path', fixture, '--profile', 'repository-working-tree');
  cli('approve-owned-scope', 'scope', 'approve', '--case-id', created.id, '--asset-id', attached.asset_id,
    '--permission', 'local-artifact-read', '--confirmed-by', 'Owner of this isolated synthetic development fixture');
  const terminal = cli('scan', 'scan', 'run', '--case-id', created.id, '--engine', 'gitleaks', '--wait');
  const shown = cli('show-case', 'case', 'show', created.id);
  const run = shown.scan_runs.find(item => item.id === terminal.run_id);
  // Record the engine runs before any later step can stop the attempt.
  Object.assign(summary, {
    real_upstream_execution: true,
    engine_status: run?.engine_runs?.map(item => `${item.engine_id}:${item.status}`) ?? [],
    engine_runs: run?.engine_runs?.map(item => ({ engine_id: item.engine_id, status: item.status, phase: item.phase,
      exit_code: item.exit_code, error_code: item.error_code, error_message: item.error_message,
      cleanup_removed: item.cleanup_removed, cleanup_detail: item.cleanup_detail, warnings: item.warnings,
      unattributed: item.unattributed, runtime_provider: item.runtime_provider })) ?? [],
    finding_count: shown.findings.length,
  });
  const raw = shown.raw_artifacts.find(item => item.relative_path.endsWith('/gitleaks.json'));
  const rawBytes = raw ? readFileSync(join(data, 'artifacts', raw.relative_path)) : Buffer.alloc(0);
  const parsed = raw ? JSON.parse(rawBytes) : [];
  const findings = Array.isArray(parsed) ? parsed : [];
  const snapshot = join(work, 'gitleaks.snapshot.json');
  cli('snapshot', 'report', 'snapshot', '--case-id', created.id, '--run-id', terminal.run_id,
    '--destination', snapshot, '--acknowledge-private-context');
  const hashes = {};
  for (const format of ['html', 'json']) {
    const original = join(work, `report.${format}`);
    const replay = join(work, `replay.${format}`);
    cli(`retrieve-${format}`, 'report', 'retrieve', '--snapshot', snapshot, '--format', format, '--destination', original);
    cli(`replay-${format}`, 'report', 'replay', '--snapshot', snapshot, '--format', format, '--destination', replay);
    const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex');
    hashes[format] = { retrieved: digest(original), replayed: digest(replay) };
  }
  Object.assign(summary, {
    // The fixture's synthetic key must be reported under Gitleaks' generic rule.
    expected_rule_matched: findings.some(item => item.RuleID === 'generic-api-key'),
    raw_secrets_fully_redacted: findings.every(item => item.Secret === 'REDACTED'),
    raw_sha256: createHash('sha256').update(rawBytes).digest('hex'),
    raw_sha256_matches_record: Boolean(raw) && createHash('sha256').update(rawBytes).digest('hex') === raw.sha256,
    raw_secret_absent: !rawBytes.includes('z9K4mP7qR2sT8vW3xY6a'),
    report_sha256: hashes,
    report_replay_equal: Object.values(hashes).every(item => item.retrieved === item.replayed),
  });
  const passed = summary.engine_status.join() === 'gitleaks:completed' && summary.finding_count > 0
    && summary.expected_rule_matched && summary.raw_secrets_fully_redacted && summary.raw_sha256_matches_record && summary.raw_secret_absent
    && summary.report_replay_equal;
  finish(passed ? 0 : 1);
} catch (error) {
  // Keep the evidence when an unexpected result stops the attempt.
  summary.unexpected_error = String(error?.stack ?? error);
  finish(1);
}
