import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { chmod, link, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, join, win32 } from 'node:path';
import test from 'node:test';
import * as bootstrapCore from '../../scripts/skill/bootstrap-core.mjs';
import * as bootstrapEntry from '../../scripts/skill/bootstrap.mjs';
import {
  BootstrapError, RECIPE, controlledBuildEnvironment, doctorBootstrap,
  parseBootstrapArguments, prepareBootstrap, runPrepared,
  validateRunArguments,
  assertWindowsAclSnapshot, auditWindowsCachePaths,
  invokeRuntimePreparation, runtimePreparationArguments,
} from '../../scripts/skill/bootstrap-core.mjs';
import { RECOGNIZED_MANAGED_RUNTIME_BUNDLES } from '../../scripts/skill/managed-runtime-bundles.mjs';
import { packRuntimeArchive, runtimeArchiveName } from '../../scripts/release/runtime-archive.mjs';
import { appPackageFixture, chunkedResponse, packageFixture } from './release-bundle-fixture.mjs';

import { digest, fixture, revision, toolchain } from './bootstrap-fixture.mjs';

test('bootstrap parser requires exact revision and separates core argv without interpreting it', () => {
  const options = parseBootstrapArguments(['run', '--revision', revision, '--cache-dir', '/cache', '--offline', '--profile', 'dev', '--', '--json', 'scan', 'status', '--case-id', '$(touch nope)']);
  assert.deepEqual(options.cliArguments, ['--json', 'scan', 'status', '--case-id', '$(touch nope)']);
  assert.equal(options.offline, true);
  assert.throws(() => parseBootstrapArguments(['prepare', '--revision', 'main', '--cache-dir', '/cache']), { code: 'invalid_revision', exitCode: 2 });
  assert.throws(() => parseBootstrapArguments(['prepare', '--revision', revision, '--cache-dir', '/cache', '--recipe', 'target-script']), { code: 'invalid_arguments' });
  assert.throws(() => parseBootstrapArguments(['prepare', '--revision', revision, '--cache-dir', '/cache', '--profile', 'dev', '--profile', 'release']), { code: 'invalid_arguments' });
  assert.throws(() => parseBootstrapArguments(['prepare', '--revision', revision, '--cache-dir', '/cache', '--', '--help']), { code: 'invalid_arguments' });
});

test('controlled build environment removes Cargo, Rust, native compiler and arbitrary overrides', () => {
  const env = controlledBuildEnvironment({ PATH: '/bin', CARGO_HOME: '/pinned/cargo', RUSTUP_HOME: '/pinned/rustup', HOME: '/home', RUSTFLAGS: '--cfg malicious', CARGO_ENCODED_RUSTFLAGS: 'bad', RUSTC_WRAPPER: '/evil', CC: '/evil', CFLAGS: 'evil', RUSTUP_TOOLCHAIN: 'nightly', TARGET: 'other', SECRET: 'never-build', AI_SECURITY_SCANNER_BOOTSTRAP_RECIPE: 'bad' });
  assert.deepEqual(env, { PATH: '/bin', CARGO_HOME: '/pinned/cargo', RUSTUP_HOME: '/pinned/rustup', HOME: '/home', RUSTUP_TOOLCHAIN: '1.98.0', RUSTUP_AUTO_INSTALL: '0', CARGO_TERM_COLOR: 'never', CARGO_INCREMENTAL: '0' });
});

test('cache publishes verified receipt and reuses core across prompt-only revisions', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap({ ...f.options, offline: true }, f.deps);
  assert.equal(first.cache_hit, false);
  assert.equal(f.state.builds, 1);
  assert.equal(f.state.offline, true);
  assert.equal(first.receipt.source.revision, revision);
  assert.equal(first.receipt.runtime.prepared, false);
  assert.equal(first.receipt.artifacts[0].sha256, digest(await readFile(first.executable)));
  await writeFile(join(f.source, 'SKILL.md'), 'A prompt-only update.\n');
  f.state.revision = 'b'.repeat(40);
  const second = await prepareBootstrap({ ...f.options, revision: f.state.revision }, f.deps);
  assert.equal(second.cache_hit, true);
  assert.equal(second.cache_key, first.cache_key);
  assert.equal(second.receipt.source.revision, revision);
  assert.equal(second.requested_source.revision, f.state.revision);
  assert.equal(f.state.builds, 1);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'staging')), []);
});

test('core source, lockfile, native toolchain, profile, and recipe each invalidate the cache', async t => {
  const f = await fixture(t);
  const keys = [(await prepareBootstrap(f.options, f.deps)).cache_key];
  await writeFile(join(f.source, 'core.rs'), 'fn main() { changed(); }\n');
  keys.push((await prepareBootstrap(f.options, f.deps)).cache_key);
  await writeFile(join(f.source, 'Cargo.lock'), 'version = 4\n# changed\n');
  keys.push((await prepareBootstrap(f.options, f.deps)).cache_key);
  const changedTools = { ...f.deps, inspectToolchain: async () => ({ ...toolchain, compiler: { ...toolchain.compiler, version: 'new native compiler' } }) };
  keys.push((await prepareBootstrap(f.options, changedTools)).cache_key);
  keys.push((await prepareBootstrap({ ...f.options, profile: 'release' }, changedTools)).cache_key);
  await writeFile(join(f.source, 'scripts', 'skill', 'bootstrap-core.mjs'), '// changed trusted recipe\n');
  keys.push((await prepareBootstrap({ ...f.options, profile: 'release' }, changedTools)).cache_key);
  await writeFile(join(f.source, 'scripts', 'skill', 'managed-runtime-bundles.mjs'), '// changed trusted runtime list\n');
  keys.push((await prepareBootstrap({ ...f.options, profile: 'release' }, changedTools)).cache_key);
  await writeFile(join(f.source, 'scripts', 'skill', 'release-bundle.mjs'), '// changed release verification recipe\n');
  keys.push((await prepareBootstrap({ ...f.options, profile: 'release' }, changedTools)).cache_key);
  assert.equal(new Set(keys).size, 8);
  assert.equal(f.state.builds, 8);
});

test('cached artifact corruption fails before executing identity or rebuilding', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const identities = f.state.identities;
  await writeFile(first.executable, 'tampered');
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'artifact_digest_mismatch' });
  assert.equal(f.state.identities, identities);
  assert.equal(f.state.builds, 1);
});

test('receipt corruption and incompatible executable identity fail closed', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const receipt = JSON.parse(await readFile(first.receipt_path, 'utf8'));
  receipt.build_outcome = 'failed';
  await writeFile(first.receipt_path, JSON.stringify(receipt));
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'cache_receipt_mismatch' });
  const other = await fixture(t);
  await assert.rejects(prepareBootstrap(other.options, { ...other.deps, readIdentity: async () => ({ schema_version: 'old' }) }), { code: 'artifact_identity_mismatch' });
  assert.deepEqual(await readdir(join(other.options.cacheDir, 'entries')), []);
});

test('failed replacement build preserves prior ready pointer and artifacts', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const readyPath = join(f.options.cacheDir, 'ready', 'core-dev-fixture-native.json');
  const before = await readFile(readyPath);
  await writeFile(join(f.source, 'core.rs'), 'changed source\n');
  f.state.fail = true;
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'build_failed' });
  assert.deepEqual(await readFile(readyPath), before);
  assert.equal(digest(await readFile(first.executable)), first.receipt.artifacts[0].sha256);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'staging')), []);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
});

test('concurrent preparation never takes over an active key lock', async t => {
  const f = await fixture(t);
  let enter;
  const entered = new Promise(resolve => { enter = resolve; });
  let finish;
  const blocked = new Promise(resolve => { finish = resolve; });
  f.state.buildHook = async () => { enter(); await blocked; };
  const first = prepareBootstrap(f.options, f.deps);
  await entered;
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'cache_busy', exitCode: 3 });
  finish();
  await first;
  assert.equal(f.state.builds, 1);
});

test('dirty source needs explicit development choice and is recorded', async t => {
  const f = await fixture(t);
  f.state.dirty = true;
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'dirty_source', exitCode: 2 });
  await assert.rejects(readFile(join(f.options.cacheDir, '.ai-security-scanner-bootstrap.json')), { code: 'ENOENT' });
  const result = await prepareBootstrap({ ...f.options, allowDirty: true }, f.deps);
  assert.equal(result.receipt.source.dirty, true);
  assert.equal(result.receipt.source.development_dirty_allowed, true);
  assert.equal(result.receipt.source.input_sha256, result.receipt.cache_identity.input_sha256);
});

test('changes during build reject publication and preserve previous ready entry', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  await writeFile(join(f.source, 'core.rs'), 'next build');
  f.state.buildHook = async () => writeFile(join(f.source, 'core.rs'), 'changed during build');
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'source_changed' });
  const ready = JSON.parse(await readFile(join(f.options.cacheDir, 'ready', 'core-dev-fixture-native.json'), 'utf8'));
  assert.equal(ready.cache_key, first.cache_key);
});

test('dedicated cache refuses existing user directory and insecure permissions', async t => {
  const f = await fixture(t);
  await mkdir(f.options.cacheDir, { mode: 0o700 });
  await writeFile(join(f.options.cacheDir, 'evidence.txt'), 'preserve me');
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'unowned_cache_directory' });
  assert.equal(await readFile(join(f.options.cacheDir, 'evidence.txt'), 'utf8'), 'preserve me');
  if (process.platform !== 'win32') {
    await chmod(f.options.cacheDir, 0o755);
    await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'unsafe_cache_permissions' });
  }
});

test('cache refuses symbolic link traversal and artifact replacement', { skip: process.platform === 'win32' ? 'Symbolic link creation requires Windows privileges' : false }, async t => {
  const f = await fixture(t);
  const outside = join(f.root, 'outside');
  await mkdir(outside, { mode: 0o700 });
  await symlink(outside, f.options.cacheDir);
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'unsafe_cache_path' });
  assert.deepEqual(await readdir(outside), []);
  await rm(f.options.cacheDir);
  const first = await prepareBootstrap(f.options, f.deps);
  await rm(first.executable);
  await symlink(join(f.source, 'core.rs'), first.executable);
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'unsafe_cache_file' });
});

test('Cargo configuration in the cache ancestry or Cargo home is refused', async t => {
  const f = await fixture(t);
  await mkdir(join(f.root, '.cargo'));
  await writeFile(join(f.root, '.cargo', 'config.toml'), '[build]\nrustc-wrapper="evil"\n');
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'cargo_configuration_override', message: /Temporarily rename this file.*CARGO_HOME/ });
  assert.equal(f.state.builds, 0);
  await rm(join(f.root, '.cargo'), { recursive: true });
  await mkdir(join(f.root, 'cargo'));
  await writeFile(join(f.root, 'cargo', 'config'), '[alias]\n');
  await assert.rejects(prepareBootstrap(f.options, { ...f.deps, environment: { ...f.deps.environment, CARGO_HOME: join(f.root, 'cargo') } }), { code: 'cargo_configuration_override' });
});

test('doctor is read only and does not pretend core build provisions scan runtime', async t => {
  const f = await fixture(t);
  const result = await doctorBootstrap(f.options, f.deps);
  assert.equal(result.ready, true);
  assert.equal(result.execution.scanner_runtime, 'not prepared');
  await assert.rejects(readdir(f.options.cacheDir), { code: 'ENOENT' });
  const scanOptions = { ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') };
  const unavailable = await doctorBootstrap(scanOptions, { ...f.deps, prepareRuntime: () => assert.fail('doctor must never prepare a runtime') });
  assert.equal(unavailable.ready, false);
  assert.equal(unavailable.checks.find(check => check.name === 'requested_capability').ready, false);
  await assert.rejects(prepareBootstrap({ ...scanOptions, command: 'run' }, f.deps), { code: 'invalid_arguments' });
  assert.equal(f.state.builds, 0);
});

function runtimeResult(options, overrides = {}) {
  return {
    schema_version: 'ai-security-scanner.runtime-preparation/v1', ready: true, offline: options.offline === true,
    engines: options.engineIds, runtime: { provider: 'fixture' },
    images: options.engineIds.map(id => ({ role: 'engine', engine_ids: [id], image: `fixture/${id}@sha256:${'a'.repeat(64)}`, status: 'ready', error: null })),
    receipt_path: join(options.dataDir, 'runtime-preparations', 'fixture.json'), ...overrides,
  };
}

test('scan preparation arguments require explicit selected engines and data before any build', async t => {
  const f = await fixture(t);
  const base = ['prepare', '--revision', revision, '--cache-dir', f.options.cacheDir];
  const parsed = parseBootstrapArguments([...base, '--capability', 'scan', '--engine', 'gitleaks,semgrep', '--data-dir', join(f.root, 'data'), '--offline']);
  assert.deepEqual(parsed.engineIds, ['gitleaks', 'semgrep']);
  assert.equal(parsed.offline, true);
  for (const extra of [
    ['--capability', 'scan'],
    ['--capability', 'scan', '--engine', 'gitleaks,gitleaks', '--data-dir', join(f.root, 'data')],
    ['--capability', 'scan', '--engine', 'gitleaks,', '--data-dir', join(f.root, 'data')],
    ['--capability', 'core', '--engine', 'gitleaks'],
    ['--capability', 'scan', '--engine', 'gitleaks', '--data-dir', join(f.options.cacheDir, 'data')],
  ]) assert.throws(() => parseBootstrapArguments([...base, ...extra]), error => error instanceof BootstrapError && error.exitCode === 2);
  await assert.rejects(prepareBootstrap({ ...parsed, command: 'run' }, f.deps), { code: 'invalid_arguments' });
  assert.equal(f.state.builds, 0);
  await assert.rejects(readdir(f.options.cacheDir), { code: 'ENOENT' });
});

test('selected runtime preparation reuses the exact core entry and releases its build lock', async t => {
  const f = await fixture(t);
  const core = await prepareBootstrap(f.options, f.deps);
  const options = { ...f.options, capability: 'scan', engineIds: ['gitleaks', 'semgrep'], dataDir: join(f.root, 'data'), offline: true };
  let preparations = 0;
  const prepareRuntime = async (executable, request) => {
    preparations += 1;
    assert.equal(executable, core.executable);
    assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
    assert.deepEqual(request.engineIds, options.engineIds);
    return runtimeResult(request);
  };
  const selected = await prepareBootstrap(options, { ...f.deps, prepareRuntime });
  assert.equal(selected.cache_hit, true);
  assert.equal(selected.cache_key, core.cache_key);
  assert.equal(selected.receipt.receipt_sha256, core.receipt.receipt_sha256);
  assert.equal(selected.receipt.cache_identity.capability, 'core');
  assert.equal(selected.receipt.runtime.prepared, false);
  assert.equal(selected.requested_capability, 'scan');
  assert.equal(selected.runtime_preparation.ready, true);
  assert.equal(selected.runtime_preparation.offline, true);
  assert.equal(f.state.builds, 1);
  assert.equal(preparations, 1);
  assert.equal((await prepareBootstrap(f.options, f.deps)).cache_key, core.cache_key);
});

test('runtime preparation failure preserves core readiness and the concrete child result', async t => {
  const f = await fixture(t);
  const options = { ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') };
  const failed = runtimeResult(options, { ready: false, images: [{ role: 'engine', engine_ids: ['gitleaks'], image: 'fixture', status: 'failed', error: 'Pinned image unavailable' }] });
  await assert.rejects(prepareBootstrap(options, { ...f.deps, prepareRuntime: async () => failed }), error => {
    assert.equal(error.code, 'runtime_preparation_failed');
    assert.deepEqual(error.details, failed);
    return true;
  });
  const core = await prepareBootstrap(f.options, f.deps);
  assert.equal(core.cache_hit, true);
  assert.equal(f.state.builds, 1);
  assert.equal(core.runtime_preparation, undefined);
});

test('runtime preparation constructs only the fixed Rust command and explicit source overrides', () => {
  const options = { engineIds: ['gitleaks', 'semgrep'], dataDir: 'selected-data', managedRuntimeBundle: 'selected-bundle', localImageDirectory: 'selected-images', offline: true };
  const args = runtimePreparationArguments(options);
  assert.deepEqual(args.slice(0, 2), ['--json', '--data-dir']);
  assert.deepEqual(args.slice(-6), ['runtime', 'prepare', '--engine', 'gitleaks,semgrep', '--bootstrap-control-stdin', '--offline']);
  assert.equal(args[3], '--managed-runtime-bundle');
  assert.equal(args[5], '--release-approved-local-image-directory');
});

async function runtimeChild(t, script) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'scanner-runtime-child-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const executable = join(root, 'fixture-core');
  await writeFile(executable, `#!${process.execPath}\n${script}\n`, { mode: 0o700 });
  return { root, executable, options: { capability: 'scan', engineIds: ['gitleaks'], dataDir: join(root, 'data'), offline: true } };
}

test('runtime child keeps fixed argv literal and removes ambient product source overrides', async t => {
  const f = await runtimeChild(t, `process.stdout.write(JSON.stringify({schema_version:'ai-security-scanner.runtime-preparation/v1',ready:true,offline:true,engines:['gitleaks'],runtime:{args:process.argv.slice(2),ambient:Object.keys(process.env).filter(key=>['AI_SECURITY_SCANNER_DATA_DIR','AI_SECURITY_SCANNER_MANAGED_RUNTIME_BUNDLE','AI_SECURITY_SCANNER_RELEASE_APPROVED_LOCAL_IMAGE_DIRECTORY'].includes(key.toUpperCase()))},images:[{role:'engine',engine_ids:['gitleaks'],image:'fixture@sha256:${'a'.repeat(64)}',status:'ready',error:null}],receipt_path:'fixture-receipt'}));`);
  const result = await invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable], environment: {
    ...process.env,
    AI_SECURITY_SCANNER_MANAGED_RUNTIME_BUNDLE: '/ambient/unselected',
    ai_security_scanner_managed_runtime_bundle: '/ambient/lowercase-bundle',
    Ai_Security_Scanner_Data_Dir: '/ambient/mixed-case-data',
    ai_SECURITY_scanner_RELEASE_APPROVED_local_IMAGE_directory: '/ambient/mixed-case-images',
  } });
  assert.deepEqual(result.runtime.args, runtimePreparationArguments(f.options));
  assert.deepEqual(result.runtime.ambient, []);
});

test('runtime child preserves failed receipts and refuses successful malformed or mismatched JSON', async t => {
  const f = await runtimeChild(t, `process.stdout.write(JSON.stringify({schema_version:'ai-security-scanner.runtime-preparation/v1',ready:false,offline:true,engines:['gitleaks'],runtime:null,images:[{status:'failed',error:'Unavailable'}],receipt_path:'preserved-receipt'}));process.exitCode=3;`);
  await assert.rejects(invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable] }), error => {
    assert.equal(error.exitCode, 3);
    assert.equal(error.details.receipt_path, 'preserved-receipt');
    assert.equal(error.details.ready, false);
    return true;
  });
  await writeFile(f.executable, `#!${process.execPath}\nprocess.stdout.write('not JSON');\n`, { mode: 0o700 });
  await assert.rejects(invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable] }), { code: 'invalid_runtime_preparation_result' });
  await writeFile(f.executable, `#!${process.execPath}\nprocess.stdout.write(JSON.stringify(${JSON.stringify(runtimeResult(f.options, { engines: ['semgrep'] }))}));\n`, { mode: 0o700 });
  await assert.rejects(invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable] }), { code: 'invalid_runtime_preparation_result' });
});

test('runtime preparation cancellation waits for the child owner to settle before returning', async t => {
  const f = await runtimeChild(t, `import fs from 'node:fs';process.stdin.on('data',bytes=>{if(bytes.toString()!=='terminate\\n')process.exit(2);setTimeout(()=>{fs.writeFileSync(process.env.SETTLED,'done');process.stdout.write(JSON.stringify({schema_version:'ai-security-scanner.runtime-preparation/v1',ready:false,offline:true,engines:['gitleaks'],runtime:null,images:[],receipt_path:'cancelled-receipt'}));process.exit(143);},80)});`);
  const settled = join(f.root, 'settled');
  const listeners = process.listenerCount('SIGTERM');
  await assert.rejects(invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable], environment: { ...process.env, SETTLED: settled }, timeoutMs: 50 }), error => {
    assert.equal(error.code, 'runtime_preparation_deadline');
    assert.equal(error.exitCode, 4);
    assert.equal(error.details.receipt_path, 'cancelled-receipt');
    return true;
  });
  assert.equal(await readFile(settled, 'utf8'), 'done');
  assert.equal(process.listenerCount('SIGTERM'), listeners);
});

test('runtime output limit cancels and joins the owner without retaining unbounded JSON', async t => {
  const f = await runtimeChild(t, `import fs from 'node:fs';process.stdin.on('data',bytes=>{if(bytes.toString()!=='terminate\\n')process.exit(2);setTimeout(()=>{fs.writeFileSync(process.env.SETTLED,'done');process.exit(143)},40)});process.stdout.write('x'.repeat(2*1024*1024));`);
  const settled = join(f.root, 'settled');
  await assert.rejects(invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable], environment: { ...process.env, SETTLED: settled } }), { code: 'runtime_preparation_output_limit' });
  assert.equal(await readFile(settled, 'utf8'), 'done');
});

test('SIGINT reaches the runtime owner through its control pipe and preserves its cancelled receipt', async t => {
  const f = await runtimeChild(t, `import fs from 'node:fs';process.stdin.on('data',bytes=>{if(bytes.toString()!=='cancel\\n')process.exit(2);setTimeout(()=>{fs.writeFileSync(process.env.SETTLED,'done');process.stdout.write(JSON.stringify({schema_version:'ai-security-scanner.runtime-preparation/v1',ready:false,offline:true,engines:['gitleaks'],runtime:null,images:[],receipt_path:'interrupted-receipt'}));process.exit(130)},40)});fs.writeFileSync(process.env.READY,'ready');`);
  const ready = join(f.root, 'ready');
  const settled = join(f.root, 'settled');
  const before = process.listenerCount('SIGINT');
  const completion = invokeRuntimePreparation(process.execPath, f.options, { argvPrefix: [f.executable], environment: { ...process.env, READY: ready, SETTLED: settled }, timeoutMs: 5000 }).then(
    () => assert.fail('interruption must not report ready'), error => error,
  );
  let announced = false;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (await readFile(ready).then(() => true, () => false)) { announced = true; break; }
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(announced, true);
  process.emit('SIGINT');
  const error = await completion;
  assert.equal(error.code, 'interrupted');
  assert.equal(error.exitCode, 130);
  assert.equal(error.details.receipt_path, 'interrupted-receipt');
  assert.equal(await readFile(settled, 'utf8'), 'done');
  assert.equal(process.listenerCount('SIGINT'), before);
});

test('ready runtime results must cover exactly the selected engines with pinned ready images', async t => {
  const f = await fixture(t);
  const options = { ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') };
  for (const value of [
    runtimeResult(options, { images: [] }),
    runtimeResult(options, { runtime: null }),
    runtimeResult(options, { receipt_path: null }),
    runtimeResult(options, { images: [{ role: 'engine', engine_ids: ['semgrep'], image: `fixture@sha256:${'a'.repeat(64)}`, status: 'ready' }] }),
    runtimeResult(options, { images: [{ role: 'engine', engine_ids: ['gitleaks'], image: 'fixture:latest', status: 'ready' }] }),
  ]) {
    await assert.rejects(prepareBootstrap(options, { ...f.deps, prepareRuntime: async () => value }), { code: 'invalid_runtime_preparation_result' });
  }
  assert.equal(f.state.builds, 1);
});

test('run rechecks artifacts and propagates child exit without shell evaluation', async t => {
  const f = await fixture(t);
  const result = await prepareBootstrap(f.options, f.deps);
  assert.equal(await runPrepared(result, ['--data-dir', join(f.root, 'data'), '17'], { ...f.deps, commandExecutable: process.execPath, argvPrefix: [result.executable] }), 17);
  await writeFile(result.executable, 'corrupted between prepare and run');
  await assert.rejects(runPrepared(result, ['build-identity'], f.deps), { code: 'artifact_digest_mismatch' });
});

test('run requires an explicit data namespace before ordinary commands', () => {
  for (const args of [['build-identity'], ['--json', 'build-identity'], ['--help'], ['--version'], ['--data-dir', '/selected/data', 'scan', 'status'], ['--json', '--data-dir=/selected/data', 'case', 'list']]) {
    assert.doesNotThrow(() => validateRunArguments(args));
  }
  for (const args of [[], ['case', 'list'], ['scan', 'status', '--case-id', 'build-identity'], ['report', 'inspect', '--snapshot', '--data-dir=/fake'], ['scan', 'run', '--data-dir', '/late']]) {
    assert.throws(() => validateRunArguments(args), { code: 'explicit_data_directory_required', exitCode: 2 });
  }
});

test('unsafe writable ancestors and caches inside source are refused before creating entries', { skip: process.platform === 'win32' ? 'POSIX permission modes are required' : false }, async t => {
  const f = await fixture(t);
  const writable = join(f.root, 'writable');
  await mkdir(writable);
  await chmod(writable, 0o777);
  await assert.rejects(prepareBootstrap({ ...f.options, cacheDir: join(writable, 'cache') }, f.deps), { code: 'unsafe_cache_ancestor' });
  const inside = { ...f.options, cacheDir: join(f.source, 'cache') };
  assert.equal((await doctorBootstrap(inside, f.deps)).ready, false);
  await assert.rejects(prepareBootstrap(inside, f.deps), { code: 'unsafe_cache_path' });
  await assert.rejects(readdir(inside.cacheDir), { code: 'ENOENT' });
});

test('clean pin compares raw Git blobs even when assume-unchanged hides source edits', async t => {
  const f = await fixture(t);
  const git = args => execFileSync('git', ['-C', f.source, ...args], { encoding: 'utf8' }).trim();
  git(['init', '-q']);
  git(['config', 'core.autocrlf', 'false']);
  git(['add', '.']);
  git(['-c', 'user.name=Bootstrap Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Pinned source']);
  const pinned = git(['rev-parse', 'HEAD']);
  const realSourceInspection = { ...f.deps };
  delete realSourceInspection.inspectSource;
  delete realSourceInspection.validatePinnedInputs;
  await prepareBootstrap({ ...f.options, revision: pinned }, realSourceInspection);
  git(['update-index', '--assume-unchanged', 'scripts/skill/managed-runtime-bundles.mjs']);
  await writeFile(join(f.source, 'scripts', 'skill', 'managed-runtime-bundles.mjs'), '// hidden runtime list change\n');
  assert.equal(git(['status', '--porcelain=v1']), '');
  await assert.rejects(prepareBootstrap({ ...f.options, revision: pinned }, realSourceInspection), { code: 'dirty_source' });
  await writeFile(join(f.source, 'scripts', 'skill', 'managed-runtime-bundles.mjs'), '// managed-runtime-bundles.mjs trusted fixture recipe\n');
  git(['update-index', '--no-assume-unchanged', 'scripts/skill/managed-runtime-bundles.mjs']);
  git(['update-index', '--assume-unchanged', 'core.rs']);
  await writeFile(join(f.source, 'core.rs'), 'a hidden source change');
  assert.equal(git(['status', '--porcelain=v1']), '');
  await assert.rejects(prepareBootstrap({ ...f.options, revision: pinned }, realSourceInspection), { code: 'dirty_source' });
  const development = await prepareBootstrap({ ...f.options, revision: pinned, allowDirty: true }, realSourceInspection);
  assert.equal(development.receipt.source.input_dirty, true);
  assert.equal(development.receipt.source.dirty, true);
  assert.equal(f.state.builds, 2);
});

test('native SDK selection participates in core cache identity', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const second = await prepareBootstrap(f.options, { ...f.deps, environment: { ...f.deps.environment, INCLUDE: '/different/sdk/include', LIB: '/different/sdk/lib' } });
  assert.notEqual(first.cache_key, second.cache_key);
  assert.equal(f.state.builds, 2);
});

test('recipe edits during build reject publication while unrelated prose edits do not', async t => {
  const f = await fixture(t);
  f.state.buildHook = async () => {
    await writeFile(join(f.source, 'SKILL.md'), 'New prompt text during a core build.');
    f.state.dirty = true;
  };
  const first = await prepareBootstrap(f.options, f.deps);
  assert.equal(first.cache_hit, false);
  assert.equal(first.receipt.source.dirty, false);
  await writeFile(join(f.source, 'core.rs'), 'a new core revision');
  f.state.buildHook = async () => writeFile(join(f.source, 'scripts', 'skill', 'bootstrap-core.mjs'), '// recipe changed during build');
  await assert.rejects(prepareBootstrap({ ...f.options, allowDirty: true }, f.deps), { code: 'source_changed' });
  const ready = JSON.parse(await readFile(join(f.options.cacheDir, 'ready', 'core-dev-fixture-native.json'), 'utf8'));
  assert.equal(ready.cache_key, first.cache_key);
});

test('Cargo hardlinked outputs are copied into single-link cache artifacts', async t => {
  const f = await fixture(t);
  const build = async parameters => {
    await f.deps.build(parameters);
    const binary = join(parameters.targetDirectory, toolchain.target, 'debug', `ai-security-scanner-cli${process.platform === 'win32' ? '.exe' : ''}`);
    const dependencyDirectory = join(parameters.targetDirectory, toolchain.target, 'debug', 'deps');
    await mkdir(dependencyDirectory);
    await link(binary, join(dependencyDirectory, 'ai-security-scanner-cli-hash'));
    assert.equal((await lstat(binary)).nlink, 2);
  };
  const result = await prepareBootstrap(f.options, { ...f.deps, build });
  assert.equal((await lstat(result.executable)).nlink, 1);
  assert.equal((await prepareBootstrap(f.options, { ...f.deps, build })).cache_hit, true);
  await link(result.executable, join(f.root, 'external-cache-alias'));
  await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'unsafe_cache_file' });
  assert.equal(f.state.builds, 1);
});

const aclUser = 'S-1-5-21-100-200-300-1001';
const aclOther = 'S-1-5-21-100-200-300-1002';
const aclPath = 'C:\\Users\\fixture\\scanner-cache';
function aclFixture(aces, { owner = aclUser, hasDacl = true } = {}) {
  return {
    schema_version: 'ai-security-scanner.windows-cache-acl/v1', current_user_sid: aclUser,
    records: [{ path: aclPath, kind: 'directory', owner_sid: owner, has_dacl: hasDacl, reparse_point: false, aces }],
  };
}
const allow = (sid, rights = 0x1f01ff, flags = 0) => ({ type: 'allow', sid, rights, flags });

test('Windows private cache ACL requires trusted owners and rejects foreign access even behind deny ACEs', () => {
  const request = [{ path: aclPath, kind: 'directory', access: 'private' }];
  assert.doesNotThrow(() => assertWindowsAclSnapshot(aclFixture([
    allow(aclUser), allow('S-1-5-18'), allow('S-1-5-32-544'), allow('S-1-3-0', 0x1f01ff, 11),
  ]), request));
  for (const record of [
    aclFixture([allow(aclUser), allow(aclOther, 2)]),
    aclFixture([allow(aclUser), allow('S-1-1-0', 0x120089)]),
    aclFixture([{ type: 'deny', sid: aclOther, rights: 0x1f01ff, flags: 0 }, allow(aclOther, 2)]),
    aclFixture([allow(aclUser), allow(aclOther, 2, 11)]),
    aclFixture([allow(aclUser)], { owner: aclOther }),
    aclFixture([], { hasDacl: false }),
  ]) assert.throws(() => assertWindowsAclSnapshot(record, request), { code: 'unsafe_windows_cache_acl' });
});

test('Windows ancestor ACL allows traversal and new folders but rejects replacement and permissions rights', () => {
  const request = [{ path: aclPath, kind: 'directory', access: 'ancestor' }];
  assert.doesNotThrow(() => assertWindowsAclSnapshot(aclFixture([
    allow(aclUser), allow('S-1-5-11', 0x1200ad), // read/traverse + CreateDirectories
    allow('S-1-3-0', 0x1f01ff, 11), // inheritance-only CREATOR OWNER
  ]), request));
  for (const rights of [2, 16, 64, 256, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000]) {
    assert.throws(() => assertWindowsAclSnapshot(aclFixture([allow(aclUser), allow(aclOther, rights)]), request), { code: 'unsafe_windows_cache_acl' });
  }
});

test('Windows ACL verification fails closed for missing paths, unknown ACEs, and reparse points', () => {
  const request = [{ path: aclPath, kind: 'directory', access: 'private' }];
  assert.throws(() => assertWindowsAclSnapshot({ ...aclFixture([]), records: [] }, request), { code: 'windows_acl_unavailable' });
  assert.throws(() => assertWindowsAclSnapshot(aclFixture([{ ...allow(aclUser), type: 'unsupported' }]), request), { code: 'unsafe_windows_cache_acl' });
  const reparse = aclFixture([allow(aclUser)]);
  reparse.records[0].reparse_point = true;
  assert.throws(() => assertWindowsAclSnapshot(reparse, request), { code: 'unsafe_windows_cache_acl' });
});

test('native Windows ACL verifier accepts private directories and rejects a broad writable ACE', { skip: process.platform !== 'win32' ? 'Windows ACL verification requires Windows' : false }, async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'scanner-native-acl-test-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const powershell = join(process.env.SystemRoot || process.env.SYSTEMROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const initialize = String.raw`
$ErrorActionPreference = 'Stop'
$path = [Environment]::GetEnvironmentVariable('SCANNER_TEST_ACL_PATH')
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($user.Value, 'S-1-5-18', 'S-1-5-32-544')) {
  $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
  $acl.AddAccessRule($rule)
}
[IO.Directory]::SetAccessControl($path, $acl)
`;
  const env = { ...process.env, SCANNER_TEST_ACL_PATH: root };
  execFileSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', initialize], { env, timeout: 15_000 });
  const request = [{ path: root, kind: 'directory', access: 'private' }];
  await assert.doesNotReject(auditWindowsCachePaths(request));
  const broaden = String.raw`
$ErrorActionPreference = 'Stop'
$path = [Environment]::GetEnvironmentVariable('SCANNER_TEST_ACL_PATH')
$acl = [IO.Directory]::GetAccessControl($path)
$rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'), [Security.AccessControl.FileSystemRights]::WriteData, [Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule)
[IO.Directory]::SetAccessControl($path, $acl)
`;
  execFileSync(powershell, ['-NoProfile', '-NonInteractive', '-Command', broaden], { env, timeout: 15_000 });
  await assert.rejects(auditWindowsCachePaths(request), { code: 'unsafe_windows_cache_acl' });
  await assert.rejects(auditWindowsCachePaths([{ ...request[0], access: 'ancestor' }]), { code: 'unsafe_windows_cache_acl' });
});

test('run selects a prepared core without inspecting or building a toolchain', async t => {
  const f = await fixture(t);
  const { loadPreparedBootstrap } = await import('../../scripts/skill/bootstrap-core.mjs');
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'core_not_prepared' });
  await prepareBootstrap(f.options, f.deps);
  const result = await loadPreparedBootstrap(f.options, { ...f.deps, inspectToolchain: () => { throw Error('toolchain'); }, build: () => { throw Error('build'); } });
  assert.equal(result.cache_hit, true);
  assert.equal(f.state.builds, 1);
  await writeFile(join(f.source, 'core.rs'), 'changed');
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'core_not_prepared' });
});

test('archive operations that do not read data accept no data directory', () => {
  for (const action of ['verify', 'restore-preview', 'restore']) assert.deepEqual(validateRunArguments(['--json', 'archive', action, '--archive', '/x']), ['archive', action, '--archive', '/x']);
  assert.throws(() => validateRunArguments(['--json', 'archive', 'create']), { code: 'explicit_data_directory_required' });
});

test('doctor gives a Rust installation step when tools are missing', async t => {
  const f = await fixture(t);
  const deps = { ...f.deps, inspectToolchain: undefined, environment: { PATH: join(f.root, 'missing'), HOME: join(f.root, 'home') } };
  delete deps.inspectToolchain;
  const result = await doctorBootstrap(f.options, deps);
  assert.match(result.checks.find(c => c.name === 'rust_toolchain').reason, /rustup toolchain install 1\.98\.0/);
  await assert.rejects(prepareBootstrap(f.options, deps), { code: 'rust_toolchain_unavailable', exitCode: 4 });
});

test('bootstrap error schema is documented before CLI recovery', async () => {
  for (const path of ['docs/skill-bootstrap.md', 'skills/ai-security-scanner/references/cloudflare-source-audit.md']) {
    assert.match(await readFile(path, 'utf8'), /ai-security-scanner\.bootstrap-error\/v1/);
  }
  assert.match(await readFile('docs/skill-bootstrap.md', 'utf8'), /next_step/);
});


test('prepared selection refuses mismatches, tampering and ambiguous pointers', async t => {
  const f = await fixture(t);
  const { loadPreparedBootstrap } = await import('../../scripts/skill/bootstrap-core.mjs');
  const result = await prepareBootstrap(f.options, f.deps);
  await assert.rejects(loadPreparedBootstrap({ ...f.options, profile: 'release' }, f.deps), { code: 'core_not_prepared' });
  const pointer = join(f.options.cacheDir, 'ready', 'core-dev-fixture-native.json');
  const original = await readFile(pointer);
  await writeFile(join(f.options.cacheDir, 'ready', 'core-dev-another.json'), original);
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'ambiguous_ready_pointer' });
  await rm(join(f.options.cacheDir, 'ready', 'core-dev-another.json'));
  const value = JSON.parse(original); value.receipt_sha256 = '0'.repeat(64);
  await writeFile(pointer, JSON.stringify(value));
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'cache_receipt_mismatch' });
  await writeFile(pointer, original);
  const receipt = JSON.parse(await readFile(result.receipt_path)); receipt.build_outcome = 'failed';
  await writeFile(result.receipt_path, JSON.stringify(receipt));
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'cache_receipt_mismatch' });
  assert.equal(f.state.builds, 1);
});

test('a later revision with identical build inputs runs the core that was already prepared', async t => {
  const f = await fixture(t);
  const { loadPreparedBootstrap } = await import('../../scripts/skill/bootstrap-core.mjs');
  const first = await prepareBootstrap(f.options, f.deps);
  f.state.revision = 'b'.repeat(40);
  const later = { ...f.options, revision: f.state.revision };
  assert.equal((await prepareBootstrap(later, f.deps)).cache_hit, true);
  const selected = await loadPreparedBootstrap(later, f.deps);
  assert.equal(selected.cache_key, first.cache_key);
  assert.equal(selected.requested_source.revision, f.state.revision);
  assert.equal(f.state.builds, 1);
});

test('looking for a prepared core does not create a cache directory', async t => {
  const f = await fixture(t);
  const { loadPreparedBootstrap } = await import('../../scripts/skill/bootstrap-core.mjs');
  await assert.rejects(loadPreparedBootstrap(f.options, f.deps), { code: 'core_not_prepared', exitCode: 2 });
  await assert.rejects(lstat(f.options.cacheDir), { code: 'ENOENT' });
});

test('an interrupted build stops the compilers it started and releases its lock', { skip: process.platform === 'win32' ? 'POSIX process groups are required for this interruption test' : false }, async t => {
  const f = await fixture(t);
  const tools = join(f.root, 'tools');
  await mkdir(tools);
  const pids = join(f.root, 'build-pids');
  // Stands in for Cargo: starts a compiler-like child, then waits for it.
  await writeFile(join(tools, 'cargo'), `#!/bin/sh\nsleep 300 &\necho "$$ $!" > ${JSON.stringify(pids)}\nwait\n`, { mode: 0o755 });
  const helper = join(f.root, 'interrupt-build.mjs');
  const moduleUrl = new URL('../../scripts/skill/bootstrap-core.mjs', import.meta.url).href;
  await writeFile(helper, `import { prepareBootstrap } from ${JSON.stringify(moduleUrl)};
const options = ${JSON.stringify(f.options)};
const deps = { sourceRoot: ${JSON.stringify(f.source)}, environment: ${JSON.stringify({ ...f.deps.environment, PATH: `${tools}:${process.env.PATH}` })},
 inspectSource: async () => ({revision: options.revision, dirty: false}), validatePinnedInputs: async () => false,
 collectInputManifest: async () => (${JSON.stringify(await f.deps.collectInputManifest())}), inspectToolchain: async () => (${JSON.stringify(toolchain)}),
 stageInputSnapshot: async () => {} };
try { await prepareBootstrap(options, deps); } catch (error) { console.error(error.code); process.exitCode = error.exitCode || 4; }
`);
  const child = spawn(process.execPath, [helper], { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', bytes => { stderr += bytes; });
  // Wait for the exit itself: a compiler left running would keep the output pipe open.
  const exited = new Promise(resolve => child.once('exit', (code, signal) => resolve({ code, signal })));
  let started;
  t.after(() => { for (const pid of started ?? []) { try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ } } });
  for (let i = 0; i < 500 && !started; i += 1) {
    started = await readFile(pids, 'utf8').then(text => (/^\d+ \d+\n$/.test(text) ? text.trim().split(' ').map(Number) : undefined), () => undefined);
    if (!started) await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.ok(started, stderr);
  child.kill('SIGTERM');
  assert.deepEqual(await exited, { code: 143, signal: null }, stderr);
  assert.match(stderr, /interrupted/);
  const running = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
  for (let i = 0; i < 500 && started.some(running); i += 1) await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(started.map(running), [false, false]);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'staging')), []);
});

test('interrupted preparation releases staging and its lock', { skip: process.platform === 'win32' ? 'POSIX signals are required for this interruption test' : false }, async t => {
  const f = await fixture(t);
  const helper = join(f.root, 'interrupt.mjs');
  const moduleUrl = new URL('../../scripts/skill/bootstrap-core.mjs', import.meta.url).href;
  await writeFile(helper, `import { prepareBootstrap } from ${JSON.stringify(moduleUrl)};
import { writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
const options = ${JSON.stringify(f.options)};
const toolchain = ${JSON.stringify(toolchain)};
const deps = { sourceRoot: ${JSON.stringify(f.source)}, environment: ${JSON.stringify(f.deps.environment)},
 inspectSource: async () => ({revision: options.revision, dirty: false}), validatePinnedInputs: async () => false,
 collectInputManifest: async () => (${JSON.stringify(await f.deps.collectInputManifest())}), inspectToolchain: async () => toolchain,
 stageInputSnapshot: async () => {}, build: async ({signal}) => {
  const child = spawn(process.execPath, ['-e', 'setInterval(()=>{},1000)']);
  signal.addEventListener('abort', () => child.kill('SIGTERM'), {once:true});
  await writeFile(${JSON.stringify(join(f.root, 'ready-signal'))}, 'ready');
  await new Promise(resolve => child.once('close', resolve));
 }};
try { await prepareBootstrap(options, deps); } catch (error) { console.error(error); process.exitCode = error.exitCode || 4; }
`);
  const child = spawn(process.execPath, [helper], { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', bytes => { stderr += bytes; });
  const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
  let ready = false;
  for (let i = 0; i < 300; i += 1) {
    if (await readFile(join(f.root, 'ready-signal')).then(() => true, () => false)) { ready = true; break; }
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(ready, true, stderr);
  child.kill('SIGINT');
  assert.deepEqual(await closed, { code: 130, signal: null });
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'staging')), []);
  await prepareBootstrap(f.options, f.deps);
});


test('run children cannot inherit ambient product source overrides', async t => {
  const f = await fixture(t);
  const output = join(f.root, 'environment.json');
  f.state.runtimeScript = `require('node:fs').writeFileSync(process.env.OUTPUT, JSON.stringify(Object.keys(process.env).filter(k => k.toUpperCase().startsWith('AI_SECURITY_SCANNER_'))));`;
  const result = await prepareBootstrap(f.options, f.deps);
  const environment = { ...f.deps.environment, OUTPUT: output, Ai_Security_Scanner_Data_Dir: 'ambient', AI_SECURITY_SCANNER_MANAGED_RUNTIME_BUNDLE: 'ambient', ai_security_scanner_release_approved_local_image_directory: 'ambient' };
  assert.equal(await runPrepared(result, ['--data-dir', join(f.root, 'data'), 'case', 'list'], { ...f.deps, environment, commandExecutable: process.execPath, argvPrefix: [result.executable] }), 0);
  assert.deepEqual(JSON.parse(await readFile(output)), []);
});

test('doctor requires Node.js 24', async t => {
  const f = await fixture(t);
  const result = await doctorBootstrap(f.options, { ...f.deps, nodeVersion: '22.0.0' });
  assert.match(result.checks.find(c => c.name === 'node').reason, /Node.js 24 or newer/);
});

test('doctor checks the nearest existing cache ancestor for writability', { skip: process.platform === 'win32' ? 'POSIX permission modes are required' : false }, async t => {
  const f = await fixture(t);
  const parent = join(f.root, 'no-write');
  await mkdir(parent, { mode: 0o500 });
  try {
    const result = await doctorBootstrap({ ...f.options, cacheDir: join(parent, 'missing', 'cache') }, f.deps);
    const check = result.checks.find(c => c.name === 'cache');
    assert.equal(check.ready, false);
    assert.equal(check.error, 'cache_parent_not_writable');
  } finally { await chmod(parent, 0o700); }
});

async function installedBundleFixture(t) {
  const f = await fixture(t);
  const bundle = join(f.root, 'desktop-runtime');
  const manifest = '{"fixture":"installed desktop"}\n';
  await mkdir(bundle);
  await writeFile(join(bundle, 'manifest.json'), manifest);
  // The host's own platform keeps the fixture core's file name (.exe on Windows) the one the build wrote.
  const entry = { platform: process.platform, arch: [process.arch], product_version: '0.6.2', manifest_sha256: digest(manifest), installed_paths: [bundle] };
  const deps = { ...f.deps, platform: entry.platform, arch: process.arch, recognizedManagedRuntimeBundles: [entry] };
  const options = { ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') };
  return { ...f, bundle, entry, deps, options };
}

const retryNotice = 'No Docker or Podman found. Using the scan runtime of the installed desktop app; its first start downloads a machine image and can take several minutes.\n';
const runtimeNextSteps = {
  offline: 'Offline preparation needs a runtime that is already running. Start Docker or Podman, or run prepare once without --offline.',
  unrecognized: "The installed desktop app's scan runtime is not one this source revision recognizes. Use a newer source revision, or start Docker or Podman, then run prepare again.",
  absent: 'Start Docker or Podman, or install the desktop app for this computer, then run prepare again.',
  unsupported: 'Start Docker or Podman, then run prepare again.',
  managed_runtime_unavailable: 'The managed scan runtime could not start; the image errors in detail say why. Fix that, or start Docker or Podman, then run prepare again.',
  managed_bundle_rejected: 'The selected runtime bundle was refused; the image errors in detail say why. Select the bundle that ships with the desktop app, or start Docker or Podman.',
};

test('scan preparation retries a recognized desktop bundle once and records its provenance', async t => {
  for (const firstThrows of [false, true]) {
    const f = await installedBundleFixture(t);
    const calls = [];
    let stderr = '';
    const failed = runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'no_runtime' });
    const prepareRuntime = async (_executable, request) => {
      calls.push(request);
      if (calls.length === 1) {
        if (firstThrows) throw new BootstrapError('runtime_preparation_failed', 'Core exited.', 4, failed);
        return failed;
      }
      return runtimeResult(request, { runtime_unavailable_reason: null });
    };
    const result = await prepareBootstrap(f.options, { ...f.deps, prepareRuntime, stderr: { write: value => { stderr += value; } } });
    assert.equal(calls.length, 2);
    assert.equal(calls[0].managedRuntimeBundle, undefined);
    assert.equal(calls[1].managedRuntimeBundle, f.bundle);
    assert.equal(calls[1].expectedManagedRuntimeManifestSha256, f.entry.manifest_sha256);
    assert.equal(stderr, retryNotice);
    assert.equal(result.runtime_bundle_source, 'installed_desktop');
    assert.deepEqual(result.runtime_bundle, { path: f.bundle, manifest_sha256: f.entry.manifest_sha256, product_version: '0.6.2' });
  }
});

test('scan preparation records explicit and absent bundle sources without retrying success', async t => {
  const f = await installedBundleFixture(t);
  for (const bundle of [undefined, f.bundle]) {
    let calls = 0;
    const result = await prepareBootstrap({ ...f.options, managedRuntimeBundle: bundle }, {
      ...f.deps, prepareRuntime: async (_executable, request) => { calls += 1; return runtimeResult(request); },
    });
    assert.equal(calls, 1);
    assert.equal(result.runtime_bundle_source, bundle ? 'explicit' : 'none');
    assert.equal(Object.hasOwn(result, 'runtime_bundle'), false);
  }
});

test('scan failures do not retry in excluded cases and give the matching next step', async t => {
  const f = await installedBundleFixture(t);
  const cases = [
    { name: 'explicit', reason: 'no_runtime', options: { managedRuntimeBundle: f.bundle }, entries: [], next: runtimeNextSteps.unsupported },
    { name: 'offline', reason: 'no_runtime', options: { offline: true }, next: runtimeNextSteps.offline },
    { name: 'managed unavailable', reason: 'managed_runtime_unavailable', next: runtimeNextSteps.managed_runtime_unavailable },
    { name: 'bundle rejected', reason: 'managed_bundle_rejected', next: runtimeNextSteps.managed_bundle_rejected },
    { name: 'null reason', reason: null },
    { name: 'missing reason' },
    { name: 'unrecognized', reason: 'no_runtime', entries: [{ ...f.entry, manifest_sha256: '0'.repeat(64) }], next: runtimeNextSteps.unrecognized },
    { name: 'absent', reason: 'no_runtime', entries: [{ ...f.entry, installed_paths: [join(f.root, 'missing')] }], next: runtimeNextSteps.absent },
    { name: 'unsupported', reason: 'no_runtime', entries: [], next: runtimeNextSteps.unsupported },
    { name: 'unsupported architecture', reason: 'no_runtime', entries: [{ ...f.entry, arch: ['other'] }], next: runtimeNextSteps.unsupported },
    { name: 'no installed paths', reason: 'no_runtime', entries: [{ ...f.entry, installed_paths: [] }], next: runtimeNextSteps.unsupported },
  ];
  for (const testCase of cases) {
    for (const firstThrows of [false, true]) {
      const options = { ...f.options, ...testCase.options };
      const failed = runtimeResult(options, { ready: false, ...(Object.hasOwn(testCase, 'reason') ? { runtime_unavailable_reason: testCase.reason } : {}) });
      let calls = 0;
      const prepareRuntime = async () => {
        calls += 1;
        if (firstThrows) throw new BootstrapError('runtime_preparation_failed', 'Existing core message.', 3, failed);
        return failed;
      };
      await assert.rejects(prepareBootstrap(options, { ...f.deps, recognizedManagedRuntimeBundles: testCase.entries ?? [f.entry], prepareRuntime }), error => {
        assert.equal(error.code, 'runtime_preparation_failed', testCase.name);
        assert.equal(error.nextStep, testCase.next, testCase.name);
        assert.deepEqual(error.details, failed, testCase.name);
        if (firstThrows) {
          assert.equal(error.message, 'Existing core message.');
          assert.equal(error.exitCode, 3);
        }
        return true;
      });
      assert.equal(calls, 1, testCase.name);
    }
  }
});

test('a failed desktop retry is final and an interrupted first attempt never retries', async t => {
  const f = await installedBundleFixture(t);
  const failed = runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'managed_runtime_unavailable' });
  let calls = 0;
  await assert.rejects(prepareBootstrap(f.options, { ...f.deps, stderr: { write() {} }, prepareRuntime: async () => {
    calls += 1;
    if (calls === 1) throw new BootstrapError('runtime_preparation_failed', 'First failed.', 4, runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'no_runtime' }));
    throw new BootstrapError('runtime_preparation_failed', 'Second failed.', 3, failed);
  } }), error => {
    assert.equal(error.message, 'Second failed.');
    assert.equal(error.exitCode, 3);
    assert.deepEqual(error.details, failed);
    assert.equal(error.nextStep, runtimeNextSteps.managed_runtime_unavailable);
    return true;
  });
  assert.equal(calls, 2);
  calls = 0;
  await assert.rejects(prepareBootstrap(f.options, { ...f.deps, prepareRuntime: async () => {
    calls += 1;
    throw new BootstrapError('interrupted', 'Interrupted.', 130, runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'no_runtime' }));
  } }), { code: 'interrupted', exitCode: 130 });
  assert.equal(calls, 1);
});

test('installed bundle discovery ignores relative and oversized paths and distinguishes wrong digests', async t => {
  const f = await installedBundleFixture(t);
  const oversized = join(f.root, 'oversized');
  await mkdir(oversized);
  await writeFile(join(oversized, 'manifest.json'), Buffer.alloc(262145));
  const locate = paths => bootstrapCore.locateInstalledManagedRuntimeBundle({ ...f.deps, recognizedManagedRuntimeBundles: [{ ...f.entry, installed_paths: paths }] });
  assert.deepEqual(await locate(['relative-path', oversized]), { state: 'absent' });
  assert.deepEqual(await locate([join(f.root, 'missing'), f.bundle]), { state: 'recognized', path: f.bundle, manifest_sha256: f.entry.manifest_sha256, product_version: '0.6.2' });
  await writeFile(join(f.bundle, 'manifest.json'), 'different');
  assert.deepEqual(await locate([f.bundle]), { state: 'unrecognized', path: f.bundle });
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle({ ...f.deps, arch: 'other' }), { state: 'unsupported' });
  const maximum = Buffer.alloc(262144, 7);
  await writeFile(join(f.bundle, 'manifest.json'), maximum);
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle({ ...f.deps, recognizedManagedRuntimeBundles: [{ ...f.entry, manifest_sha256: digest(maximum) }] }),
    { state: 'recognized', path: f.bundle, manifest_sha256: digest(maximum), product_version: '0.6.2' });
});

test('installed bundle discovery does not follow symbolic links', { skip: process.platform === 'win32' ? 'Symbolic link creation requires Windows privileges' : false }, async t => {
  const f = await installedBundleFixture(t);
  const directoryLink = join(f.root, 'directory-link');
  await symlink(f.bundle, directoryLink);
  const fileLinkDir = join(f.root, 'file-link');
  await mkdir(fileLinkDir);
  await symlink(join(f.bundle, 'manifest.json'), join(fileLinkDir, 'manifest.json'));
  const parentLink = join(f.root, 'parent-link');
  await symlink(f.root, parentLink);
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle({ ...f.deps, recognizedManagedRuntimeBundles: [{ ...f.entry,
    installed_paths: [directoryLink, fileLinkDir, join(parentLink, 'desktop-runtime')],
  }] }), { state: 'absent' });
});

test('installed Windows bundle candidates come from the two default install folders', () => {
  const win32Entry = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.find(entry => entry.platform === 'win32');
  assert.ok(win32Entry);
  const environment = { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local', ProgramFiles: 'C:\\Program Files' };
  assert.deepEqual(
    bootstrapCore.installedManagedRuntimeBundleCandidates(win32Entry, { platform: 'win32', environment }),
    [
      'C:\\Users\\u\\AppData\\Local\\ai-security-scanner\\managed-runtime',
      'C:\\Program Files\\ai-security-scanner\\managed-runtime',
    ],
  );
  assert.deepEqual(
    bootstrapCore.installedManagedRuntimeBundleCandidates(win32Entry, { platform: 'win32', environment: { LOCALAPPDATA: environment.LOCALAPPDATA } }),
    ['C:\\Users\\u\\AppData\\Local\\ai-security-scanner\\managed-runtime'],
  );
  assert.deepEqual(
    bootstrapCore.installedManagedRuntimeBundleCandidates(win32Entry, { platform: 'linux', environment }),
    [],
  );
  for (const invalid of [
    '\\\\server\\share\\AppData',
    '\\\\?\\C:\\Users\\u',
    '\\\\.\\C:\\Users\\u',
    'Users\\u',
    'C:relative',
    'C:\\Users\\..\\Windows',
    'C:\\Users\\.\\u',
    'C:\\Users\\u/AppData',
    'C:\\Users\\u\\A*',
    'C:\\Users\\u\\a:b',
    '',
    42,
    undefined,
  ]) {
    assert.deepEqual(
      bootstrapCore.installedManagedRuntimeBundleCandidates(win32Entry, { platform: 'win32', environment: { LOCALAPPDATA: invalid } }),
      [],
    );
  }
  assert.deepEqual(
    bootstrapCore.installedManagedRuntimeBundleCandidates({ ...win32Entry, installed_paths: ['/fixed'] }, { platform: 'win32', environment }),
    [
      '/fixed',
      'C:\\Users\\u\\AppData\\Local\\ai-security-scanner\\managed-runtime',
      'C:\\Program Files\\ai-security-scanner\\managed-runtime',
    ],
  );
});

test('installed bundle lookup prefers a recognized candidate over an earlier unrecognized one', async t => {
  const f = await installedBundleFixture(t);
  const first = join(f.root, 'first-unrecognized');
  const second = join(f.root, 'second-recognized');
  const missing = join(f.root, 'missing');
  await mkdir(first);
  await writeFile(join(first, 'manifest.json'), 'different');
  await mkdir(second);
  await writeFile(join(second, 'manifest.json'), await readFile(join(f.bundle, 'manifest.json')));
  const locate = paths => bootstrapCore.locateInstalledManagedRuntimeBundle({
    ...f.deps,
    recognizedManagedRuntimeBundles: [{ ...f.entry, installed_paths: paths }],
  });
  assert.deepEqual(await locate([first, second]),
    { state: 'recognized', path: second, manifest_sha256: f.entry.manifest_sha256, product_version: '0.6.2' });
  assert.deepEqual(await locate([first]), { state: 'unrecognized', path: first });
  assert.deepEqual(await locate([first, missing]), { state: 'unrecognized', path: first });
  const win32Entry = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.find(entry => entry.platform === 'win32');
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle({
    ...f.deps,
    platform: 'win32',
    arch: 'x64',
    environment: {},
    recognizedManagedRuntimeBundles: [win32Entry],
  }), { state: 'absent' });
});

test('installed Windows bundle is found in the per-user or the all-users install folder', { skip: process.platform !== 'win32' }, async t => {
  const f = await fixture(t);
  const local = win32.join(f.root, 'local');
  const programs = win32.join(f.root, 'programs');
  const manifest = '{"fixture":"windows desktop"}\n';
  const manifestSha = digest(manifest);
  const win32Entry = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.find(entry => entry.platform === 'win32');
  assert.ok(win32Entry);
  const entry = {
    platform: 'win32',
    arch: [process.arch],
    product_version: '0.6.2',
    manifest_sha256: manifestSha,
    installed_paths: [],
    installed_locations: win32Entry.installed_locations,
  };
  const deps = {
    ...f.deps,
    platform: 'win32',
    arch: process.arch,
    environment: { ...f.deps.environment, LOCALAPPDATA: local, ProgramFiles: programs },
    recognizedManagedRuntimeBundles: [entry],
  };
  const localBundle = win32.join(local, 'ai-security-scanner', 'managed-runtime');
  const programsBundle = win32.join(programs, 'ai-security-scanner', 'managed-runtime');

  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle(deps), { state: 'absent' });

  await mkdir(programsBundle, { recursive: true });
  await writeFile(win32.join(programsBundle, 'manifest.json'), manifest);
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle(deps),
    { state: 'recognized', path: programsBundle, manifest_sha256: manifestSha, product_version: '0.6.2' });

  await mkdir(localBundle, { recursive: true });
  await writeFile(win32.join(localBundle, 'manifest.json'), manifest);
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle(deps),
    { state: 'recognized', path: localBundle, manifest_sha256: manifestSha, product_version: '0.6.2' });

  await writeFile(win32.join(localBundle, 'manifest.json'), 'different');
  assert.deepEqual(await bootstrapCore.locateInstalledManagedRuntimeBundle(deps),
    { state: 'recognized', path: programsBundle, manifest_sha256: manifestSha, product_version: '0.6.2' });

  const doctor = await doctorBootstrap({ ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') }, deps);
  assert.equal(doctor.runtime_sources.installed_desktop_bundle, 'recognized');
});

test('runtime arguments bind an expected manifest digest to the selected bundle', () => {
  const options = { engineIds: ['gitleaks'], dataDir: 'data', managedRuntimeBundle: 'bundle', expectedManagedRuntimeManifestSha256: 'a'.repeat(64) };
  const args = runtimePreparationArguments(options);
  assert.deepEqual(args.slice(3, 7), ['--managed-runtime-bundle', join(process.cwd(), 'bundle'), '--expected-managed-runtime-manifest-sha256', options.expectedManagedRuntimeManifestSha256]);
  assert.throws(() => runtimePreparationArguments({ ...options, managedRuntimeBundle: undefined }), { code: 'invalid_request', exitCode: 2 });
});

test('bootstrap error printer emits next_step only when set', t => {
  const detail = { schema_version: 'ai-security-scanner.runtime-preparation/v1', ready: false, offline: false,
    engines: ['gitleaks'], runtime: null, images: [], receipt_path: null, runtime_unavailable_reason: 'no_runtime' };
  let output = '';
  const write = text => { output += text; };
  bootstrapEntry.printBootstrapError(new BootstrapError('runtime_preparation_failed', 'Selected scanner resources are not ready.', 4, detail, runtimeNextSteps.absent), write);
  assert.deepEqual(JSON.parse(output), { schema_version: 'ai-security-scanner.bootstrap-error/v1', error: 'runtime_preparation_failed', message: 'Selected scanner resources are not ready.', detail, next_step: runtimeNextSteps.absent });
  t.diagnostic(`printed error: ${output.trim()}`);
  output = '';
  bootstrapEntry.printBootstrapError(new BootstrapError('invalid_request', 'Unchanged.', 2), write);
  assert.deepEqual(JSON.parse(output), { schema_version: 'ai-security-scanner.bootstrap-error/v1', error: 'invalid_request', message: 'Unchanged.' });
});

test('scan doctor reports runtime sources without executing commands or changing readiness', async t => {
  const f = await installedBundleFixture(t);
  const bin = join(f.root, 'bin');
  await mkdir(bin);
  await writeFile(join(bin, 'docker'), 'must not execute');
  await mkdir(join(bin, 'podman'));
  const deps = { ...f.deps, environment: { ...f.deps.environment, PATH: bin } };
  const scan = await doctorBootstrap(f.options, deps);
  assert.deepEqual(scan.runtime_sources, { compatibility_commands_on_path: ['docker'], installed_desktop_bundle: 'recognized', release_bundle: 'unsupported' });
  const core = await doctorBootstrap({ ...f.options, capability: 'core', engineIds: undefined, dataDir: undefined }, deps);
  assert.equal(Object.hasOwn(core, 'runtime_sources'), false);
  assert.equal(scan.ready, false);
  const emptySources = await doctorBootstrap(f.options, { ...deps, environment: { ...deps.environment, PATH: join(f.root, 'missing-bin') }, recognizedManagedRuntimeBundles: [] });
  assert.deepEqual(emptySources.runtime_sources, { compatibility_commands_on_path: [], installed_desktop_bundle: 'unsupported', release_bundle: 'unsupported' });
  assert.equal(scan.ready, emptySources.ready);
  const windowsBin = join(f.root, 'windows-bin');
  await mkdir(windowsBin);
  await writeFile(join(windowsBin, 'docker.EXE'), 'must not execute');
  await writeFile(join(windowsBin, 'podman.CMD'), 'must not execute');
  const windows = await doctorBootstrap(f.options, { ...deps, platform: 'win32', recognizedManagedRuntimeBundles: [{ ...f.entry, platform: 'win32', installed_paths: [] }],
    environment: { ...deps.environment, PATH: windowsBin, PATHEXT: '.EXE;.CMD' } });
  assert.deepEqual(windows.runtime_sources, { compatibility_commands_on_path: ['docker', 'podman'], installed_desktop_bundle: 'unsupported', release_bundle: 'unsupported' });
  assert.equal(windows.ready, scan.ready);
});

test('scan doctor records this host runtime sources without executing commands', async t => {
  const f = await fixture(t);
  const result = await doctorBootstrap({ ...f.options, capability: 'scan', engineIds: ['gitleaks'], dataDir: join(f.root, 'data') }, f.deps);
  assert.equal(result.ready, false);
  assert.ok(Array.isArray(result.runtime_sources.compatibility_commands_on_path));
  assert.ok(['recognized', 'unrecognized', 'absent', 'unsupported'].includes(result.runtime_sources.installed_desktop_bundle));
  t.diagnostic(`host runtime_sources: ${JSON.stringify(result.runtime_sources)}`);
});

async function releaseFixture(t, pkg = packageFixture()) {
  const f = await installedBundleFixture(t);
  const entry = { ...f.entry, manifest_sha256: pkg.manifestSha, installed_paths: [join(f.root, 'absent')], release_source: pkg.source };
  const calls = []; let fetches = 0; let output = '';
  const failed = runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'no_runtime' });
  const deps = {
    ...f.deps, recognizedManagedRuntimeBundles: [entry],
    statfs: async () => ({ bavail: 1_000_000_000, bsize: 4096 }),
    stderr: { write: value => { output += value; } },
    fetch: async () => { fetches += 1; return chunkedResponse(pkg.bytes); },
    prepareRuntime: async (_executable, request) => { calls.push(request); return request.managedRuntimeBundle ? runtimeResult(request) : failed; },
  };
  return { ...f, pkg, entry, deps, calls, failed, output: () => output, fetches: () => fetches };
}

const downloadStep = 'The scan runtime download did not finish. Check the internet connection, or start Docker or Podman, then run prepare again.';
const checksumStep = 'The downloaded scan runtime did not match its pinned checksum and was discarded. Run prepare again, or start Docker or Podman.';
const unpackStep = 'The downloaded scan runtime could not be unpacked safely and was discarded. Start Docker or Podman, then run prepare again.';
const diskStep = 'There is not enough free disk space for the scan runtime (about 0 MB). Free some space, or start Docker or Podman, then run prepare again.';

test('release runtime is promoted, retried with a pinned manifest, reused, and replaced when corrupt', async t => {
  const f = await releaseFixture(t);
  const final = join(f.options.cacheDir, 'managed-bundles', f.pkg.manifestSha);
  const first = await prepareBootstrap(f.options, f.deps);
  assert.equal(f.fetches(), 1);
  assert.deepEqual(f.calls[1], { ...f.options, managedRuntimeBundle: final, expectedManagedRuntimeManifestSha256: f.pkg.manifestSha });
  assert.equal(first.runtime_bundle_source, 'downloaded_release');
  assert.deepEqual(first.runtime_bundle, { path: final, manifest_sha256: f.pkg.manifestSha, product_version: '0.6.2', source: { url: f.pkg.source.url, bytes: f.pkg.source.bytes, sha256: f.pkg.source.sha256 }, downloaded: true });
  assert.equal(f.output(), 'No Docker, Podman or installed desktop app found. Downloading the scan runtime from the published release (0 MB, once); its first start also downloads a machine image and can take several minutes.\n');
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'managed-bundles')), [f.pkg.manifestSha]);
  const second = await prepareBootstrap(f.options, f.deps);
  assert.equal(second.runtime_bundle.downloaded, false);
  assert.equal(f.fetches(), 1);
  assert.match(f.output(), /No Docker or Podman found\. Using the scan runtime downloaded earlier; its first start downloads a machine image and can take several minutes\.\n$/);
  await writeFile(join(final, 'notes.txt'), 'tampered');
  const third = await prepareBootstrap(f.options, f.deps);
  assert.equal(third.runtime_bundle.downloaded, true);
  assert.equal(f.fetches(), 2);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'managed-bundles')), [f.pkg.manifestSha]);
});

test('macOS release runtime is selected for both supported architectures', async t => {
  for (const arch of ['arm64', 'x64']) {
    await t.test(arch, async t => {
      const f = await releaseFixture(t, appPackageFixture());
      const published = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.find(entry => entry.platform === 'darwin');
      const entry = { ...published, manifest_sha256: f.pkg.manifestSha, installed_paths: [join(f.root, 'absent')], release_source: f.pkg.source };
      const deps = {
        ...f.deps, platform: 'darwin', arch,
        recognizedManagedRuntimeBundles: [RECOGNIZED_MANAGED_RUNTIME_BUNDLES[0], entry],
      };
      assert.equal((await doctorBootstrap(f.options, deps)).runtime_sources.release_bundle, 'downloadable');
      // A simulated darwin prepare expects a POSIX core artifact with an executable bit, which a
      // Windows host cannot produce; the download flow below runs on the Linux and macOS lanes.
      if (process.platform === 'win32') return;
      if (arch === 'arm64') {
        const publishedDeps = { ...deps, recognizedManagedRuntimeBundles: [{ ...entry, release_source: published.release_source }], fetch: async () => new Response(null, { status: 404 }) };
        await assert.rejects(prepareBootstrap(f.options, publishedDeps), { code: 'runtime_preparation_failed' });
        assert.match(f.output(), /Downloading the scan runtime from the published release \(144 MB, once\)/);
      }
      const result = await prepareBootstrap(f.options, deps);
      const final = join(f.options.cacheDir, 'managed-bundles', f.pkg.manifestSha);
      assert.equal(f.fetches(), 1);
      assert.equal(result.runtime_bundle_source, 'downloaded_release');
      assert.deepEqual(result.runtime_bundle, { path: final, manifest_sha256: f.pkg.manifestSha, product_version: published.product_version, source: { url: f.pkg.source.url, bytes: f.pkg.source.bytes, sha256: f.pkg.source.sha256 }, downloaded: true });
      assert.deepEqual(f.calls.at(-1), { ...f.options, managedRuntimeBundle: final, expectedManagedRuntimeManifestSha256: f.pkg.manifestSha });
      assert.deepEqual((await readdir(final)).sort(), ['bin', 'manifest.json']);
      assert.equal((await doctorBootstrap(f.options, deps)).runtime_sources.release_bundle, 'cached');
      const reused = await prepareBootstrap(f.options, deps);
      assert.equal(reused.runtime_bundle_source, 'downloaded_release');
      assert.equal(reused.runtime_bundle.downloaded, false);
      assert.equal(reused.runtime_bundle.path, final);
      assert.equal(f.fetches(), 1);
    });
  }
});

async function windowsRuntimeArchivePackageFixture(t) {
  const staging = await realpath(await mkdtemp(join(tmpdir(), 'scanner-windows-archive-')));
  t.after(() => rm(staging, { recursive: true, force: true }));
  const runtimeDir = join(staging, 'runtime');
  const files = [
    { path: 'bin/podman.exe', data: Buffer.from('podman.exe fixture\n'), executable: true },
    { path: 'bin/gvproxy.exe', data: Buffer.from('gvproxy.exe fixture\n'), executable: true },
    { path: 'share/notes/readme.txt', data: Buffer.from('windows runtime notes\n'), executable: false },
  ];
  for (const file of files) {
    const target = join(runtimeDir, ...file.path.split('/'));
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, file.data);
  }
  const manifestBytes = Buffer.from(`${JSON.stringify({
    schema_version: '3',
    bundle_id: 'podman-machine',
    driver_path: 'bin/podman.exe',
    files: files.map(file => ({
      path: file.path,
      sha256: digest(file.data),
      size_bytes: file.data.length,
      executable: file.executable,
    })),
  }, null, 2)}\n`);
  await writeFile(join(runtimeDir, 'manifest.json'), manifestBytes);
  const packed = await packRuntimeArchive({
    root: runtimeDir,
    output: join(staging, runtimeArchiveName('windows-x86_64')),
  });
  const bytes = await readFile(packed.file);
  return {
    bytes,
    manifestBytes,
    files,
    manifestSha: packed.manifestSha256,
    source: {
      kind: 'tar.gz',
      url: 'https://example.test/managed-runtime-windows-x86_64.tar.gz',
      bytes: packed.bytes,
      sha256: packed.sha256,
      inner_path: 'managed-runtime',
      extracted_bytes: packed.extractedBytes,
    },
  };
}

test('packed Windows release archive is downloaded, verified, and reused through the bootstrap path', async t => {
  const pkg = await windowsRuntimeArchivePackageFixture(t);
  const f = await releaseFixture(t, pkg);
  const final = join(f.options.cacheDir, 'managed-bundles', pkg.manifestSha);
  const first = await prepareBootstrap(f.options, f.deps);
  assert.equal(f.fetches(), 1);
  assert.equal(first.runtime_bundle_source, 'downloaded_release');
  assert.deepEqual(first.runtime_bundle, {
    path: final,
    manifest_sha256: pkg.manifestSha,
    product_version: '0.6.2',
    source: { url: pkg.source.url, bytes: pkg.source.bytes, sha256: pkg.source.sha256 },
    downloaded: true,
  });
  assert.deepEqual(f.calls.at(-1), { ...f.options, managedRuntimeBundle: final, expectedManagedRuntimeManifestSha256: pkg.manifestSha });
  for (const file of pkg.files) {
    assert.deepEqual(await readFile(join(final, ...file.path.split('/'))), file.data);
  }
  assert.deepEqual(await readFile(join(final, 'manifest.json')), pkg.manifestBytes);
  assert.equal((await doctorBootstrap(f.options, f.deps)).runtime_sources.release_bundle, 'cached');
  const second = await prepareBootstrap(f.options, f.deps);
  assert.equal(second.runtime_bundle_source, 'downloaded_release');
  assert.equal(second.runtime_bundle.downloaded, false);
  assert.equal(second.runtime_bundle.path, final);
  assert.equal(f.fetches(), 1);

  const shippedWindows = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.find(entry => entry.platform === 'win32');
  assert.ok(shippedWindows);
  assert.equal(shippedWindows.release_source.kind, 'tar.gz');
  const windowsDoctorOptions = { ...f.options, cacheDir: join(f.root, 'simulated-windows-cache') };
  // A simulated win32 prepare cannot run on other hosts because the fixture core is built for the host.
  const windowsWithArchive = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.map(entry =>
    entry.platform === 'win32' ? { ...entry, manifest_sha256: pkg.manifestSha, release_source: pkg.source } : entry,
  );
  assert.equal(
    (await doctorBootstrap(windowsDoctorOptions, { ...f.deps, platform: 'win32', arch: 'x64', recognizedManagedRuntimeBundles: windowsWithArchive })).runtime_sources.release_bundle,
    'downloadable',
  );
  assert.equal(
    (await doctorBootstrap(windowsDoctorOptions, { ...f.deps, platform: 'win32', arch: 'x64', recognizedManagedRuntimeBundles: RECOGNIZED_MANAGED_RUNTIME_BUNDLES })).runtime_sources.release_bundle,
    'downloadable',
  );
  const windowsWithoutArchive = RECOGNIZED_MANAGED_RUNTIME_BUNDLES.map(entry =>
    entry.platform === 'win32' ? { ...entry, release_source: null } : entry,
  );
  assert.equal(
    (await doctorBootstrap(windowsDoctorOptions, { ...f.deps, platform: 'win32', arch: 'x64', recognizedManagedRuntimeBundles: windowsWithoutArchive })).runtime_sources.release_bundle,
    'unsupported',
  );
});

test('release acquisition failure preserves original core details and maps useful next steps', async t => {
  for (const type of ['network', 'checksum', 'archive', 'disk']) {
    const f = await releaseFixture(t);
    let count = 0;
    const source = type === 'checksum' ? { ...f.pkg.source, sha256: '0'.repeat(64) } : f.pkg.source;
    const bad = Buffer.alloc(f.pkg.bytes.length, 7);
    const entry = { ...f.entry, release_source: type === 'archive' ? { ...source, sha256: digest(bad) } : source };
    const deps = { ...f.deps, recognizedManagedRuntimeBundles: [entry],
      statfs: async () => ({ bavail: type === 'disk' ? 0 : 1_000_000_000, bsize: 4096 }),
      fetch: async () => { count += 1; return type === 'network' ? new Response(null, { status: 404 }) : chunkedResponse(type === 'archive' || type === 'checksum' ? bad : f.pkg.bytes); },
    };
    const steps = { network: downloadStep, checksum: checksumStep, archive: unpackStep, disk: diskStep };
    await assert.rejects(prepareBootstrap(f.options, deps), error => {
      assert.equal(error.code, 'runtime_preparation_failed');
      assert.deepEqual(error.details, f.failed);
      assert.equal(error.nextStep, steps[type]);
      return true;
    });
    assert.equal(count, type === 'disk' ? 0 : 1);
    assert.match(f.output(), /Scan runtime download failed: .+\.\n$/);
    assert.deepEqual(await readdir(join(f.options.cacheDir, 'managed-bundles')), []);
    assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  }
});

test('download interruption removes staging and releases the bundle lock', async t => {
  const f = await releaseFixture(t);
  const before = process.listenerCount('SIGINT');
  const deps = { ...f.deps, fetch: async () => {
    setImmediate(() => process.emit('SIGINT'));
    return new Response(new ReadableStream({ pull() { return new Promise(() => {}); } }));
  } };
  await assert.rejects(prepareBootstrap(f.options, deps), { code: 'interrupted', exitCode: 130, message: 'Runtime download was interrupted.' });
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'managed-bundles')), []);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  assert.equal(process.listenerCount('SIGINT'), before);
});

test('release acquisition is skipped for offline, explicit, recognized and unsupported platforms', async t => {
  for (const scenario of ['offline', 'explicit', 'recognized', 'unsupported']) {
    const f = await releaseFixture(t); let fetches = 0; let calls = 0;
    const options = { ...f.options, ...(scenario === 'offline' ? { offline: true } : {}), ...(scenario === 'explicit' ? { managedRuntimeBundle: f.bundle } : {}) };
    const entry = scenario === 'recognized' ? { ...f.entry, installed_paths: [f.bundle], manifest_sha256: digest(await readFile(join(f.bundle, 'manifest.json'))) } : f.entry;
    const failed = runtimeResult(options, { ready: false, runtime_unavailable_reason: 'no_runtime' });
    await assert.rejects(prepareBootstrap(options, { ...f.deps,
      recognizedManagedRuntimeBundles: scenario === 'unsupported' ? [{ ...entry, release_source: null }] : [entry],
      fetch: async () => { fetches += 1; throw new Error('unexpected'); },
      prepareRuntime: async () => { calls += 1; return failed; },
    }), error => {
      assert.equal(error.code, 'runtime_preparation_failed');
      assert.equal(error.nextStep, ({ offline: runtimeNextSteps.offline, explicit: runtimeNextSteps.absent, recognized: undefined, unsupported: runtimeNextSteps.absent })[scenario]);
      return true;
    });
    assert.equal(fetches, 0, scenario);
    assert.equal(calls, scenario === 'recognized' ? 2 : 1, scenario);
  }
});

test('doctor reports release source without creating cache data', async t => {
  const f = await releaseFixture(t);
  assert.equal((await doctorBootstrap(f.options, f.deps)).runtime_sources.release_bundle, 'downloadable');
  await assert.rejects(lstat(f.options.cacheDir), { code: 'ENOENT' });
  const prepared = await prepareBootstrap(f.options, f.deps);
  assert.equal((await doctorBootstrap(f.options, f.deps)).runtime_sources.release_bundle, 'cached');
  await writeFile(join(prepared.runtime_bundle.path, 'manifest.json'), 'corrupt');
  assert.equal((await doctorBootstrap(f.options, f.deps)).runtime_sources.release_bundle, 'downloadable');
  assert.equal((await doctorBootstrap(f.options, { ...f.deps, recognizedManagedRuntimeBundles: [{ ...f.entry, release_source: null }] })).runtime_sources.release_bundle, 'unsupported');
});

test('unsupported release kinds are never downloaded and do not hide a supported entry', async t => {
  const f = await releaseFixture(t);
  const zip = { ...f.entry, release_source: { ...f.entry.release_source, kind: 'zip' } };
  const unsupported = { ...f.deps, recognizedManagedRuntimeBundles: [zip] };
  assert.equal((await doctorBootstrap(f.options, unsupported)).runtime_sources.release_bundle, 'unsupported');
  await assert.rejects(prepareBootstrap(f.options, unsupported), error => {
    assert.equal(error.code, 'runtime_preparation_failed');
    assert.deepEqual(error.details, f.failed);
    assert.equal(error.nextStep, runtimeNextSteps.absent);
    return true;
  });
  assert.equal(f.fetches(), 0);
  const supported = { ...f.deps, recognizedManagedRuntimeBundles: [zip, f.entry] };
  assert.equal((await doctorBootstrap(f.options, supported)).runtime_sources.release_bundle, 'downloadable');
  assert.equal((await prepareBootstrap(f.options, supported)).runtime_bundle.downloaded, true);
  assert.equal(f.fetches(), 1);
});

test('unrecognized installed runtime can use release, and a failed release retry is final', async t => {
  const f = await releaseFixture(t);
  await mkdir(f.entry.installed_paths[0]);
  await writeFile(join(f.entry.installed_paths[0], 'manifest.json'), 'unrecognized');
  const finalFailure = runtimeResult(f.options, { ready: false, runtime_unavailable_reason: 'managed_bundle_rejected' });
  let calls = 0;
  await assert.rejects(prepareBootstrap(f.options, { ...f.deps, prepareRuntime: async () => {
    calls += 1;
    if (calls === 1) return f.failed;
    throw new BootstrapError('runtime_preparation_failed', 'Downloaded bundle failed.', 3, finalFailure);
  } }), error => {
    assert.equal(error.message, 'Downloaded bundle failed.');
    assert.equal(error.exitCode, 3);
    assert.deepEqual(error.details, finalFailure);
    assert.equal(error.nextStep, runtimeNextSteps.managed_bundle_rejected);
    return true;
  });
  assert.equal(calls, 2);
  assert.equal(f.fetches(), 1);
});

test('bundle cleanup removes only this manifest digest’s stale staging directories', async t => {
  const f = await releaseFixture(t);
  await prepareBootstrap(f.options, f.deps);
  const bundles = join(f.options.cacheDir, 'managed-bundles');
  const foreignDigest = 'f'.repeat(64);
  assert.notEqual(foreignDigest, f.pkg.manifestSha);
  const own = `.staging-${f.pkg.manifestSha}-${'a'.repeat(32)}`;
  const foreign = `.staging-${foreignDigest}-${'b'.repeat(32)}`;
  await mkdir(join(bundles, own));
  await writeFile(join(bundles, own, 'old'), 'remove');
  await mkdir(join(bundles, foreign));
  await writeFile(join(bundles, foreign, 'keep'), 'safe');
  const result = await prepareBootstrap(f.options, f.deps);
  assert.equal(result.runtime_bundle.downloaded, false);
  assert.deepEqual((await readdir(bundles)).sort(), [foreign, f.pkg.manifestSha].sort());
  assert.equal(await readFile(join(bundles, foreign, 'keep'), 'utf8'), 'safe');
});

test('bundle cleanup removes stale staging directories without following links', { skip: process.platform === 'win32' }, async t => {
  const f = await releaseFixture(t);
  await prepareBootstrap(f.options, f.deps);
  const bundles = join(f.options.cacheDir, 'managed-bundles');
  const outside = join(f.root, 'outside');
  await mkdir(outside);
  await writeFile(join(outside, 'keep'), 'safe');
  const own = `.staging-${f.pkg.manifestSha}-${'a'.repeat(32)}`;
  const link = `.staging-${f.pkg.manifestSha}-${'b'.repeat(32)}`;
  await mkdir(join(bundles, own));
  await writeFile(join(bundles, own, 'old'), 'remove');
  await symlink(outside, join(bundles, link));
  const result = await prepareBootstrap(f.options, f.deps);
  assert.equal(result.runtime_bundle.downloaded, false);
  assert.deepEqual((await readdir(bundles)).sort(), [link, f.pkg.manifestSha].sort());
  assert.equal(await readFile(join(outside, 'keep'), 'utf8'), 'safe');
});

test('termination and hangup abort release download with their signal exit codes', { skip: process.platform === 'win32' }, async t => {
  for (const [signal, exitCode] of [['SIGTERM', 143], ['SIGHUP', 129]]) {
    const f = await releaseFixture(t);
    const count = process.listenerCount(signal);
    await assert.rejects(prepareBootstrap(f.options, { ...f.deps, fetch: async () => {
      setImmediate(() => process.emit(signal));
      return new Response(new ReadableStream({ pull() { return new Promise(() => {}); } }));
    } }), { code: 'interrupted', exitCode });
    assert.deepEqual(await readdir(join(f.options.cacheDir, 'managed-bundles')), []);
    assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
    assert.equal(process.listenerCount(signal), count);
  }
});

test('disk message uses the pinned package and extracted byte counts', async t => {
  const f = await releaseFixture(t);
  const source = { ...f.entry.release_source, bytes: 84427266, extracted_bytes: 423333863 };
  let fetches = 0;
  await assert.rejects(prepareBootstrap(f.options, { ...f.deps, recognizedManagedRuntimeBundles: [{ ...f.entry, release_source: source }],
    statfs: async () => ({ bavail: 0, bsize: 4096 }), fetch: async () => { fetches += 1; },
  }), error => {
    assert.equal(error.nextStep, 'There is not enough free disk space for the scan runtime (about 508 MB). Free some space, or start Docker or Podman, then run prepare again.');
    assert.deepEqual(error.details, f.failed);
    return true;
  });
  assert.equal(fetches, 0);
});

test('unavailable free-space query is optional and write-time disk exhaustion maps to disk advice', async t => {
  const f = await releaseFixture(t);
  const unavailable = Object.assign(new Error('not implemented'), { code: 'ENOSYS' });
  const result = await prepareBootstrap(f.options, { ...f.deps, statfs: async () => { throw unavailable; } });
  assert.equal(result.runtime_bundle.downloaded, true);
  const g = await releaseFixture(t);
  const exhausted = Object.assign(new Error('disk full'), { code: 'ENOSPC' });
  await assert.rejects(prepareBootstrap(g.options, { ...g.deps, fetch: async () => { throw exhausted; } }), error => {
    assert.equal(error.nextStep, diskStep);
    assert.deepEqual(error.details, g.failed);
    return true;
  });
  assert.deepEqual(await readdir(join(g.options.cacheDir, 'managed-bundles')), []);
});

test('concurrent release preparation cannot remove another download staging directory', async t => {
  const f = await releaseFixture(t);
  let begin;
  const started = new Promise(resolve => { begin = resolve; });
  let finish;
  const response = new Promise(resolve => { finish = resolve; });
  const deps = { ...f.deps, fetch: async () => { begin(); return response; } };
  const first = prepareBootstrap(f.options, deps);
  await started;
  const bundles = join(f.options.cacheDir, 'managed-bundles');
  const stage = (await readdir(bundles)).find(name => name.startsWith(`.staging-${f.pkg.manifestSha}-`));
  assert.ok(stage);
  assert.match(stage, new RegExp(`^\\.staging-${f.pkg.manifestSha}-[a-f0-9]{32}$`));
  await assert.rejects(prepareBootstrap(f.options, deps), error => {
    assert.equal(error.code, 'runtime_preparation_failed');
    assert.deepEqual(error.details, f.failed);
    return true;
  });
  assert.ok((await lstat(join(bundles, stage))).isDirectory());
  finish(chunkedResponse(f.pkg.bytes));
  assert.equal((await first).runtime_bundle.downloaded, true);
  assert.deepEqual(await readdir(bundles), [f.pkg.manifestSha]);
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
});

test('a linked cached bundle is replaced without following the link', { skip: process.platform === 'win32' }, async t => {
  const f = await releaseFixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const outside = join(f.root, 'outside-bundle');
  await mkdir(outside);
  await writeFile(join(outside, 'keep'), 'safe');
  await rm(first.runtime_bundle.path, { recursive: true });
  await symlink(outside, first.runtime_bundle.path);
  const second = await prepareBootstrap(f.options, f.deps);
  assert.equal(second.runtime_bundle.downloaded, true);
  assert.equal(await readFile(join(outside, 'keep'), 'utf8'), 'safe');
  assert.ok((await lstat(second.runtime_bundle.path)).isDirectory());
});

test('doctor, prepare and run reject the same invalid source before touching a cache', async t => {
  const { options, deps, state } = await fixture(t);
  for (const [code, request, overrides] of [
    ['revision_mismatch', { ...options, revision: 'b'.repeat(40) }, {}],
    ['invalid_input_manifest', options, { collectInputManifest: async () => ({ inputDigest: 'bad' }) }],
    ['dirty_source', options, { validatePinnedInputs: async () => true }],
  ]) {
    const inputs = { ...deps, ...overrides };
    const report = await doctorBootstrap(request, inputs);
    assert.equal(report.ready, false);
    assert.equal(report.checks.find(check => check.name === 'source').error, code);
    for (const operation of [prepareBootstrap, bootstrapCore.loadPreparedBootstrap]) {
      await assert.rejects(operation(request, inputs), { code });
    }
    await assert.rejects(lstat(options.cacheDir), { code: 'ENOENT' });
  }
  assert.equal(state.builds, 0);
});

test('a changed controlled input is recorded even when Git status is clean in development', async t => {
  const f = await fixture(t);
  const options = { ...f.options, allowDirty: true };
  const inputs = { ...f.deps, validatePinnedInputs: async () => true };
  const report = await doctorBootstrap(options, inputs);
  const source = report.checks.find(check => check.name === 'source').detail;
  assert.equal(source.dirty, true);
  assert.equal(source.input_dirty, true);
  const prepared = await prepareBootstrap(options, inputs);
  const loaded = await bootstrapCore.loadPreparedBootstrap(options, inputs);
  assert.deepEqual(prepared.requested_source, source);
  assert.deepEqual(loaded.requested_source, source);
  assert.equal(loaded.cache_key, prepared.cache_key);
});

test('Git probes preserve split UTF-8 and enforce the combined byte limit', { skip: process.platform === 'win32' }, async t => {
  const f = await fixture(t);
  const { inspectSource, ...deps } = f.deps;
  const git = join(f.root, 'git');
  await writeFile(git, `#!${process.execPath}
    if (process.argv.includes('rev-parse')) console.log('${revision}');
    else if (require('node:fs').existsSync(__filename + '.large')) {
      process.stderr.write('界'.repeat(250000));
      process.stdout.write('界'.repeat(100000));
    } else {
      const data = Buffer.from('M 報告');
      process.stdout.write(data.subarray(0, 3));
      setTimeout(() => process.stdout.write(data.subarray(3)), 80);
    }
  `, { mode: 0o700 });
  const previous = process.env.PATH;
  process.env.PATH = f.root;
  try {
    const result = await doctorBootstrap({ ...f.options, allowDirty: true }, deps);
    assert.equal(result.checks.find(check => check.name === 'source').detail.status_sha256, digest('M 報告'));
    await writeFile(git + '.large', '');
    await assert.rejects(prepareBootstrap(f.options, deps), { code: 'tool_output_limit' });
  } finally {
    process.env.PATH = previous;
  }
});

test('a partial owner write releases the new cache lock and a retry can prepare', async t => {
  const f = await fixture(t);
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const { open } = fs;
  const full = Object.assign(new Error('fixture disk full'), { code: 'ENOSPC' });
  t.mock.method(fs, 'open', async (path, ...args) => {
    const file = await open(path, ...args);
    if (basename(path) === 'owner.json' && args[0] === 'wx') {
      file.writeFile = async () => { await file.write('{'); throw full; };
    }
    return file;
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'ENOSPC' });
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  assert.deepEqual(await readdir(join(f.options.cacheDir, 'locks')), []);
  await prepareBootstrap(f.options, f.deps);
  assert.equal(f.state.builds, 1);
});

test('a multi-chunk executable is hashed in full without reading it into one buffer', async t => {
  const f = await fixture(t);
  f.state.runtimeScript = '// ' + 'a'.repeat(3 * 1024 * 1024 + 17);
  const result = await prepareBootstrap(f.options, f.deps);
  const bytes = await readFile(result.executable);
  assert.equal(result.receipt.artifacts[0].sha256, digest(bytes));
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const open = fs.open;
  t.mock.method(fs, 'open', async (path, ...args) => {
    const file = await open(path, ...args);
    if (path === result.executable) file.readFile = () => assert.fail('whole executable buffered');
    return file;
  });
  syncBuiltinESMExports();
  try {
    await bootstrapCore.loadPreparedBootstrap(f.options, f.deps);
    bytes[bytes.length - 1] ^= 1;
    await writeFile(result.executable, bytes);
    await assert.rejects(bootstrapCore.loadPreparedBootstrap(f.options, f.deps), { code: 'artifact_digest_mismatch' });
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test('immediate run validates the cached core once and refuses a change during its identity probe', async t => {
  const f = await fixture(t);
  const result = await prepareBootstrap(f.options, f.deps);
  const options = { ...f.options, command: 'run', cliArguments: ['--data-dir', join(f.root, 'data'), '17'] };
  const deps = { ...f.deps, commandExecutable: process.execPath, argvPrefix: [result.executable] };
  const before = f.state.identities;
  assert.equal(await bootstrapCore.runBootstrap(options, deps), 17);
  assert.equal(f.state.identities - before, 1);
  await assert.rejects(bootstrapCore.runBootstrap(options, {
    ...deps,
    readIdentity: async executable => {
      const identity = await deps.readIdentity(executable);
      await writeFile(executable, 'changed while running the identity probe');
      return identity;
    },
  }), { code: 'cache_file_changed' });
});

test('malformed cache objects produce classified errors before probing executable identity', async t => {
  const f = await fixture(t);
  const prepared = await prepareBootstrap(f.options, f.deps);
  const count = f.state.identities;
  const ready = join(f.options.cacheDir, 'ready');
  const files = [
    join(f.options.cacheDir, '.ai-security-scanner-bootstrap.json'),
    join(ready, (await readdir(ready))[0]),
    prepared.receipt_path,
  ];
  for (const file of files) {
    const original = await readFile(file);
    for (const invalid of ['null', '[]', 'true', '"text"']) {
      await writeFile(file, invalid);
      await assert.rejects(bootstrapCore.loadPreparedBootstrap(f.options, f.deps), { code: 'invalid_cache_metadata' });
    }
    await writeFile(file, original);
  }
  assert.equal(f.state.identities, count);
});

test('run lookup leaves absent preparation directories absent, including on a stale ready pointer', async t => {
  const f = await fixture(t);
  const result = await prepareBootstrap(f.options, f.deps);
  const lookup = () => bootstrapCore.loadPreparedBootstrap(f.options, f.deps);
  for (const name of ['locks', 'staging']) await rm(join(f.options.cacheDir, name), { recursive: true });
  assert.equal((await lookup()).cache_key, result.cache_key);
  await rm(result.entry_directory, { recursive: true });
  await assert.rejects(lookup(), { code: 'core_not_prepared' });
  await rm(join(f.options.cacheDir, 'ready'), { recursive: true });
  await assert.rejects(lookup(), { code: 'core_not_prepared' });
  assert.deepEqual((await readdir(f.options.cacheDir)).sort(), ['.ai-security-scanner-bootstrap.json', 'entries']);
});

test('a full disk cannot strand a temporary pointer or replace the last usable one', async t => {
  const f = await fixture(t);
  const first = await prepareBootstrap(f.options, f.deps);
  const dir = join(f.options.cacheDir, 'ready');
  const names = await readdir(dir);
  const before = await readFile(join(dir, names[0]));
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const original = fs.writeFile;
  t.mock.method(fs, 'writeFile', async (path, data, options) => {
    if (typeof path !== 'string' || dirname(path) !== dir) return original(path, data, options);
    await original(path, '{', options);
    throw Object.assign(new Error('fixture disk full'), { code: 'ENOSPC' });
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'ENOSPC' });
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  assert.deepEqual(await readdir(dir), names);
  assert.deepEqual(await readFile(join(dir, names[0])), before);
  assert.equal((await bootstrapCore.loadPreparedBootstrap(f.options, f.deps)).cache_key, first.cache_key);
});

test('cache initialization yields to a competing directory creator without claiming it', async t => {
  const f = await fixture(t);
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const original = fs.mkdir;
  t.mock.method(fs, 'mkdir', async (path, options) => {
    if (path === f.options.cacheDir) {
      await original(path, options);
      await writeFile(join(path, 'unrelated'), 'keep me');
    }
    return original(path, options);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'cache_busy' });
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  assert.deepEqual(await readdir(f.options.cacheDir), ['unrelated']);
});

test('partial marker failure leaves a fresh cache path available for retry', async t => {
  const f = await fixture(t);
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const original = fs.writeFile;
  t.mock.method(fs, 'writeFile', async (path, data, options) => {
    if (basename(path) !== '.ai-security-scanner-bootstrap.json') return original(path, data, options);
    await original(path, '{', options);
    throw Object.assign(new Error('fixture quota'), { code: 'EDQUOT' });
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(prepareBootstrap(f.options, f.deps), { code: 'EDQUOT' });
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
  await assert.rejects(lstat(f.options.cacheDir), { code: 'ENOENT' });
  assert.equal((await prepareBootstrap(f.options, f.deps)).cache_hit, false);
});

test('doctor refuses a corrupt cached payload even when the manifest is intact, without starting repair', async t => {
  const f = await releaseFixture(t);
  const prepared = await prepareBootstrap(f.options, f.deps);
  const file = join(prepared.runtime_bundle.path, 'bin', 'tool');
  const bytes = await readFile(file);
  bytes[0] ^= 1;
  await writeFile(file, bytes);
  const before = [f.fetches(), f.calls.length];
  const doctor = await doctorBootstrap(f.options, f.deps);
  assert.equal(doctor.runtime_sources.release_bundle, 'downloadable');
  assert.deepEqual([f.fetches(), f.calls.length], before);
  assert.deepEqual(await readFile(file), bytes);
});

test('doctor terminates when even the root of the cache volume is unavailable', async t => {
  const f = await fixture(t);
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const original = fs.lstat;
  const ancestors = new Set();
  for (let path = f.root; !ancestors.has(path); path = dirname(path)) ancestors.add(path);
  let rootReads = 0;
  t.mock.method(fs, 'lstat', async (path, ...args) => {
    if (!ancestors.has(path)) return original(path, ...args);
    if (dirname(path) === path && ++rootReads > 1) throw new Error('repeated root lookup');
    throw Object.assign(new Error('missing drive'), { code: 'ENOENT' });
  });
  syncBuiltinESMExports();
  try {
    const result = await doctorBootstrap(f.options, f.deps);
    assert.equal(result.ready, false);
    assert.equal(result.checks.find(check => check.name === 'cache').error, 'cache_parent_not_writable');
    assert.equal(rootReads, 1);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});

test('a single Windows ACL snapshot distinguishes traversal from private leaf access', () => {
  const parent = win32.dirname(aclPath);
  const requests = [
    { path: parent, kind: 'directory', access: 'ancestor' },
    { path: aclPath, kind: 'directory', access: 'private' },
  ];
  const snapshot = aclFixture([allow(aclUser)]);
  const traversal = allow(aclOther, 0x1200ad);
  snapshot.records.push({ ...snapshot.records[0], path: parent, aces: [traversal] });
  assert.doesNotThrow(() => assertWindowsAclSnapshot(snapshot, requests));
  snapshot.records[0].aces.push(traversal);
  assert.throws(() => assertWindowsAclSnapshot(snapshot, requests), { code: 'unsafe_windows_cache_acl' });
  snapshot.records[0].aces.pop();
  snapshot.records[1].aces.push(allow(aclOther, 0x10000));
  assert.throws(() => assertWindowsAclSnapshot(snapshot, requests), { code: 'unsafe_windows_cache_acl' });
});

test('a cached core with changed links or mode during hashing is never probed', async t => {
  const f = await fixture(t);
  const prepared = await prepareBootstrap(f.options, f.deps);
  const fs = (await import('node:fs/promises')).default;
  const { syncBuiltinESMExports } = await import('node:module');
  const { open, lstat } = fs;
  const before = f.state.identities;
  for (const field of ['mode', 'nlink']) {
    let hashing = false;
    t.mock.method(fs, 'open', async (path, ...args) => {
      const file = await open(path, ...args);
      if (path === prepared.executable) hashing = true;
      return file;
    });
    t.mock.method(fs, 'lstat', async (path, ...args) => {
      const stat = await lstat(path, ...args);
      if (hashing && path === prepared.executable) stat[field] = field === 'nlink' ? 2 : stat.mode ^ 0o100;
      return stat;
    });
    syncBuiltinESMExports();
    try {
      await assert.rejects(bootstrapCore.loadPreparedBootstrap(f.options, f.deps), { code: 'cache_file_changed' });
      assert.equal(f.state.identities, before);
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    }
  }
});
