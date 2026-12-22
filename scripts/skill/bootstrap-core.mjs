import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import {
  access, lstat, mkdir, open, readdir, realpath, rename, rm, rmdir, stat, statfs, unlink, writeFile,
} from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, relative, resolve, sep, win32 } from 'node:path';
import { homedir, hostname } from 'node:os';
import { fileURLToPath } from 'node:url';
import { collectInputManifest, stageInputSnapshot } from './input-manifest.mjs';
import { RECOGNIZED_MANAGED_RUNTIME_BUNDLES } from './managed-runtime-bundles.mjs';
import { PREBUILT_CORES } from './prebuilt-cores.mjs';
import { downloadReleaseBundle, extractReleaseBundle, verifyReleaseBundle } from './release-bundle.mjs';

export const RECIPE = 'skill-bootstrap-v1';
export const RUST_VERSION = '1.98.0';
export const RECEIPT_SCHEMA = 'ai-security-scanner.bootstrap-receipt/v1';
const RECIPE_FILES = Object.freeze([
  'scripts/skill/bootstrap.mjs',
  'scripts/skill/bootstrap-core.mjs',
  'scripts/skill/input-manifest.mjs',
  'scripts/skill/managed-runtime-bundles.mjs',
  'scripts/skill/prebuilt-cores.mjs',
  'scripts/skill/release-bundle.mjs',
]);
const RUSTC_RELEASE_LINE = new RegExp(`^release: ${RUST_VERSION.replaceAll('.', '\\.')}\\r?$`, 'm');
const MARKER_SCHEMA = 'ai-security-scanner.bootstrap-cache/v1';
const MARKER = '.ai-security-scanner-bootstrap.json';
const RESULT_SCHEMA = 'ai-security-scanner.bootstrap-result/v1';
const ownSourceRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const SHA256 = /^[a-f0-9]{64}$/;
const REVISION = /^[a-f0-9]{40}$/;
const MAX_RECEIPT_BYTES = 1024 * 1024;
const CORE_BIN = 'ai-security-scanner-cli';
const WINDOWS_ACL_SCHEMA = 'ai-security-scanner.windows-cache-acl/v1';
const WINDOWS_ACL_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | Microsoft.PowerShell.Utility\ConvertFrom-Json
if ($request.paths.Count -gt 128) { throw 'Too many ACL paths' }
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$records = @()
foreach ($path in $request.paths) {
  if ($path.Length -gt 4096) { throw 'ACL path too long' }
  $attributes = [IO.File]::GetAttributes($path)
  $directory = ($attributes -band [IO.FileAttributes]::Directory) -ne 0
  $sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
  if ($directory) { $security = [IO.Directory]::GetAccessControl($path, $sections) }
  else { $security = [IO.File]::GetAccessControl($path, $sections) }
  $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
  $present = (($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -ne 0) -and ($null -ne $descriptor.DiscretionaryAcl)
  $aces = @()
  if ($present) {
    if ($descriptor.DiscretionaryAcl.Count -gt 512) { throw 'Too many ACL entries' }
    foreach ($ace in $descriptor.DiscretionaryAcl) {
      $type = 'unsupported'
      if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) { $type = 'allow' }
      if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessDenied) { $type = 'deny' }
      if ($type -eq 'unsupported') { $aces += @{ type = $type; sid = ''; rights = 0; flags = [int]$ace.AceFlags } }
      else {
        $aces += @{ type = $type; sid = $ace.SecurityIdentifier.Value; rights = [Convert]::ToUInt32($ace.AccessMask.ToString('X8'), 16); flags = [int]$ace.AceFlags }
      }
    }
  }
  $owner = ''
  if ($null -ne $descriptor.Owner) { $owner = $descriptor.Owner.Value }
  $kind = 'file'
  if ($directory) { $kind = 'directory' }
  $records += @{ path = $path; kind = $kind; owner_sid = $owner; has_dacl = $present; aces = @($aces); reparse_point = (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) }
}
$result = @{ schema_version = 'ai-security-scanner.windows-cache-acl/v1'; current_user_sid = $currentSid; records = @($records) }
[Console]::Out.Write(($result | Microsoft.PowerShell.Utility\ConvertTo-Json -Depth 8 -Compress))
`;

// Do not emulate a Windows access check. Conservatively reject a dangerous
// allow even when another ACE might deny it; unsupported/conditional ACEs and
// null DACLs are not sufficient proof of a private executable cache.
export function assertWindowsAclSnapshot(snapshot, requests) {
  const sid = /^S-1-(?:\d+-)+\d+$/;
  if (!snapshot || snapshot.schema_version !== WINDOWS_ACL_SCHEMA || !sid.test(snapshot.current_user_sid ?? '')
    || !Array.isArray(snapshot.records) || snapshot.records.length !== requests.length || requests.length > 128) {
    fail('windows_acl_unavailable', 'Windows cache ACL verification returned an invalid or incomplete result.');
  }
  const trusted = new Set([snapshot.current_user_sid, 'S-1-5-18', 'S-1-5-32-544']);
  // The Windows servicing account owns some system ancestors, never a cache.
  const trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
  const records = new Map(snapshot.records.map(record => [record.path, record]));
  if (records.size !== requests.length) fail('windows_acl_unavailable', 'Windows cache ACL verification returned duplicate paths.');
  for (const request of requests) {
    const record = records.get(request.path);
    if (!record || record.kind !== request.kind || record.reparse_point !== false || record.has_dacl !== true
      || !Array.isArray(record.aces) || record.aces.length > 512
      || (!trusted.has(record.owner_sid) && !(request.access === 'ancestor' && record.owner_sid === trustedInstaller))) {
      fail('unsafe_windows_cache_acl', 'The Windows cache or its ancestry has an untrusted owner, reparse point, or missing DACL.');
    }
    for (const ace of record.aces) {
      if (!['allow', 'deny'].includes(ace.type) || !sid.test(ace.sid ?? '') || !Number.isInteger(ace.rights) || ace.rights < 0 || ace.rights > 0xffffffff
        || !Number.isInteger(ace.flags) || ace.flags < 0 || ace.flags > 31) {
        fail('unsafe_windows_cache_acl', 'The Windows cache has an unsupported access-control entry.');
      }
      if (ace.type === 'deny' || ace.rights === 0) continue;
      if (trusted.has(ace.sid) || (request.access === 'ancestor' && ace.sid === trustedInstaller)) continue;
      const inheritOnly = (ace.flags & 8) !== 0;
      // CREATOR OWNER is replaced by a child's owner when inherited. In a
      // private directory, only trusted principals can create that child.
      if (ace.sid === 'S-1-3-0' && inheritOnly && (ace.flags & 3) !== 0) continue;
      if (request.access === 'ancestor') {
        if (inheritOnly) continue; // Every actual descendant is checked too.
        // Read/traverse and creating a NEW directory cannot replace an
        // already protected child. Delete-child, delete, write-data/attributes,
        // changing permissions/owner, generic-write/all and unknown bits fail.
        const allowed = (0x80000000 | 0x20000000 | 0x100000 | 0x020000 | 0x80 | 0x20 | 0x08 | 0x04 | 0x01) >>> 0;
        if (((ace.rights >>> 0) & (~allowed >>> 0)) === 0) continue;
      }
      fail('unsafe_windows_cache_acl', request.access === 'ancestor'
        ? 'Another Windows principal can modify or replace a cache ancestor.'
        : 'The Windows cache grants access to another principal; choose a private user directory with restricted inherited ACLs.');
    }
  }
}

export async function auditWindowsCachePaths(requests, environment = process.env) {
  if (!requests.length) return;
  if (requests.length > 128 || requests.some(request => !/^[A-Za-z]:\\/.test(request.path) || request.path.length > 4096)) {
    fail('unsafe_windows_cache_path', 'The Windows cache requires bounded local drive paths; network and device paths are unsupported.');
  }
  const systemRoot = environment.SystemRoot || environment.SYSTEMROOT;
  if (!systemRoot || !/^[A-Za-z]:\\[^\r\n]*$/.test(systemRoot)) fail('windows_acl_unavailable', 'Windows SystemRoot is required for local cache ACL verification.');
  const powershell = join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const env = { ...controlledBuildEnvironment(environment), PSModulePath: join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'Modules') };
  let outcome;
  try {
    outcome = await runCommand(powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_ACL_SCRIPT], {
      env, input: JSON.stringify({ paths: requests.map(request => request.path) }), timeout: 15_000,
    });
  } catch { fail('windows_acl_unavailable', 'The fixed local Windows ACL verifier could not run; the cache was not trusted.'); }
  if (outcome.code !== 0) fail('windows_acl_unavailable', 'The fixed local Windows ACL verifier failed; the cache was not trusted.');
  let snapshot;
  try { snapshot = JSON.parse(outcome.stdout); } catch { fail('windows_acl_unavailable', 'The Windows ACL verifier returned invalid JSON.'); }
  assertWindowsAclSnapshot(snapshot, requests);
}

export class BootstrapError extends Error {
  constructor(code, message, exitCode = 4, details, nextStep) {
    super(message);
    this.name = 'BootstrapError';
    this.code = code;
    this.exitCode = exitCode;
    if (details !== undefined) this.details = details;
    if (nextStep !== undefined) this.nextStep = nextStep;
  }
}

function fail(code, message, exitCode) { throw new BootstrapError(code, message, exitCode); }
function hash(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}
function contained(parent, child) {
  const suffix = relative(parent, child);
  return suffix === '' || (!suffix.startsWith(`..${sep}`) && suffix !== '..' && !isAbsolute(suffix));
}

export function parseBootstrapArguments(argv) {
  if (argv.length === 1 && ['--help', '-h'].includes(argv[0])) return { help: true };
  const [command, ...args] = argv;
  if (!['doctor', 'prepare', 'run'].includes(command)) fail('invalid_arguments', 'Choose doctor, prepare, or run.', 2);
  const options = { command, capability: 'core', profile: 'release', allowDirty: false, offline: false, buildFromSource: false, cliArguments: [] };
  const seen = new Set();
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    if (argument === '--') {
      if (command !== 'run') fail('invalid_arguments', 'Only run accepts CLI arguments after --.', 2);
      options.cliArguments = args.slice(index + 1);
      break;
    }
    if (seen.has(argument)) fail('invalid_arguments', `Duplicate option: ${argument}`, 2);
    seen.add(argument);
    if (argument === '--allow-dirty') options.allowDirty = true;
    else if (argument === '--offline') options.offline = true;
    else if (argument === '--build-from-source') options.buildFromSource = true;
    else if (argument === '--require-prebuilt') options.requirePrebuilt = true;
    else if (['--revision', '--cache-dir', '--capability', '--profile', '--engine', '--data-dir', '--managed-runtime-bundle', '--release-approved-local-image-directory'].includes(argument)) {
      const value = args[++index];
      if (!value || value.startsWith('--')) fail('invalid_arguments', `Missing value for ${argument}.`, 2);
      if (argument === '--engine') options.engineIds = value.split(',');
      else options[{ '--revision': 'revision', '--cache-dir': 'cacheDir', '--capability': 'capability', '--profile': 'profile', '--data-dir': 'dataDir', '--managed-runtime-bundle': 'managedRuntimeBundle', '--release-approved-local-image-directory': 'localImageDirectory' }[argument]] = value;
    } else fail('invalid_arguments', `Unknown bootstrap option: ${argument}`, 2);
  }
  validateOptions(options);
  return options;
}

function validateOptions(options) {
  if (!REVISION.test(options.revision ?? '')) fail('invalid_revision', 'An exact lowercase 40-character Git revision is required.', 2);
  if (!options.cacheDir || typeof options.cacheDir !== 'string' || options.cacheDir.includes('\0')) fail('invalid_cache_path', 'An explicit cache directory is required.', 2);
  if (!['core', 'scan'].includes(options.capability ?? 'core')) fail('invalid_capability', 'Capability must be core or scan.', 2);
  if (!['release', 'dev'].includes(options.profile ?? 'release')) fail('invalid_profile', 'Profile must be release or dev.', 2);
  if (options.requirePrebuilt && (options.allowDirty || options.buildFromSource || options.profile === 'dev')) {
    fail('invalid_arguments', '--require-prebuilt requires a clean release checkout and excludes --allow-dirty and --build-from-source.', 2);
  }
  if ((options.capability ?? 'core') === 'core') {
    if (['engineIds', 'dataDir', 'managedRuntimeBundle', 'localImageDirectory'].some(key => options[key] !== undefined)) {
      fail('invalid_arguments', 'Engine and runtime-source options belong to --capability scan preparation; core run passes CLI options after --.', 2);
    }
  } else {
    if (options.command === 'run') fail('invalid_arguments', 'Use prepare --capability scan to prepare selected engines, then run --capability core with explicit CLI arguments.', 2);
    if (!Array.isArray(options.engineIds) || options.engineIds.length < 1 || options.engineIds.length > 25
      || options.engineIds.some(id => typeof id !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(id))
      || new Set(options.engineIds).size !== options.engineIds.length) {
      fail('invalid_engine_selection', 'Scan preparation requires --engine with 1–25 distinct engine IDs separated by commas.', 2);
    }
    for (const [key, required] of [['dataDir', true], ['managedRuntimeBundle', false], ['localImageDirectory', false]]) {
      const value = options[key];
      if ((required && value === undefined) || (value !== undefined && (typeof value !== 'string' || !value || value.includes('\0')))) {
        fail('invalid_arguments', 'Scan preparation requires an explicit --data-dir and valid optional runtime source directories.', 2);
      }
    }
    const cache = resolve(options.cacheDir);
    const data = resolve(options.dataDir);
    if (contained(cache, data) || contained(data, cache)) fail('invalid_data_directory', 'Runtime data and the core build cache must use separate directory trees.', 2);
  }
}

// Exported injection seams are for tests; the command line never accepts a source,
// recipe, tool path, shell fragment, or builder supplied by a scanned project.
function dependencies(overrides) {
  return {
    sourceRoot: ownSourceRoot,
    collectInputManifest,
    stageInputSnapshot,
    inspectSource,
    validatePinnedInputs,
    inspectToolchain,
    build: buildSnapshot,
    readIdentity: readBuildIdentity,
    prepareRuntime: invokeRuntimePreparation,
    fetch: globalThis.fetch,
    statfs,
    recognizedManagedRuntimeBundles: RECOGNIZED_MANAGED_RUNTIME_BUNDLES,
    prebuiltCores: PREBUILT_CORES,
    stderr: process.stderr,
    platform: process.platform,
    arch: process.arch,
    environment: process.env,
    nodeVersion: process.versions.node,
    ...overrides,
  };
}

async function unlinkedDirectoryPath(path) {
  const { root } = parse(path);
  let current = root;
  for (const part of path.slice(root.length).split(sep).filter(Boolean)) {
    if (part === '.' || part === '..') return false;
    current = join(current, part);
    const entry = await lstat(current);
    if (!entry.isDirectory() || entry.isSymbolicLink()) return false;
  }
  return true;
}

export function installedManagedRuntimeBundleCandidates(entry, deps) {
  const candidates = [...(entry.installed_paths ?? [])];
  if (deps.platform !== 'win32') return candidates;
  for (const item of entry.installed_locations ?? []) {
    const base = deps.environment?.[item.environment];
    if (
      typeof base !== 'string'
      || !/^[A-Za-z]:\\/.test(base)
      || base.includes('/')
      || /[:*?"<>|]/.test(base.slice(3))
      || base.slice(3).split('\\').some(part => part === '.' || part === '..')
    ) {
      continue;
    }
    candidates.push(win32.join(base, ...item.components));
  }
  return candidates;
}

export async function locateInstalledManagedRuntimeBundle(deps) {
  const entry = deps.recognizedManagedRuntimeBundles.find(item => item.platform === deps.platform && item.arch.includes(deps.arch));
  if (!entry || (entry.installed_paths.length === 0 && (entry.installed_locations ?? []).length === 0)) {
    return { state: 'unsupported' };
  }
  let unrecognized;
  for (const path of installedManagedRuntimeBundleCandidates(entry, deps)) {
    if (!isAbsolute(path)) continue;
    try {
      if (!(await unlinkedDirectoryPath(path))) continue;
      const manifestPath = join(path, 'manifest.json');
      const before = await lstat(manifestPath);
      if (!before.isFile() || before.isSymbolicLink() || before.size > 262144) continue;
      const handle = await open(manifestPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
      let manifestSha256;
      try {
        const opened = await handle.stat();
        if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) continue;
        const bytes = Buffer.alloc(opened.size + 1);
        let count = 0;
        while (count < bytes.length) {
          const { bytesRead } = await handle.read(bytes, count, bytes.length - count, count);
          if (!bytesRead) break;
          count += bytesRead;
        }
        const after = await handle.stat();
        const current = await lstat(manifestPath);
        if (count !== opened.size || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs
          || current.isSymbolicLink() || current.dev !== opened.dev || current.ino !== opened.ino || !(await unlinkedDirectoryPath(path))) continue;
        manifestSha256 = hash(bytes.subarray(0, count));
      } finally { await handle.close(); }
      if (manifestSha256 === entry.manifest_sha256) {
        return { state: 'recognized', path, manifest_sha256: manifestSha256, product_version: entry.product_version };
      }
      unrecognized ??= { state: 'unrecognized', path };
    } catch { /* An inaccessible, replaced or missing path is not a candidate. */ }
  }
  return unrecognized ?? { state: 'absent' };
}

async function compatibilityCommandsOnPath(deps) {
  const path = deps.environment.PATH ?? deps.environment.Path;
  if (!path) return [];
  const windows = deps.platform === 'win32';
  const directories = path.split(windows ? ';' : ':').map(directory => directory || '.');
  const extensions = windows ? ['', ...(deps.environment.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)] : [''];
  const found = [];
  for (const command of ['docker', 'podman']) {
    let exists = false;
    for (const directory of directories) {
      for (const extension of extensions) {
        try { if ((await stat(join(directory, `${command}${extension}`))).isFile()) { exists = true; break; } } catch { /* Not a file on PATH. */ }
      }
      if (exists) break;
    }
    if (exists) found.push(command);
  }
  return found;
}

async function safeStat(path) {
  try { return await lstat(path); } catch (error) { if (error.code === 'ENOENT') return undefined; throw error; }
}

async function existingCacheParent(cacheDir) {
  let current = dirname(cacheDir);
  while (!(await safeStat(current))) {
    const parent = dirname(current);
    if (parent === current) fail('cache_parent_not_writable', 'The cache volume is unavailable. Choose an existing local drive.');
    current = parent;
  }
  return current;
}

async function directoryChain(path, create = false, leafAccess = 'ancestor') {
  const absolute = resolve(path);
  const parsed = parse(absolute);
  let current = parsed.root;
  const windowsRequests = process.platform === 'win32' ? [{ path: current, kind: 'directory', access: 'ancestor' }] : [];
  for (const part of absolute.slice(parsed.root.length).split(sep).filter(Boolean)) {
    current = join(current, part);
    let stat = await safeStat(current);
    if (!stat && create) {
      if (process.platform === 'win32') await auditWindowsCachePaths(windowsRequests);
      try { await mkdir(current, { mode: 0o700 }); } catch (error) { if (['EACCES', 'EPERM'].includes(error.code)) fail('cache_parent_not_writable', `Cannot create cache directory: ${current}`); if (error.code !== 'EEXIST') throw error; }
      stat = await lstat(current);
    }
    if (!stat) {
      if (process.platform === 'win32') await auditWindowsCachePaths(windowsRequests);
      return false;
    }
    if (!stat.isDirectory() || stat.isSymbolicLink()) fail('unsafe_cache_path', 'Cache paths must contain only real directories, without symbolic links.');
    if (process.platform !== 'win32') {
      const trustedOwner = stat.uid === 0 || (process.getuid && stat.uid === process.getuid());
      if (!trustedOwner || ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0)) {
        fail('unsafe_cache_ancestor', 'Cache ancestors must have trusted ownership and prevent other users from replacing their children.');
      }
    } else windowsRequests.push({ path: current, kind: 'directory', access: 'ancestor' });
  }
  if (process.platform === 'win32') {
    // Only the complete chain has a leaf. Before mkdir every existing path is an ancestor.
    windowsRequests.at(-1).access = leafAccess;
    await auditWindowsCachePaths(windowsRequests);
  }
  return true;
}

function assertPrivate(stat, path) {
  if ((stat.mode & 0o077) !== 0 || (process.getuid && stat.uid !== process.getuid())) {
    fail('unsafe_cache_permissions', `The cache must be owned by this user with private permissions: ${path}`);
  }
}

async function privateDirectory(path, create = false) {
  if (!(await directoryChain(path, create, 'private'))) return false;
  if (process.platform !== 'win32') assertPrivate(await lstat(path), path);
  return true;
}

async function readRegular(path, limit = MAX_RECEIPT_BYTES, { digestOnly = false, allowHardlinks = false } = {}) {
  const before = await lstat(path);
  if (!before.isFile() || before.isSymbolicLink() || (!allowHardlinks && before.nlink !== 1) || before.size > limit) {
    fail('unsafe_cache_file', `Expected a bounded regular file without links: ${path}`);
  }
  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || (!allowHardlinks && opened.nlink !== 1) || opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size) {
      fail('cache_file_changed', 'A cache file changed while it was being opened.');
    }
    const digest = digestOnly ? createHash('sha256') : null;
    const buffer = Buffer.allocUnsafe(digest ? Math.min(opened.size, 1024 * 1024) : opened.size);
    let offset = 0;
    while (offset < opened.size) {
      const length = Math.min(buffer.length, opened.size - offset);
      const { bytesRead } = await handle.read(buffer, digest ? 0 : offset, length, offset);
      if (!bytesRead) fail('cache_file_changed', 'A cache file ended before its expected size.');
      if (digest) digest.update(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    }
    const after = await lstat(path);
    if (after.dev !== opened.dev || after.ino !== opened.ino || after.size !== opened.size
        || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs) {
      fail('cache_file_changed', 'A cache file changed while it was being read.');
    }
    return digest ? { sha256: digest.digest('hex'), size: opened.size, mode: opened.mode } : buffer;
  } finally { await handle.close(); }
}

async function readJson(path) {
  try {
    const record = JSON.parse((await readRegular(path)).toString('utf8'));
    if (record === null || typeof record !== 'object' || Array.isArray(record)) {
      fail('invalid_cache_metadata', `Expected a cache metadata object: ${path}`);
    }
    return record;
  } catch (error) {
    if (error instanceof BootstrapError || error.code === 'ENOENT') throw error;
    fail('invalid_cache_metadata', `Invalid cache metadata: ${path}`);
  }
}

function validateCacheLocation(cacheDir, sourceRoot) {
  const root = resolve(cacheDir);
  if (process.platform === 'win32' && (!/^[A-Za-z]:\\/.test(root) || /[:*?"<>|]/.test(root.slice(3)))) {
    fail('unsafe_windows_cache_path', 'The Windows cache must use an ordinary local drive path.');
  }
  if (root === parse(root).root || root === resolve(homedir()) || contained(root, sourceRoot) || contained(sourceRoot, root)) {
    fail('unsafe_cache_path', 'The cache must be a dedicated child directory, separate from the source and user home.');
  }
  return root;
}

async function existingCache(root) {
  if (!(await privateDirectory(root))) return false;
  const marker = join(root, MARKER);
  if (!(await safeStat(marker))) fail('unowned_cache_directory', 'The existing directory is not a scanner bootstrap cache; choose a new directory.');
  if (process.platform === 'win32') await auditWindowsCachePaths([{ path: marker, kind: 'file', access: 'private' }]);
  if ((await readJson(marker)).schema_version !== MARKER_SCHEMA) fail('invalid_cache_metadata', 'Unsupported cache marker.');
  return true;
}

async function initializeCache(cacheDir, sourceRoot) {
  const root = validateCacheLocation(cacheDir, sourceRoot);
  if (!(await existingCache(root))) {
    await directoryChain(dirname(root), true);
    try {
      await mkdir(root, { mode: 0o700 });
    } catch (error) {
      if (error.code === 'EEXIST') fail('cache_busy', 'The cache directory appeared during setup. Retry with the same path.', 3);
      if (['EACCES', 'EPERM'].includes(error.code)) fail('cache_parent_not_writable', `Cannot create cache directory: ${root}`);
      throw error;
    }
    await privateDirectory(root);
    const marker = join(root, MARKER);
    try {
      await writeFile(marker, `${JSON.stringify({ schema_version: MARKER_SCHEMA })}\n`, { flag: 'wx', mode: 0o600 });
    } catch (error) {
      if (error.code !== 'EEXIST') {
        await rm(marker, { force: true });
        await rmdir(root);
      }
      throw error;
    }
  }
  for (const name of ['entries', 'locks', 'staging', 'ready']) await privateDirectory(join(root, name), true);
  return root;
}

async function acquireLock(root, key) {
  const path = join(root, 'locks', key);
  try { await mkdir(path, { mode: 0o700 }); }
  catch (error) {
    if (error.code === 'EEXIST') {
      const owner = await readJson(join(path, 'owner.json')).catch(() => null);
      let ownerRunning = 'unknown';
      if (owner?.hostname === hostname() && Number.isInteger(owner.pid) && owner.pid > 0) {
        try { process.kill(owner.pid, 0); ownerRunning = true; } catch (err) { if (err.code === 'ESRCH') ownerRunning = false; }
      }
      throw new BootstrapError('cache_busy', `This build cache entry is locked. After confirming its owner is no longer running, remove the lock by hand: ${path}`, 3, { lock: path, owner, owner_running: ownerRunning });
    }
    throw error;
  }
  const owner = { schema_version: 'ai-security-scanner.bootstrap-lock/v1', token: randomUUID(), pid: process.pid, hostname: hostname(), created_at: new Date().toISOString() };
  const ownerPath = join(path, 'owner.json');
  let created;
  try {
    const file = await open(ownerPath, 'wx', 0o600);
    try {
      created = await file.stat();
      await file.writeFile(`${JSON.stringify(owner)}\n`);
    } finally { await file.close(); }
  } catch (error) {
    // A failed write can leave partial JSON. Never delete a replacement owner.
    const current = await safeStat(ownerPath);
    if (current) {
      if (!created || current.dev !== created.dev || current.ino !== created.ino) throw error;
      await unlink(ownerPath);
    }
    await rmdir(path);
    throw error;
  }
  return async () => {
    await privateDirectory(path);
    const current = await readJson(ownerPath);
    if (current.token !== owner.token) fail('cache_lock_changed', 'The cache lock changed; it was not removed.');
    await unlink(ownerPath);
    await rmdir(path);
  };
}

function releaseBundleEntry(deps) {
  return deps.recognizedManagedRuntimeBundles.find(item => item.platform === deps.platform && item.arch.includes(deps.arch) && ['deb', 'tar.gz'].includes(item.release_source?.kind));
}

async function releaseBundleState(cacheDir, entry, sourceRoot) {
  if (!entry) return 'unsupported';
  try {
    const root = validateCacheLocation(cacheDir, sourceRoot);
    if (!(await existingCache(root))) return 'downloadable';
    const bundles = join(root, 'managed-bundles');
    const final = join(bundles, entry.manifest_sha256);
    if (!(await privateDirectory(bundles)) || !(await privateDirectory(final))) return 'downloadable';
    await verifyReleaseBundle(final, entry.manifest_sha256);
    return 'cached';
  } catch {
    // Preparation can replace a damaged entry. Doctor must leave it untouched.
    return 'downloadable';
  }
}

async function obtainReleaseBundle(root, entry, deps) {
  const source = entry.release_source;
  const controller = new AbortController();
  const handlers = new Map([['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]].map(([signal, exitCode]) => [signal, () => controller.abort({ signal, exitCode })]));
  for (const [signal, handler] of handlers) process.on(signal, handler);
  let release; let staging;
  try {
    const bundles = join(root, 'managed-bundles');
    await privateDirectory(bundles, true);
    release = await acquireLock(root, `managed-bundle-${entry.manifest_sha256}`);
    const stagingPrefix = `.staging-${entry.manifest_sha256}-`;
    for (const name of await readdir(bundles)) {
      if (!name.startsWith(stagingPrefix)) continue;
      const path = join(bundles, name);
      const stat = await safeStat(path);
      if (stat?.isDirectory() && !stat.isSymbolicLink()) await rm(path, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    }
    if (controller.signal.aborted) throw controller.signal.reason;
    const final = join(bundles, entry.manifest_sha256);
    if (await safeStat(final)) {
      try {
        await verifyReleaseBundle(final, entry.manifest_sha256, controller.signal);
        if (controller.signal.aborted) throw controller.signal.reason;
        deps.stderr.write('No Docker or Podman found. Using the scan runtime downloaded earlier; its first start downloads a machine image and can take several minutes.\n');
        return { path: final, downloaded: false };
      } catch (error) {
        if (controller.signal.aborted) throw error;
        const discarded = join(bundles, `${stagingPrefix}${randomBytes(16).toString('hex')}`);
        await rename(final, discarded);
        await rm(discarded, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
      }
    }
    if (typeof deps.statfs === 'function') {
      let space;
      try { space = await deps.statfs(root); }
      catch (error) { if (!['ENOSYS', 'ENOTSUP', 'EOPNOTSUPP'].includes(error.code)) throw error; }
      if (space && Number(space.bavail) * Number(space.bsize) < source.bytes + source.extracted_bytes + 64 * 1024 * 1024) {
        const error = new Error('not enough disk space'); error.code = 'ENOSPC'; throw error;
      }
    }
    if (controller.signal.aborted) throw controller.signal.reason;
    staging = join(bundles, `${stagingPrefix}${randomBytes(16).toString('hex')}`);
    await mkdir(staging, { mode: 0o700 });
    const packageFile = join(staging, 'package');
    const bundle = join(staging, 'bundle');
    await mkdir(bundle, { mode: 0o700 });
    deps.stderr.write(`No Docker, Podman or installed desktop app found. Downloading the scan runtime from the published release (${Math.round(source.bytes / 1e6)} MB, once); its first start also downloads a machine image and can take several minutes.\n`);
    await downloadReleaseBundle(source, packageFile, { fetch: deps.fetch, signal: controller.signal });
    await extractReleaseBundle(packageFile, source.kind, source.inner_path, bundle, controller.signal);
    await unlink(packageFile);
    await verifyReleaseBundle(bundle, entry.manifest_sha256, controller.signal);
    if (controller.signal.aborted) throw controller.signal.reason;
    await rename(bundle, final);
    return { path: final, downloaded: true };
  } catch (error) {
    if (controller.signal.aborted) throw new BootstrapError('interrupted', 'Runtime download was interrupted.', controller.signal.reason.exitCode);
    throw error;
  } finally {
    try {
      if (staging) await rm(staging, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } finally {
      try { if (release) await release(); } finally { for (const [signal, handler] of handlers) process.off(signal, handler); }
    }
  }
}

function releaseBundleFailure(error, source) {
  if (error.code === 'ENOSPC' || error.code === 'EDQUOT') return {
    cause: 'not enough disk space',
    nextStep: `There is not enough free disk space for the scan runtime (about ${Math.round((source.bytes + source.extracted_bytes) / 1e6)} MB). Free some space, or start Docker or Podman, then run prepare again.`,
  };
  if (error.code === 'size' || error.code === 'digest') return {
    cause: 'checksum or size mismatch',
    nextStep: 'The downloaded scan runtime did not match its pinned checksum and was discarded. Run prepare again, or start Docker or Podman.',
  };
  if (error.code === 'archive' || error.code === 'bundle') return {
    cause: 'unsafe archive or bundle',
    nextStep: 'The downloaded scan runtime could not be unpacked safely and was discarded. Start Docker or Podman, then run prepare again.',
  };
  return {
    cause: 'download did not finish',
    nextStep: 'The scan runtime download did not finish. Check the internet connection, or start Docker or Podman, then run prepare again.',
  };
}

async function runCommand(program, args, { cwd, env, capture = true, timeout = 30_000, input, signal } = {}) {
  return await new Promise((resolvePromise, reject) => {
    // A command that can be interrupted leads its own process group on Unix, so
    // stopping it also stops the compilers it started.
    const grouped = Boolean(signal || timeout) && process.platform !== 'win32';
    const child = spawn(program, args, { cwd, env, shell: false, windowsHide: true, detached: grouped, stdio: capture ? [input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'] : ['ignore', process.stderr, process.stderr] });
    const stop = name => {
      if (grouped && child.pid) {
        try { process.kill(-child.pid, name); return; } catch { /* Already exited or group unavailable. */ }
      }
      child.kill(name);
    };
    const abort = () => stop(signal.reason?.signal || 'SIGTERM');
    if (signal?.aborted) abort(); else signal?.addEventListener('abort', abort, { once: true });
    const stdout = [];
    const stderr = [];
    let size = 0;
    let failure;
    const refuse = (code, message) => {
      if (failure) return;
      failure = new BootstrapError(code, message);
      stop('SIGKILL');
    };
    const timer = timeout ? setTimeout(() => refuse('tool_timeout', 'Tool exceeded the bootstrap deadline.'), timeout) : undefined;
    timer?.unref();
    if (input !== undefined) {
      child.stdin.on('error', () => {}); // Early verifier failure is reported by its exit status.
      child.stdin.end(input);
    }
    for (const [stream, chunks] of [[child.stdout, stdout], [child.stderr, stderr]]) {
      stream?.on('data', bytes => {
        if (failure) return;
        size += bytes.length;
        if (size > MAX_RECEIPT_BYTES) refuse('tool_output_limit', 'Tool output exceeded the bootstrap limit.');
        else chunks.push(bytes);
      });
    }
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
    };
    child.once('error', error => {
      cleanup();
      reject(error.code === 'ENOENT' ? new BootstrapError('tool_unavailable', `${program} was not found on PATH.`) : error);
    });
    child.once('close', (code, childSignal) => {
      cleanup();
      if (failure) reject(failure);
      else resolvePromise({ code, signal: childSignal, stdout: Buffer.concat(stdout).toString('utf8').trim(), stderr: Buffer.concat(stderr).toString('utf8').trim() });
    });
  });
}

async function inspectSource(sourceRoot, revision) {
  const gitEnvironment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_')));
  const prefix = ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-C', sourceRoot];
  let head;
  try { head = await runCommand('git', [...prefix, 'rev-parse', '--verify', 'HEAD'], { env: gitEnvironment }); } catch (error) { if (error.code === 'tool_unavailable') fail('source_unavailable', 'Install Git and run from a Git clone of the product.'); throw error; }
  if (head.code !== 0 || !REVISION.test(head.stdout)) fail('source_unavailable', 'The bootstrap must run from its fixed Git source checkout.');
  if (head.stdout !== revision) fail('revision_mismatch', 'The requested revision does not match this bootstrap checkout HEAD.', 2);
  const status = await runCommand('git', [...prefix, 'status', '--porcelain=v1', '--untracked-files=normal'], { env: gitEnvironment });
  if (status.code !== 0) fail('source_unavailable', 'Unable to inspect source checkout changes.');
  return { revision: head.stdout, dirty: status.stdout.length > 0, status_sha256: hash(status.stdout) };
}

async function validatePinnedInputs(sourceRoot, revision, manifest) {
  const files = new Map([...manifest.files, ...(manifest.metadataFiles ?? [])].map(file => [file.path, file]));
  for (const path of RECIPE_FILES) {
    if (!files.has(path)) files.set(path, { path });
  }
  const gitEnvironment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('GIT_')));
  const tree = await runCommand('git', ['-c', 'core.fsmonitor=false', '-C', sourceRoot, 'ls-tree', '-r', '-z', '--full-tree', revision, '--', ...files.keys()], { env: gitEnvironment });
  if (tree.code !== 0) fail('source_unavailable', 'Unable to verify the controlled build inputs against the pinned Git tree.');
  const entries = new Map(tree.stdout.split('\0').filter(Boolean).map(record => {
    const match = /^(\d+) (\w+) ([a-f0-9]{40})\t([\s\S]+)$/.exec(record);
    if (!match) fail('source_unavailable', 'The pinned Git tree returned an unsupported entry.');
    return [match[4], { mode: match[1], type: match[2], object: match[3] }];
  }));
  let changed = false;
  for (const [path, file] of files) {
    const bytes = await readRegular(join(sourceRoot, path), 32 * 1024 * 1024);
    if (file.sha256 && hash(bytes) !== file.sha256) fail('source_changed', 'The controlled source changed while its Git identity was being checked.');
    const entry = entries.get(path);
    const object = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
    if (!entry || !['100644', '100755'].includes(entry.mode) || entry.type !== 'blob' || entry.object !== object) changed = true;
  }
  return changed;
}

export function controlledBuildEnvironment(environment = process.env) {
  const accepted = new Set([
    'PATH', 'Path', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'WINDIR', 'COMSPEC',
    'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TMP', 'TEMP', 'TMPDIR',
    'LANG', 'LC_ALL', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    // Visual Studio's initialized native toolchain needs these search paths.
    'INCLUDE', 'LIB', 'LIBPATH', 'VCToolsInstallDir', 'VCINSTALLDIR', 'WindowsSdkDir',
    'WindowsSDKVersion', 'UniversalCRTSdkDir', 'UCRTVersion',
    'CARGO_HOME', 'RUSTUP_HOME',
  ]);
  const result = Object.fromEntries(Object.entries(environment).filter(([key]) => accepted.has(key)));
  result.RUSTUP_TOOLCHAIN = RUST_VERSION;
  result.RUSTUP_AUTO_INSTALL = '0';
  result.CARGO_TERM_COLOR = 'never';
  result.CARGO_INCREMENTAL = '0';
  return result;
}

async function auditCargoConfiguration(cwd, environment) {
  let current = resolve(cwd);
  const paths = new Set();
  while (true) {
    paths.add(join(current, '.cargo', 'config'));
    paths.add(join(current, '.cargo', 'config.toml'));
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  const cargoHome = resolve(environment.CARGO_HOME || join(environment.HOME || environment.USERPROFILE || homedir(), '.cargo'));
  paths.add(join(cargoHome, 'config'));
  paths.add(join(cargoHome, 'config.toml'));
  for (const path of paths) {
    if (await safeStat(path)) fail('cargo_configuration_override', `Uncontrolled Cargo configuration is present: ${path}. The bootstrap does not use personal Cargo settings. Temporarily rename this file, or set CARGO_HOME to a directory without config and choose a cache directory outside the file's parent tree.`);
  }
}

async function inspectToolchain({ environment, platform }) {
  const env = controlledBuildEnvironment(environment);
  const rustMessage = `Install Rust ${RUST_VERSION} with rustup (rustup toolchain install ${RUST_VERSION}), then run doctor again.`;
  let rustc, cargo;
  try {
    rustc = await runCommand('rustc', ['--version', '--verbose'], { env });
    cargo = await runCommand('cargo', ['--version'], { env });
  } catch (error) { if (error.code === 'tool_unavailable') fail('rust_toolchain_unavailable', rustMessage); throw error; }
  if (rustc.code !== 0 || !RUSTC_RELEASE_LINE.test(rustc.stdout)) {
    fail('rust_toolchain_unavailable', rustMessage);
  }
  if (cargo.code !== 0 || !cargo.stdout.startsWith(`cargo ${RUST_VERSION} `)) fail('rust_toolchain_unavailable', rustMessage);
  const target = /^host: (.+)$/m.exec(rustc.stdout)?.[1]?.trim();
  if (!target || !/^[a-zA-Z0-9_-]+$/.test(target)) fail('invalid_toolchain_identity', 'Rust did not report a valid native target.');
  const rustIdentity = {
    version: RUST_VERSION, rustc_version: rustc.stdout, cargo_version: cargo.stdout, target,
    rustc: await executableIdentity('rustc', env), cargo: await executableIdentity('cargo', env),
  };
  try {
  const compilerName = platform === 'win32' ? 'cl.exe' : 'cc';
  const compiler = await runCommand(compilerName, platform === 'win32' ? ['/?'] : ['--version'], { env });
  if (compiler.code !== 0) fail('native_linker_unavailable', 'A native compiler is required for the bundled SQLite dependency.');
  let linkerName = 'link.exe';
  if (platform !== 'win32') {
    const located = await runCommand(compilerName, ['-print-prog-name=ld'], { env });
    if (located.code !== 0 || !located.stdout || located.stdout.includes('\n')) fail('native_linker_unavailable', 'The native compiler did not identify its linker.');
    linkerName = located.stdout;
  }
  const linker = await runCommand(linkerName, platform === 'win32' ? ['/?'] : platform === 'darwin' ? ['-v'] : ['--version'], { env });
  if (!linker.stdout && !linker.stderr) fail('native_linker_unavailable', 'A native linker is required.');
  return {
    ...rustIdentity,
    compiler: { ...await executableIdentity(compilerName, env), version: compiler.stdout || compiler.stderr },
    linker: { ...await executableIdentity(linkerName, env), version: linker.stdout || linker.stderr },
  };
  } catch (error) {
    if (error.code === 'tool_unavailable' || error.code === 'native_linker_unavailable') error = new BootstrapError('native_compiler_unavailable', platform === 'win32' ? 'Open x64 Native Tools/Developer PowerShell for VS, then run doctor again.' : platform === 'darwin' ? 'Run xcode-select --install, then run doctor again.' : 'Install the system C compiler (cc), then run doctor again.');
    error.rustIdentity = rustIdentity;
    throw error;
  }
}

async function executableIdentity(program, environment) {
  const candidates = isAbsolute(program) ? [program] : (environment.PATH || environment.Path || '').split(process.platform === 'win32' ? ';' : ':').filter(Boolean).flatMap(directory => {
    const extensions = process.platform === 'win32' && !program.toLowerCase().endsWith('.exe') ? ['', '.exe'] : [''];
    return extensions.map(extension => join(directory, `${program}${extension}`));
  });
  for (const candidate of candidates) {
    if (!(await safeStat(candidate))) continue;
    const resolved = await realpath(candidate);
    const { sha256 } = await readRegular(resolved, 512 * 1024 * 1024, { digestOnly: true, allowHardlinks: true });
    return { path: resolved, sha256 };
  }
  fail('tool_unavailable', `The required build tool is not on PATH: ${program}`);
}

async function runtimeReferences(sourceRoot) {
  const files = ['runtime/upstreams.lock.json', 'runtime/managed-egress-gateway.json', 'engines/catalog.json', 'engines/upstreams.lock.json'];
  const references = [];
  for (const path of files) {
    if (await safeStat(join(sourceRoot, path))) references.push({ path, sha256: hash(await readRegular(join(sourceRoot, path), 32 * 1024 * 1024)) });
  }
  return { prepared: false, lock_references: references, reason: 'Core preparation does not prepare scanner helpers, runtime images, or provider execution.' };
}

function buildConfiguration(options) {
  // Runtime preparation uses this same CLI. Selected engines and runtime
  // sources do not change a native binary or create another core cache entry.
  return { capability: 'core', profile: options.profile ?? 'release', features: ['cli'], binaries: [CORE_BIN] };
}

const PREBUILT_ARCHES = new Set(['x64', 'arm64', 'ia32', 'arm', 'ppc64', 's390x', 'riscv64', 'loong64']);
const PREBUILT_ENTRY_KEYS = ['features', 'input_sha256', 'platform', 'product_version', 'recipe', 'release_source', 'rust_version', 'targets'];
const PREBUILT_SOURCE_KEYS = ['bytes', 'sha256', 'url'];

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function assertValidPrebuiltCoreEntry(entry) {
  if (!isPlainObject(entry) || canonical(Object.keys(entry).sort()) !== canonical(PREBUILT_ENTRY_KEYS)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an unsupported shape.');
  }
  if (typeof entry.product_version !== 'string' || !/^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/.test(entry.product_version)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid product_version.');
  }
  if (typeof entry.input_sha256 !== 'string' || !SHA256.test(entry.input_sha256)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid input_sha256.');
  }
  if (typeof entry.recipe !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(entry.recipe)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid recipe.');
  }
  if (typeof entry.rust_version !== 'string' || !/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(entry.rust_version)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid rust_version.');
  }
  if (!['linux', 'darwin', 'win32'].includes(entry.platform)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an unsupported platform.');
  }
  if (!isPlainObject(entry.targets) || Object.keys(entry.targets).length === 0
    || Object.entries(entry.targets).some(([arch, target]) => !PREBUILT_ARCHES.has(arch) || typeof target !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(target))) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid targets mapping.');
  }
  if (!Array.isArray(entry.features) || entry.features.length === 0
    || entry.features.some(feature => typeof feature !== 'string' || !/^[a-z0-9-]{1,64}$/.test(feature))
    || new Set(entry.features).size !== entry.features.length || !entry.features.includes('cli')) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid features list.');
  }
  const source = entry.release_source;
  if (!isPlainObject(source) || canonical(Object.keys(source).sort()) !== canonical(PREBUILT_SOURCE_KEYS)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid release_source.');
  }
  let parsedUrl;
  try { parsedUrl = typeof source.url === 'string' && source.url.length <= 2048 ? new URL(source.url) : null; } catch { parsedUrl = null; }
  if (!parsedUrl || parsedUrl.protocol !== 'https:' || parsedUrl.username || parsedUrl.password || !parsedUrl.hostname) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry must use an HTTPS release_source URL without credentials.');
  }
  if (!Number.isSafeInteger(source.bytes) || source.bytes <= 0 || source.bytes > 1024 * 1024 * 1024
    || typeof source.sha256 !== 'string' || !SHA256.test(source.sha256)) {
    fail('invalid_prebuilt_core', 'The pinned prebuilt scanner core entry has an invalid release_source size or sha256.');
  }
}

function selectPrebuiltCore(prebuiltCores, inputDigest, platform, arch) {
  if (!Array.isArray(prebuiltCores)) fail('invalid_prebuilt_core', 'The pinned prebuilt core allowlist must be an array.');
  const matches = [];
  for (const entry of prebuiltCores) {
    if (!isPlainObject(entry)) fail('invalid_prebuilt_core', 'The pinned prebuilt core entry must be an object.');
    if (entry.input_sha256 !== inputDigest || entry.platform !== platform) continue;
    // An entry recorded for another recipe name or Rust version stays unused, like one for other build inputs.
    if ((typeof entry.recipe === 'string' && entry.recipe !== RECIPE)
      || (typeof entry.rust_version === 'string' && entry.rust_version !== RUST_VERSION)) continue;
    if (!isPlainObject(entry.targets)) fail('invalid_prebuilt_core', 'The matching prebuilt core entry has an invalid targets mapping.');
    if (Object.hasOwn(entry.targets, arch)) matches.push(entry);
  }
  if (matches.length > 1) fail('ambiguous_prebuilt_core', 'Multiple pinned prebuilt scanner cores match this checkout and platform.');
  if (matches.length === 0) return null;
  assertValidPrebuiltCoreEntry(matches[0]);
  return matches[0];
}

function prebuiltIdentityRecord(entry) {
  return {
    product_version: entry.product_version,
    features: entry.features,
    release_source: entry.release_source,
  };
}

function prebuiltCoreBuildSpec(entry, manifest, recipeSha256, configuration, deps) {
  const target = entry.targets[deps.arch];
  const toolchain = { prebuilt: true, version: RUST_VERSION, target };
  const cacheIdentity = {
    input_sha256: manifest.inputDigest,
    cargo_lock_sha256: manifest.files.find(file => file.path === 'Cargo.lock')?.sha256,
    recipe: RECIPE,
    recipe_sha256: recipeSha256,
    toolchain,
    platform: deps.platform,
    architecture: deps.arch,
    native_environment: {},
    prebuilt: prebuiltIdentityRecord(entry),
    ...configuration,
  };
  if (!SHA256.test(cacheIdentity.cargo_lock_sha256 ?? '')) fail('invalid_input_manifest', 'Cargo.lock must be part of the controlled source inputs.');
  const key = hash(canonical(cacheIdentity));
  return { key, expected: { key, cacheIdentity, configuration, toolchain, manifest, prebuilt: entry } };
}

function buildFromSourceHint(lead = 'Pass') {
  return `${lead} --build-from-source (requires Rust ${RUST_VERSION} and a native C compiler and linker).`;
}

function onlinePrepareHint(localBuildMessage) {
  return `This checkout has a prebuilt scanner core: run prepare once without --offline to download it. To build offline instead: ${localBuildMessage}`;
}

function prebuiltUnavailable(hasPin) {
  fail('prebuilt_core_unavailable', hasPin
    ? 'Run prepare --require-prebuilt once without --offline to download the pinned core.'
    : 'No pinned core matches this checkout and platform. Use a supported skill release.');
}

async function recipeDigest(sourceRoot) {
  const inputs = [];
  for (const path of RECIPE_FILES) {
    inputs.push({ path, sha256: hash(await readRegular(join(sourceRoot, path), 2 * 1024 * 1024)) });
  }
  return hash(canonical({ version: RECIPE, inputs }));
}

async function buildSnapshot({ snapshot, targetDirectory, configuration, toolchain, manifest, environment, offline, signal }) {
  const env = controlledBuildEnvironment(environment);
  await auditCargoConfiguration(snapshot, env);
  env.CARGO_TARGET_DIR = targetDirectory;
  env.AI_SECURITY_SCANNER_BOOTSTRAP_INPUT_SHA256 = manifest.inputDigest;
  env.AI_SECURITY_SCANNER_BOOTSTRAP_RECIPE = RECIPE;
  const args = ['build', '--locked', '--package', 'ai-security-scanner', '--no-default-features', '--features', configuration.features.join(','), '--target', toolchain.target];
  if (configuration.profile === 'release') args.push('--release');
  if (offline) args.push('--offline');
  for (const binary of configuration.binaries) args.push('--bin', binary);
  const outcome = await runCommand('cargo', args, { cwd: snapshot, env, capture: false, timeout: 0, signal });
  if (outcome.code !== 0) fail('build_failed', `The fixed core build failed${outcome.signal ? ` (${outcome.signal})` : ` (exit ${outcome.code})`}; the prior ready entry is preserved.`);
}

async function readBuildIdentity(executable, { environment }) {
  const outcome = await runCommand(executable, ['--json', 'build-identity'], { env: environment });
  if (outcome.code !== 0) fail('artifact_identity_failed', 'The built core did not return its read-only build identity.');
  try { return JSON.parse(outcome.stdout); } catch { fail('artifact_identity_failed', 'The built core returned invalid identity JSON.'); }
}

function validateIdentity(identity, expected) {
  const baseValid = identity
    && identity.schema_version === 'ai-security-scanner.build-identity/v1'
    && identity.product === 'ai-security-scanner'
    && identity.target === expected.toolchain.target
    && identity.bootstrap_input_sha256 === expected.manifest.inputDigest
    && identity.bootstrap_recipe === RECIPE
    && SHA256.test(identity.report_source_sha256 ?? '');
  if (expected.prebuilt) {
    const featuresValid = Array.isArray(identity?.features)
      && canonical(identity.features) === canonical(expected.prebuilt.features)
      && expected.configuration.features.every(feature => identity.features.includes(feature));
    const compilerValid = typeof identity?.rustc_version === 'string' && RUSTC_RELEASE_LINE.test(identity.rustc_version);
    if (!baseValid || identity.product_version !== expected.prebuilt.product_version || !featuresValid || !compilerValid) {
      fail('artifact_identity_mismatch', 'The prebuilt core build identity does not match the pinned release, input, target, features, compiler, and recipe.');
    }
    return;
  }
  if (!baseValid || identity.rustc_version !== expected.toolchain.rustc_version
    || canonical(identity.features) !== canonical(expected.configuration.features)) {
    fail('artifact_identity_mismatch', 'The core build identity does not match the pinned input, toolchain, features, and recipe.');
  }
}

async function readAndValidateEntryIdentity(executable, expected, deps, signal) {
  if (!expected.prebuilt) {
    const identity = await deps.readIdentity(executable, { environment: deps.environment });
    validateIdentity(identity, expected);
    return identity;
  }
  try {
    const identity = await deps.readIdentity(executable, { environment: deps.environment });
    validateIdentity(identity, expected);
    return identity;
  } catch (error) {
    if (signal?.aborted) throw new BootstrapError('interrupted', 'Core preparation was interrupted.', signal.reason.exitCode);
    if (error instanceof BootstrapError && error.code === 'artifact_identity_mismatch') {
      fail('artifact_identity_mismatch', `${error.message} ${buildFromSourceHint()}`);
    }
    fail('artifact_identity_failed', `The prebuilt scanner core could not start on this computer or did not return its read-only build identity. ${buildFromSourceHint()}`);
  }
}

async function artifactRecord(entry, binary, platform) {
  const name = `${binary}${platform === 'win32' ? '.exe' : ''}`;
  const path = `bin/${name}`;
  const absolute = join(entry, 'bin', name);
  const { size, mode, sha256 } = await readRegular(absolute, 1024 * 1024 * 1024, { digestOnly: true });
  if (size === 0 || (platform !== 'win32' && (mode & 0o111) === 0)) fail('invalid_artifact', 'The core artifact is empty or is not executable.');
  return { name: binary, path, sha256, size };
}

async function verifyEntryFiles(entry, expected, deps) {
  await privateDirectory(entry);
  await privateDirectory(join(entry, 'bin'));
  if (process.platform === 'win32') {
    await auditWindowsCachePaths([
      { path: join(entry, 'receipt.json'), kind: 'file', access: 'private' },
      ...expected.configuration.binaries.map(binary => ({ path: join(entry, 'bin', `${binary}.exe`), kind: 'file', access: 'private' })),
    ]);
  }
  const receipt = await readJson(join(entry, 'receipt.json'));
  const { receipt_sha256: digest, ...body } = receipt;
  const expectedCoreSource = expected.prebuilt ? 'prebuilt_release' : 'local_build';
  if (!SHA256.test(digest ?? '') || hash(canonical(body)) !== digest
    || receipt.schema_version !== RECEIPT_SCHEMA || receipt.cache_key !== expected.key
    || canonical(receipt.cache_identity) !== canonical(expected.cacheIdentity)
    || receipt.build_outcome !== 'success' || receipt.core_source !== expectedCoreSource
    || !REVISION.test(receipt.source?.revision ?? '')
    || !Array.isArray(receipt.artifacts) || receipt.artifacts.length !== expected.configuration.binaries.length) {
    fail('cache_receipt_mismatch', 'The cache receipt is incomplete, corrupted, or belongs to different build inputs.');
  }
  for (const binary of expected.configuration.binaries) {
    const artifact = await artifactRecord(entry, binary, deps.platform);
    if (expected.prebuilt && (artifact.size !== expected.prebuilt.release_source.bytes || artifact.sha256 !== expected.prebuilt.release_source.sha256)) {
      fail('artifact_digest_mismatch', 'The cached prebuilt binary no longer matches its pinned release size or checksum; it was not executed. Choose a new --cache-dir to download it again.');
    }
    if (canonical(receipt.artifacts.find(record => record.name === binary)) !== canonical(artifact)) fail('artifact_digest_mismatch', 'A cached binary no longer matches its receipt; it was not executed.');
  }
  return receipt;
}

async function verifyEntry(entry, expected, deps) {
  const receipt = await verifyEntryFiles(entry, expected, deps);
  const executable = join(entry, 'bin', `${CORE_BIN}${deps.platform === 'win32' ? '.exe' : ''}`);
  const before = await lstat(executable, { bigint: true });
  const identity = await readAndValidateEntryIdentity(executable, expected, deps);
  const after = await lstat(executable, { bigint: true });
  if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size
      || before.ctimeNs !== after.ctimeNs || before.mtimeNs !== after.mtimeNs) {
    fail('cache_file_changed', 'The cached executable changed during its identity check.');
  }
  if (canonical(identity) !== canonical(receipt.build_identity)) fail('artifact_identity_mismatch', 'The cached binary identity changed since its receipt was recorded.');
  return { receipt, executable };
}

async function publishReady(root, expected, receipt) {
  const name = `${expected.configuration.capability}-${expected.configuration.profile}-${expected.toolchain.target}.json`;
  const destination = join(root, 'ready', name);
  const existing = await safeStat(destination);
  if (existing && (!existing.isFile() || existing.isSymbolicLink() || existing.nlink !== 1)) fail('unsafe_cache_file', 'The ready pointer is not a regular cache file.');
  const temporary = join(root, 'ready', `.${randomUUID()}.json`);
  let staged = false;
  try {
    await writeFile(temporary, `${JSON.stringify({ schema_version: 'ai-security-scanner.bootstrap-ready/v1', cache_key: expected.key, receipt_sha256: receipt.receipt_sha256 })}\n`, { flag: 'wx', mode: 0o600 });
    staged = true;
    await rename(temporary, destination);
  } catch (error) {
    // An exclusive-create collision belongs to someone else.
    if (staged || error.code !== 'EEXIST') await rm(temporary, { force: true });
    throw error;
  }
}

async function inspectCheckout(options, deps) {
  const sourceRoot = await realpath(deps.sourceRoot);
  const status = await deps.inspectSource(sourceRoot, options.revision);
  const manifest = await deps.collectInputManifest(sourceRoot);
  if (!SHA256.test(manifest.inputDigest ?? '')) fail('invalid_input_manifest', 'The controlled source input manifest has no valid digest.');
  const inputDirty = await deps.validatePinnedInputs(sourceRoot, options.revision, manifest);
  const source = { ...status, input_dirty: inputDirty, dirty: status.dirty || inputDirty };
  if (source.dirty && !options.allowDirty) fail('dirty_source', 'The source checkout differs from the pinned Git tree; use a clean checkout or explicitly choose --allow-dirty for development.', 2);
  return { sourceRoot, source, manifest };
}

export async function loadPreparedBootstrap(options, overrides = {}) {
  validateOptions(options);
  const deps = dependencies(overrides);
  const { sourceRoot, source, manifest } = await inspectCheckout(options, deps);
  const configuration = buildConfiguration(options);
  const notPrepared = () => fail('core_not_prepared', 'No prepared scanner core matches this checkout. Run prepare with the same --revision, --cache-dir and --profile first.', 2);
  // Looking for a prepared core never creates a cache.
  const root = validateCacheLocation(options.cacheDir, sourceRoot);
  if (!(await existingCache(root)) || !(await privateDirectory(join(root, 'ready')))
      || !(await privateDirectory(join(root, 'entries')))) notPrepared();
  const prefix = `${configuration.capability}-${configuration.profile}-`;
  const names = (await readdir(join(root, 'ready'))).filter(name => name.startsWith(prefix) && /^[a-zA-Z0-9_-]+\.json$/.test(name.slice(prefix.length))).sort();
  if (!names.length) notPrepared();
  if (names.length > 1) fail('ambiguous_ready_pointer', `Multiple prepared scanner cores match: ${names.join(', ')}. Keep one Rust target per cache directory: run prepare again with a new --cache-dir.`, 2);
  const pointer = await readJson(join(root, 'ready', names[0]));
  if (pointer.schema_version !== 'ai-security-scanner.bootstrap-ready/v1' || !SHA256.test(pointer.cache_key ?? '') || !SHA256.test(pointer.receipt_sha256 ?? '')) fail('invalid_cache_metadata', 'Invalid ready pointer.');
  const entry = join(root, 'entries', pointer.cache_key);
  if (!(await privateDirectory(entry))) notPrepared();
  const receipt = await readJson(join(entry, 'receipt.json'));
  const identity = receipt.cache_identity;
  if (!identity || receipt.receipt_sha256 !== pointer.receipt_sha256) fail('cache_receipt_mismatch', 'The ready pointer does not match its receipt.');
  const requested = {
    input_sha256: manifest.inputDigest, cargo_lock_sha256: manifest.files.find(file => file.path === 'Cargo.lock')?.sha256,
    recipe: RECIPE, recipe_sha256: await recipeDigest(sourceRoot), platform: deps.platform, architecture: deps.arch, ...configuration,
  };
  // The receipt names the revision that first built these inputs. A later
  // revision with identical build inputs reuses the entry, exactly as prepare does.
  if (Object.entries(requested).some(([key, value]) => canonical(identity[key]) !== canonical(value))
    || names[0] !== `${prefix}${identity.toolchain?.target}.json`) notPrepared();
  let prebuilt;
  if (Object.hasOwn(identity, 'prebuilt') && identity.prebuilt !== undefined) {
    if (source.dirty || options.buildFromSource === true) notPrepared();
    try { prebuilt = selectPrebuiltCore(deps.prebuiltCores, manifest.inputDigest, deps.platform, deps.arch); }
    catch { notPrepared(); }
    if (!prebuilt
      || canonical(identity.prebuilt) !== canonical(prebuiltIdentityRecord(prebuilt))
      || canonical(identity.toolchain) !== canonical({ prebuilt: true, version: RUST_VERSION, target: prebuilt.targets[deps.arch] })
      || canonical(identity.native_environment) !== canonical({})
      || hash(canonical(identity)) !== pointer.cache_key) {
      notPrepared();
    }
  }
  if (options.requirePrebuilt && !prebuilt) notPrepared();
  const expected = { key: pointer.cache_key, cacheIdentity: identity, configuration, toolchain: identity.toolchain, manifest, ...(prebuilt ? { prebuilt } : {}) };
  const verified = await verifyEntry(entry, expected, { ...deps, environment: withoutProductSourceOverrides(deps.environment) });
  return { schema_version: RESULT_SCHEMA, cache_hit: true, cache_key: pointer.cache_key, requested_source: source,
    requested_capability: options.capability ?? 'core', entry_directory: entry, receipt_path: join(entry, 'receipt.json'),
    executable: verified.executable, receipt: verified.receipt };
}

async function downloadPrebuiltCore(entry, downloaded, signal, deps) {
  const source = entry.release_source;
  const sizeLabel = source.bytes >= 1_000_000
    ? `${Math.round(source.bytes / 1e6)} MB (${source.bytes} bytes)`
    : `${source.bytes} bytes`;
  deps.stderr.write(`Downloading prebuilt scanner core for release ${entry.product_version} (${sizeLabel})...\n`);
  try {
    await downloadReleaseBundle(source, downloaded, { fetch: deps.fetch, signal, executable: true });
  } catch (error) {
    if (signal.aborted) throw new BootstrapError('interrupted', 'Core preparation was interrupted.', signal.reason.exitCode);
    if (error.code === 'size') fail('prebuilt_core_size_mismatch', `The downloaded prebuilt scanner core did not match its pinned size (${source.bytes} bytes) and was discarded. ${buildFromSourceHint()}`);
    if (error.code === 'digest') fail('prebuilt_core_digest_mismatch', `The downloaded prebuilt scanner core did not match its pinned SHA-256 checksum and was discarded. ${buildFromSourceHint()}`);
    fail('prebuilt_core_download_failed', `Could not download the prebuilt scanner core (${error.message || 'download failed'}). Check the network connection and run prepare again, ${buildFromSourceHint('or pass')}`);
  }
  if (signal.aborted) throw new BootstrapError('interrupted', 'Core preparation was interrupted.', signal.reason.exitCode);
  const { size, sha256 } = await readRegular(downloaded, 1024 * 1024 * 1024, { digestOnly: true });
  if (size !== source.bytes || sha256 !== source.sha256) {
    fail('prebuilt_core_digest_mismatch', `The downloaded prebuilt scanner core did not match its pinned size and checksum. ${buildFromSourceHint()}`);
  }
}

export async function prepareBootstrap(options, overrides = {}) {
  validateOptions(options);
  const deps = dependencies(overrides);
  const { sourceRoot, source, manifest } = await inspectCheckout(options, deps);
  const configuration = buildConfiguration(options);
  const recipeSha256 = await recipeDigest(sourceRoot);
  const prebuiltEligible = configuration.profile === 'release' && !source.dirty && options.buildFromSource !== true;
  const prebuiltCandidate = prebuiltEligible
    ? selectPrebuiltCore(deps.prebuiltCores, manifest.inputDigest, deps.platform, deps.arch)
    : null;
  let usePrebuilt = Boolean(prebuiltCandidate);
  let prebuiltSpec;
  if (usePrebuilt) {
    prebuiltSpec = prebuiltCoreBuildSpec(prebuiltCandidate, manifest, recipeSha256, configuration, deps);
    if (options.offline === true) {
      const cacheLocation = validateCacheLocation(options.cacheDir, sourceRoot);
      if (!(await safeStat(join(cacheLocation, 'entries', prebuiltSpec.key)))) usePrebuilt = false;
    }
  }
  let expected;
  if (usePrebuilt) {
    expected = prebuiltSpec.expected;
  } else {
    if (options.requirePrebuilt) prebuiltUnavailable(Boolean(prebuiltCandidate));
    let toolchain;
    try {
      toolchain = await deps.inspectToolchain(deps);
    } catch (error) {
      if (prebuiltCandidate && error instanceof BootstrapError && ['rust_toolchain_unavailable', 'native_compiler_unavailable'].includes(error.code)) {
        fail(error.code, onlinePrepareHint(error.message), error.exitCode);
      }
      throw error;
    }
    const cacheIdentity = {
      input_sha256: manifest.inputDigest,
      cargo_lock_sha256: manifest.files.find(file => file.path === 'Cargo.lock')?.sha256,
      recipe: RECIPE,
      recipe_sha256: recipeSha256,
      toolchain,
      platform: deps.platform,
      architecture: deps.arch,
      native_environment: Object.fromEntries(Object.entries(controlledBuildEnvironment(deps.environment)).filter(([key]) => ['INCLUDE', 'LIB', 'LIBPATH', 'VCToolsInstallDir', 'VCINSTALLDIR', 'WindowsSdkDir', 'WindowsSDKVersion', 'UniversalCRTSdkDir', 'UCRTVersion'].includes(key))),
      ...configuration,
    };
    if (!SHA256.test(cacheIdentity.cargo_lock_sha256 ?? '')) fail('invalid_input_manifest', 'Cargo.lock must be part of the controlled source inputs.');
    const key = hash(canonical(cacheIdentity));
    expected = { key, cacheIdentity, configuration, toolchain, manifest };
  }
  const { key, cacheIdentity, toolchain } = expected;
  const runtime = await runtimeReferences(sourceRoot);
  const root = await initializeCache(options.cacheDir, sourceRoot);
  if (!usePrebuilt) await auditCargoConfiguration(root, controlledBuildEnvironment(deps.environment));
  const verifySourceUnchanged = async () => {
    const freshManifest = await deps.collectInputManifest(sourceRoot);
    const freshSource = await deps.inspectSource(sourceRoot, options.revision);
    const inputDirty = await deps.validatePinnedInputs(sourceRoot, options.revision, freshManifest);
    if (freshManifest.inputDigest !== manifest.inputDigest || await recipeDigest(sourceRoot) !== cacheIdentity.recipe_sha256
      || freshSource.revision !== source.revision || (!options.allowDirty && inputDirty) || (usePrebuilt && (freshSource.dirty || inputDirty))) {
      fail('source_changed', 'The pinned build inputs or recipe changed during preparation; the result was not published.');
    }
  };
  const entry = join(root, 'entries', key);
  const release = await acquireLock(root, key);
  let staging;
  let result;
  const controller = new AbortController();
  const handlers = new Map([['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]].map(([signal, exitCode]) => [signal, () => controller.abort({ signal, exitCode })]));
  for (const [signal, handler] of handlers) process.on(signal, handler);
  try {
    let verified;
    const cacheHit = Boolean(await safeStat(entry));
    if (cacheHit) {
      verified = await verifyEntry(entry, expected, deps);
      await verifySourceUnchanged();
    }
    else {
      const candidate = join(root, 'staging', randomBytes(6).toString('hex'));
      await mkdir(candidate, { mode: 0o700 });
      staging = candidate;
      await privateDirectory(staging);
      const complete = join(staging, 'entry');
      await privateDirectory(join(complete, 'bin'), true);
      if (usePrebuilt) {
        // The cache entry could have disappeared while acquiring the lock.
        if (options.offline) prebuiltUnavailable(true);
        const name = `${CORE_BIN}${deps.platform === 'win32' ? '.exe' : ''}`;
        await downloadPrebuiltCore(prebuiltCandidate, join(complete, 'bin', name), controller.signal, deps);
      } else {
        const snapshot = join(staging, 'source');
        await privateDirectory(snapshot, true);
        await deps.stageInputSnapshot(sourceRoot, snapshot, manifest);
        const targetDirectory = join(staging, 'target');
        await privateDirectory(targetDirectory, true);
        try {
          await deps.build({ snapshot, targetDirectory, configuration, toolchain, manifest, environment: deps.environment, offline: options.offline === true, signal: controller.signal });
        } catch (error) {
          if (!controller.signal.aborted) throw error;
        }
        if (controller.signal.aborted) throw new BootstrapError('interrupted', 'Core preparation was interrupted.', controller.signal.reason.exitCode);
        for (const binary of configuration.binaries) {
          const name = `${binary}${deps.platform === 'win32' ? '.exe' : ''}`;
          const built = join(targetDirectory, toolchain.target, configuration.profile === 'release' ? 'release' : 'debug', name);
          // Cargo may hardlink this public output to target/.../deps. Both paths
          // belong to this controlled build; the published cache receives bytes
          // in a new, single-link file and retains strict link checks on reuse.
          const bytes = await readRegular(built, 1024 * 1024 * 1024, { allowHardlinks: true });
          await writeFile(join(complete, 'bin', name), bytes, { flag: 'wx', mode: 0o700 });
        }
      }
      const executable = join(complete, 'bin', `${CORE_BIN}${deps.platform === 'win32' ? '.exe' : ''}`);
      const identity = await readAndValidateEntryIdentity(executable, expected, deps, controller.signal);
      const artifacts = await Promise.all(configuration.binaries.map(binary => artifactRecord(complete, binary, deps.platform)));
      await verifySourceUnchanged();
      const body = {
        schema_version: RECEIPT_SCHEMA,
        cache_key: key,
        cache_identity: cacheIdentity,
        core_source: usePrebuilt ? 'prebuilt_release' : 'local_build',
        source: { ...source, input_sha256: manifest.inputDigest, development_dirty_allowed: options.allowDirty === true },
        build_identity: identity,
        artifacts,
        build_outcome: 'success',
        completed_at: new Date().toISOString(),
        runtime,
      };
      const receipt = { ...body, receipt_sha256: hash(canonical(body)) };
      await writeFile(join(complete, 'receipt.json'), `${JSON.stringify(receipt, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
      // The per-key lock gives no-replace publication among bootstrap writers.
      if (await safeStat(entry)) fail('cache_entry_changed', 'A cache entry appeared while the build was in progress.');
      await rename(complete, entry);
      verified = await verifyEntry(entry, expected, deps);
    }
    if (controller.signal.aborted) throw new BootstrapError('interrupted', 'Core preparation was interrupted.', controller.signal.reason.exitCode);
    await publishReady(root, expected, verified.receipt);
    result = {
      schema_version: RESULT_SCHEMA,
      cache_hit: cacheHit,
      cache_key: key,
      core_source: verified.receipt.core_source,
      requested_source: source,
      requested_capability: options.capability ?? 'core',
      runtime,
      entry_directory: entry,
      receipt_path: join(entry, 'receipt.json'),
      executable: verified.executable,
      receipt: verified.receipt,
    };
  } finally {
    try {
      // Tools stopped by an interruption can still be closing files here.
      if (staging) await rm(staging, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } finally {
      try { await release(); } finally { for (const [signal, handler] of handlers) process.off(signal, handler); }
    }
  }
  if (options.capability === 'scan') {
    // Runtime preparation owns its own data-directory lease and receipt. It
    // must not hold the unrelated core build lock while starting or fetching.
    const verified = await verifyEntry(entry, expected, deps);
    const prepareSelectedRuntime = async request => {
      const preparation = await deps.prepareRuntime(verified.executable, request, { environment: deps.environment });
      validateRuntimePreparation(preparation, request);
      if (!preparation.ready) throw new BootstrapError('runtime_preparation_failed', 'Selected scanner resources are not ready.', 4, preparation);
      return preparation;
    };
    let failure;
    let failed = false;
    let location;
    let bundleSource = options.managedRuntimeBundle ? 'explicit' : 'none';
    try { result.runtime_preparation = await prepareSelectedRuntime(options); } catch (error) { failed = true; failure = error; }
    if (failed && !options.managedRuntimeBundle && !options.offline
      && failure instanceof BootstrapError && failure.code === 'runtime_preparation_failed'
      && failure.details?.schema_version === 'ai-security-scanner.runtime-preparation/v1'
      && failure.details.ready === false && failure.details.runtime_unavailable_reason === 'no_runtime') {
      location = await locateInstalledManagedRuntimeBundle(deps);
      if (location.state === 'recognized') {
        deps.stderr.write('No Docker or Podman found. Using the scan runtime of the installed desktop app; its first start downloads a machine image and can take several minutes.\n');
        try {
          result.runtime_preparation = await prepareSelectedRuntime({ ...options, managedRuntimeBundle: location.path, expectedManagedRuntimeManifestSha256: location.manifest_sha256 });
          bundleSource = 'installed_desktop';
          failed = false;
        } catch (error) { failure = error; }
      } else {
        const releaseEntry = releaseBundleEntry(deps);
        if (releaseEntry) {
          let downloaded;
          try { downloaded = await obtainReleaseBundle(root, releaseEntry, deps); }
          catch (error) {
            if (error instanceof BootstrapError && error.code === 'interrupted') throw error;
            const { cause, nextStep } = releaseBundleFailure(error, releaseEntry.release_source);
            deps.stderr.write(`Scan runtime download failed: ${cause}.\n`);
            failure.nextStep = nextStep;
            throw failure;
          }
          try {
            result.runtime_preparation = await prepareSelectedRuntime({ ...options, managedRuntimeBundle: downloaded.path, expectedManagedRuntimeManifestSha256: releaseEntry.manifest_sha256 });
            bundleSource = 'downloaded_release';
            result.runtime_bundle = {
              path: downloaded.path, manifest_sha256: releaseEntry.manifest_sha256, product_version: releaseEntry.product_version,
              source: { url: releaseEntry.release_source.url, bytes: releaseEntry.release_source.bytes, sha256: releaseEntry.release_source.sha256 },
              downloaded: downloaded.downloaded,
            };
            failed = false;
          } catch (error) { failure = error; }
        }
      }
    }
    if (failed) {
      const nextStep = await runtimePreparationNextStep(failure, options, deps, location);
      if (nextStep !== undefined) failure.nextStep = nextStep;
      throw failure;
    }
    result.runtime_bundle_source = bundleSource;
    if (bundleSource === 'installed_desktop') {
      result.runtime_bundle = { path: location.path, manifest_sha256: location.manifest_sha256, product_version: location.product_version };
    }
  }
  return result;
}

// Read-only. A cache that is missing or unusable is reported by the doctor's
// cache check; this only says whether this pin's entry is absent, usable, or
// present but refused. `prepare` never downloads over an existing entry.
async function prebuiltCoreCacheState(cacheDir, sourceRoot, entry, manifest, configuration, deps) {
  let root;
  let spec;
  try {
    root = validateCacheLocation(cacheDir, sourceRoot);
    if (!(await existingCache(root))) return { state: 'absent' };
    spec = prebuiltCoreBuildSpec(entry, manifest, await recipeDigest(sourceRoot), configuration, deps);
    if (!(await safeStat(join(root, 'entries', spec.key)))) return { state: 'absent' };
  } catch {
    return { state: 'absent' };
  }
  try {
    await verifyEntryFiles(join(root, 'entries', spec.key), spec.expected, deps);
    return { state: 'usable' };
  } catch (error) {
    return { state: 'refused', error };
  }
}

export async function doctorBootstrap(options, overrides = {}) {
  validateOptions(options);
  const deps = dependencies(overrides);
  const checks = [];
  async function check(name, action) {
    try { const detail = await action(); checks.push({ name, ready: true, detail }); }
    catch (error) { checks.push({ name, ready: false, reason: error.message, ...(error instanceof BootstrapError ? { error: error.code } : {}) }); }
  }
  await check('node', async () => {
    if (Number(deps.nodeVersion.split('.')[0]) < 24) fail('node_version', 'Node.js 24 or newer is required.');
    return `v${deps.nodeVersion}`;
  });
  let checkout;
  await check('source', async () => {
    checkout = await inspectCheckout(options, deps);
    return checkout.source;
  });
  let prebuiltApplies = false;
  let prebuiltNeedsOnlinePrepare = false;
  let prebuiltSourceState = 'not_selected';
  if (checkout && !checkout.source.dirty && (options.profile ?? 'release') === 'release' && options.buildFromSource !== true) {
    const { sourceRoot, manifest } = checkout;
    try {
      const entry = selectPrebuiltCore(deps.prebuiltCores, manifest.inputDigest, deps.platform, deps.arch);
      const cached = entry
        ? await prebuiltCoreCacheState(options.cacheDir, sourceRoot, entry, manifest, buildConfiguration(options), deps)
        : undefined;
      if (!entry) {
        prebuiltSourceState = 'not_listed';
        if (options.requirePrebuilt) prebuiltUnavailable(false);
      } else if (cached.state === 'usable') {
        prebuiltSourceState = 'cached';
        prebuiltApplies = true;
      } else if (cached.state === 'refused') {
        // `prepare` selects this entry and refuses it, with or without --offline.
        prebuiltSourceState = 'cache_entry_refused';
        prebuiltApplies = true;
        checks.push({
          name: 'prebuilt_core',
          ready: false,
          reason: `The cached prebuilt scanner core cannot be used: ${cached.error.message} Choose a new --cache-dir${options.requirePrebuilt ? '' : ', or pass --build-from-source'}.`,
          ...(cached.error instanceof BootstrapError ? { error: cached.error.code } : {}),
        });
      } else if (options.offline === true) {
        prebuiltSourceState = 'not_selected';
        if (options.requirePrebuilt) prebuiltUnavailable(true);
        prebuiltNeedsOnlinePrepare = true;
      } else {
        prebuiltSourceState = 'downloadable';
        prebuiltApplies = true;
      }
    } catch (error) {
      checks.push({
        name: 'prebuilt_core',
        ready: false,
        reason: error.message,
        ...(error instanceof BootstrapError ? { error: error.code } : {}),
      });
    }
  }
  let localBuildState = 'not_selected';
  if (!options.requirePrebuilt) {
    localBuildState = 'unavailable';
    const optionalFields = prebuiltApplies ? { required: false } : {};
    try {
      const { compiler, linker, ...rustIdentity } = await deps.inspectToolchain(deps);
      localBuildState = 'available';
      checks.push({ name: 'rust_toolchain', ready: true, ...optionalFields, detail: rustIdentity });
      checks.push({ name: 'native_compiler_and_linker', ready: true, ...optionalFields, detail: { compiler, linker } });
    } catch (error) {
      const reason = prebuiltNeedsOnlinePrepare ? onlinePrepareHint(error.message) : error.message;
      checks.push(error.rustIdentity
        ? { name: 'rust_toolchain', ready: true, ...optionalFields, detail: error.rustIdentity }
        : { name: 'rust_toolchain', ready: false, ...optionalFields, reason });
      checks.push({ name: 'native_compiler_and_linker', ready: false, ...optionalFields, reason: error.rustIdentity ? reason : 'Rust toolchain identification must succeed first.' });
    }
  }
  await check('cache', async () => {
    const cacheDir = validateCacheLocation(options.cacheDir, await realpath(deps.sourceRoot));
    const ancestor = await existingCacheParent(cacheDir);
    await directoryChain(ancestor);
    if (process.platform !== 'win32') {
      try { await access(ancestor, constants.W_OK | constants.X_OK); } catch { fail('cache_parent_not_writable', `Cache parent is not writable: ${ancestor}`); }
    }
    if (!options.requirePrebuilt && !prebuiltApplies) await auditCargoConfiguration(cacheDir, controlledBuildEnvironment(deps.environment));
    const exists = await existingCache(cacheDir);
    if (!exists && process.platform === 'win32') {
      const parent = await existingCacheParent(cacheDir);
      // Node's mode argument does not set Windows ACLs. Require a private
      // parent whose inherited permissions can safely create the new cache.
      await auditWindowsCachePaths([{ path: parent, kind: 'directory', access: 'private' }]);
    }
    return { path: cacheDir, exists, creates_data: false };
  });
  await check('requested_capability', async () => {
    if (options.capability === 'scan') fail('runtime_preparation_required', 'Selected engine readiness requires explicit prepare --capability scan; doctor does not start runtimes or retrieve images.');
    return buildConfiguration(options);
  });
  return {
    schema_version: 'ai-security-scanner.bootstrap-doctor/v1',
    ready: checks.every(item => item.ready || item.required === false),
    checks,
    core_sources: {
      prebuilt_release: prebuiltSourceState,
      local_build: localBuildState,
    },
    execution: { native_core: 'build identity is verified during prepare', scanner_runtime: 'not prepared', cloudflare_delegation: 'not assessed', dynamic_sandbox: 'not assessed' },
    ...(options.capability === 'scan' ? { runtime_sources: {
      compatibility_commands_on_path: await compatibilityCommandsOnPath(deps),
      installed_desktop_bundle: (await locateInstalledManagedRuntimeBundle(deps)).state,
      release_bundle: await releaseBundleState(options.cacheDir, releaseBundleEntry(deps), await realpath(deps.sourceRoot)),
    } } : {}),
  };
}

async function runtimePreparationNextStep(error, options, deps, location) {
  if (!(error instanceof BootstrapError) || error.code !== 'runtime_preparation_failed'
    || error.details?.schema_version !== 'ai-security-scanner.runtime-preparation/v1' || error.details.ready !== false) return undefined;
  switch (error.details.runtime_unavailable_reason) {
    case 'no_runtime': {
      if (options.offline) return 'Offline preparation needs a runtime that is already running. Start Docker or Podman, or run prepare once without --offline.';
      const state = (location ?? await locateInstalledManagedRuntimeBundle(deps)).state;
      if (state === 'unrecognized') return "The installed desktop app's scan runtime is not one this source revision recognizes. Use a newer source revision, or start Docker or Podman, then run prepare again.";
      if (state === 'absent') return 'Start Docker or Podman, or install the desktop app for this computer, then run prepare again.';
      if (state === 'unsupported') return 'Start Docker or Podman, then run prepare again.';
      return undefined;
    }
    case 'managed_runtime_unavailable':
      return 'The managed scan runtime could not start; the image errors in detail say why. Fix that, or start Docker or Podman, then run prepare again.';
    case 'managed_bundle_rejected':
      return 'The selected runtime bundle was refused; the image errors in detail say why. Select the bundle that ships with the desktop app, or start Docker or Podman.';
    default:
      return undefined;
  }
}

function validateRuntimePreparation(value, options) {
  if (!value || value.schema_version !== 'ai-security-scanner.runtime-preparation/v1' || typeof value.ready !== 'boolean'
    || value.offline !== (options.offline === true) || !Array.isArray(value.engines)
    || canonical([...value.engines].sort()) !== canonical([...options.engineIds].sort())
    || !Array.isArray(value.images) || value.images.length > 26 || !Object.hasOwn(value, 'runtime')
    || !(typeof value.receipt_path === 'string' || value.receipt_path === null)) {
    throw new BootstrapError('invalid_runtime_preparation_result', 'The core returned an incompatible or mismatched runtime preparation result.', 4, value);
  }
  if (value.ready) {
    const covered = new Set();
    const validImages = value.images.every(image => {
      if (!image || !['engine', 'gateway'].includes(image.role) || image.status !== 'ready'
        || typeof image.image !== 'string' || !/^.+@sha256:[a-f0-9]{64}$/.test(image.image)
        || !Array.isArray(image.engine_ids) || image.engine_ids.length < 1
        || image.engine_ids.some(id => !options.engineIds.includes(id))
        || new Set(image.engine_ids).size !== image.engine_ids.length) return false;
      if (image.role === 'engine') for (const id of image.engine_ids) covered.add(id);
      return true;
    });
    if (!validImages || covered.size !== options.engineIds.length || !value.runtime
      || typeof value.receipt_path !== 'string' || !value.receipt_path) {
      throw new BootstrapError('invalid_runtime_preparation_result', 'The core did not retain ready image outcomes and a receipt for every selected engine.', 4, value);
    }
  }
}

export function runtimePreparationArguments(options) {
  const args = ['--json', '--data-dir', resolve(options.dataDir)];
  if (options.managedRuntimeBundle) args.push('--managed-runtime-bundle', resolve(options.managedRuntimeBundle));
  if (options.expectedManagedRuntimeManifestSha256 !== undefined) {
    if (!options.managedRuntimeBundle) fail('invalid_request', 'An expected managed-runtime manifest digest requires a bundle.', 2);
    args.push('--expected-managed-runtime-manifest-sha256', options.expectedManagedRuntimeManifestSha256);
  }
  if (options.localImageDirectory) args.push('--release-approved-local-image-directory', resolve(options.localImageDirectory));
  args.push('runtime', 'prepare', '--engine', options.engineIds.join(','), '--bootstrap-control-stdin');
  if (options.offline) args.push('--offline');
  return args;
}

function withoutProductSourceOverrides(environment) {
  const sourceOverrides = new Set(['AI_SECURITY_SCANNER_DATA_DIR', 'AI_SECURITY_SCANNER_MANAGED_RUNTIME_BUNDLE', 'AI_SECURITY_SCANNER_RELEASE_APPROVED_LOCAL_IMAGE_DIRECTORY']);
  return Object.fromEntries(Object.entries(environment).filter(([key]) => !sourceOverrides.has(key.toUpperCase())));
}

export async function invokeRuntimePreparation(executable, options, { environment = process.env, timeoutMs = 30 * 60 * 1000, argvPrefix = [] } = {}) {
  const args = runtimePreparationArguments(options);
  const env = withoutProductSourceOverrides(environment);
  const outcome = await new Promise((resolvePromise, reject) => {
    const child = spawn(executable, [...argvPrefix, ...args], { shell: false, stdio: ['pipe', 'pipe', process.stderr], env, windowsHide: true, detached: process.platform !== 'win32' });
    const chunks = [];
    let size = 0;
    let stop;
    const requestStop = (reason, exitCode, signal = 'SIGTERM') => {
      if (stop) return;
      stop = { reason, exitCode };
      child.stdin.write(signal === 'SIGINT' ? 'cancel\n' : 'terminate\n');
    };
    const handlers = new Map([
      ['SIGINT', () => requestStop('interrupted', 130, 'SIGINT')],
      ['SIGTERM', () => requestStop('interrupted', 143)],
    ]);
    for (const [signal, handler] of handlers) process.on(signal, handler);
    const timer = setTimeout(() => requestStop('runtime_preparation_deadline', 4), timeoutMs);
    timer.unref();
    child.stdin.on('error', () => {}); // A closed child is handled by close/error below.
    const cleanup = () => {
      clearTimeout(timer);
      for (const [signal, handler] of handlers) process.off(signal, handler);
    };
    child.stdout.on('data', bytes => {
      size += bytes.length;
      if (size > MAX_RECEIPT_BYTES) requestStop('runtime_preparation_output_limit', 4);
      else chunks.push(bytes);
    });
    child.once('error', () => {
      cleanup();
      reject(new BootstrapError('runtime_preparation_unavailable', 'The verified core could not start runtime preparation.'));
    });
    child.once('close', (code, signal) => {
      cleanup();
      resolvePromise({ code: code ?? (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 4), stop, output: Buffer.concat(chunks).toString('utf8'), oversized: size > MAX_RECEIPT_BYTES });
    });
    // The fixed control pipe requests cancellation on every platform. Windows
    // child.kill() is forceful, so never use it for this resource-owning child.
    // Keep stdin open until the Rust owner joins bounded runtime operations and
    // persists its receipt; parent death closes the pipe and requests cleanup.
  });
  let value;
  if (!outcome.oversized) {
    try { value = JSON.parse(outcome.output); } catch { /* handled below */ }
  }
  if (outcome.stop) {
    throw new BootstrapError(outcome.stop.reason, 'Runtime preparation stopped after the core owner settled its active operation.', outcome.stop.exitCode, value);
  }
  if (outcome.code !== 0) {
    const exitCode = [2, 3, 4, 130, 143].includes(outcome.code) ? outcome.code : 4;
    throw new BootstrapError('runtime_preparation_failed', `Runtime preparation did not complete successfully (exit ${outcome.code}).`, exitCode, value);
  }
  validateRuntimePreparation(value, options);
  if (!value.ready) throw new BootstrapError('runtime_preparation_failed', 'The selected scanner resources are not ready.', 4, value);
  return value;
}

// The CLI dispatches directly after admission. Callers holding a previously
// returned result must use runPrepared, which revalidates it at time of use.
export async function runBootstrap(options, overrides = {}) {
  const { args, parentControl } = preparedCommandArguments(options.cliArguments);
  const result = await loadPreparedBootstrap(options, overrides);
  process.stderr.write(`Scanner core reused: ${result.cache_key}\n`);
  return invokeCoreCommand(overrides.commandExecutable ?? result.executable, args, {
    environment: overrides.environment, parentControl, argvPrefix: overrides.argvPrefix,
  });
}

export async function runPrepared(result, argv, overrides = {}) {
  const { args, parentControl } = preparedCommandArguments(argv);
  const deps = dependencies(overrides);
  const expected = {
    key: result.cache_key,
    cacheIdentity: result.receipt.cache_identity,
    configuration: result.receipt.cache_identity,
    toolchain: result.receipt.cache_identity.toolchain,
    manifest: { inputDigest: result.receipt.cache_identity.input_sha256 },
    ...(result.receipt.cache_identity.prebuilt ? { prebuilt: result.receipt.cache_identity.prebuilt } : {}),
  };
  const verified = await verifyEntry(result.entry_directory, expected, { ...deps, environment: withoutProductSourceOverrides(deps.environment) });
  return invokeCoreCommand(overrides.commandExecutable ?? verified.executable, args, { environment: deps.environment, parentControl, argvPrefix: overrides.argvPrefix ?? [] });
}

export function invokeCoreCommand(executable, args, { environment = process.env, parentControl = false, argvPrefix = [] } = {}) {
  // Keep output connected to the consumer, preserving the core's bounded output
  // delivery. Only stdin is private. Detach owning commands on every platform
  // so parent death closes the pipe instead of killing the child (including
  // Windows job teardown). The child stays referenced until close.
  return new Promise((resolvePromise, reject) => {
    const child = spawn(executable, [...argvPrefix, ...args], {
      shell: false, env: withoutProductSourceOverrides(environment), windowsHide: true,
      stdio: parentControl ? ['pipe', 'inherit', 'inherit'] : 'inherit',
      detached: parentControl,
    });
    let requested = false;
    const requestStop = signal => {
      if (!parentControl) { child.kill(signal); return; }
      if (requested) return;
      requested = true;
      child.stdin.end(signal === 'SIGINT' ? 'cancel\n' : 'terminate\n');
    };
    child.stdin?.on('error', () => {}); // Early exit is handled by close/error.
    const handlers = new Map(['SIGINT', 'SIGTERM'].map(signal => [signal, () => requestStop(signal)]));
    for (const [signal, handler] of handlers) process.on(signal, handler);
    const clean = () => { for (const [signal, handler] of handlers) process.off(signal, handler); };
    child.once('error', error => { clean(); reject(error); });
    child.once('close', (code, signal) => { clean(); resolvePromise(code ?? (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 4)); });
  });
}

export function preparedCommandArguments(argv) {
  const command = validateRunArguments(argv);
  const action = command[parseGlobalOptions(command, 1).end];
  const parentControl = (command[0] === 'scan' && ['run', 'recover'].includes(action))
    || (command[0] === 'runtime' && action === 'prepare');
  const flag = '--bootstrap-control-stdin';
  return { args: parentControl && !argv.includes(flag) ? [...argv, flag] : [...argv], parentControl };
}

function parseGlobalOptions(argv, start) {
  let explicitData = false;
  let index = start;
  for (; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--json') continue;
    if (argument.startsWith('--data-dir=')) {
      if (argument.slice('--data-dir='.length).length > 0) explicitData = true;
      continue;
    }
    if (['--data-dir', '--managed-runtime-bundle', '--release-approved-local-image-directory'].includes(argument)) {
      const value = argv[++index];
      if (start === 0 && (!value || value.startsWith('--'))) fail('invalid_arguments', `Missing value for ${argument}.`, 2);
      if (argument === '--data-dir') explicitData = true;
      continue;
    }
    if (argument.startsWith('--managed-runtime-bundle=') || argument.startsWith('--release-approved-local-image-directory=')) continue;
    break;
  }
  return { end: index, explicitData };
}

export function validateRunArguments(argv) {
  if (!Array.isArray(argv) || argv.some(value => typeof value !== 'string' || value.includes('\0'))) fail('invalid_arguments', 'CLI arguments must be ordinary strings.', 2);
  const independent = [
    ['build-identity'], ['--json', 'build-identity'], ['build-identity', '--json'],
    ['--help'], ['-h'], ['--version'], ['-V'],
  ];
  if (independent.some(shape => canonical(shape) === canonical(argv))) return [];
  // Require the data choice before the subcommand, so a path/value named
  // --data-dir or build-identity cannot masquerade as a global option.
  const { end, explicitData } = parseGlobalOptions(argv, 0);
  const tail = argv.slice(end);
  if (tail[0] === 'archive' && ['verify', 'restore-preview', 'restore'].includes(tail[1])) return tail;
  if (!explicitData) fail('explicit_data_directory_required', 'Pass --data-dir DIR before the CLI subcommand to select its data explicitly; bootstrap does not default to existing desktop data.', 2);
  return tail;
}
