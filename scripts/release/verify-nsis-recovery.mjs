// Offline maintenance check. Only the trusted checkout supplies release policy
// and the updater key. Never launch or return a path to a checked installer.
import { constants } from "node:fs";
import { lstat, mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { PROJECT_ROOT, isSemver, readJson, runMain, sha256 } from "./lib.mjs";
import { verifyUpdaterSignatures } from "./verify-updater-signatures.mjs";

function exactlyOne(rows, predicate, what) {
  const matches = rows.filter(predicate);
  if (matches.length !== 1) throw new Error(`expected one ${what} in the publication record`);
  return matches[0];
}

export function nsisRecoveryAssets(record, version) {
  const { publication, offered_platforms: platforms } = record;
  if (!isSemver(version) || record.release_channel !== "stable" || record.stable_target !== version ||
      publication.release.tag !== `v${version}` || publication.release.prerelease !== false) {
    throw new Error("expected a stable publication for the checkout version");
  }
  const windows = exactlyOne(platforms, p => p.platform === "windows-x86_64", "Windows x64 platform");
  const nsis = exactlyOne(windows.installers, i => i.installerType === "nsis", "NSIS installer");
  const { artifact } = nsis;
  const name = `ai-security-scanner_${version}_x64-setup.exe`;
  if (windows.availability !== "offered" || nsis.availability !== "offered" ||
      artifact?.technicalQualification?.state !== "passed" || artifact.file !== name ||
      artifact.updater?.state !== "signed" || artifact.updater.payloadFile !== name ||
      artifact.updater.signatureFile !== name + ".sig" ||
      !Array.isArray(artifact.updater.targetKeys) || !artifact.updater.targetKeys.includes("windows-x86_64-nsis")) {
    throw new Error("expected a qualified, updater-signed Windows x64 NSIS installer");
  }
  const [payload, signature] = [name, name + ".sig"].map(file => {
    const asset = exactlyOne(publication.assets, a => a.name === file, file);
    if (asset.path !== file || !Number.isSafeInteger(asset.bytes) || asset.bytes <= 0 ||
        !/^[a-f0-9]{64}$/u.test(asset.sha256)) throw new Error("invalid publication asset");
    return asset;
  });
  if (payload.bytes !== artifact.bytes || payload.sha256 !== artifact.sha256) {
    throw new Error("NSIS qualification does not match the published bytes");
  }
  return { payload, signature };
}

export async function readRecoveryAsset(directory, asset) {
  const file = path.join(directory, asset.name);
  const before = await lstat(file, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size !== BigInt(asset.bytes)) {
    throw new Error(`unexpected type, link count or size for ${asset.name}`);
  }
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat({ bigint: true });
    if (!info.isFile() || info.nlink !== 1n || info.dev !== before.dev || info.ino !== before.ino ||
        info.size !== before.size) throw new Error("recovery source changed while opening");
    // Read at most the expected bytes plus one, even if the file grows.
    const bytes = Buffer.alloc(asset.bytes + 1);
    let length = 0;
    while (length < bytes.length) {
      const { bytesRead } = await handle.read(bytes, length, bytes.length - length, length);
      if (!bytesRead) break;
      length += bytesRead;
    }
    const data = bytes.subarray(0, length);
    if (length !== asset.bytes || sha256(data) !== asset.sha256) throw new Error(`digest mismatch for ${asset.name}`);
    return data;
  } finally {
    await handle.close();
  }
}

async function main() {
  if (process.argv.length !== 3) throw new Error("usage: node scripts/release/verify-nsis-recovery.mjs DIRECTORY");
  const directory = process.argv[2];
  const { version, plugins } = await readJson(path.join(PROJECT_ROOT, "src-tauri/tauri.conf.json"));
  if (!isSemver(version)) throw new Error("expected a stable checkout version");
  const record = await readJson(path.join(PROJECT_ROOT, `docs/release/v${version}-publication.json`));
  const { payload, signature } = nsisRecoveryAssets(record, version);
  const sig = await readRecoveryAsset(directory, signature);
  const data = await readRecoveryAsset(directory, payload);

  // The existing verifier accepts paths. Give it private copies of the exact
  // bytes that passed both digest checks, never a reopened caller-owned file.
  const temp = await mkdtemp(path.join(tmpdir(), "aiss-nsis-check-"));
  try {
    const pair = { payload: path.join(temp, "payload.bin"), signature: path.join(temp, "payload.sig") };
    await writeFile(pair.payload, data, { flag: "wx", mode: 0o600 });
    await writeFile(pair.signature, sig, { flag: "wx", mode: 0o600 });
    verifyUpdaterSignatures(plugins.updater.pubkey, [pair]);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
  console.log(JSON.stringify({ version, file: payload.name, sha256: payload.sha256, updaterSignatureVerified: true }));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) runMain(main);
