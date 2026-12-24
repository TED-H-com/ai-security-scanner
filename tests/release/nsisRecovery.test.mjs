import assert from "node:assert/strict";
import { link, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { readJson, sha256 } from "../../scripts/release/lib.mjs";
import { nsisRecoveryAssets, readRecoveryAsset } from "../../scripts/release/verify-nsis-recovery.mjs";

const published = await readJson(new URL("../../docs/release/v0.8.1-publication.json", import.meta.url));

test("NSIS verification binds the exact signed Windows x64 release and detached signature", () => {
  const { payload, signature } = nsisRecoveryAssets(published, "0.8.1");
  assert.equal(payload.name, "ai-security-scanner_0.8.1_x64-setup.exe");
  assert.equal(signature.name, payload.name + ".sig");
  assert.throws(() => nsisRecoveryAssets(published, "0.8.0"), /stable publication/);
});

test("a different platform, MSI, unsigned, ambiguous or unqualified source is ineligible", () => {
  for (const change of [
    r => { r.publication.release.prerelease = true; },
    r => { r.publication.release.tag = "v0.8.0"; },
    r => { r.publication.assets.push(...r.publication.assets); },
    r => { r.publication.assets = r.publication.assets.filter(a => !a.name.endsWith(".exe.sig")); },
    (_, win) => { win.platform = "windows-aarch64"; },
    (_, win) => { win.availability = "not-offered"; },
    (_, win) => { win.installers = win.installers.filter(i => i.installerType === "msi"); },
    (_, win, installer) => { win.installers.push(installer); },
    (_, win, installer) => { installer.artifact.updater.state = "absent"; },
    (_, win, installer) => { installer.artifact.updater.targetKeys = ["windows-x86_64-msi"]; },
    (_, win, installer) => { installer.artifact.updater.signatureFile = "other.sig"; },
    (_, win, installer) => { installer.artifact.technicalQualification.state = "failed"; },
    (_, win, installer) => { installer.artifact.sha256 = "0".repeat(64); },
    (_, win, installer) => { installer.artifact.bytes++; },
  ]) {
    const record = structuredClone(published);
    const windows = record.offered_platforms.find(p => p.platform === "windows-x86_64");
    change(record, windows, windows.installers.find(i => i.installerType === "nsis"));
    assert.throws(() => nsisRecoveryAssets(record, "0.8.1"), /expected|does not match/, String(change));
  }
});

test("checked bytes survive replacement and subsequent reads reject changes and aliases", async t => {
  const root = await mkdtemp(path.join(tmpdir(), "nsis-input-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const data = Buffer.from("test bytes");
  const asset = { name: "payload.bin", bytes: data.length, sha256: sha256(data) };
  const file = path.join(root, asset.name);
  await writeFile(file, data);
  const snapshot = await readRecoveryAsset(root, asset);
  await writeFile(file, Buffer.alloc(data.length));
  assert.deepEqual(snapshot, data);
  await assert.rejects(readRecoveryAsset(root, asset), /digest mismatch/);
  await writeFile(file, Buffer.concat([data, data]));
  await assert.rejects(readRecoveryAsset(root, asset), /size/);
  await writeFile(file, data);
  const alias = path.join(root, "alias");
  await link(file, alias);
  await assert.rejects(readRecoveryAsset(root, asset), /link count/);
  await rm(file);
  if (process.platform !== "win32") {
    await symlink(alias, file);
    await assert.rejects(readRecoveryAsset(root, asset), /type/);
  }
});
