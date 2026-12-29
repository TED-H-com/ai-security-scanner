import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("the desktop lock must contain only checksummed registry glib versions above the old patch line", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "glib-lock-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const script = fileURLToPath(new URL("../../scripts/verify-glib.py", import.meta.url));
  const check = (text) => {
    writeFileSync(join(cwd, "Cargo.lock"), text);
    return spawnSync(process.platform === "win32" ? "python" : "python3", [script], { cwd, encoding: "utf8" });
  };
  const entry = `[[package]]
name = "glib"
version = "0.22.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "${"a".repeat(64)}"
`;
  const valid = check(entry);
  assert.equal(valid.status, 0, valid.error?.message ?? valid.stderr);
  for (const invalid of [
    entry.replace('"glib"', '"other"'),
    entry + entry.replace("0.22.11", "0.18.5"),
    entry.replace("0.22.11", "0.20.0-rc.1"),
    entry.replace("registry+", "git+"),
    entry.replace(/^checksum = .*$/m, ""),
  ]) {
    const result = check(invalid);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Missing glib|Unexpected glib|Require a checksummed/);
  }
});
