import assert from "node:assert/strict";
import { link, mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { CANONICAL_SKILL, HOST_SKILLS, syncSkills } from "../../scripts/skill/sync-skill.mjs";

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), "scanner-skill-sync-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = join(root, CANONICAL_SKILL);
  await mkdir(join(source, "references"), { recursive: true });
  await mkdir(join(source, "agents"));
  await writeFile(join(source, "SKILL.md"), "[Product](../../docs/product-spec.md#scope)\n[Local](references/run.md)\n");
  await writeFile(join(source, "references/run.md"), "[Guide](../../../docs/guide.md)\n");
  await writeFile(join(source, "agents/openai.yaml"), "interface:\n  display_name: Scanner\n");
  return root;
}

test("sync copies regular files, rebases repository links, and is idempotent", async (t) => {
  const root = await fixture(t);
  const first = await syncSkills({ repositoryRoot: root, check: false });
  assert.equal(first.checked_files, 6);
  assert.equal(first.differences.length, 6);
  for (const host of HOST_SKILLS) {
    assert.equal(await readFile(join(root, host, "SKILL.md"), "utf8"),
      "[Product](../../../docs/product-spec.md#scope)\n[Local](references/run.md)\n");
    assert.equal(await readFile(join(root, host, "references/run.md"), "utf8"),
      "[Guide](../../../../docs/guide.md)\n");
    assert.equal(await readFile(join(root, host, "agents/openai.yaml"), "utf8"),
      await readFile(join(root, CANONICAL_SKILL, "agents/openai.yaml"), "utf8"));
  }
  assert.deepEqual((await syncSkills({ repositoryRoot: root })).differences, []);
  assert.deepEqual((await syncSkills({ repositoryRoot: root, check: false })).differences, []);
});

test("check reports drift without changing a host copy and write repairs it", async (t) => {
  const root = await fixture(t);
  await syncSkills({ repositoryRoot: root, check: false });
  const file = join(root, HOST_SKILLS[0], "SKILL.md");
  await writeFile(file, "local drift\n");
  assert.deepEqual((await syncSkills({ repositoryRoot: root })).differences, [`${HOST_SKILLS[0]}/SKILL.md`]);
  assert.equal(await readFile(file, "utf8"), "local drift\n");
  await syncSkills({ repositoryRoot: root, check: false });
  assert.deepEqual((await syncSkills({ repositoryRoot: root })).differences, []);
});

test("sync refuses unowned extra files without removing them", async (t) => {
  const root = await fixture(t);
  await syncSkills({ repositoryRoot: root, check: false });
  const file = join(root, HOST_SKILLS[1], "notes.md");
  await writeFile(file, "retained notes\n");
  await assert.rejects(syncSkills({ repositoryRoot: root, check: false }), /Unexpected host skill files/);
  assert.equal(await readFile(file, "utf8"), "retained notes\n");
});

test("sync refuses redirected destination directories", { skip: process.platform === "win32" && "Windows symlinks require an OS privilege" }, async (t) => {
  const root = await fixture(t);
  const outside = join(root, "unowned");
  const destination = join(root, HOST_SKILLS[0]);
  await mkdir(outside);
  await mkdir(dirname(destination), { recursive: true });
  await symlink(outside, destination, "dir");
  await assert.rejects(syncSkills({ repositoryRoot: root, check: false }), /Refusing a skill symlink/);
});

test("the skill and both hosts lead with the assistant skill and preserve the pinned checkout and user authorization", async () => {
  for (const directory of [CANONICAL_SKILL, ...HOST_SKILLS]) {
    const skill = await readFile(new URL(`../../${directory}/SKILL.md`, import.meta.url), "utf8");
    assert.ok(skill.includes("## Default entry: the assistant skill"), directory);
    assert.ok(skill.includes("Start with this skill."), directory);
    assert.ok(skill.indexOf("## Default entry: the assistant skill") < skill.indexOf("## Desktop route"), directory);
    const repo = "https://github.com/TED-H-com/ai-security-scanner";
    assert.ok(skill.includes(`git clone --no-checkout ${repo}.git scanner-skill`));
    assert.ok(skill.includes("docs/release/skill-v0.8.0-preview.2.md"));
    const checkout = skill.match(/^git checkout --detach ([a-f0-9]{40})\ngit status --porcelain$/mu);
    assert.equal(checkout?.[1], "8159ab1d29bf51e9a3d5c10194d4560f05cb0f83");
    assert.ok(skill.includes("Stop unless the output of " + String.fromCharCode(96) + "git rev-parse HEAD" + String.fromCharCode(96) + " equals REV, " + String.fromCharCode(96) + checkout[1] + String.fromCharCode(96) + "."));
    assert.match(skill, /^git rev-parse HEAD$/mu);
    assert.ok(skill.indexOf("git rev-parse HEAD") < skill.indexOf(checkout[0]));
    assert.ok(skill.indexOf(checkout[0]) < skill.indexOf("node scripts/skill/bootstrap.mjs doctor"));
    assert.ok(skill.includes("--revision DEV_REV --cache-dir DEV_CACHE --profile dev --build-from-source"));
    for (const verb of ["doctor", "prepare", "run"]) {
      const line = skill.split("\n").find(text => text.startsWith(`node scripts/skill/bootstrap.mjs ${verb} `));
      assert.ok(line, `${directory} missing ${verb}`);
      for (const flag of ["--revision REV ", "--require-prebuilt", "--cache-dir"]) assert.ok(line.includes(flag));
      assert.doesNotMatch(line, /--allow-dirty|--build-from-source/);
    }
    assert.match(skill, /Only the user can approve/i);
    assert.match(skill, /scan run --case-id CASE_ID --wait/);
    assert.match(skill, /export create --case-id CASE_ID --run-id RUN_ID --format html --redaction standard/);
  }
});

test("repair replaces the host entry without modifying another name for its inode", async (t) => {
  const root = await fixture(t);
  await syncSkills({ repositoryRoot: root, check: false });
  const destination = join(root, HOST_SKILLS[1], "SKILL.md");
  const other = join(root, "unrelated.md");
  await writeFile(destination, "private draft");
  await link(destination, other);
  await syncSkills({ repositoryRoot: root, check: false });
  assert.equal(await readFile(other, "utf8"), "private draft");
  assert.deepEqual((await syncSkills({ repositoryRoot: root })).differences, []);
});
