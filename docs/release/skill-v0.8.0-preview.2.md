# Skill v0.8.0 preview 2

This preview is historical. The assistant skill is now the default entry and runs the published [v0.9.0](v0.9.0.md) core; desktop v0.9.0 is the current stable desktop release and a secondary entry.

On Linux x86_64 and Windows x64, you can opt into this preview in Codex or Claude Code. It uses the pinned v0.8.0 core to check a local folder you approve for secrets with Gitleaks. Use desktop for macOS and all other checks.

## Start with a separate scanner checkout

Use Node.js 24, Git and a local account that can run the scanner runtime. The first download requires internet access. Use an existing compatible runtime or follow the [platform requirements](../skill-bootstrap.md). Windows managed scans require WSL 2. Never install an OS feature on behalf of the user.

1. Clone the tag and compare HEAD to the full source commit in the [GitHub preview release](https://github.com/TED-H-com/ai-security-scanner/releases/tag/skill-v0.8.0-preview.2). Stop on a mismatch.

```sh
git clone --depth 1 --branch skill-v0.8.0-preview.2 https://github.com/TED-H-com/ai-security-scanner.git scanner-preview
cd scanner-preview
git rev-parse HEAD
```

2. Replace REV with that commit. Choose separate absolute, private CACHE and DATA directories outside the scanner and the target. Keep desktop data separate.

```sh
node scripts/skill/bootstrap.mjs doctor --revision REV --cache-dir CACHE --require-prebuilt
node scripts/skill/bootstrap.mjs prepare --revision REV --cache-dir CACHE --require-prebuilt --capability scan --engine gitleaks --data-dir DATA
node scripts/skill/bootstrap.mjs run --revision REV --cache-dir CACHE --require-prebuilt -- --json build-identity
```

3. Open the scanner checkout in [Codex](../../.codex/skills/ai-security-scanner/SKILL.md) or [Claude Code](../../.claude/skills/ai-security-scanner/SKILL.md). Ask the assistant to use the preview with those paths, check the folder you select and save a redacted HTML report. Review the exact asset and record your own [local read approval](../foreground-scans.md). Preparation cannot authorize or start a scan.

All three commands check the same source revision. `--require-prebuilt` prevents fallback to compilation and rejects locally built cache entries. On a cache miss in offline mode, prepare once online. A foreground run records results for the selected case. The shared report keeps untested checks visible.

## Verification scope

The [implementation commit](https://github.com/TED-H-com/ai-security-scanner/commit/fe4f77d6095bf08d40d5740b345afb44bf16e734) uses the [published core pins](../../scripts/skill/prebuilt-cores.mjs). On Linux x86_64, Codex 0.166.0 and Claude Code 2.1.300 each listed the skill locally. The command-line test ran the three commands above at that commit with the downloaded v0.8.0 core and an existing Docker runtime. Gitleaks found one synthetic secret in the test folder and none in the clean folder. HTML and JSON replay matched after private archive restore. Restored scope stayed disabled.

At the same commit, the [public download workflow](https://github.com/TED-H-com/ai-security-scanner/actions/runs/51297066499) downloaded and checked the v0.8.0 core on hosted Linux, macOS and Windows machines without a build toolchain.

Windows x64 is an early preview. The [hosted Windows scan](https://github.com/TED-H-com/ai-security-scanner/actions/runs/51283654449) of the release commit used a source build. These runs do not verify a Windows scan with the downloaded core, macOS scanning or model decisions in either host.
