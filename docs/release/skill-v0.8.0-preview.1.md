# Skill v0.8.0 preview 1

This opt-in repository skill checks approved local folders for secrets with Gitleaks. Codex and Claude Code use the same instructions. Desktop installers, updater files, existing case formats and scanner rules stay at [v0.7.1](v0.7.1.md). Use desktop for macOS and other scan types.

## Start with a separate scanner checkout

Use Node.js 24, Git and a local account that can run the scanner runtime. The first download requires internet access. Use an existing compatible runtime or follow the [platform requirements](../skill-bootstrap.md). Windows managed scans require WSL 2. Never install an OS feature on behalf of the user.

1. Clone the tag and compare HEAD to the full source commit in the [GitHub preview release](https://github.com/TED-H-com/ai-security-scanner/releases/tag/skill-v0.8.0-preview.1). Stop on a mismatch.

```sh
git clone --depth 1 --branch skill-v0.8.0-preview.1 https://github.com/TED-H-com/ai-security-scanner.git scanner-preview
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

The three commands share the same source check. The new flag prevents fallback to compilation and rejects locally built cache entries. On a cache miss in offline mode, prepare once online. A foreground run records results for the selected case. The shared report keeps untested checks visible.

## Verification scope

The [implementation commit](https://github.com/TED-H-com/ai-security-scanner/commit/768522cc56d69d04d2e8d138a4cf7c66f712b6a2) uses the [published core pins](../../scripts/skill/prebuilt-cores.mjs). On Linux x86_64, Codex 0.165.0 and Claude Code 2.1.300 each listed the skill locally. The command-line test used the downloaded v0.7.1 core and an existing Docker runtime. Gitleaks found one synthetic secret in the test folder and none in the clean folder. HTML and JSON replay matched after private archive restore. Restored scope stayed disabled.

Windows x64 is an early preview. The [earlier hosted scan](v0.7.1.md) used a source build. This Linux run does not verify a new Windows installation, macOS scanning or model decisions in either host.

On Linux x86_64 with Node.js 24.22.1, seven alternating pairs of fresh processes collected the same 287-file manifest before and after the Rust lexer change. Median elapsed time fell from 2.85 to 2.23 seconds. Median peak RSS fell from 211,824 to 183,700 KiB. These measurements cover input validation only.
