# Release operations

[繁體中文](releasing.zh-TW.md) · [Documentation](README.md)

This page describes **desktop installer delivery**. For repository skills, skill preview/stable and source publication, see [Release definitions](release-model.md). A skill release does not require this installer pipeline.

The product owner selects the version, channel, source commit, installers and publication time. Automation builds and tests those installers, freezes the files, checks them again, records their origin and publishes the approved set.

## Current release

[v0.9.0](https://github.com/TED-H-com/ai-security-scanner/releases/tag/v0.9.0) is the current **stable/latest** desktop release for **Linux, macOS and Windows**. It adds the skill workflow with Cloudflare source audits, and Windows NSIS recovery. See the [delivery record](release/v0.9.0.md) for the exact source, files and verification.

Start beginners with the assistant skill; the desktop installers are a secondary entry. Windows x64 MSI and NSIS installers are not code-signed. The universal macOS DMG contains an app that is not notarized. Linux x86_64 offers a `.deb` only. There is no AppImage or RPM. The current and legacy update manifests both point to v0.9.0. Signed update files are available for macOS and Windows NSIS. The MSI and `.deb` have no updater payload.

Installer checks did not cover a human beginner’s first run or the separate Windows lifecycle and data preservation tests. The hosted Mac could not run the managed runtime. A real scan on a physical Mac has since been verified.

The earlier [skill preview 2](release/skill-v0.8.0-preview.2.md) checked approved local folders with Gitleaks only, on Linux x86_64 and Windows x64. A Windows scan with the downloaded prebuilt core has since been verified. Earlier releases keep their original files and observations.

## Check a Windows NSIS recovery source

From a trusted checkout matching the installed version, put the original Windows x64 NSIS installer and its adjacent `.exe.sig` file in one directory. With Node.js and the Rust toolchain available, run this command from the repository root, replacing the example directory.

```sh
node scripts/release/verify-nsis-recovery.mjs ./recovery-files
```

The check uses the checkout’s stable publication record, exact file sizes and SHA-256 hashes, and the updater key embedded in the desktop configuration. It requires a qualified NSIS package and verifies a private copy of the checked bytes. Missing records, MSI files alone, and mismatched versions cannot pass. A successful check reports the installer digest. It covers only that snapshot and grants no permission to execute a file at the same path later.

This maintenance command does not start an installer or change an installation. The updater signature is separate from Windows Authenticode. For verified automatic NSIS recovery with an idempotent journal, use `ai-security-scanner-cli runtime recover-nsis --source-dir ./recovery-files` (add `--execute` on Windows to run bounded out-of-process replacement from a private verified copy) or the desktop `recover_from_verified_nsis_installer` command; MSI packages remain ineligible. A release is built before its publication record exists, so a build normally embeds none. Without `--release-record` and without an embedded record, `runtime recover-nsis` verifies the exact Windows x64 NSIS installer file name for its own version and the updater signature with the embedded updater public key, and requires the signed trusted comment to name that file and version. `runtime nsis-recovery-status` reports whether recovery is ready and which trust anchor it uses.

## Release identity

Every `latest.json` payload URL must use `https://github.com/teddashh/ai-security-scanner/releases/download/v<version>/<file>` to support installations up to and including 0.5.1. GitHub redirects this legacy path to the current repository. The old repository `teddashh/ai-security-scanner` must never be recreated.

Use the same numeric version (`X.Y.Z`) across `package.json`, `package-lock.json`, `src-tauri/tauri.conf.json`, the Rust package, and release-owned runtime manifests. Each public version uses a new immutable `vX.Y.Z` tag.

`package.json` also records:

- `release.channel` is `prerelease` or `stable`.
- `release.target` is the planned stable version. A prerelease version must be lower than its target. A stable version must equal its target.

## Prepare main

Before candidate creation:

1. Finish the release notes and current documentation.
2. Run the repository validation, frontend, component, Rust, build, release-policy, and release-evidence suites required by the changed boundaries.
3. Commit the coordinated version and channel update.
4. Push the exact candidate commit to protected `main`.

## Build and qualify without publication

For a quality control (QC) build requested by the owner, run **Release desktop installers**.

- Set `public_release_candidate: false`. This saves the test files for that commit without publishing them.
- Use `windows_data_preservation` only when the owner requests the Windows upgrade test from the previous version (N-1) and recovery tests for ambiguous runtime state. The v0.3.0 record has no observations for those tests.

Check the run’s metadata to see which installers it offers. The workflow tests four configurations. Any one can finish as `not-offered`.

| Qualification | Fresh runner | Installed artifact |
| --- | --- | --- |
| Linux x86-64 | Ubuntu 24.04 | Debian package |
| macOS Universal | macOS 15 Intel | DMG application |
| Windows x86-64 | Windows Server 2025 | MSI |
| Windows x86-64 | Windows Server 2025 | NSIS installer |

Read the JSON record for each configuration. It ties the version, source commit and file digest to the steps actually observed. These can include installation, app and companion file layout, desktop startup, managed runtime operations, runtime and container evidence, and cleanup. Check runtime execution and Windows lifecycle results separately. The current limits are listed above.

The workflow summary identifies the run, artifact and source commit. The final QC set includes the offered files, test evidence, checksums, runtime manifests, notices, software bills of materials (SBOMs) and limitations. Finalizing the set publishes nothing.

The Windows build packages the staged runtime as `managed-runtime-windows-x86_64.tar.gz` and tests it with the bootstrap reader. This lets the skill prepare scans without installing the desktop once the release is pinned. Finalization records the archive as Windows runtime evidence. A missing archive or a mismatch with the runtime manifest excludes the Windows build. The workflow checks the archive against the manifest again before publication.

The build embeds the bootstrap input digest and build recipe name from the checkout in the companion CLI (`ai-security-scanner-cli`). When the build host can run the CLI, it checks `--json build-identity`. A mismatch in the digest, recipe, target or features stops the build. The skill bootstrap uses this identity to verify the pinned CLI as a prebuilt core.

## Promote a public candidate

Publication is a separate product-owner decision. When the owner authorizes it, dispatch **Release desktop installers** from `main` with `public_release_candidate: true`. **Promote frozen desktop release candidate** then consumes five values from that run's summary:

- candidate run ID;
- candidate run attempt;
- candidate artifact ID;
- candidate artifact SHA-256;
- exact source commit.

Supply the four external-evidence values together when an accepted Windows external-evidence bundle belongs to the release. Leave all four empty when the release does not use that bundle.

The promotion workflow checks the candidate lock and checksums again. It assembles the public files without rebuilding them, creates attestations of their build origin and waits for approval in `release-publication`. Approval publishes those exact files under the immutable version tag. GitHub marks a stable release as Latest and a prerelease as a prerelease.

## Verify publication

Confirm the GitHub Release contains the intended installers, `SHA256SUMS.txt`, release index, runtime manifests, SBOMs, notices, release notes, and platform qualification records. Match the published tag and source commit to the frozen candidate summary.

Installed-product acceptance continues with the published installer and the beginner path in [Getting started](getting-started.md).
