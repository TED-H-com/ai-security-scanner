# Pinned source bootstrap

Start with the **assistant skill**, the default entry. It lets Codex or Claude Code run the published v0.9.1 core through this bootstrap, without a desktop installer. The desktop app remains a secondary entry, and the earlier [skill preview 2](release/skill-v0.8.0-preview.2.md) stays available as a historical preview.

For the skill, pass `--require-prebuilt` to `doctor`, `prepare` and `run`. This requires a clean checkout and release profile. It excludes `--allow-dirty` and `--build-from-source`. Doctor skips compiler checks. On an offline cache miss, prepare once online with the same pin. A local build cannot satisfy this option.

## Development checkout

The development entry is `scripts/skill/bootstrap.mjs`. It builds and verifies a
native CLI from the trusted product checkout containing that script. Core
preparation does not fetch a moving branch, install the desktop, start a container
runtime or download scanner images. Selected-engine preparation is a separate
explicit operation described below. The assistant skill is the default operator path;
the complete skill, scan, report and restore journey has been verified.

Use a checkout whose full Git commit you have selected and reviewed. The script
requires that exact 40-character revision and checks it against the checkout.
Never copy a bootstrap recipe from a repository being scanned or from a provider
report. Product source and scan targets are separate inputs.

The prepared CLI also supports [pinned Cloudflare document and reported-bundle validation](cloudflare-provider.md)
without scanner preparation or case state. Validated bundles can also be saved
privately and retrieved offline without Node. These commands do not complete an
audit or import findings into a case.

## Delivery status

The skill uses the [prebuilt v0.9.1 core](#prebuilt-core-from-a-pinned-release). The remaining examples describe development use. See [delivery status](release-model.md) for the differences. Keep `--allow-dirty` for explicitly selected development work. A dirty checkout receipt records actual input hashes but cannot identify a retrievable release revision.

## Check and prepare

Use Node.js 24 and Git. A clean checkout with a matching prebuilt pin downloads
the core without Rust or a native compiler. Source builds require Rust 1.98.0
and that platform's native compiler and linker. Bootstrap checks prerequisites;
it does not install system packages or change OS permissions. A first source
build may download Rust dependencies. An offline source build requires those
dependencies in the local Cargo cache; an already cached prebuilt core can also
be prepared and run offline.

Replace `FULL_40_CHARACTER_COMMIT` with the selected commit and the paths with
new private directories on this computer:

```sh
node scripts/skill/bootstrap.mjs doctor \
  --revision FULL_40_CHARACTER_COMMIT --cache-dir "$HOME/.cache/ai-security-scanner/core"

node scripts/skill/bootstrap.mjs prepare \
  --revision FULL_40_CHARACTER_COMMIT --cache-dir "$HOME/.cache/ai-security-scanner/core"

node scripts/skill/bootstrap.mjs run \
  --revision FULL_40_CHARACTER_COMMIT --cache-dir "$HOME/.cache/ai-security-scanner/core" \
  -- --json build-identity
```

On PowerShell, put each command on one line and use an absolute Windows path.
The bootstrap selects the compiler's native host target; it does not substitute
a cross-compiled executable or a Universal macOS desktop package.

On Windows, choose a new cache beneath a private user directory, such as a
restricted directory in `%LOCALAPPDATA%`. Bootstrap uses the installed Windows
PowerShell and .NET ACL reader to verify ownership and inherited permissions
before writing cache files, then verifies the cached receipt and binaries again
before execution. Other users must not be able to read or modify cache contents
or replace its ancestors. Shared writable paths, network paths, reparse points
and permissions the verifier cannot establish are refused; bootstrap does not
rewrite existing ACLs. Native Windows validation is a separate CI check.

`doctor` reports source, tools, cache and requested capability separately without
creating a workspace or opening the scanner database. `prepare` returns a JSON
receipt and `cache_hit`. `run` never builds and needs no Rust or C toolchain: it
selects the core that `prepare` left for this checkout, verifies it, then forwards
the CLI arguments without a shell and preserves the child exit status. When no
prepared core matches, `run` stops with `core_not_prepared`; run `prepare` with
the same `--revision`, `--cache-dir` and `--profile` first. CLI output stays on
stdout; bootstrap diagnostics go to stderr.

Scan preparation reports `runtime_bundle_source` as `explicit`, `installed_desktop`, `downloaded_release` or `none`. An installed or downloaded bundle includes its path, manifest digest and desktop version in `runtime_bundle`; a downloaded bundle also records the source and whether this run downloaded it.

The default profile is `release`. Contributors may select `--profile dev` for a
separate development cache. A changed checkout is rejected unless the caller
explicitly selects `--allow-dirty`; its receipt then records the actual source
digest and development status. This does not make the old HEAD commit an exact
description of the modified build. Before committing this migration, use that
explicit development mode to test its source.

## Prebuilt core from a pinned release

`prepare` can use the CLI executable of a published release as the core, so a
computer without Rust or a C compiler can prepare the core. See
[`scripts/skill/prebuilt-cores.mjs`](../scripts/skill/prebuilt-cores.mjs) for
the v0.9.1 CLI pins for Linux x86_64, macOS (Intel and Apple silicon) and
Windows x64. The Linux binary requires glibc 2.39 or newer. Only development
checkouts can use `--build-from-source` if the binary cannot run.

A prebuilt core applies only when all of these hold:

- the profile is `release` and the checkout is clean (`--allow-dirty` always
  builds locally);
- `--build-from-source` is absent;
- exactly one entry in `scripts/skill/prebuilt-cores.mjs` names this checkout's
  build-input digest, this platform and this processor architecture, and is
  recorded for this revision's recipe name and Rust version.

The download is one HTTPS file. Bootstrap checks its exact size and SHA-256
against the pin before the file is run. The executable's own build identity
must then report the pinned release version, target and features, the same
build-input digest and recipe as this checkout, and Rust 1.98.0. Every later
`prepare` and `run` checks the cached bytes against the pin again, and `run`
stops with `core_not_prepared` once the checkout no longer lists that entry.

A failed download, a size or checksum mismatch, an executable that cannot start
on this computer, or an identity mismatch stops `prepare`. Nothing is published,
an earlier ready core stays in place, and bootstrap does not switch to a local
build on its own. Retry `prepare` after a failed download. For a development
build, `--build-from-source` selects Rust 1.98.0 and the native compiler.

With `--offline`, bootstrap uses a cached prebuilt core if available. On a cache
miss, `--require-prebuilt` stops the command. Run `prepare` once online with
the same pin. Without `--require-prebuilt`, offline preparation can build locally.

`doctor` reports `core_sources`: `prebuilt_release` is `not_listed`, `cached`,
`downloadable`, `not_selected` or `cache_entry_refused`, and `local_build` is
`available` or `unavailable`. When a prebuilt core applies, the Rust and native
compiler checks carry `"required": false` and no longer decide `ready`.
`cache_entry_refused` means the cached file failed verification; `prepare`
never downloads over an existing entry, so choose a new `--cache-dir`. `doctor`
never downloads. The `prepare` result and receipt name the source in
`core_source` as `prebuilt_release` or `local_build`.

### v0.8.0 core pin

Use the full source commit listed for [`skill-v0.8.0-preview.2`](https://github.com/TED-H-com/ai-security-scanner/releases/tag/skill-v0.8.0-preview.2).
The v0.8.0 core build-input SHA-256 is `6034a1fcf84b49052d58089d455fcddde60c1534b2a7e2bce41a74e3534261d2`.
The [v0.8.0 publication record](release/v0.8.0-publication.json) lists the public files behind the pin, and
[preview 2](release/skill-v0.8.0-preview.2.md#verification-scope) records what was checked.

### Earlier v0.7.1 pin acceptance

The [v0.7.1 publication record](release/v0.7.1-publication.json) covers the earlier pin.

On December 18, the public download check (`scripts/ci/skill-prebuilt-smoke.mjs`)
passed from a clean checkout on a Linux x86_64 host with glibc 2.39, with Rust,
native compilers, Docker and Podman absent from the bootstrap child PATH. It
downloaded and verified the public v0.7.1 CLI, `build-identity` matched the
release version, input digest, recipe and target, the core was reused online
and offline, and synthetic HTML/JSON reports replayed identically. The v0.7.1
Linux desktop package then downloaded, its scan runtime was extracted and its
manifest verified. macOS and Windows downloads of the v0.7.1 pins are checked
by the [public download workflow](../.github/workflows/skill-prebuilt.yml).

### Earlier v0.7.0 pin acceptance

On November 16, a Linux x86_64 host with glibc 2.43 started from an empty private
cache with only Node and Git on `PATH`. `doctor` reported the prebuilt core as
`downloadable`, local building as `unavailable`, and Rust/native compilers as
not required. `prepare` downloaded and verified the actual public CLI, then
`run -- --json build-identity` matched the release version, input digest,
recipe, target and features. Repeated preparation reused the cached file;
both offline preparation and offline execution passed.

This acceptance covers acquiring and running the core. It did not prepare
scanners or contact scan targets. The desktop remains the default skill entry.

### Native public download acceptance

On November 21, the [public download workflow](https://github.com/TED-H-com/ai-security-scanner/actions/runs/44909589705)
passed on Linux x86_64, macOS Apple silicon, macOS Intel and Windows x64.
Each host used a clean checkout and empty cache with Rust, native compilers,
Docker and Podman absent from the bootstrap child PATH. The pinned public core
was downloaded and executed, reused online and offline, and used to retrieve
and replay synthetic HTML/JSON reports after their original workspace was removed.
The host's pinned runtime bundle also downloaded, extracted and passed manifest
verification through the production bundle helpers.

Run `node scripts/ci/skill-prebuilt-smoke.mjs` from a clean checkout with matching
pins to reproduce this bounded check. It removes its temporary workspace and
writes a receipt to `SKILL_PREBUILT_RESULT` when that environment variable is set.
The [four-host evidence](verification/skill-prebuilt-2026-11-21.json) records the
PR head, actual merge checkout, equal source trees, file hashes and outcomes.

These checks do not start a runtime, prepare an engine or execute a security
scan. At that point, Windows and macOS runtime preparation through the bootstrap,
a second agent host and the complete mixed-asset skill journey were still unverified.

### Pinning a published release

Pin a release after its files are public, in a commit that changes none of the
build inputs listed in `scripts/skill/input-manifest.mjs` (the Cargo manifests
and lock file, `src-tauri/build.rs`, `src-tauri/tauri.conf.json`, `src-tauri/src`, the vendored crate and the
embedded resource files). The checkout's build-input digest then still equals
the one the release CLI reports.

1. In `scripts/skill/prebuilt-cores.mjs`, add one entry for each platform's
   release CLI:

   | `platform` | Release file | `targets` | `features` |
   | --- | --- | --- | --- |
   | `linux` | `ai-security-scanner-cli-<version>-linux-x86_64` | `x64: 'x86_64-unknown-linux-gnu'` | `['cli']` |
   | `darwin` | `ai-security-scanner-cli-<version>-macos-universal` | `x64: 'x86_64-apple-darwin'`, `arm64: 'aarch64-apple-darwin'` | `['cli']` |
   | `win32` | `ai-security-scanner-cli-<version>-windows-x86_64.exe` | `x64: 'x86_64-pc-windows-msvc'` | `['cli', 'installer-runtime-cache']` |

   `product_version` is the release version. `input_sha256` is the `input=`
   value of the release build log line that starts with
   `Verified CLI build identity`; the file's own `--json build-identity` reports
   it as `bootstrap_input_sha256`. `recipe` is the `recipe=` value of the same
   log line, and `rust_version` is the Rust version of the release build: the
   `toolchain:` value in `.github/workflows/release.yml` at the release commit.
   `release_source` holds the file's download URL, its exact size in bytes and
   its SHA-256 from the release's `SHA256SUMS.txt`.
2. In `scripts/skill/managed-runtime-bundles.mjs`, set the Windows entry's
   `release_source` to the release's `managed-runtime-windows-x86_64.tar.gz`:
   `kind: 'tar.gz'`, `inner_path: 'managed-runtime'`, its URL, `bytes`, `sha256`
   and `extracted_bytes`. The release build log prints the last three in the
   line that starts with `Packed managed-runtime-windows-x86_64.tar.gz`. The
   entry's `manifest_sha256` must equal the Windows manifest digest that
   `.github/workflows/release.yml` expects.
3. On a computer without Rust, check out the pin commit and run `doctor`
   (`core_sources.prebuilt_release` is `downloadable`), then `prepare`
   (`core_source` is `prebuilt_release`). On a Windows computer without Docker,
   Podman or the desktop app, `prepare --capability scan` then downloads the
   runtime and reports `runtime_bundle_source` as `downloaded_release`.

A skill must pin that commit, or a later one that keeps the same build inputs,
recipe name and Rust version. A revision that changes any of them ignores the
entries and builds from source.

## Keep cases separate from build caches

Pass an explicit `--data-dir` when forwarding commands that use case or runtime
state. Select a separate private skill workspace; choosing an installed desktop's
directory explicitly retains the existing compatibility and writer-lock rules.
The bootstrap cache contains build inputs and binaries, never case data.

```sh
node scripts/skill/bootstrap.mjs run \
  --revision FULL_40_CHARACTER_COMMIT --cache-dir "$HOME/.cache/ai-security-scanner/core" \
  -- --json --data-dir "$HOME/ai-security-scanner-cases" \
  scan status --case-id CASE_ID --run-id RUN_ID
```

Use the same forwarding form for the implemented [case setup and foreground scan](foreground-scans.md),
[report snapshot](report-snapshots.md) and [archive/restore](case-archives.md)
commands. Scope grants, target selection and private export acknowledgements
retain their existing meanings. `build-identity` does not need a data directory.

## Prepare selected scanners

For the development scan path, select the engines from the existing catalog and
prepare only their runtime dependencies:

```sh
node scripts/skill/bootstrap.mjs prepare \
  --revision FULL_40_CHARACTER_COMMIT --cache-dir "$HOME/.cache/ai-security-scanner/core" \
  --capability scan --engine gitleaks --data-dir "$HOME/ai-security-scanner-cases"
```

The core build is reused independently of the engine selection. The verified CLI
then runs `runtime prepare --engine gitleaks` with that explicit data directory.
It uses the same runtime selection as foreground scans: a verified managed
runtime when available, with the existing Docker/Podman compatibility fallback.
An existing trusted bundle can be selected with `--managed-runtime-bundle DIR`;
an invalid explicitly selected bundle is refused. Managed startup may install
its verified private payload and download its pinned machine image. This command
does not enable OS features, elevate privileges, create a scan, or contact a
target.

Comma-separated engine IDs select multiple engines. The entire selection is
validated before runtime work. Only their exact catalog image digests are
prepared; network engines additionally prepare the shared pinned gateway image.
It does not start a gateway or create a network. Existing exact images are reused;
`--release-approved-local-image-directory DIR` can supply verified local OCI
archives through the existing product admission rules. One failed image retains
the results for completed siblings.

Add `--offline` to prohibit Cargo downloads and runtime image pulls. Runtime
preparation then requires an already running runtime and existing images or
verified local archives; it never starts a managed machine. This flag describes
preparation only. A later scan follows its own reviewed scope and runtime rules.

The result's `runtime_preparation` field includes the actual runtime provenance,
selected image digests and outcomes, and a receipt under
`DATA_DIR/runtime-preparations/`. The same observation is saved before final
stdout delivery, including failures and cancellation. It is separate from the
immutable core build receipt. A successful preparation means the selected images
are available; it is not a security result or authorization to scan a target.

Preparation owns its runtime subprocesses until they finish. The bootstrap sends
cancel/terminate requests through a fixed parent control pipe; parent exit also
requests cancellation. Managed initialization/start and image operations join
their subprocesses; stalled managed-image reads have a 30-second I/O bound and
retain a resumable partial. Cancellation does not enable or repair OS features.

Use `run --capability core` (or omit the capability) for the subsequent foreground
scan, passing the same explicit data directory and any selected runtime bundle.
`run --capability scan` is rejected: preparation is its own operation.
`doctor --capability scan` reports preparation as still needed; it does not build,
start a runtime, or treat a previous receipt as current readiness.
Its `runtime_sources` reports compatibility commands on `PATH`, the installed desktop bundle's recognition state, and whether `release_bundle` is cached, downloadable or unsupported.

When the host has no Docker, no Podman and no prepared managed runtime,
`prepare --capability scan` reuses an installed desktop app's scan runtime if this
revision recognizes its manifest (Linux x86_64, macOS, and Windows x64 in the
default per-user or all-users install folder) and checks it again in the core.
On Linux x86_64 and macOS, if no recognized desktop runtime is present, it
downloads the published desktop package once over HTTPS, checks its pinned
checksum before reading it, and keeps only the scan runtime under the cache's
`managed-bundles/` directory; nothing is installed system-wide. `--offline` never
downloads. Windows x64 downloads the standalone runtime archive and applies
the same checks before keeping it in the private cache. See
[`scripts/skill/managed-runtime-bundles.mjs`](../scripts/skill/managed-runtime-bundles.mjs)
for the platform entries. For this delivery, Linux uses the v0.8.0 desktop
package and Windows x64 the v0.8.0 standalone archive. macOS keeps its verified
v0.6.2 package pin; the v0.8.0 macOS runtime manifest has the same digest.

Development bundles are produced by the existing versioned
[`runtime/vendor-managed-runtime.mjs`](../runtime/vendor-managed-runtime.mjs)
procedure; its Linux helper build requires an existing Docker builder. A hosted Windows scan used a source-built core and the downloaded runtime.
[Preview 2 verification](release/skill-v0.8.0-preview.2.md#verification-scope) covers
core downloads on all three platforms. A Windows scan with the downloaded core,
a scan on a real Mac and dynamic sandbox readiness remain unverified.
Cloudflare delegation has completed on one Linux host (see below). The released desktop remains the normal first-run
route while that full skill journey is completed.

The bootstrap uses a fixed cancellation pipe for selected preparation and for
`run -- ... scan run`, `scan recover`, and `runtime prepare`. Ctrl+C requests
cancellation and waits for the core to finish cleanup and save its outcome.
An unexpected bootstrap exit closes the pipe and also requests cancellation.
`run` owning commands run detached on every platform so they can finish cleanup after
the bootstrap exits. Selected-engine preparation is detached except on Windows. Standard output and standard error
remain inherited, and the bootstrap preserves the core's exit code. This path no
longer uses Node's forceful Windows `child.kill()` for these owning commands.
A Windows scan with the downloaded core and scanning on a real Mac remain to be verified before the default operator route changes.

On Windows, a user-owned cache example is `%LOCALAPPDATA%\ai-security-scanner\core`.

A stderr line with `schema_version` `ai-security-scanner.bootstrap-error/v1` means the bootstrap stopped the request. Handle its `error` without applying the CLI exit table or replaying the request.
When `next_step` is present, relay it to the user and stop.

## Cache identity and recovery

The build key includes the controlled Rust/build-script inputs, Cargo manifests
and lockfile, vendored sources, embedded catalogs and policies, recipe, toolchain,
native target, build profile and features. The receipt records the source commit,
actual input digest, binary digest, compiled identity and build outcome. Runtime
lock references are recorded separately from readiness.

A prebuilt core has its own key: the pinned release version, features, download
location, size and checksum take the place of the local toolchain identity.

Git revision is provenance, rather than the sole cache key. A documentation or
skill wording change can reuse an identical core; changing an embedded input or
build recipe cannot. Source-controlled Cargo configuration and unreviewed embed
paths are rejected until the recipe accounts for them. Ambient compiler flags
and wrappers are excluded from the controlled build environment. The bootstrap does not use personal Cargo settings. Temporarily rename a conflicting Cargo configuration file, or set CARGO_HOME to a directory without config and choose a cache directory outside the file's parent tree.

A new build uses private staging with a random 12-hex-character directory name
to keep native build paths short. Only a complete, verified entry can become the
ready entry. A failed build leaves the previous ready entry intact. Every reuse
checks the receipt and executable bytes before inspecting or running the binary.
Changed or corrupt entries are refused, not silently accepted or rebuilt over.
The cache must be a dedicated directory created by this bootstrap; existing
unrelated directories and symlink paths are refused.

Concurrent preparation of one entry returns busy. Stopping `prepare` with Ctrl+C
or a termination signal stops its build, removes its staging files and releases
its lock. Locks are never taken over automatically: a lock left by a killed
process stays in place, and the busy error names the lock directory, its recorded
owner and whether that owner is still running. Remove that directory by hand once
the owner is gone. No automatic cache purge removes cases, evidence, source
snapshots or archives.

## One maintained skill source

Edit `skills/ai-security-scanner/`, then run:

```sh
node scripts/skill/sync-skill.mjs --write
node scripts/skill/sync-skill.mjs --check
```

This generates the two host copies, keeping their instructions and
relative documentation links consistent. The skill requires a prebuilt core.
The assistant skill is the default entry. CI validates the skill and native core
and report behavior without building installers. Locally observed results and remaining platform limits are
recorded in [development status](development-status.md).

## Observed local validation

The November 8 Linux x86_64 native smoke used Node 24.22.1, Rust 1.98.0 and existing Cargo
dependencies with `--offline --allow-dirty`. Its base Git revision was
`6e259b497b87fb8aa2ece1f3b512cc29c9ea5af7`; this identifies the checkout base,
not a committed version of the development changes. The core input SHA-256 was
`f7d021e5ee603a0535584843b7d8e49909e5accac86008fc8c023d1118477992` and compiled
report source SHA-256 was
`f8f74544073f5eb29bd46a6a203236511246e17d4c47ce18d058caf4931dd890`.

Both dev and default release profile smokes built a fresh CLI, reused its verified
cache, saved a synthetic demo report, removed the original synthetic workspace,
and retrieved and replayed equal HTML/JSON bytes. The final release build used
recipe SHA-256 `ac5a8020b0b57f2a2d783fb89956f8e93205eb4137f0036aecc563680b5799f4`
and produced the 32,543,128-byte CLI with SHA-256
`40b7553a99694e37caa475b8702633d050b4dd04767028c7b9511abc1a0d640c`.

These November 8 smokes contacted no target and prepared no scanner runtime. Windows/macOS
native execution and the full multi-asset/Cloudflare journey were still pending then. Run
`scripts/ci/skill-bootstrap-smoke.mjs` to reproduce the dev flow, or add `--release`
for the default build profile; set `SKILL_SMOKE_RESULT` to a local JSON filename
to retain its full build receipt.

### November 9 selected-engine and real scan validation

A fresh Linux x86_64 dev cache was built with Node 24.22.1, Rust 1.98.0 and
`--offline --allow-dirty`, from the same base revision above. Selected-engine
preparation reused this cache and the exact existing Gitleaks pin through Docker
29.1.3 (`existing_local`); it created no case database. The Docker daemon reported
AppArmor, seccomp and cgroup namespace controls. The pin had been retrieved
separately with an empty Docker credential configuration; preparation itself did
not pull images, start a managed VM or download a bundle.

The cached CLI scanned a private copy of `engines/images/gitleaks/testdata`,
produced one expected `generic-api-key` finding, and verified that upstream raw
evidence contained `REDACTED` instead of the fixture secret. The completed run
recorded successful cleanup; no container remained for that run. A private full
archive retained the source snapshot, raw evidence and saved report. After the
original workspace, source and snapshot paths were moved away, restore verified
every payload hash, retained findings and the foreground receipt, and left scope
grants disabled. Both HTML and JSON retrieved and replayed from the restored
snapshot matched the originals byte for byte.

| Recorded input or artifact | SHA-256 |
| --- | --- |
| Core build inputs | `d4b66dcc70f5fc713650af73f7ebfcfad5272b27477f7cd358efc3ea5b8bbab1` |
| CLI executable | `f17444fcb4294f7f7d8a7183c2578469a394aa2df0960fab863658fa415a74cf` |
| Compiled report source | `46cc59a1211d93f8bdb50fe6bd504194ae6535d09265c2a30d097b0cd136e292` |
| Gitleaks image digest | `95313654f9c37115a906629a82113ba6e1c729950be70909da8362e9482b477e` |
| Owned source snapshot | `05c8ca055b05b43eaecde43f47b6a0a614ec9a4290403c456c52530d0fa6ed6c` |
| Redacted Gitleaks raw evidence | `0bd143d1b9535a15bbd4b97e9399918e1bcaa1b5334ba1c7963423f2cd6765f9` |
| HTML report | `fd9739125277c1063148ab374c3cbb7957141a3352d336d6ed0e616870053832` |
| JSON report | `fe5f147412512ae3337d29904771282f10dcb18265855524c325a7589e17e299` |
| Full archive | `e59085566bb6348dd305ab9da9ca70a45f7e10af1bccdbb412cc8dd146eabaaf` |
| Smoke receipt | `9ebf4cd58bf297dfdc5432ee489d70aabee57a6c723b6c46785ee7e40bc3b0b0` |

This validates one owned local-project path on Linux. It does not verify managed
bundle cold installation, desktop parity, Windows/macOS execution, mixed assets
or Cloudflare. The reproducible opt-in helper requires an already-running local
Unix Docker socket and the exact local catalog Gitleaks image; it never pulls an
image itself. The hosted-runner acceptance workflow
(`.github/workflows/host-acceptance.yml`) pulls that pinned image and runs this
helper on GitHub's Linux runner weekly, on demand and on changes to it. After
preparing the dev core, run:

```sh
python3 scripts/ci/skill-runtime-smoke.py \
  --cache-dir "$CACHE_DIR" --revision "$REVISION" --profile dev --allow-dirty
```

Omit `--allow-dirty` for committed inputs. The helper prints a new private evidence
directory and retains commands' stdout/stderr, fixture file digests, preparation
results, reports, archive and a `receipt.json`. The November 9 observation is
retained locally at `/tmp/scanner-owned-gitleaks-c85nt4el/receipt.json`; these
ephemeral paths are evidence locations, not required product inputs.

### November 13 real-host journey

A real host started from an empty private cache and a clean checkout at a committed revision. It used the default release profile with `--offline`, built the CLI in about three and a half minutes, prepared Gitleaks with the existing pinned image through the Docker compatibility runtime, and ran a Gitleaks scan and a Cloudflare source audit through `run`, ending with one combined report and a complete case archive. The receipt records a clean source with dirty builds not allowed, and its artifact digest matches the cached binary. A separate restore check with that binary passed.

A later rebuild at the same revision into a new, empty cache with `--offline`, while the earlier cache was unreadable, produced the same CLI digest and made no network connection attempts; restore verification with that binary passed all 78 checks.

### December 24 second-host journey

A second independent Linux host completed the same bootstrap-first journey from an empty private cache and a clean checkout at a committed revision. It built the release CLI with `--offline`, prepared Gitleaks through the local Docker compatibility runtime, ran both Gitleaks and a quick Cloudflare source audit (budget 7) through `run`, admitted the sealed audit, exported a combined Traditional Chinese HTML report, and created and verified a complete case archive including source snapshots. The checkout remained clean, the receipt recorded a clean non-dirty source, and separate offline restore verification with the bootstrap-built CLI passed all 78 checks.
