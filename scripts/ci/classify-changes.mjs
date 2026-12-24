#!/usr/bin/env node

import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const FRONTEND_PATHS = [
  /^tests\/support\/(?:sourceAudit|auditFailure)\.ts$/,
  /^src-tauri\/src\/provider_report\.rs$/,
  /^src-tauri\/src\/agent_audit_admission\.rs$/,
  /^src-tauri\/src\/source_audit_report\.rs$/,
  /^src-tauri\/src\/agent_audit_failure(?:\.rs|\/wording\.rs)$/,
  /^src-tauri\/src\/cloudflare_provider\/audit\/(?:mod|record)\.rs$/,
  // Public report downloads and scanner profiles have executable frontend contracts.
  /^docs\/(?:index\.html|project-site\.(?:css|js)|showcase\.css|scanner-guide(?:[.\/]|$)|sample-reports\.html|samples\/|tool-stars\.json$)/,
  /^scripts\/(?:build-public-showcase|localize-public-site)\.mjs$/,
  // The updater manifest and frontend tests read the shared publication origins.
  /^scripts\/publication-origins\.(?:mjs|d\.mts)$/,
  /^docs\/(?:site-language\.js|locales\/|check-fixes-demo\.html$)/,
  /^src-tauri\/tests\/fixtures\/adapters\//,
  /^docs\/research\/fixtures\/(?:mcp-armor|agentic-radar)\//,
  /^src\//,
  /^tests\/frontend\//,
  /^tests\/component\//,
  // `caseForm.test.ts` reads this shared corpus directly. A corpus-only change
  // must therefore schedule the frontend lane that enforces target parsing.
  /^tests\/fixtures\/external-target-corpus\.json$/,
  /^public\//,
  /^index\.html$/,
  /^tsconfig(?:\.[^/]+)?\.json$/,
  // Matches both the Vite build config and the Vitest component-test config.
  /^vite(?:st)?\.config\.[cm]?[jt]s$/,
  // `internalDeviceProfile.test.ts` and `internalEndpointProfile.test.ts` read
  // the Greenbone launcher source to hold the frozen internal device and
  // endpoint profiles to the exact upstream OIDs the launcher pins. A
  // launcher-only commit must therefore run the frontend lane too.
  /^engines\/images\/greenbone-launcher\/main\.go$/,
  // Frontend tests read these Rust files directly to check contracts that span
  // the boundary: the beginner-report vocabulary, the coverage-ledger detail
  // vocabulary, the verification-diff reason vocabulary, its reason-code
  // enum, and the export run coordinate the native command consumes.
  // Without these entries a backend-only commit can skip the lane holding the
  // test that would catch its change.
  /^src-tauri\/src\/beginner_report\.rs$/,
  /^src-tauri\/src\/adapter\.rs$/,
  /^src-tauri\/src\/adapters\/mod\.rs$/,
  /^src-tauri\/src\/orchestrator\.rs$/,
  /^src-tauri\/src\/coverage\.rs$/,
  /^src-tauri\/src\/diff\.rs$/,
  /^src-tauri\/src\/domain\.rs$/,
  /^src-tauri\/src\/prioritization\.rs$/,
  /^src-tauri\/src\/commands\.rs$/,
  // `findingNarrativeParity.test.ts` reads this against its TypeScript twin.
  // The two files write the same sentences about a finding for two surfaces --
  // the findings pane and the shared HTML report -- so editing the Chinese on
  // this side alone is exactly the drift the test exists to catch, and exactly
  // the commit that would otherwise skip it.
  /^src-tauri\/src\/finding_narrative\.rs$/,
  // Results and HTML share the approved group titles and guidance.
  /^src-tauri\/src\/report_problem_groups\.rs$/,
  // The shared HTML renderer participates in the frontend vocabulary contract.
  /^src-tauri\/src\/report_renderer\.rs$/,
  // `runtimeSetupAssistant.test.ts` reads the Tauri command registry to assert
  // the prerequisite-repair command stays unregistered. Re-registering it in
  // lib.rs alone would otherwise never run that test.
  /^src-tauri\/src\/lib\.rs$/,
  // `setupPanelReportPromises.test.ts` reads this one for two contracts the
  // setup panel makes user-facing claims about: which readiness blocker means
  // zero runnable checks, and which engine-run status a preflight failure
  // produces. It is large and frequently touched, so this entry runs the
  // frontend lane often -- that is the price of the copy and the backend not
  // being able to drift apart silently again.
  /^src-tauri\/src\/case_service\.rs$/,
  // The frontend rationale census reads the reviewed catalog as data.
  /^mappings\/control-mappings\.json$/,
  // `correlationWireContract.test.ts` reads this one to hold the correlation
  // report's JSON field names identical on both sides of the boundary. Renaming
  // a Rust field compiles on both sides and silently delivers `undefined`, so a
  // backend-only commit must run the lane holding that test.
  /^src-tauri\/src\/correlation\.rs$/,
  // `publicRecordsScopePromise.test.ts` reads the engine catalog to decide
  // whether the public-records scope mode may describe a review at all. Adding
  // an engine that declares `passive_external_discovery` changes what that copy
  // is allowed to say, and touches no file under `src/`.
  /^engines\/catalog\.json$/,
  // `cloudSetupGuide.test.ts` holds the cloud setup steps to the permissions,
  // roles and refusal sentences the provider sign-in and the temporary-access
  // helper check. A backend-only change to either must run that test.
  /^src-tauri\/src\/source_authorization\/provider\.rs$/,
  /^src-tauri\/src\/bootstrap\/executor\.rs$/,
  /^bootstrap\/gcp-readonly-bindings\.json$/,
  /^bootstrap\/microsoft365-readonly-permissions\.json$/,
  // `cloudSetupScripts.test.ts` runs the account-owner setup scripts against
  // provider-shaped fakes and holds what they grant to the permissions the app
  // signs in with. A script-only or fake-only change must run that test.
  /^cloud-setup\//,
  /^tests\/fixtures\/cloud-setup\//,
];

const RUST_PATHS = [
  // Includes cli_cloudflare_source_view and cli_cloudflare_audit through src-tauri/tests below.
  /^providers\/cloudflare\/(?:validate-document\.cjs$|upstream\/(?:LICENSE$|skills\/security-audit\/(?:report-schema\.json|validate-(?:findings|coverage-ledger)\.cjs)$))/,
  /^tests\/fixtures\/cloudflare\//,
  /^Cargo\.(?:toml|lock)$/,
  /^vendor\/glib-0\.18\.5\//,
  /^scripts\/verify-vendored-glib\.sh$/,
  /^src-tauri\/(?:Cargo\.toml|build\.rs|src\/|tests\/|examples\/)/,
  // `external_scope.rs` includes the shared target corpus in its parity test.
  /^tests\/fixtures\/external-target-corpus\.json$/,
  // Frozen cases and exact expected outputs are read by Rust report replay tests.
  /^tests\/fixtures\/report-fidelity\//,
  /^bootstrap\//,
  /^engines\/catalog\.json$/,
  /^engines\/campaigns\/october-2026\.json$/,
  /^docs\/research\/(?:augustus-single-destination-profile\.json|patches\/augustus-0\.14\.29-machine-json\.patch)$/,
  // Rust fixture and cross-language parity tests read these inputs directly.
  /^docs\/research\/fixtures\/(?:augustus|agentic-radar|mcp-armor)\//,
  /^src\/services\/nativeAdapter\.ts$/,
  /^schemas\/provider-archive-history\.schema\.json$/,
  /^tests\/fixtures\/external-scanners\/strix-vulnerabilities\.json$/,
  /^engines\/images\/(?:cloud-launcher\/main\.go|scubagear\/run-scubagear\.ps1|maester\/run-maester\.ps1|mcp-armor\/testdata\/workspace\/mcp\.json|external-launcher\/(?:main_test\.go|testdata\/naabu-launcher-plan-v[23]\.json)|kube-bench\/testdata\/node-snapshot\/)/,
  /^mappings\/control-mappings\.json$/,
  /^mappings\/control-mappings\.schema\.json$/,
  /^schemas\/master-framework-report\.schema\.json$/,
  /^runtime\/managed-egress-gateway\.json$/,
];

const DESKTOP_PATHS = [
  /^scripts\/ci\/desktop-smoke\.py$/,
  /^Cargo\.(?:toml|lock)$/,
  /^vendor\/glib-0\.18\.5\//,
  /^scripts\/verify-vendored-glib\.sh$/,
  /^src-tauri\/(?:Cargo\.toml|app-icon\.svg$|binaries\/|build\.rs|capabilities\/|icons\/|src\/|tauri\.conf\.json$)/,
  /^bootstrap\//,
  /^engines\/catalog\.json$/,
  /^engines\/campaigns\/october-2026\.json$/,
  /^docs\/research\/(?:augustus-single-destination-profile\.json|patches\/augustus-0\.14\.29-machine-json\.patch)$/,
  /^mappings\/control-mappings\.json$/,
  /^schemas\/master-framework-report\.schema\.json$/,
  /^runtime\/managed-egress-gateway\.json$/,
];

const ENGINE_PATHS = [
  /^scripts\/ci\/engine-launcher-tests\.sh$/,
  /^scripts\/engine-image-replacement\.mjs$/,
  /^scripts\/select-local-engine-publication\.mjs$/,
  /^scripts\/semgrep-native-publication-contract\.mjs$/,
  // Engine evidence and catalog validation read the shared publication origins.
  /^scripts\/publication-origins\.(?:mjs|d\.mts)$/,
  /^engines\//,
  /^tests\/engines\//,
  /^scripts\/(?:validate-engine-|prowler-catalog-contract\.mjs$|prepare-offline-engine-data\.mjs$|lock-upstreams\.mjs$|engine-image-evidence\.mjs$|generate-oci-layout-fixture\.mjs$)/,
  /^\.github\/actions\/engine-image-evidence(?:\/|$)/,
  /^\.github\/workflows\/(?:engine-image|engine-images|managed-egress-gateway-image)[^/]*\.ya?ml$/,
  /^\.gitattributes$/,
];

const FRAMEWORK_PATHS = [
  /^mappings\/(?:control-mappings(?:\.schema)?\.json$|vendor\/aidefend(?:\/|$))/,
  /^scripts\/validate-aidefend-snapshot\.mjs$/,
  /^schemas\/master-framework-report\.schema\.json$/,
  /^src-tauri\/src\/exporters\/framework_report\.rs$/,
];

const RELEASE_CONTRACT_PATHS = [
  /^Cargo\.(?:toml|lock)$/,
  /^vendor\/glib-0\.18\.5\//,
  /^scripts\/verify-vendored-glib\.sh$/,
  /^scripts\/release\//,
  // Sidecar release builds read RECIPE and collectInputManifest from these skill modules.
  /^scripts\/skill\/(?:bootstrap-core|input-manifest)\.mjs$/,
  // The runtime archive packer checks its output with the bootstrap's archive reader.
  /^scripts\/skill\/release-bundle\.mjs$/,
  /^tests\/release\//,
  /^docs\/incident-pack\.(?:js|json)$/,
  /^\.github\/workflows\/engine-images-local-k8s\.yml$/,
  /^scripts\/semgrep-native-publication-contract\.mjs$/,
  /^(?:tests\/usability\/|scripts\/validate-usability-evidence\.mjs$|docs\/usability\/session-evidence\.schema\.json$)/,
  // Release scripts and tests read the shared publication origins.
  /^scripts\/publication-origins\.(?:mjs|d\.mts)$/,
  /^\.github\/workflows\/(?:release|promote-release|windows-external-evidence)\.ya?ml$/,
  /^docs\/release\/[^/]+\.schema\.json$/,
  /^runtime\//,
  /^schemas\/master-framework-report\.schema\.json$/,
  /^src-tauri\/(?:Cargo\.toml|tauri\.conf\.json)$/,
  /^src-tauri\/src\/exporters\/framework_report\.rs$/,
  /^src-tauri\/windows\//,
];

const WINDOWS_RUNTIME_PATHS = [
  /^Cargo\.(?:toml|lock)$/,
  /^runtime\/(?:managed-egress-gateway\.json$|managed-runtime\.schema\.json$|upstreams\.lock\.json$|vendor-managed-runtime\.mjs$)/,
  /^src-tauri\/windows\//,
  /^src-tauri\/binaries\//,
  /^src-tauri\/(?:Cargo\.toml|app-icon\.svg$|build\.rs|icons\/|tauri\.conf\.json$)/,
  /^src-tauri\/src\/(?:lib\.rs$|startup_failure\.rs$|bootstrap\.rs$|bootstrap\/|container_runtime\.rs$|export_identity\.rs$|gateway_release\.rs$|managed_network\.rs$|managed_runtime\.rs$|nsis_recovery\.rs$|product_uninstall\.rs$|publication_origins\.rs$|runtime\.rs$|runtime_health_monitor\.rs$|windows_job_spawn\.rs$|bin\/(?:bootstrap_broker|cli|egress_gateway)\.rs$)/,
  /^scripts\/release\/(?:build-sidecar|stage-sidecar|generate-runtime-evidence|runtime-archive|validate-windows-nsis-template|windows-nsis-[^/]+-evidence)\.mjs$/,
  /^scripts\/release\/qualify-windows[^/]*\.ps1$/,
  /^scripts\/skill\/release-bundle\.mjs$/,
];

// Core/runtime source changes still compile the desktop and test its trust
// boundaries. Only installer inputs need to produce an NSIS package.
const WINDOWS_INSTALLER_PATHS = [
  /^src-tauri\/windows\//,
  /^src-tauri\/(?:Cargo\.toml$|tauri\.conf\.json$|app-icon\.svg$|icons\/|binaries\/)/,
  /^runtime\/vendor-managed-runtime\.mjs$/,
  /^scripts\/release\/(?:build-sidecar|stage-sidecar|validate-windows-nsis-template|windows-nsis-[^/]+-evidence)\.mjs$/,
  /^scripts\/release\/qualify-windows[^/]*\.ps1$/,
];

const DOCUMENTATION_PATHS = [
  /^docs\//,
  /^(?:README(?:\.[^/]+)?|CONTRIBUTING|CONTRIBUTORS|CODE_OF_CONDUCT|SECURITY|THIRD_PARTY)\.md$/,
  /^\.github\/(?:ISSUE_TEMPLATE|PULL_REQUEST_TEMPLATE)(?:\/|\.)/,
];

// Prompt/skill edits run the inexpensive contract lane. They do not rebuild
// native core artifacts or invoke any installer job.
const SKILL_BOOTSTRAP_PATHS = [
  /^scripts\/ci\/verify-hosted-macos\.mjs$/,
  // The skill suite imports the synthetic host setup refusal contract.
  /^tests\/acceptance\/cloudflare-host\//,
  // The skill bootstrap test imports the release runtime archive packer.
  /^scripts\/release\/runtime-archive\.mjs$/,
  /^skills\//,
  /^\.(?:claude|codex)\/skills\/ai-security-scanner\//,
  /^scripts\/skill\//,
  /^tests\/skill\//,
  /^providers\//,
  /^scripts\/ci\/skill-bootstrap-smoke\.mjs$/,
  /^scripts\/ci\/skill-runtime-smoke\.py$/,
  /^scripts\/ci\/initialize-windows-toolchain\.ps1$/,
  /^docs\/skill-bootstrap\.md$/,
];

const SKILL_NATIVE_PATHS = [
  /^providers\/cloudflare\/(?:validate-document\.cjs$|upstream\/(?:LICENSE$|skills\/security-audit\/(?:report-schema\.json|validate-(?:findings|coverage-ledger)\.cjs)$))/,
  /^tests\/fixtures\/cloudflare\//,
  /^scripts\/skill\/(?!sync-skill\.mjs$)/,
  /^tests\/skill\/(?!sync-skill\.test\.mjs$)/,
  /^scripts\/ci\/skill-bootstrap-smoke\.mjs$/,
  /^scripts\/ci\/initialize-windows-toolchain\.ps1$/,
];

const SHARED_NODE_FILES = new Set(["package.json", "package-lock.json"]);

const CI_RESULT_LANES = Object.freeze([
  Object.freeze({ label: "Frontend", expected: "FRONTEND_EXPECTED", result: "FRONTEND_RESULT" }),
  Object.freeze({ label: "Engine admission", expected: "ENGINE_EXPECTED", result: "ENGINE_RESULT" }),
  Object.freeze({ label: "Engine launcher tests", expected: "ENGINE_LAUNCHERS_EXPECTED", result: "ENGINE_LAUNCHERS_RESULT" }),
  Object.freeze({ label: "Framework mapping", expected: "FRAMEWORK_EXPECTED", result: "FRAMEWORK_RESULT" }),
  Object.freeze({ label: "Release contract", expected: "RELEASE_EXPECTED", result: "RELEASE_RESULT" }),
  Object.freeze({ label: "Rust core", expected: "RUST_EXPECTED", result: "RUST_RESULT" }),
  Object.freeze({ label: "Windows managed runtime", expected: "WINDOWS_EXPECTED", result: "WINDOWS_RESULT" }),
  Object.freeze({ label: "Desktop Linux", expected: "DESKTOP_EXPECTED", result: "DESKTOP_RESULT" }),
  Object.freeze({ label: "Skill bootstrap contracts", expected: "SKILL_BOOTSTRAP_EXPECTED", result: "SKILL_BOOTSTRAP_RESULT" }),
  Object.freeze({ label: "Skill native core", expected: "SKILL_NATIVE_EXPECTED", result: "SKILL_NATIVE_RESULT" }),
]);

function matchesAny(path, patterns) {
  return patterns.some((pattern) => pattern.test(path));
}

function normalizePath(value) {
  return value.replaceAll("\\", "/").replace(/^\.\//, "");
}

export function classifyChangedPaths(inputPaths) {
  const paths = [...new Set(inputPaths.map(normalizePath).filter(Boolean))].sort();
  const sharedNodeChanged = paths.some((path) => SHARED_NODE_FILES.has(path));

  const frontend = sharedNodeChanged || paths.some((path) => matchesAny(path, FRONTEND_PATHS));
  const rustCore = paths.some((path) => matchesAny(path, RUST_PATHS));
  const desktop = sharedNodeChanged || paths.some((path) => matchesAny(path, DESKTOP_PATHS));
  const engine = sharedNodeChanged || paths.some((path) => matchesAny(path, ENGINE_PATHS));
  const framework = sharedNodeChanged || paths.some((path) => matchesAny(path, FRAMEWORK_PATHS));
  const releaseContract = sharedNodeChanged || paths.some((path) => matchesAny(path, RELEASE_CONTRACT_PATHS));
  const windowsInstaller = sharedNodeChanged || paths.some((path) => matchesAny(path, WINDOWS_INSTALLER_PATHS));
  const windowsRuntime = windowsInstaller || paths.some((path) => matchesAny(path, WINDOWS_RUNTIME_PATHS));
  const skillBootstrap = paths.some((path) => matchesAny(path, SKILL_BOOTSTRAP_PATHS));
  const skillNative = rustCore || paths.some((path) => matchesAny(path, SKILL_NATIVE_PATHS));
  const docsOnly = paths.length > 0 && paths.every((path) => matchesAny(path, DOCUMENTATION_PATHS)) &&
    !frontend && !rustCore && !desktop && !engine && !framework && !releaseContract && !windowsRuntime &&
    !skillBootstrap && !skillNative;

  return {
    changed_path_count: paths.length,
    docs_only: docsOnly,
    frontend,
    rust_core: rustCore,
    desktop,
    engine,
    framework,
    release_contract: releaseContract,
    windows_runtime: windowsRuntime,
    windows_installer: windowsInstaller,
    skill_bootstrap: skillBootstrap,
    skill_native: skillNative,
  };
}

export function classifyAllBoundaries() {
  return {
    changed_path_count: 0,
    docs_only: false,
    frontend: true,
    rust_core: true,
    desktop: true,
    engine: true,
    framework: true,
    release_contract: true,
    windows_runtime: true,
    windows_installer: true,
    skill_bootstrap: true,
    skill_native: true,
  };
}

export function githubOutputLines(classification) {
  return Object.entries(classification).map(([key, value]) => `${key}=${value}`);
}

export function ciBoundaryResultErrors(changesResult, lanes) {
  if (changesResult !== "success") {
    return [`Changed-boundary classification did not complete successfully (${changesResult || "missing"}).`];
  }

  const errors = [];
  for (const { label, expected, result } of lanes) {
    if (expected === "true") {
      if (result !== "success") errors.push(`${label} was scheduled but finished as ${result || "missing"}.`);
    } else if (expected === "false") {
      if (result !== "skipped") errors.push(`${label} was not scheduled but finished as ${result || "missing"}.`);
    } else {
      errors.push(`${label} has an invalid classifier output: ${expected || "missing"}.`);
    }
  }
  return errors;
}

function verifyCiResultFromEnvironment(environment) {
  const lanes = CI_RESULT_LANES.map(({ label, expected, result }) => ({
    label,
    expected: environment[expected] ?? "",
    result: environment[result] ?? "",
  }));
  return ciBoundaryResultErrors(environment.CHANGES_RESULT ?? "", lanes);
}

function readChangedPaths(arguments_) {
  const bytes = readFileSync(0);
  if (arguments_.includes("--nul")) {
    return bytes.toString("utf8").split("\0");
  }
  return bytes.toString("utf8").split(/\r?\n/);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const arguments_ = process.argv.slice(2);
  if (arguments_.includes("--verify-results")) {
    const errors = verifyCiResultFromEnvironment(process.env);
    if (errors.length > 0) {
      for (const error of errors) process.stderr.write(`::error::${error}\n`);
      process.exitCode = 1;
    } else {
      process.stdout.write("Every scheduled CI boundary completed successfully.\n");
    }
  } else {
    const classification = arguments_.includes("--all")
      ? classifyAllBoundaries()
      : classifyChangedPaths(readChangedPaths(arguments_));
    process.stdout.write(`${githubOutputLines(classification).join("\n")}\n`);
    process.stderr.write(`CI path classification: ${JSON.stringify(classification)}\n`);
  }
}
