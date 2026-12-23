// Public v0.8.0 CLI bytes verified against the published checksums, release verifier and provenance signatures.
// Source and asset evidence: docs/release/v0.8.0-publication.json.
export const PREBUILT_CORES = Object.freeze([
  Object.freeze({
    product_version: '0.8.0',
    input_sha256: '6034a1fcf84b49052d58089d455fcddde60c1534b2a7e2bce41a74e3534261d2',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'linux',
    targets: Object.freeze({ x64: 'x86_64-unknown-linux-gnu' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.8.0/ai-security-scanner-cli-0.8.0-linux-x86_64',
      bytes: 40487688, sha256: 'bcf8fa41c9b97163da4ccb0e5ea9b1efbabc750f338b84cb38fdf22293153f82',
    }),
  }),
  Object.freeze({
    product_version: '0.8.0',
    input_sha256: '6034a1fcf84b49052d58089d455fcddde60c1534b2a7e2bce41a74e3534261d2',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'darwin',
    targets: Object.freeze({ x64: 'x86_64-apple-darwin', arm64: 'aarch64-apple-darwin' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.8.0/ai-security-scanner-cli-0.8.0-macos-universal',
      bytes: 70686848, sha256: 'cc07b6fd943078e46da30f6eb64585d6c189d68b990494dfad9a9005866a22ec',
    }),
  }),
  Object.freeze({
    product_version: '0.8.0',
    input_sha256: '6034a1fcf84b49052d58089d455fcddde60c1534b2a7e2bce41a74e3534261d2',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'win32',
    targets: Object.freeze({ x64: 'x86_64-pc-windows-msvc' }),
    features: Object.freeze(['cli', 'installer-runtime-cache']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.8.0/ai-security-scanner-cli-0.8.0-windows-x86_64.exe',
      bytes: 35379712, sha256: '98c99b21d4f8882f3b1d8e1a61a035a8530b77a8ff4ebe0697450e6982c9557d',
    }),
  }),
]);
