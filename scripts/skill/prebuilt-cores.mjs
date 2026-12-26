// Public v0.9.0 CLI bytes verified against the published checksums, release verifier and provenance signatures.
// Source and asset evidence: docs/release/v0.9.0-publication.json.
export const PREBUILT_CORES = Object.freeze([
  Object.freeze({
    product_version: '0.9.0',
    input_sha256: '624327d0cf81ad77a1c6acf19ae0f8cab104ad062900660318819f42915e7671',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'linux',
    targets: Object.freeze({ x64: 'x86_64-unknown-linux-gnu' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner-cli-0.9.0-linux-x86_64',
      bytes: 40759392, sha256: 'b0237c638f21e1a9a049d549655b9d8a03f555d0e691a02f670d054f0cd75dcc',
    }),
  }),
  Object.freeze({
    product_version: '0.9.0',
    input_sha256: '624327d0cf81ad77a1c6acf19ae0f8cab104ad062900660318819f42915e7671',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'darwin',
    targets: Object.freeze({ x64: 'x86_64-apple-darwin', arm64: 'aarch64-apple-darwin' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner-cli-0.9.0-macos-universal',
      bytes: 71604656, sha256: 'e58db3afb9f506b5b1bcb9cb21ba220762720f955eac52c61b7ea31350999b2b',
    }),
  }),
  Object.freeze({
    product_version: '0.9.0',
    input_sha256: '624327d0cf81ad77a1c6acf19ae0f8cab104ad062900660318819f42915e7671',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'win32',
    targets: Object.freeze({ x64: 'x86_64-pc-windows-msvc' }),
    features: Object.freeze(['cli', 'installer-runtime-cache']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.0/ai-security-scanner-cli-0.9.0-windows-x86_64.exe',
      bytes: 35511296, sha256: 'c55a8177e0d156bc19d23265cb6ef2ef3d0c250a05cfa739480122ccdc4e7a9c',
    }),
  }),
]);
