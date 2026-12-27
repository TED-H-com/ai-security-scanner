// Public v0.9.1 CLI bytes verified against the published checksums, release verifier and provenance signatures.
// Source and asset evidence: docs/release/v0.9.1-publication.json.
export const PREBUILT_CORES = Object.freeze([
  Object.freeze({
    product_version: '0.9.1',
    input_sha256: 'edf390068b1cc8d12f02938cd6518a4a0424b803e99389116909553719e70daf',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'linux',
    targets: Object.freeze({ x64: 'x86_64-unknown-linux-gnu' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.1/ai-security-scanner-cli-0.9.1-linux-x86_64',
      bytes: 40676120, sha256: '04fd0bc6a046e5b15edb11167db878cb64b82b70091b10b7c865711d8c9554cc',
    }),
  }),
  Object.freeze({
    product_version: '0.9.1',
    input_sha256: 'edf390068b1cc8d12f02938cd6518a4a0424b803e99389116909553719e70daf',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'darwin',
    targets: Object.freeze({ x64: 'x86_64-apple-darwin', arm64: 'aarch64-apple-darwin' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.1/ai-security-scanner-cli-0.9.1-macos-universal',
      bytes: 71548528, sha256: '27ab1803be5a6032584f6018b79aa08d52def89c8660259c03cee724627ab1d1',
    }),
  }),
  Object.freeze({
    product_version: '0.9.1',
    input_sha256: 'edf390068b1cc8d12f02938cd6518a4a0424b803e99389116909553719e70daf',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'win32',
    targets: Object.freeze({ x64: 'x86_64-pc-windows-msvc' }),
    features: Object.freeze(['cli', 'installer-runtime-cache']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.9.1/ai-security-scanner-cli-0.9.1-windows-x86_64.exe',
      bytes: 35716096, sha256: '711291589d04e65792245deb350abfdc910ff3ddf8f4d311dc7fd50377fae20b',
    }),
  }),
]);
