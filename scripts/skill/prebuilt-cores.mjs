// Public v0.7.1 CLI bytes verified against the published checksums, release verifier and provenance statements.
// Source and asset evidence: docs/release/v0.7.1-publication.json.
export const PREBUILT_CORES = Object.freeze([
  Object.freeze({
    product_version: '0.7.1',
    input_sha256: 'cda6cc848bbde9ff20b15343078bf3ec0605241735ec605a4249b3c9367ea54a',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'linux',
    targets: Object.freeze({ x64: 'x86_64-unknown-linux-gnu' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.7.1/ai-security-scanner-cli-0.7.1-linux-x86_64',
      bytes: 40262840, sha256: '29843b295b3b68be0e30e27fc6323d083bda1de60d017e730ebbe113ca10022e',
    }),
  }),
  Object.freeze({
    product_version: '0.7.1',
    input_sha256: 'cda6cc848bbde9ff20b15343078bf3ec0605241735ec605a4249b3c9367ea54a',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'darwin',
    targets: Object.freeze({ x64: 'x86_64-apple-darwin', arm64: 'aarch64-apple-darwin' }),
    features: Object.freeze(['cli']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.7.1/ai-security-scanner-cli-0.7.1-macos-universal',
      bytes: 70910032, sha256: '3e22c95c6d2ed8c3be2f71a30d0e663f7a5fd037e58c2ef8e3c51a860e0abc17',
    }),
  }),
  Object.freeze({
    product_version: '0.7.1',
    input_sha256: 'cda6cc848bbde9ff20b15343078bf3ec0605241735ec605a4249b3c9367ea54a',
    recipe: 'skill-bootstrap-v1',
    rust_version: '1.98.0',
    platform: 'win32',
    targets: Object.freeze({ x64: 'x86_64-pc-windows-msvc' }),
    features: Object.freeze(['cli', 'installer-runtime-cache']),
    release_source: Object.freeze({
      url: 'https://github.com/TED-H-com/ai-security-scanner/releases/download/v0.7.1/ai-security-scanner-cli-0.7.1-windows-x86_64.exe',
      bytes: 35290112, sha256: '987915c285b531edf0dc4837a374c5119aa9aef30df5fb768d82c45a453d96fd',
    }),
  }),
]);
