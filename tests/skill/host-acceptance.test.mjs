import assert from 'node:assert/strict';
import test from 'node:test';
import { isAppleHvUnavailable } from '../../scripts/ci/verify-hosted-macos.mjs';

const preparation = {
  name: 'prepare-scan', exit_code: 4, error: 'runtime_preparation_failed',
  ready: false, runtime_unavailable_reason: 'managed_runtime_unavailable',
  images: [{ status: 'failed', error: 'managed runtime machine start failed with status exit status: 125: Error: vfkit exited unexpectedly with exit code 1)' }],
};

function receipt(overrides = {}) {
  return {
    platform: 'darwin', arch: 'arm64', completed: false,
    steps: [{ name: 'build-core', exit_code: 0, core_source: 'local_build' }, { ...preparation, ...overrides }],
  };
}

test('only a hosted Mac without hypervisor support can record the known AppleHV startup failure', () => {
  assert.equal(isAppleHvUnavailable(receipt(), 'false'), true);
  for (const value of ['true', '0', '', undefined]) assert.equal(isAppleHvUnavailable(receipt(), value), false);
  for (const change of [
    { exit_code: 1 }, { error: 'tool_timeout' }, { name: 'scan' }, { ready: true },
    { images: [] }, { images: [{ status: 'failed', error: 'image checksum mismatch' }] },
    { images: [...preparation.images, { status: 'failed', error: 'unrelated failure' }] },
  ]) assert.equal(isAppleHvUnavailable(receipt(change), 'false'), false);
  for (const change of [
    { platform: 'win32' }, { completed: true }, { steps: [] },
    { steps: [preparation] }, { steps: [...receipt().steps, { name: 'snapshot', exit_code: 1 }] },
  ]) assert.equal(isAppleHvUnavailable({ ...receipt(), ...change }, 'false'), false);
});
