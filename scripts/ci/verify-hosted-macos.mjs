import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

export function isAppleHvUnavailable(receipt, hvSupport) {
  if (hvSupport !== 'false' || receipt?.platform !== 'darwin' || receipt.arch !== 'arm64'
      || receipt.completed !== false || receipt.steps?.length !== 2) return false;
  const [build, preparation] = receipt.steps;
  const image = preparation.images?.[0];
  return build.name === 'build-core' && build.exit_code === 0 && build.core_source === 'local_build'
    && preparation.name === 'prepare-scan' && preparation.exit_code === 4
    && preparation.error === 'runtime_preparation_failed' && preparation.ready === false
    && preparation.runtime_unavailable_reason === 'managed_runtime_unavailable'
    && preparation.images?.length === 1 && image?.status === 'failed'
    && image.error?.includes('managed runtime machine start failed with status exit status: 125: Error: vfkit exited unexpectedly with exit code 1)') === true;
}

if (import.meta.main) {
  const receipt = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  const hvSupport = execFileSync('/usr/bin/swift', [
    '-e', 'import Virtualization; print(VZVirtualMachine.isSupported)',
  ], { encoding: 'utf8', timeout: 60_000 }).trim();
  if (process.platform !== 'darwin' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted'
      || receipt.revision !== process.env.GITHUB_SHA || !isAppleHvUnavailable(receipt, hvSupport)) {
    throw new Error('Native acceptance failed outside the known hosted AppleHV limitation. See the retained evidence.');
  }
  console.log('::warning::AppleHV unavailable on this hosted Mac. Real scan incomplete. Running fixture checks separately.');
}
