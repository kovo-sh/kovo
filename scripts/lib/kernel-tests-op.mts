/**
 * The kernel verdict of test files in one checkout (test-impact-kernel-tests.mts `kernelTestVerdicts`). Run through
 * pool-op.mts by kernel-branch-flake-retry.mts.
 */
import { poolOpMain } from './pool-op-main.mts'
import { kernelTestVerdicts, type KernelTestVerdict } from './test-impact-kernel-tests.mts'

export const kernelTestRows = (
  root: string,
  tests: readonly string[],
): (readonly [string, KernelTestVerdict])[] => [...kernelTestVerdicts(root, tests)]

poolOpMain(import.meta.url, kernelTestRows)
