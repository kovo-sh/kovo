/**
 * `KOVO_REQUIRE_BROWSER_TESTS=1` in scripts/run-fast-tests.sh: this run has a browser, so a case that skips because there is
 * none fails its file. It is for a browser what `KOVO_REQUIRE_DOCKER_TESTS` and `KOVO_REQUIRE_KVM_TESTS` are for an engine and
 * a virtual machine, but the tests need not read it: the runner sees every skipped case and its reason. Without the variable
 * a skip stays a skip.
 */
import type { ParsedTapCase } from '../runtime-profile.ts'

/** Every test that skips for want of a browser names it in its reason: "no Playwright Chromium on this node: ...". */
const NAMES_A_BROWSER = /\b(?:chromium|playwright|browser)\b/i

/** The cases of one file that skipped for want of a browser, as failures that say so. */
export function missingBrowserFailures(
  cases: readonly ParsedTapCase[],
  file: string,
): ParsedTapCase[] {
  return cases
    .filter(c => c.status === 'skipped' && NAMES_A_BROWSER.test(c.skipReason))
    .map(c => ({
      ...c,
      status: 'fail',
      failureType: 'browserMissing',
      location: c.location || file,
      error: `skipped for want of a browser, but KOVO_REQUIRE_BROWSER_TESTS=1 says there is one: ${c.skipReason}`,
    }))
}
