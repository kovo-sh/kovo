/**
 * The fast tests of a check, the same for the check before queueing (`pre-enqueue-test-scope.mts`) and the merge check
 * (`worker-gate.sh`, every diff but a docs-only one): the tests near the change, picked by `test-impact.ts`, plus every
 * changed test file the picker's list of fast tests does not hold (a browser suite below `tests/ui/`).
 *
 * This module adds what needs Git: an edited or deleted kernel test picks the kernel tests, as a kernel file does, while a
 * brand-new one is just a changed test. An error runs every fast test.
 *
 * Only the choice of fast tests is made here: static checks, typecheck, strict-scope and unwired run in full. Workers'
 * `--preflight` and gate shards never come here (`worker-gate.sh` has its own plan for them).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import { inBaseTree } from './test-impact-parity-routes.ts'
import { computeImpactedTests, KERNEL_MANIFEST, type ImpactOptions } from './test-impact.ts'

export type GateTestSelection =
  | {
      readonly kind: 'graph'
      readonly reason: string
      readonly selectedTests: string[]
      readonly fastTestCount: number
    }
  | { readonly kind: 'full'; readonly reason: string }

const KERNEL_NAME_RE = /(?:^|[/-])kernel(?:[./-]|$)/
const TEST_FILE_RE = /^tests\/.+\.test\.ts$/

/** A changed test's text in the working tree, the base, HEAD and the index (where it exists). */
function testVersions(root: string, file: string, baseRef: string): string[] {
  const out = existsSync(join(root, file)) ? [readFileSync(join(root, file), 'utf8')] : []
  for (const rev of [`${baseRef}:${file}`, `HEAD:${file}`, `:${file}`]) {
    try {
      out.push(
        execFileSync('git', ['show', rev], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }),
      )
    } catch {
      // Absent in that tree/index: nothing to inspect there.
    }
  }
  return out
}

/** The first changed test that is a kernel test by name or tag, in any version, and no new file. */
const editedKernelTest = (
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
): string | undefined =>
  changedFiles.find(
    f =>
      TEST_FILE_RE.test(f) &&
      (isKernelOrCriticalTestFile(f) ||
        KERNEL_NAME_RE.test(f) ||
        testVersions(root, f, baseRef).some(text => parseTestFileTags(text).kernel)) &&
      inBaseTree(root, f, baseRef) !== false,
  )

/**
 * The fast tests to run in the checkout `root` for `changedFiles`, diffed against `baseRef`, or FULL with the reason. Never
 * throws. `graphs`: the memo of `root`'s unchanged tree, shared with the caller's other questions about it.
 */
export function selectGateTests(
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
  opts: Pick<ImpactOptions, 'env' | 'graphs'> = {},
): GateTestSelection {
  try {
    loadKernelManifestStrict(root, { manifestPath: KERNEL_MANIFEST })
    const impact = computeImpactedTests(root, changedFiles, {
      ...opts,
      changeBase: { kind: 'git', ref: baseRef },
      editedKernelTest: editedKernelTest(root, changedFiles, baseRef),
    })
    if (impact.mode === 'full') return { kind: 'full', reason: impact.reason }
    const picked = new Set(impact.selectedTests)
    const others = changedFiles.filter(
      f =>
        TEST_FILE_RE.test(f) &&
        !picked.has(f) &&
        lstatSync(join(root, f), { throwIfNoEntry: false })?.isFile(),
    )
    return {
      kind: 'graph',
      reason:
        impact.reason +
        (others.length > 0 ? `; changed suites outside the fast list: ${others.join(', ')}` : ''),
      selectedTests: [...picked, ...others].sort(),
      fastTestCount: impact.fastTestCount,
    }
  } catch (err) {
    return {
      kind: 'full',
      reason: `test selection error (fail-closed): ${(err as Error)?.message ?? err}`,
    }
  }
}
