/**
 * Merge-gate fast-suite selection over the reverse import graph (MERGE-SPEEDUP-5).
 *
 * `worker-gate.sh` sends a MERGE gate's (KOVO_MERGE_STREAM_BASE set; base + batch candidate diff) code diff here
 * instead of straight to the full lane. Selection is `scripts/lib/test-impact.ts` and inherits all of its fail-closed
 * rules: the always-on kernel spine + cassette replay always run, opaque dependencies are selected, and any kernel /
 * storage / boundary / scripts / config / deleted / non-code path, scan error, or a closure above its ratio returns
 * FULL. On top of that, every path the gate already protects stays on the full lane, as before:
 *   - a changed kernel-named, kernel-critical, or kernel-tagged test (working tree, index, or base version);
 *   - the caller's own protected set (config files, classifier files, non-regular entries), checked before calling.
 * Workers' `--preflight`, gate shards, and non-merge gates never come here (worker-gate's own plan decides that).
 * Only fast-suite selection changes: static checks, typecheck, strict-scope, and unwired still run in full.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import { computeImpactedTests } from './test-impact.ts'

export type MergeGraphSelection =
  | {
      readonly kind: 'graph'
      readonly reason: string
      readonly selectedTests: string[]
      readonly fastTestCount: number
    }
  | { readonly kind: 'full'; readonly reason: string }

const KERNEL_NAME_RE = /(?:^|[/-])kernel(?:[./-]|$)/

function testVersions(root: string, file: string, baseRef: string): string[] {
  const out: string[] = []
  if (existsSync(join(root, file))) out.push(readFileSync(join(root, file), 'utf8'))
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

/** Graph-scoped fast suites for a merge gate's changed files, or FULL with the reason. Never throws. */
export function selectMergeGateTests(
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
): MergeGraphSelection {
  try {
    for (const file of changedFiles) {
      if (!file.startsWith('tests/') || !file.endsWith('.test.ts')) continue
      if (isKernelOrCriticalTestFile(file) || KERNEL_NAME_RE.test(file)) {
        return { kind: 'full', reason: `touches protected test: ${file}` }
      }
      if (testVersions(root, file, baseRef).some(src => parseTestFileTags(src).kernel)) {
        return { kind: 'full', reason: `touches kernel-tagged test: ${file}` }
      }
    }
    const impact = computeImpactedTests(root, changedFiles)
    if (impact.mode !== 'scoped')
      return { kind: 'full', reason: `graph selector: ${impact.reason}` }
    return {
      kind: 'graph',
      reason: impact.reason,
      selectedTests: impact.selectedTests,
      fastTestCount: impact.fastTestCount,
    }
  } catch (err) {
    return {
      kind: 'full',
      reason: `graph selection error (fail-closed): ${(err as Error)?.message ?? err}`,
    }
  }
}
