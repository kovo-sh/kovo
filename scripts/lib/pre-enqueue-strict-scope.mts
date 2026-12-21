/**
 * The merge gate's strict-scope phase (`scripts/lib/gate-strict-scope.sh`: check-strict-scope.ts strict + scripts
 * lanes, then check-no-new-mjs.mts) on a pre-enqueue merged tree or a worker checkout. ONE implementation: the gate
 * sources that file and launches `strict_scope_job`; here its standalone entry runs the same job, launched beside the
 * static ratchet lanes (pre-enqueue-static-ratchets.mts) and settled through the same FIFO.
 *
 * Skip rule = the gate's (worker-gate.sh): run when the gate plan's `runStrictScope` holds on a non-docs lane (the
 * caller decides from `--print-plan`; no plan runs it, fail closed) AND the tree ships the entry. A clean PASS is
 * memoized per (tree, base, toolchain): check-no-new-mjs reads the base ref's baseline (`KOVO_GATE_BASE_REF`).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { MemoCheck } from './gate-memo.mts'
import {
  conclusive,
  gateVerdict,
  inconclusive,
  type InfraVerdict,
  STATIC_CHECK_EXITS,
} from './merge-infra-verdict.mts'
import type { StaticCheckSpec } from './static-check-specs.mts'

/** The gate's strict-scope file; run directly (`bash <entry>`, cwd = checkout root) it is the standalone phase. */
export const STRICT_SCOPE_ENTRY = 'scripts/lib/gate-strict-scope.sh'
/** worker-gate.sh's phase label for the strict-scope lane. */
export const STRICT_SCOPE_SPEC: StaticCheckSpec = Object.freeze({
  label:
    'scoped strict typecheck ratchet (check-strict-scope.ts strict + scripts lanes / check-no-new-mjs.mts)',
  script: STRICT_SCOPE_ENTRY,
  args: [],
})
export const STRICT_SCOPE_MEMO: MemoCheck = Object.freeze({
  id: `strict-scope:${STRICT_SCOPE_ENTRY}`,
  scope: 'base',
})
/** The phase runs two registry-sized checks in sequence (the derived settle deadline counts each as one unit). */
export const STRICT_SCOPE_CHECK_UNITS = 2

/** Does checkout `wt` ship the phase? The gate launches it only then (and when its plan's `runStrictScope` holds). */
export const strictScopeShipped = (wt: string): boolean => existsSync(join(wt, STRICT_SCOPE_ENTRY))

/** The `bash <entry>` argv of the standalone phase. */
export const strictScopeArgv = (): string[] => ['bash', STRICT_SCOPE_ENTRY]

const readText = (p: string) => (existsSync(p) ? readFileSync(p, 'utf8') : null)

/**
 * The verdict of one finished standalone launch in `dir` (`out.log`, `err.log`, `rc`): no failure on exit 0, the
 * phase's own output (stderr first: the checks print their `FAIL` rows there) on exit 1, inconclusive otherwise.
 */
export function settleStrictScope(
  dir: string,
): InfraVerdict<Array<{ spec: StaticCheckSpec; output: string }>> {
  const text = readText(join(dir, 'rc'))?.trim() ?? ''
  const output = ['err.log', 'out.log'].map(f => readText(join(dir, f)) ?? '').join('\n')
  const label = `strict-scope phase (${STRICT_SCOPE_ENTRY})`
  if (!/^\d+$/.test(text)) return inconclusive('no_verdict', `${label}: unreadable exit status`)
  const verdict = gateVerdict(Number(text), label, STATIC_CHECK_EXITS)
  if (verdict.kind === 'inconclusive') return verdict
  return conclusive(verdict.value === 'fail' ? [{ spec: STRICT_SCOPE_SPEC, output }] : [])
}
