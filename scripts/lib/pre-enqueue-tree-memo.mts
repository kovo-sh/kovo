/**
 * `checkMergedTree` behind the content-addressed gate typecheck memo (`openGateMemo` + `GATE_TSC_MEMO`, the exact
 * check the merge gate consults: tsc clean AND within the check-tsc-budget ceilings; the static ratchets memoize per
 * check).
 *
 * Every half that typechecks consults the memo: the unsharded check AND shard 1's `--checks-only` half
 * (`shard: { kind: 'tsc-and-tests' }`, pre-enqueue-shard-run.mts overlap), so a sharded check hits on exactly the
 * same (tree, base, toolchain) key as an unsharded one. Only a test-only shard (`shard: 'tests'`) never opens it: it
 * runs no typecheck to skip or to record.
 *
 * A memo hit runs the static ratchets here, then only the test half (`shard: 'tests'`): `tsc: 'memo-hit'`. A miss runs
 * the full check and records a clean `tsc: 'ok'` pass (a FAIL or a skipped typecheck is never recorded).
 *
 * On a host whose registry parks `local` (pre-enqueue-static-ratchets `localHeavyDeferral`: no placed pool node, the
 * pool-off override stripped) nothing runs: the check is `inconclusive('setup')`, which the scratch caller defers to
 * the merge gate. A pool node's tree mode (`KOVO_POOL_REMOTE=1`) is unchanged.
 */
import { spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { preEnqueueCommand } from './gate-batch-dispatch.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { conclusive, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import type { PreEnqueueDeps, PreEnqueueResult, PreEnqueueStats } from './pre-enqueue-check.mts'
import { addPhaseMs } from './pre-enqueue-phase-ms.mts'
import {
  localHeavyDeferral,
  startPreEnqueueStaticRatchets,
} from './pre-enqueue-static-ratchets.mts'
import { GATE_TSC_MEMO, openGateMemo } from './gate-memo.mts'
import {
  checkMergedTree,
  cleanTwinFuzz,
  gateLane,
  proofGtReplay,
} from './pre-enqueue-tree-check.mts'

type Stats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats
type TreeDeps = Parameters<typeof checkMergedTree>[3]
/** The memo's collaborators (production: the real memo, tree check and ratchets). */
interface TreeMemoSeams {
  readonly open: typeof openGateMemo
  readonly check: typeof checkMergedTree
  readonly statics: typeof startPreEnqueueStaticRatchets
}
const SEAMS: TreeMemoSeams = {
  open: openGateMemo,
  check: checkMergedTree,
  statics: startPreEnqueueStaticRatchets,
}

const require = createRequire(import.meta.url)
/**
 * The merged tree's test scope (pre-enqueue-test-scope.mts), loaded where a tree is checked: selecting tests parses the
 * tree, and a host that only places the check has no parser (pre-enqueue-check.mts defers there before it gets here).
 */
export const treeScope = (): typeof import('./pre-enqueue-test-scope.mts') =>
  require('./pre-enqueue-test-scope.mts')

export function memoCheckMergedTree(
  wt: string,
  prep: { main: string; changedFiles: readonly string[] },
  stats: Stats,
  deps: TreeDeps,
  seams: TreeMemoSeams = SEAMS,
): InfraVerdict<PreEnqueueResult> {
  const parked = localHeavyDeferral('pre-enqueue merged-tree check', deps.env ?? process.env)
  if (parked) return inconclusive('setup', parked)
  const memo = deps.shard === 'tests' ? null : seams.open(wt, prep.main, deps.env ?? process.env)
  if (!memo?.hit(GATE_TSC_MEMO)) {
    const r = seams.check(wt, prep, stats, deps)
    if (r.kind === 'conclusive' && r.value.ok && r.value.tsc === 'ok') memo?.pass(GATE_TSC_MEMO)
    return r
  }
  const { NODE_TEST_CONTEXT: _parent, ...env } = ensureKovoTmpEnv(deps.env ?? process.env)
  const spawn = deps.spawnSync ?? (spawnSync as NonNullable<PreEnqueueDeps['spawnSync']>)
  const staticStart = performance.now()
  const run = preEnqueueCommand(wt, env, spawn)
  // The gate plan's strict-scope skip rule, as in checkMergedTree (no plan runs it: fail closed); read only when due.
  const strictScope = () => gateLane(prep.main, run)?.runStrictScope ?? true
  const statics = seams.statics(wt, prep.main, env, run, { strictScope })
  if (statics.kind === 'inconclusive') return statics
  const settled = statics.value?.settle() ?? conclusive(null)
  if (settled.kind === 'inconclusive') return settled
  if (settled.value) return conclusive({ ok: false, ...settled.value, ...stats(0, 0, 'static') })
  const staticMs = Math.round(performance.now() - staticStart)
  // A memo hit skips the typecheck, never the kernel-lane Proof-GT replay (the cassettes may have moved) or fuzz.
  const replay = proofGtReplay(wt, prep, env, spawn, stats)
  if (replay) return replay
  const fuzz = cleanTwinFuzz(wt, prep, env, spawn, deps.git, stats)
  if (fuzz) return fuzz
  const r = seams.check(wt, prep, stats, { ...deps, shard: 'tests' })
  if (r.kind !== 'conclusive' || !r.value.ok) return r
  const { phasesMs } = r.value
  const phases = phasesMs ? { phasesMs: addPhaseMs(phasesMs, { static: staticMs }) } : {}
  return conclusive({ ...r.value, tsc: 'memo-hit', ...phases })
}
