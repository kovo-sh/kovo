import type { SpawnSyncReturns } from 'node:child_process'
import { createRequire } from 'node:module'
import { parseShardTestList } from './gate-batch-dispatch.mts'
import type { preEnqueueTscSkip } from './incremental-tsc.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import {
  conclusive,
  gateVerdict,
  inconclusive,
  type InfraVerdict,
  verdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import type {
  PreEnqueueFailReason,
  PreEnqueueResult,
  PreEnqueueStats,
} from './pre-enqueue-check.mts'
import { parsePhaseMs } from './pre-enqueue-phase-ms.mts'
import { slowTestsField } from './pre-enqueue-slow-tests.mts'
import { suiteCasesField } from './tests-only-failures.mts'
import { preEnqueueOutputTail } from './pre-enqueue-tree-check.mts'
import { quoteUntrusted, RESULT_MARKER } from './tests-only-trust.mts'

const { verifyExactCover } = createRequire(import.meta.url)('./remote-sharded-gate.mjs') as {
  verifyExactCover(
    files: readonly string[],
    shards: readonly (readonly string[])[],
  ): { ok: boolean; missing: string[]; duplicated: string[]; extraneous: string[] }
}

export { RESULT_MARKER }
/** `pre-enqueue-check.mts tree`'s exit contract (runPreEnqueueTreeCli): 0 pass, 1 fail; 2 (usage) / 75 name none. */
export const TREE_CLI_EXITS = verdictExits({ 0: 0, 1: 1 })

export const CHECKS_PASSED_MARKER = 'PRE_ENQUEUE_CHECKS_PASSED '
export type CheckedTsc = 'ok' | NonNullable<ReturnType<typeof preEnqueueTscSkip>>

/** A complete line attests the checks performed before the primary's suite runner started. */
export function readChecksPassed(output: string): CheckedTsc | null {
  const lines = output.split('\n')
  lines.pop() // An interrupted stream may end in a partial line.
  const line = lines.findLast(l => l.startsWith(CHECKS_PASSED_MARKER))
  const tsc = line?.slice(CHECKS_PASSED_MARKER.length)
  return tsc === 'ok' || tsc === 'skipped:no-tsconfig' || tsc === 'skipped:tsc-unavailable'
    ? tsc
    : null
}

/** A remote tree receipt is conclusive only when it agrees with the transport exit. */
export function remoteTreeVerdict(
  status: number,
  output: string,
  host: string,
): InfraVerdict<PreEnqueueResult> {
  const label = `pre-enqueue: remote check on ${host} returned no verdict`
  const exit = gateVerdict(
    status,
    label,
    verdictExitsReading(TREE_CLI_EXITS.codes, code => {
      const line = output.split('\n').findLast(l => l.startsWith(RESULT_MARKER))
      const result = line ? parseTreeResult(line.slice(RESULT_MARKER.length)) : null
      return result?.ok === (code === 0) ? result : null
    }),
  )
  if (exit.kind === 'conclusive') return exit
  const detail = exit.fault === 'no_verdict' ? `${label} (exit ${status})` : exit.detail
  return inconclusive(exit.fault, `${detail}: ${preEnqueueOutputTail(output, 8)}`)
}

/**
 * A fanout shard's receipt is a pass only when it attests exactly its handed `files` (`[]` for shard 1's checks half)
 * and, on the checks shard, a typecheck it ran. Each unattested condition names itself after the shared leading text.
 */
export function shardVerdict(
  status: number,
  output: string,
  node: string,
  files: readonly string[],
  testOnly: boolean,
): InfraVerdict<PreEnqueueResult> {
  const result = remoteTreeVerdict(status, output, node)
  if (result.kind === 'inconclusive' || !result.value.ok) return result
  const receipt = result.value
  const unattested = (why: string) =>
    inconclusive(
      'no_verdict',
      `pre-enqueue: shard on ${node} did not attest its complete check: ${why}`,
    )
  if (receipt.skipped) return unattested('skipped')
  if (!testOnly && receipt.tsc === 'skipped:shard') return unattested('tsc_skipped_on_check_shard')
  if (!receipt.ran) return unattested('no_ran_list')
  const cover = verifyExactCover(files, [receipt.ran])
  if (!cover.ok) {
    const extra = [...cover.extraneous, ...cover.duplicated]
    const first = cover.missing[0] ?? extra[0]
    return unattested(
      `cover_mismatch missing=${cover.missing.length} extra=${extra.length} first=${first}`,
    )
  }
  return result
}

/**
 * A tests-only machine's result: its text is quoted, and it warns of no slow file, only of one it could not judge. A file it
 * refuses as too slow has a failed row (pre-enqueue-test-cpu.mts), so a pool node runs and measures it again and decides.
 */
export function fromTestsOnly(r: InfraVerdict<PreEnqueueResult>): InfraVerdict<PreEnqueueResult> {
  if (r.kind === 'inconclusive') return inconclusive(r.fault, quoteUntrusted(r.detail))
  const { slowTests, suites, ...rest } = r.value
  const unjudged = (slowTests ?? []).flatMap(s =>
    s.unjudged === undefined ? [] : [{ ...s, ms: 0, unjudged: quoteUntrusted(s.unjudged) }],
  )
  const rows = suites?.map(s => ({ ...s, reason: quoteUntrusted(s.reason) }))
  return conclusive({ ...rest, ...slowTestsField(unjudged), ...(rows ? { suites: rows } : {}) })
}

/** The files a passing receipt proves; null: it is no pass. */
export const attestedRan = (r: InfraVerdict<PreEnqueueResult>): string[] | null =>
  r.kind === 'conclusive' && r.value.ok ? (r.value.ran ?? []) : null

const FAIL_REASONS: readonly string[] = [
  'tsc',
  'fast-test',
  'conflict',
  'node-runtime',
  'host-deps',
  'contract-change',
  'verdict-flip',
  'provider-secret',
  'unwired',
  'static',
  'parity-pin',
  'proof-gt-replay',
] satisfies PreEnqueueFailReason[]
const isFailReason = (v: unknown): v is PreEnqueueFailReason =>
  typeof v === 'string' && FAIL_REASONS.includes(v)

/** A `tree`-mode result line back into a PreEnqueueResult; null when off-contract (the caller fails closed). */
export function parseTreeResult(text: string): PreEnqueueResult | null {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return null // a torn / non-JSON line is "no verdict": remoteVerdict throws
  }
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  const { elapsedMs, selected, deferredBuild, selection } = o
  if (typeof elapsedMs !== 'number' || typeof selected !== 'number') return null
  if (typeof deferredBuild !== 'number' || typeof selection !== 'string') return null
  // Telemetry only: an older node's receipt without phases parses (its line then omits the phase fields).
  const phasesMs = parsePhaseMs(o.phasesMs)
  const stats = {
    elapsedMs,
    selected,
    deferredBuild,
    selection,
    ...(typeof o.sharded === 'number' ? { sharded: o.sharded } : {}),
    ...(phasesMs ? { phasesMs } : {}),
    ...slowTestsField(o.slowTests),
    ...suiteCasesField(o.suites),
  }
  if (o.ok === true && typeof o.tsc === 'string') {
    const skipped = typeof o.skipped === 'string' ? { skipped: o.skipped } : {}
    // An older node's line without `ran` attests no suite (the merge train then runs its full gate).
    const ran =
      Array.isArray(o.ran) && o.ran.every(t => typeof t === 'string') ? { ran: o.ran } : {}
    return { ok: true, tsc: o.tsc, ...ran, ...skipped, ...stats }
  }
  const { reason, detail, failedFiles, firstError } = o
  if (o.ok !== false || !isFailReason(reason) || typeof detail !== 'string') return null
  if (!Array.isArray(failedFiles) || !failedFiles.every(f => typeof f === 'string')) return null
  if (typeof firstError !== 'string') return null
  return { ok: false, reason, detail, failedFiles, firstError, ...stats }
}

type FanoutStats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats

/** The fanout CLI's reply `r` as the check's result; null: no fanout started. An incomplete reply is no verdict. */
export function fanoutReply(
  r: SpawnSyncReturns<string>,
  stats: FanoutStats,
): InfraVerdict<PreEnqueueResult> | null {
  // The fanout CLI's only reply exit is 0 (its verdict is the stdout JSON); 1 (a rejected run) names none.
  const exit = syncGateVerdict(r, 'pre-enqueue fanout', verdictExits({ 0: 'replied' }))
  if (exit.kind === 'inconclusive') return inconclusive(exit.fault, `${exit.detail}: ${r.stderr}`)
  let outcome: InfraVerdict<{
    plan?: unknown
    result?: Partial<PreEnqueueStats>
  } | null>
  try {
    outcome = JSON.parse(r.stdout) as typeof outcome
  } catch (err) {
    return inconclusive('no_verdict', `pre-enqueue fanout returned invalid JSON: ${String(err)}`)
  }
  if (outcome?.kind === 'inconclusive' && typeof outcome.detail === 'string') return outcome
  if (outcome?.kind !== 'conclusive')
    return inconclusive('no_verdict', 'pre-enqueue fanout returned no outcome')
  if (outcome.value === null) return null
  const plan = outcome.value.plan as { tests?: unknown; selection?: unknown } | null | undefined
  const result = parseTreeResult(JSON.stringify(outcome.value.result))
  // A red checks step may settle the check before there is a plan.
  const tests = plan ? parseShardTestList(JSON.stringify(plan.tests), result?.ok === false) : null
  const { testsBeforePrimaryMs, checksNodeOs, macWaitMs, linuxLeaseMs } = outcome.value.result ?? {}
  if (
    !tests ||
    typeof plan?.selection !== 'string' ||
    !result ||
    !result.sharded ||
    (result.ok && (!result.ran || !verifyExactCover(tests, [result.ran]).ok))
  )
    return inconclusive('no_verdict', 'pre-enqueue fanout returned an incomplete result')
  return conclusive({
    ...result,
    ...stats(tests.length, 0, plan.selection),
    sharded: result.sharded,
    ...(testsBeforePrimaryMs === undefined ? {} : { testsBeforePrimaryMs }),
    ...(checksNodeOs === undefined ? {} : { checksNodeOs }),
    ...(macWaitMs === undefined ? {} : { macWaitMs }),
    ...(linuxLeaseMs === undefined ? {} : { linuxLeaseMs }),
  })
}
