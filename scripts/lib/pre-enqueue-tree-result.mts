import type { preEnqueueTscSkip } from './incremental-tsc.mts'
import { gateVerdict, inconclusive, type InfraVerdict } from './merge-infra-verdict.mts'
import type { PreEnqueueFailReason, PreEnqueueResult } from './pre-enqueue-check.mts'
import { parsePhaseMs } from './pre-enqueue-phase-ms.mts'
import { preEnqueueOutputTail } from './pre-enqueue-tree-check.mts'

export const RESULT_MARKER = 'PRE_ENQUEUE_RESULT '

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
  const exit = gateVerdict(status, label, code => {
    const line = output.split('\n').findLast(l => l.startsWith(RESULT_MARKER))
    const result = line ? parseTreeResult(line.slice(RESULT_MARKER.length)) : null
    return result?.ok === (code === 0) ? result : null
  })
  if (exit.kind === 'conclusive') return exit
  const detail = exit.fault === 'no_verdict' ? `${label} (exit ${status})` : exit.detail
  return inconclusive(exit.fault, `${detail}: ${preEnqueueOutputTail(output, 8)}`)
}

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
