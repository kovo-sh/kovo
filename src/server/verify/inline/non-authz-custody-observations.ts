/**
 * Host observations the non-authz custody adapters (`non-authz-dispatch.ts`) forward into the untouched kernel:
 *
 *   serial_twin_race  per-twin fresh-state custody + numeric conserved-state readbacks read from HOST-recorded
 *                     readback exchanges that strictly bracket their batch (never worker-supplied numbers) and all
 *                     target one resource (`raceReadbackTargetIdentity`, each twin's own token abstracted).
 *
 * Nothing here decides a verdict: missing or malformed host evidence stays absent so the kernel rejects fail-closed.
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../kernel/support/host-order.ts'
import type { HostSpanStamp } from '../../kernel/support/host-order.ts'
import type { TranscriptStore, VerifyTranscriptRecord } from '../../verify-claims.ts'
import { raceReadbackTargetIdentity } from './race-twin-request-identity.ts'

// ===== serial_twin_race: fresh-state custody + conserved-state readbacks =====

/** One twin batch's host state custody: the fresh state instance it ran against and its bracketing readbacks. */
export interface RaceTwinStateCustody {
  /** Host-recorded identifier of the freshly reset state instance this batch ran against. */
  readonly freshStateId: string
  /** Wire value of that fresh state the twin's requests may carry (minted canary plaintext / adopted value). */
  readonly freshStateToken: string
  /** Host `GET` readback exchange recorded strictly before the batch (`beforeRead`). */
  readonly beforeReadId: string
  /** Host `GET` readback exchange recorded strictly after the batch (`afterRead`). */
  readonly afterReadId: string
}

/**
 * Race state custody. `shared_state`: the serial twin replayed against the state the burst already mutated (no
 * reset), so both batches honestly carry ONE state id and no readbacks (kernel: `serial_not_fresh_state`).
 * `fresh_twins`: each twin ran on its own fresh state; `statePath` locates the conserved number in each readback.
 */
export type RaceStateCustody =
  | { readonly kind: 'shared_state' }
  | {
      readonly kind: 'fresh_twins'
      readonly statePath: readonly string[]
      readonly parallel: RaceTwinStateCustody
      readonly serial: RaceTwinStateCustody
    }

/** Kernel `RaceBatch` state fields for one twin. */
export interface RaceBatchState {
  readonly freshStateId: string
  readonly stateBefore: number | null
  readonly stateAfter: number | null
}

function numberAtPath(json: unknown, path: readonly string[]): number | null {
  let cur: unknown = json
  for (const seg of path) {
    if (typeof seg !== 'string') return null
    if (Array.isArray(cur)) {
      const i = Number(seg)
      cur = /^\d+$/.test(seg) && Number.isSafeInteger(i) ? cur[i] : undefined
    } else if (cur !== null && typeof cur === 'object' && Object.hasOwn(cur, seg)) {
      cur = (cur as Record<string, unknown>)[seg]
    } else return null
  }
  return typeof cur === 'number' && Number.isFinite(cur) ? cur : null
}

/** One recorded exchange as a host-order arm: its host clock span (`startedAt` .. `startedAt + durationMs`). */
interface ReadbackArm {
  readonly span: HostSpanStamp
  readonly seq: number
}
const readbackArmOf = (r: VerifyTranscriptRecord): ReadbackArm => ({
  span: hostSpanOf(r.startedAt, r.startedAt + r.durationMs),
  seq: r.seq,
})
/** Completion order must agree with the host spans (a skewed span contradicting it fails closed). */
const completedBefore = (a: ReadbackArm, b: ReadbackArm): boolean => a.seq < b.seq

/**
 * Numeric conserved state of one host readback, or `null` (fail closed) unless it is a recorded 2xx `GET` on the
 * batch origin that lies strictly before (`before`) / after (`after`) every batch exchange in causal host order: a
 * `before` readback completed before any batch exchange was sent, an `after` readback was sent only after every batch
 * exchange completed. A readback whose host span straddles any batch arm (completion order alone would miss it), or a
 * malformed / missing span, never brackets.
 */
function readbackValue(
  transcript: TranscriptStore,
  readId: string,
  path: readonly string[],
  side: 'before' | 'after',
  batchIds: readonly string[],
): number | null {
  const rec = transcript.get(readId)
  const batch = batchIds.map(id => transcript.get(id))
  if (!rec?.request || !rec.response || batch.length === 0 || batchIds.includes(readId)) return null
  if (rec.request.method.toUpperCase() !== 'GET') return null
  if (rec.response.status < 200 || rec.response.status >= 300) return null
  if (batch.some(b => b?.request?.origin !== rec.request?.origin)) return null
  const read = readbackArmOf(rec)
  const bracketed = batch.every(b => {
    if (!b) return false
    const arm = readbackArmOf(b)
    return side === 'before'
      ? strictlyBeforeByHostOrder(read, arm, completedBefore)
      : strictlyBeforeByHostOrder(arm, read, completedBefore)
  })
  return bracketed
    ? numberAtPath(safeJsonParse<unknown>(transcript.body(readId) ?? '', undefined), path)
    : null
}

/**
 * No uncited write lands inside a twin's readback window: every recorded state-changing exchange (any origin, any
 * path; a record without a request counts as one) other than the twin's own batch arms completed before `beforeRead`
 * was sent or was sent after `afterRead` completed. A write straddling or inside the window could move the conserved
 * state itself (inflating the twin's delta), so the window forwards no readbacks and the kernel rejects fail-closed.
 */
function readbackWindowQuiescent(
  transcript: TranscriptStore,
  twin: RaceTwinStateCustody,
  batchIds: readonly string[],
): boolean {
  const [before, after] = [transcript.get(twin.beforeReadId), transcript.get(twin.afterReadId)]
  if (!before || !after) return false
  const [open, close] = [readbackArmOf(before), readbackArmOf(after)]
  const cited = new Set([twin.beforeReadId, twin.afterReadId, ...batchIds])
  return transcript.list().every(r => {
    if (cited.has(r.exchangeId) || !isStateChangingMethod(r.request?.method)) return true
    const arm = readbackArmOf(r)
    return (
      strictlyBeforeByHostOrder(arm, open, completedBefore) ||
      strictlyBeforeByHostOrder(close, arm, completedBefore)
    )
  })
}

/**
 * Every bracketing readback of both fresh twins targets one resource: a twin's before and after readbacks name the
 * same object, and both twins read the same resource modulo their own fresh-state token. An unbound readback (another
 * object, the other twin's object, incomplete custody) forwards no state, so the kernel rejects fail-closed.
 */
function readbacksBound(
  transcript: TranscriptStore,
  custody: Extract<RaceStateCustody, { kind: 'fresh_twins' }>,
): boolean {
  const ids = [custody.parallel, custody.serial].flatMap(twin =>
    [twin.beforeReadId, twin.afterReadId].map(id =>
      raceReadbackTargetIdentity(transcript, id, twin.freshStateToken),
    ),
  )
  return ids[0] !== null && ids.every(id => id === ids[0])
}

/** Kernel state fields of one twin batch from its host custody (`sharedStateId` for `shared_state`). */
export function raceBatchStateOf(
  transcript: TranscriptStore,
  custody: RaceStateCustody,
  side: 'parallel' | 'serial',
  sharedStateId: string,
  batchIds: readonly string[],
): RaceBatchState {
  if (custody.kind === 'shared_state') {
    return { freshStateId: sharedStateId, stateBefore: null, stateAfter: null }
  }
  const twin = custody[side]
  if (
    !readbacksBound(transcript, custody) ||
    !readbackWindowQuiescent(transcript, twin, batchIds)
  ) {
    return { freshStateId: twin.freshStateId, stateBefore: null, stateAfter: null }
  }
  return {
    freshStateId: twin.freshStateId,
    stateBefore: readbackValue(
      transcript,
      twin.beforeReadId,
      custody.statePath,
      'before',
      batchIds,
    ),
    stateAfter: readbackValue(transcript, twin.afterReadId, custody.statePath, 'after', batchIds),
  }
}
