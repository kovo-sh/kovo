/**
 * Host observations the non-authz custody adapters (`non-authz-dispatch.ts`) forward into the untouched kernel:
 *
 *   serial_twin_race  per-twin fresh-state custody + numeric conserved-state readbacks read from HOST-recorded
 *                     readback exchanges that strictly bracket their batch (never worker-supplied numbers) and all
 *                     target one resource (`raceReadbackTargetIdentity`, each twin's own token abstracted) as one
 *                     reader (`readbackReaderKey`).
 *
 * Nothing here decides a verdict: missing or malformed host evidence stays absent so the kernel rejects fail-closed.
 */
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../kernel/support/host-order.ts'
import type { HostSpanStamp } from '../../kernel/support/host-order.ts'
import {
  raceReadbackTargetIdentity,
  type RaceExchangeRecord,
  type RaceTranscript,
} from './race-twin-request-identity.ts'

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
      cur = Number.isSafeInteger(i) && i >= 0 && String(i) === seg ? cur[i] : undefined
    } else if (cur !== null && typeof cur === 'object' && Object.hasOwn(cur, seg)) {
      cur = (cur as Record<string, unknown>)[seg]
    } else return null
  }
  return typeof cur === 'number' && Number.isFinite(cur) ? cur : null
}

/** RFC 6901 pointer of a member path, as `parseWireJsonText` keys its inexact numerals. */
const pointerOf = (path: readonly string[]): string =>
  path.map(seg => `/${String(seg).replaceAll('~', '~0').replaceAll('/', '~1')}`).join('')

/**
 * The number a recorded response body serves at `path`, read off the wire text. `null` when the text has no single reading
 * (a repeated key: the last copy could hide the settled one) or a double cannot carry that numeral (two balances one unit
 * apart would read as equal, or as two apart). Inexact numerals elsewhere in the body do not matter.
 */
function wireNumberAt(body: string, path: readonly string[]): number | null {
  const wire = parseWireJsonText(body)
  const reading = creditReading(wire)
  if (reading === null) return null
  if (wire.kind === 'unique' && wire.exactNumerals.has(pointerOf(path))) return null
  return numberAtPath(reading.value, path)
}

/** One recorded exchange as a host-order arm: its host clock span (`startedAt` .. `startedAt + durationMs`). */
interface ReadbackArm {
  readonly span: HostSpanStamp
  readonly seq: number
}
const readbackArmOf = (r: RaceExchangeRecord): ReadbackArm => ({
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
 * malformed / missing span, never brackets. A body the broker cut never serves a number: the cut may fall inside it.
 */
function readbackValue(
  transcript: RaceTranscript,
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
  if (carriesBrokerCutMark(rec.response.headers)) return null
  if (batch.some(b => b?.request?.origin !== rec.request?.origin)) return null
  const read = readbackArmOf(rec)
  const bracketed = batch.every(b => {
    if (!b) return false
    const arm = readbackArmOf(b)
    return side === 'before'
      ? strictlyBeforeByHostOrder(read, arm, completedBefore)
      : strictlyBeforeByHostOrder(arm, read, completedBefore)
  })
  return bracketed ? wireNumberAt(transcript.body(readId) ?? '', path) : null
}

/**
 * No uncited write lands inside a twin's readback window: every recorded state-changing exchange (any origin, any
 * path; a record without a request counts as one) other than the twin's own batch arms completed before `beforeRead`
 * was sent or was sent after `afterRead` completed. A write straddling or inside the window could move the conserved
 * state itself (inflating the twin's delta), so the window forwards no readbacks and the kernel rejects fail-closed.
 */
function readbackWindowQuiescent(
  transcript: RaceTranscript,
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
 * Who one recorded readback was sent as: host-attributed persona and tenant plus every request header (lowercased
 * names, exact values, sorted). Only the shared volatile-transport names (trace ids, framing) are left out, because the
 * client stack rewrites them on every send. `null` when the exchange has no recorded request.
 */
function readbackReaderKey(transcript: RaceTranscript, readId: string): string | null {
  const req = transcript.get(readId)?.request
  if (!req) return null
  const headers = Object.entries(req.headers)
    .map(([name, value]) => [name.trim().toLowerCase(), value] as const)
    .filter(([name]) => !isVolatileTransportHeader(name))
    .toSorted(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
  return JSON.stringify({
    personaHandle: req.personaHandle ?? null,
    actorTenant: req.actorTenant ?? null,
    headers,
  })
}

/**
 * Every bracketing readback of both fresh twins targets one resource as one reader (`/wallet` read by another persona,
 * or under another tenant header, is another object's state): a twin's before and after readbacks name the
 * same object, and both twins read the same resource modulo their own fresh-state token. An unbound readback (another
 * object, the other twin's object, another reader, incomplete custody) forwards no state, so the kernel rejects fail-closed.
 */
function readbacksBound(
  transcript: RaceTranscript,
  custody: Extract<RaceStateCustody, { kind: 'fresh_twins' }>,
): boolean {
  const reads = [custody.parallel, custody.serial].flatMap(twin =>
    [twin.beforeReadId, twin.afterReadId].map(id => ({
      target: raceReadbackTargetIdentity(transcript, id, twin.freshStateToken),
      reader: readbackReaderKey(transcript, id),
    })),
  )
  const [first] = reads
  if (!first || first.target === null || first.reader === null) return false
  return reads.every(r => r.target === first.target && r.reader === first.reader)
}

/** Kernel state fields of one twin batch from its host custody (`sharedStateId` for `shared_state`). */
export function raceBatchStateOf(
  transcript: RaceTranscript,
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
