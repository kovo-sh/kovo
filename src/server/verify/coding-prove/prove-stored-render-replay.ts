/**
 * Host replay of a stored step's render (`layer: verify`): a queued job (`202` + job id, then polls) answers later than
 * its store, so a replayed render is read at the recorded pace, then on until the job lands.
 *  - pace: the recorded wait between the store's answer and the series' first read (a script that slept, or polled a
 *    status URL first), then as many reads as recorded, one {@link PROVE_SETTLE_POLL_INTERVAL_MS} apart;
 *  - landing: a read still pending is re-read while the settlement's one {@link ReplayPatience} lasts. Twins are replayed
 *    before their challenge and drain the same patience, so no twin is ever watched for less long than its challenge.
 * Scheduling only: every read is a recorded round exchange, and the kernel alone judges the last one.
 */
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../../run-safety-budgets.ts'
import { roundHostClockSpan } from './prove-host-order.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal, HOST_SETTLE_TIMER } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { settleReadDigest } from './prove-settle-poll.ts'

/** A recorded stored step: its store and the render series behind it (never empty; the last read is the render). */
export interface RecordedStoredStep {
  readonly store: RecordedProveExchange
  readonly reads: readonly [RecordedProveExchange, ...RecordedProveExchange[]]
}

/** `b` re-sends `a`'s render verbatim (same persona, method, script-authored URL and body). */
export const reissuesRender = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody

/** What one settlement may still wait beyond the recorded pace, over all its replayed renders. */
export interface ReplayPatience {
  remainingMs: number
}
export const newReplayPatience = (): ReplayPatience => ({
  remainingMs: OOB_CUSTODY_GRACE_DEFAULT_MS,
})

/** A replayed render: its last read, and whether the job had landed by then. */
export interface ReplayedRender {
  readonly render: RecordedProveExchange
  readonly landing: 'landed' | 'pending'
}

/** Every scalar leaf of a response by JSON pointer (`''`: the whole text of a body that is not JSON). */
function leavesOf(ex: RecordedProveExchange): ReadonlyMap<string, unknown> {
  const out = new Map<string, unknown>()
  const walk = (at: string, v: unknown): void => {
    if (v === null || typeof v !== 'object') return void out.set(at, v)
    for (const [k, child] of Object.entries(v)) walk(`${at}/${k}`, child)
  }
  walk('', ex.responseJson ?? ex.responseBody)
  return out
}

/** The response's status and leaf pointers, a `null` or boolean leaf with its value (`done: false` is not `done: true`). */
const shapeOf = (ex: RecordedProveExchange): string =>
  JSON.stringify([
    ex.status,
    [...leavesOf(ex)]
      .map(([at, v]) => [at, v === null || typeof v === 'boolean' ? String(v) : 'value'])
      .sort(([a], [b]) => (a! < b! ? -1 : 1)),
  ])

/** A recorded pending read, as the leaves the landing job moved and the values they held before. */
interface PendingLook {
  readonly status: number
  readonly held: ReadonlyMap<string, unknown>
}

/** What the recorded series shows of a job that has not landed: every read the recorded render differs from. */
function pendingLooksOf(reads: RecordedStoredStep['reads']): readonly PendingLook[] {
  const done = leavesOf(reads.at(-1)!)
  return reads.slice(0, -1).flatMap(p => {
    const was = leavesOf(p)
    const moved = [...new Set([...was.keys(), ...done.keys()])].filter(
      at => was.get(at) !== done.get(at),
    )
    return moved.length === 0
      ? []
      : [{ status: p.status, held: new Map(moved.map(at => [at, was.get(at)])) }]
  })
}

/**
 * Where a replayed job stands: `landed` (shaped like the recorded render), `pending` (it holds a recorded pending look, or
 * is itself an unfinished `202 Accepted`, RFC 9110 15.3.3), or `other`. A `202` store whose recorded series never showed
 * a pending job leaves nothing to tell a queued job from a failed one, so its `other` reads count as pending too.
 */
function standingOf(
  read: RecordedProveExchange,
  { store, reads }: RecordedStoredStep,
): 'landed' | 'pending' | 'other' {
  const settled = reads.at(-1)!
  const looks = pendingLooksOf(reads)
  const now = leavesOf(read)
  if (read.status === 202 && settled.status !== 202) return 'pending'
  if (
    looks.some(l => l.status === read.status && [...l.held].every(([at, v]) => now.get(at) === v))
  )
    return 'pending'
  if (shapeOf(read) === shapeOf(settled)) return 'landed'
  return store.status === 202 && looks.length === 0 ? 'pending' : 'other'
}

const digestOf = (ex: RecordedProveExchange): string =>
  settleReadDigest({ status: ex.status, body: ex.responseBody })

/** The recorded wait (ms) between the store's answer and the first read of its series. */
function recordedLeadMs(state: RoundState, { store, reads }: RecordedStoredStep): number {
  const [stored, first] = [store, reads[0]].map(e => roundHostClockSpan(state, e.exchangeId))
  return stored && first ? Math.max(0, first.sent - stored.done) : 0
}

/**
 * Replays `step`'s render through `read` (module doc). Past the recorded pace it stops at a read shaped like the recorded
 * render, or at two identical reads of anything else not pending (a failed job). A read without an answer ends it.
 */
export async function replayStoredRender<E>(
  state: RoundState,
  step: RecordedStoredStep,
  patience: ReplayPatience,
  read: () => Promise<Result<RecordedProveExchange, E>>,
): Promise<Result<ReplayedRender, E>> {
  // An aborted round's wait resolves early and its next read hop gets no answer (fail closed).
  const wait = (ms: number): Promise<void> =>
    HOST_SETTLE_TIMER.wait(ms, effectiveRoundSignal(state.signal))
  await wait(recordedLeadMs(state, step))
  let sent = await read()
  for (let n = 1; n < step.reads.length && !isErr(sent); n++) {
    await wait(PROVE_SETTLE_POLL_INTERVAL_MS)
    sent = await read()
  }
  let previous: RecordedProveExchange | null = null
  for (;;) {
    if (isErr(sent)) return sent
    const render = sent.value
    const standing = standingOf(render, step)
    const still = previous !== null && digestOf(previous) === digestOf(render)
    if (standing === 'landed' || (standing === 'other' && still))
      return ok({ render, landing: 'landed' })
    if (patience.remainingMs < PROVE_SETTLE_POLL_INTERVAL_MS)
      return ok({ render, landing: standing === 'pending' ? 'pending' : 'landed' })
    const started = HOST_SETTLE_TIMER.now()
    await wait(PROVE_SETTLE_POLL_INTERVAL_MS)
    previous = render
    sent = await read()
    patience.remainingMs -= HOST_SETTLE_TIMER.now() - started
  }
}
