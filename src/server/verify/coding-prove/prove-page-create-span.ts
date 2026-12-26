/**
 * The owner-create DB span (`prove-db-create-bracket.ts`) on the live page path (`layer: verify`): a browser form create
 * answered by a redirect naming no id is the typical silent create, so a page hop opens and lands the round's span
 * exactly as a `kovo.http` hop does.
 *   - {@link openPageCreateSpan}: last before the page hop's send tick (Hook 1), an owner create's keyed pre read, or a
 *     candidate probe's `sPreProbe` of each landed span (a safe navigation included), kept until the hop commits;
 *   - {@link queuePageCreateLanding}: a page hop's ledger commit is synchronous (Chromium is fulfilled right after it),
 *     so the post-create reads start at once and are queued on the round;
 *   - {@link drainPageCreateLanding}: every later hop of the round (page or `kovo.http`, safe reads included) awaits the
 *     queue before anything of it reaches the wire, and settlement awaits it before it claims a span. So no round hop
 *     is dispatched inside a queued read and no probe is sent while the create is still landing.
 * The pre-send hook and the commit share no hop object, so a commit takes the LATEST kept read of its own request (sender,
 * method, URL, body) that ended before its send tick. Every rule on what the span binds is the kernel's.
 */
import {
  bracketDbCreatePreWindow,
  sealDbCreateBracketOnArrival,
  type CreateProbeRead,
  type DbCreateProbeLeg,
} from './prove-db-create-bracket.ts'
import { boundSnapshotPort, snapshotPortOn } from './prove-db-universe-port.ts'
import type { HopDial } from './prove-fork-universe.ts'
import { roundHostOrder } from './prove-host-order.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** A round's queued post-create reads, in commit order (round-scoped: they die with their `RoundState`). */
const QUEUED_LANDINGS = new WeakMap<RoundState, Promise<void>>()

/** A page hop's `sPreProbe` reads between its pre-send hook and its commit, and the request they were read for. */
export interface PageProbeRead {
  readonly persona: string
  readonly method: string
  readonly href: string
  readonly body: string
  readonly reads: readonly [CreateProbeRead, ...CreateProbeRead[]]
}

/** A page hop's pre-wire leg: an owner plant write opens its create span; a candidate probe's reads are kept. */
export async function openPageCreateSpan(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<void> {
  // An unbound round holds no DB ledger reads.
  if (snapshotPortOn(core, state, dial) === null) return
  const leg = await bracketDbCreatePreWindow(core, state, hop, signal, plant, dial)
  if (leg.kind === 'none') return
  const [first, ...rest] = leg.reads
  if (first === undefined) return
  const { persona, method, resolvedHref: href, resolvedBody: body = '' } = hop
  state.dbRowSnapshots.creates.pageProbes.add({
    persona,
    method,
    href,
    body,
    reads: [first, ...rest],
  })
}

/** The committed hop's kept reads, taken once (module doc; none: the hop was no candidate). */
function takePageProbeLeg(state: RoundState, recorded: RecordedProveExchange): DbCreateProbeLeg {
  const { pageProbes } = state.dbRowSnapshots.creates
  const sent = roundHostOrder(state, recorded.exchangeId).sentOrder
  const href = new URL(recorded.pathAndQuery, recorded.origin).href
  const kept = [...pageProbes].findLast(
    p =>
      p.persona === recorded.actorPersona &&
      p.method === recorded.method &&
      new URL(p.href).href.split('#')[0] === href &&
      p.body === (recorded.requestBody ?? '') &&
      sent !== null &&
      p.reads.every(r => r.sPreProbe.ticks.end < sent),
  )
  if (kept === undefined) return { kind: 'none' }
  pageProbes.delete(kept)
  return { kind: 'candidate', reads: kept.reads }
}

/** A committed page hop that may land a create or seal its probe's span: start (or chain) the reads it needs. */
export function queuePageCreateLanding(
  core: ProveHostCore,
  state: RoundState,
  recorded: RecordedProveExchange,
): void {
  if (boundSnapshotPort(core, state) === null) return
  const leg = takePageProbeLeg(state, recorded)
  const awaiting = [...state.dbRowSnapshots.creates.spans.values()].some(
    b => b.kind === 'awaiting_create',
  )
  if (!awaiting && leg.kind === 'none') return
  const signal = effectiveRoundSignal(state.signal)
  const hop = { role: undefined, leg }
  const land = (): Promise<void> => sealDbCreateBracketOnArrival(core, state, hop, signal, recorded)
  const prior = QUEUED_LANDINGS.get(state)
  const landing = prior === undefined ? land() : prior.then(land)
  QUEUED_LANDINGS.set(state, landing)
  // Observed here only so a failure waits for its drain (which rethrows it) instead of an unhandled rejection.
  landing.catch(() => undefined)
}

/** Await every queued post-create read of the round (a landing queued meanwhile included); a failed one rethrows. */
export async function drainPageCreateLanding(state: RoundState): Promise<void> {
  for (;;) {
    const landing = QUEUED_LANDINGS.get(state)
    if (landing === undefined) return
    try {
      await landing
    } finally {
      if (QUEUED_LANDINGS.get(state) === landing) QUEUED_LANDINGS.delete(state)
    }
  }
}
