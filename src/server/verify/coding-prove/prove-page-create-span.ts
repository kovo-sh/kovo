/**
 * The owner-create DB span (`prove-db-create-bracket.ts`) on the live page path (`layer: verify`): a browser form create
 * answered by a redirect naming no id is the typical silent create, so a page hop opens and lands the round's span
 * exactly as a `kovo.http` hop does.
 *   - {@link openPageCreateSpan}: the keyed pre read, last before the page hop's send tick (Hook 1);
 *   - {@link queuePageCreateLanding}: a page hop's ledger commit is synchronous (Chromium is fulfilled right after it),
 *     so the post-create reads start at once and are queued on the round;
 *   - {@link drainPageCreateLanding}: every later hop of the round (page or `kovo.http`, safe reads included) awaits the
 *     queue before anything of it reaches the wire, and settlement awaits it before it claims a span. So no round hop
 *     is dispatched inside a queued read and no probe is sent while the create is still landing.
 * A page hop is never a candidate probe of the landed span: no `sPreProbe` leg travels from Hook 1 to its commit, so its
 * claim stays unbound (fail closed), as before. Every rule on what the span binds is the kernel's.
 */
import {
  bracketDbCreatePreWindow,
  sealDbCreateBracketOnArrival,
} from './prove-db-create-bracket.ts'
import { boundSnapshotPort, snapshotPortOn } from './prove-db-universe-port.ts'
import type { HopDial } from './prove-fork-universe.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { PreProbeHop } from './choreography/control-arm-builders.ts'
import type { HopPlantProvenance } from './prove-quiet-window.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** A round's queued post-create reads, in commit order (round-scoped: they die with their `RoundState`). */
const QUEUED_LANDINGS = new WeakMap<RoundState, Promise<void>>()

/** A page hop's pre-wire leg: a fresh owner plant write opens the round's create span; any other hop reads nothing. */
export async function openPageCreateSpan(
  core: ProveHostCore,
  state: RoundState,
  hop: PreProbeHop,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<void> {
  // An unbound round holds no DB ledger reads; a landed span reads a page hop nothing (module doc).
  if (snapshotPortOn(core, state, dial) === null) return
  if (state.dbRowSnapshots.createBracket?.kind === 'created') return
  await bracketDbCreatePreWindow(core, state, hop, signal, plant, dial)
}

/** A committed page hop while the round awaits its create: start (or chain) the post-create reads it may land. */
export function queuePageCreateLanding(
  core: ProveHostCore,
  state: RoundState,
  recorded: RecordedProveExchange,
): void {
  if (boundSnapshotPort(core, state) === null) return
  if (state.dbRowSnapshots.createBracket?.kind !== 'awaiting_create') return
  const signal = effectiveRoundSignal(state.signal)
  const hop = { role: undefined, leg: { kind: 'none' } } as const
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
