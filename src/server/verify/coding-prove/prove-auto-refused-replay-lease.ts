/**
 * The host's write-quiesce lease around the auto refused-then-done active replay window (`layer: verify`; host
 * scheduling only, the untouched kernel still judges `foreign_mutations_in_window` from the run fact log).
 *
 * Before the first replay send, the round session takes the run barrier's standard `exclusive_prove` hold on every
 * origin a replayed refusal targets (the shared `roundQuiesceHoldOf` primitive: the acquisition waits, bounded by the
 * barrier's wait ceiling and `signal`, until foreign in-flight mutations drain), so a sibling worker's mutation on that
 * origin parks until the window closes instead of landing inside `[beforePeerRead .. anonReadback]`. Every replay hop
 * re-enters the hold through the session's lease token (`roundHopQuiesceOf`), so the replay never waits on itself; a
 * foreign read still passes (an `exclusive_prove` hold excludes mutations only). Origins are acquired in sorted order
 * (one global order; an origin's lease spans its state plane domain). `release` closes ONLY the holds this replay opened: a proof round's own pre-existing hold stays
 * with the round (released at round end), and an explore session's lease map is dropped once empty.
 */
import type { ProveHostCore } from './prove-host-core.ts'
import { roundQuiesceHoldOf, settleRoundLease } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

/** The replay window's lease: `held` (release in `finally`) or the barrier's refusal code (no replay is sent). */
export type ReplayQuiesceLease =
  | { readonly kind: 'held'; readonly release: () => void }
  | { readonly kind: 'refused'; readonly code: string }

type LeaseRound = Pick<RoundState, 'session' | 'clock' | 'caller'>
type HoldEntry = ProveHostCore['roundLeases'] extends Map<string, Map<string, infer H>> ? H : never

/** Acquire the replay window's exclusive hold on each of `origins` (approved scope only) for `round`'s session. */
export async function acquireReplayQuiesceLease(
  core: ProveHostCore,
  round: LeaseRound,
  origins: ReadonlySet<string>,
  signal: AbortSignal,
): Promise<ReplayQuiesceLease> {
  const owned: (readonly [origin: string, entry: HoldEntry])[] = []
  const release = () => releaseOwned(core, round.session, owned)
  // W0-M2b: one acquisition may open every origin of its plane domain; the replay owns each entry it opened.
  const preHeld = new Set(core.roundLeases.get(round.session)?.values() ?? [])
  const own = () => {
    for (const [o, entry] of core.roundLeases.get(round.session) ?? [])
      if (!preHeld.has(entry) && !owned.some(([, e]) => e === entry)) owned.push([o, entry])
  }
  for (const origin of [...origins].filter(o => core.allowedOrigins.has(o)).sort()) {
    try {
      await roundQuiesceHoldOf(core, round, origin, signal, 'exclusive_prove')
    } catch (err) {
      own()
      release()
      const raw = (err as { code?: unknown } | null)?.code
      return { kind: 'refused', code: typeof raw === 'string' ? raw : 'error' }
    }
    own()
  }
  if (owned.length > 0) core.onCounter?.('coding_prove.quiesce.replay_lease_held', owned.length)
  return { kind: 'held', release }
}

/** Release each hold the replay opened that is still the session's entry (a throttle yield may have released it). */
function releaseOwned(
  core: ProveHostCore,
  session: string,
  owned: readonly (readonly [string, HoldEntry])[],
): void {
  const origins = core.roundLeases.get(session)
  for (const [origin, entry] of owned) {
    if (origins?.get(origin) !== entry) continue
    origins.delete(origin)
    if (entry.settled !== null) settleRoundLease(core, entry.settled)
    else
      void entry.pending.then(
        token => settleRoundLease(core, token),
        () => core.onCounter?.('coding_prove.quiesce.lease_unacquired'),
      )
  }
  if (origins?.size === 0) core.roundLeases.delete(session)
  if (owned.length > 0) core.onCounter?.('coding_prove.quiesce.replay_lease_released', owned.length)
}
