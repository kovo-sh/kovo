/**
 * `kovo.diff`-anchored `temporal_revocation` `same_surface_reuse` host synthesis (`layer: verify`): the host legs a
 * `kovo.diff({ observe, probe })` revocation round leaves to the host, sent BEFORE the pure settlement reads the round
 * (`prove-temporal-revocation-settlement.ts`), which then derives every core arm from wire order alone.
 *
 * Anchors: the call's `probe` is the revocation, its `afterRead` (the `observe` read after the probe) names the
 * replayed surface ({@link temporalDiffAnchorOf}). Two legs, each sent only when the recorded round lacks it:
 *  - Hook 2 `anonControl`: no anonymous read of the replayed surface was recorded, so the host sends its isolated
 *    anonymous replay of the `afterRead` (the planner's `armAnonReplayControl` arm), after it in host order (never straddling the window);
 *  - ordered verbatim replay: `observe` read the replayed surface BEFORE the revocation-effect surface (`[reuse,
 *    effect]`), so the effect's post-revocation read follows the replay; the host re-sends the `afterRead` request
 *    verbatim on the same jar with broker auto re-auth disabled (a re-minted session never answers it), after every
 *    effect read, and that re-send is the round's `postRevokeReplay`.
 * Neither leg is a verdict: the untouched kernel still judges every arm (a host leg the wire refused rejects there).
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isDiffBoundSlot } from './prove-diff.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from './prove-host-dispatch.ts'
import { armAnonReplayControl } from './auto-armer/families/auth-and-controls.ts'
import { ANY_ANON_CONTROL } from './choreography/control-arm-builders.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'

/** The request surface two arms must share (the kernel's same-surface pairs): method, origin and path + query. */
export const temporalSurfaceOf = (e: RecordedProveExchange): string =>
  `${e.method.toUpperCase()} ${e.origin}${e.pathAndQuery}`

/** An exchange a temporal settlement may derive an arm from: untagged, or bound by a `kovo.diff` call. */
export const temporalCausalPoolMember = (e: RecordedProveExchange): boolean =>
  e.roleTag === undefined || isDiffBoundSlot(e.roleTag)

/** The round's one `kovo.diff` revocation anchor: its `probe` and its post-probe `afterRead` (`null`: none, or two). */
export interface TemporalDiffAnchor {
  readonly probe: RecordedProveExchange
  readonly afterRead: RecordedProveExchange
}

export function temporalDiffAnchorOf(
  exchanges: readonly RecordedProveExchange[],
): TemporalDiffAnchor | null {
  const probes = exchanges.filter(e => e.roleTag === 'probe')
  const after = exchanges.filter(e => e.roleTag === 'afterRead')
  if (probes.length !== 1 || after.length !== 1) return null
  const [probe, afterRead] = [probes[0]!, after[0]!]
  return afterRead.seq > probe.seq ? { probe, afterRead } : null
}

/** Authenticated reads of `anchor.afterRead`'s jar after the revocation on another surface (effect reads). */
const effectReadsAfter = (
  exchanges: readonly RecordedProveExchange[],
  anchor: TemporalDiffAnchor,
): readonly RecordedProveExchange[] =>
  exchanges.filter(
    e =>
      temporalCausalPoolMember(e) &&
      e.seq > anchor.probe.seq &&
      e.actorPersona === anchor.afterRead.actorPersona &&
      isReplaySafeReadMethod(e.method) &&
      temporalSurfaceOf(e) !== temporalSurfaceOf(anchor.afterRead),
  )

/** Send the host legs the anchored round lacks (module doc); a round with no `kovo.diff` anchor sends nothing. */
export async function armTemporalDiffSynthesis(
  core: ProveHostCore,
  state: RoundState,
): Promise<void> {
  const anchor = temporalDiffAnchorOf(state.exchanges)
  if (anchor === null) return
  const surface = temporalSurfaceOf(anchor.afterRead)
  const anon = state.exchanges.some(
    e => isUnauthenticatedPersonaId(e.actorPersona) && temporalSurfaceOf(e) === surface,
  )
  if (!anon) {
    core.onCounter?.('coding_prove.temporal_revocation.diff.host_anon_control')
    await armAnonReplayControl(core, state, anchor.afterRead, ANY_ANON_CONTROL)
  }
  const lastEffect = Math.max(...effectReadsAfter(state.exchanges, anchor).map(e => e.seq))
  if (!(lastEffect > anchor.afterRead.seq)) return
  core.onCounter?.('coding_prove.temporal_revocation.diff.ordered_replay')
  const src = anchor.afterRead
  const request = {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  }
  const prepared = await prepareExchange(core, state, src.actorPersona, request, false)
  await dispatchPreparedExchange(core, state, { ...prepared, disableAutoReauth: true })
}
