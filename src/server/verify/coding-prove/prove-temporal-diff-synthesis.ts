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
import { armAnonReplayControl } from './choreography/neg-controls.ts'
import { ANY_ANON_CONTROL } from './choreography/control-arm-builders.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { oracleModeContractsOf } from './prove-oracle-routing.ts'
import { roundSessionLifecycleOf } from './prove-session-lifecycle-custody.ts'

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
  await resendVerbatim(core, state, anchor.afterRead)
}

/*
 * `temporal_revocation` effect-read auto-armer (`layer: verify`, DJ-SSM S3): the host's post-revocation `effectAfter`
 * leg for a session-ending revocation round that read a second surface on its subject before the revocation but never
 * after it. Sent at settlement, BEFORE the pure settlement reads the round (`prove-temporal-revocation-settlement.ts`).
 *
 * Anchors (wire order only, never a name or route): the revocation is the `kovo.diff` `probe`, else the round's one
 * authenticated state-changing request; the replayed surface is the `kovo.diff` `afterRead`'s, else the one anonymous
 * control's; the subject is the persona that read the replayed surface after the revocation. The effect surface is the
 * subject's one pre-revocation read of another surface. When no post-revocation read of it exists, the host re-sends
 * that read verbatim on the subject's own session (`state.personaSessionOf`) with broker auto re-auth disabled (a
 * re-minted session never answers it), then the replayed surface's read after it, so host order is
 * `effectBefore < revocation < effectAfter < replay` (an effect witnessed only after the replay could be a revocation
 * that landed late). A `kovo.diff` round's replay re-send is `prove-temporal-diff-synthesis.ts`'s ordered replay.
 * Never a verdict: the untouched kernel still judges every arm.
 */

export type TemporalEffectInput = Pick<ProofScriptInput, 'oracle' | 'mode'>

/** The round's effect leg the host sends: the effect read to re-send and (tag-free) the replay re-sent after it. */
interface TemporalEffectPlan {
  readonly subject: string
  readonly effectBefore: RecordedProveExchange
  readonly replay: RecordedProveExchange | null
}

const only = <T>(xs: readonly T[]): T | null => (xs.length === 1 ? xs[0]! : null)

/** The revocation and replayed surface: the `kovo.diff` anchor, else the tag-free wire facts (`null`: ambiguous). */
function revocationAnchorOf(
  pool: readonly RecordedProveExchange[],
  exchanges: readonly RecordedProveExchange[],
): {
  readonly revocation: RecordedProveExchange
  readonly replayed: string
  readonly diff: boolean
} | null {
  const anchor = temporalDiffAnchorOf(exchanges)
  if (anchor !== null)
    return { revocation: anchor.probe, replayed: temporalSurfaceOf(anchor.afterRead), diff: true }
  const revocation = only(
    pool.filter(
      e => !isUnauthenticatedPersonaId(e.actorPersona) && !isReplaySafeReadMethod(e.method),
    ),
  )
  const anon = only(pool.filter(e => isUnauthenticatedPersonaId(e.actorPersona)))
  if (revocation === null || anon === null) return null
  return { revocation, replayed: temporalSurfaceOf(anon), diff: false }
}

/** The effect leg the round lacks ({@link TemporalEffectPlan}), `null` when it has one or the round is ambiguous. */
function temporalEffectPlanOf(
  exchanges: readonly RecordedProveExchange[],
): TemporalEffectPlan | null {
  const pool = exchanges.filter(temporalCausalPoolMember).sort((a, b) => a.seq - b.seq)
  const anchor = revocationAnchorOf(pool, exchanges)
  if (anchor === null) return null
  const rev = anchor.revocation.seq
  const reads = pool.filter(
    e => !isUnauthenticatedPersonaId(e.actorPersona) && isReplaySafeReadMethod(e.method),
  )
  const replays = reads.filter(e => e.seq > rev && temporalSurfaceOf(e) === anchor.replayed)
  const subject = only([...new Set(replays.map(e => e.actorPersona))])
  if (subject === null) return null
  const ofSubject = reads.filter(e => e.actorPersona === subject)
  const effectBefore = only(
    ofSubject.filter(e => e.seq < rev && temporalSurfaceOf(e) !== anchor.replayed),
  )
  if (effectBefore === null) return null
  const effect = temporalSurfaceOf(effectBefore)
  if (ofSubject.some(e => e.seq > rev && temporalSurfaceOf(e) === effect)) return null
  return { subject, effectBefore, replay: anchor.diff ? null : replays[replays.length - 1]! }
}

/** Re-send `src`'s recorded request verbatim as its persona, on the persona's round session, without re-auth. */
async function resendVerbatim(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
): Promise<void> {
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

/** Send the effect leg a session-ending revocation round lacks (module doc); any other round sends nothing. */
export async function armTemporalEffect(
  core: ProveHostCore,
  state: RoundState,
  input: TemporalEffectInput,
): Promise<void> {
  if (input.oracle === undefined) return
  const lifecycle = roundSessionLifecycleOf(oracleModeContractsOf(input.oracle, input.mode))
  if (lifecycle.kind !== 'session_ending') return
  const plan = temporalEffectPlanOf(state.exchanges)
  if (plan === null) return
  core.onCounter?.('coding_prove.temporal_revocation.host_effect_after')
  await resendVerbatim(core, state, plan.effectBefore)
  if (plan.replay === null) return
  core.onCounter?.('coding_prove.temporal_revocation.host_effect_ordered_replay')
  await resendVerbatim(core, state, plan.replay)
}
