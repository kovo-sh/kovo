/**
 * Strict custody of the `NeedAnonControl` discharger (`layer: verify`; host sends only, never a verdict input). The
 * send itself is the host's one isolated anonymous control (through the negative-control planner: the credential-free `control` jar, the
 * `V !== M` write-canary leaf swap, the credential-free redirect closure). A settlement's own planned control may still
 * send a shape whose refusal the kernel then reads narrowly; a tactic re-opens a claim on this one hop, so it sends only
 * when a refusal can be nothing but a missing principal:
 *
 *  - an anonymous probe is its own control, and a `DELETE` already took the object: nothing is sent;
 *  - an unsafe probe presenting broker-attested anti-forgery custody is replayed only once the `control` jar holds the
 *    anonymous principal's own pair (else a token refusal would read as an anonymous denial);
 *  - a state-changing probe is replayed only with its single mutation-canary leaf swappable, so the control never lands
 *    the probe's own value.
 *
 * A witness replay refused to a guest that holds its own pair is also sent without any cookie ({@link sendCookieFreeTwin}).
 */
import { unwrapOrThrow } from '../../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { isAnonExchange } from '../../../kernel/support/tenant-identity.ts'
import {
  type AntiForgeryReplayPlane,
  presentsForeignAntiForgery,
  withoutForeignAntiForgery,
  writeCanaryToSwap,
} from '../choreography/anon-control.ts'
import type { AnonControlCall } from '../choreography/arm-plan.ts'
import { armPlannedAnonReplay } from '../choreography/neg-controls.ts'
import {
  acquireSurfaceCsrfForControl,
  csrfSurfaceOutcomeOf,
  holdsGuestToken,
  missingTokenPagesOf,
} from '../choreography/csrf-surface-custody.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import type { AnonControlPlan } from '../choreography/control-arm-builders.ts'
import { scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { activeDialOf } from '../prove-fork-round-ledger.ts'
import { ROUND_DIAL } from '../prove-fork-universe.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { hostPreProbeArmDispatch, sendAnonControl } from '../prove-host-dispatch.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../prove-request-targets.ts'
import { isAnsweredExchange } from '../prove-stream-controls.ts'
import { noAnswerError } from '../prove-transport-error.ts'
import { blankSecretsExcept, type RoundState } from '../prove-round-state.ts'
import { wireAuthDenialOf } from './wire-reading.ts'

/** Why no anonymous control was sent (closed). */
export type AnonControlRefusal =
  | 'probe_is_anonymous'
  | 'destructive_probe_never_replayed'
  | 'anti_forgery_unarmed'
  | 'write_canary_unswappable'
  /** The call's gate plans none, the round already holds this control, or its one send failed (counted by the control). */
  | 'anon_control_not_sent'

export type AnonControlOutcome =
  | { readonly kind: 'sent' }
  | { readonly kind: 'refused'; readonly reason: AnonControlRefusal }

const refused = (reason: AnonControlRefusal): AnonControlOutcome => ({ kind: 'refused', reason })

/** The post-probe plan: owner object ids and the probe's own mutation canary stay byte-identical (the latter swapped). */
const planOf = (state: RoundState, probe: RecordedProveExchange): AnonControlPlan => ({
  placement: 'after_probe',
  keepSecrets: state.canaries
    .filter(c => c.kind === 'victimCanary' || probe.usedHandles.includes(c.handle))
    .map(c => c.plaintext),
})

/** The custody miss of an unsafe `probe`'s anonymous replay (`null`: it may be sent). */
async function unsafeReplayMiss(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  plan: AnonControlPlan,
): Promise<AnonControlRefusal | null> {
  if (canonicalMethod(probe.method) === 'DELETE') return 'destructive_probe_never_replayed'
  if (
    !decodedRequestOf(probe).isReadOperation &&
    writeCanaryToSwap(state, plan, probe, false).kind !== 'swap'
  )
    return 'write_canary_unswappable'
  return (await antiForgeryUnarmed(core, state, probe)) ? 'anti_forgery_unarmed' : null
}

/** A recorded request a witness replays under other credentials (a round exchange, or the run ledger's). */
export type WitnessReplay = Pick<
  RecordedProveExchange,
  'actorPersona' | 'method' | 'origin' | 'pathAndQuery' | 'requestHeaders'
> & { readonly requestBody?: string | undefined }

/** What a witness replay answered: the whole recorded exchange (a login redirect shows only in its headers). */
export type WitnessReplayOutcome =
  | { readonly kind: 'sent'; readonly exchange: RecordedProveExchange }
  | { readonly kind: 'refused'; readonly reason: 'anti_forgery_unarmed' }

/**
 * A refusal of `ex`'s anonymous replay may be of the token: a page that may hand out the real one gave no answer, or `ex`
 * presents another principal's anti-forgery custody and the `control` jar holds no anonymous pair to replace it.
 */
async function antiForgeryUnarmed(
  core: ProveHostCore,
  state: RoundState,
  ex: WitnessReplay,
): Promise<boolean> {
  const surface = await acquireSurfaceCsrfForControl(core, state, {
    persona: ex.actorPersona,
    method: ex.method,
    resolvedUrl: new URL(`${ex.origin}${ex.pathAndQuery}`),
    resolvedHeaders: ex.requestHeaders,
  })
  if (surface !== null && missingTokenPagesOf(surface) !== null) return true
  if (surface !== null && holdsGuestToken(surface)) return false
  const plane = { headers: asRawCallerHeaders(ex.requestHeaders), body: ex.requestBody }
  return presentsForeignAntiForgery(state, plane)
}

/**
 * One untagged witness replay of the recorded write `source` as `persona`: its credentials stripped (the broker injects
 * the persona's own; an anonymous replay rides the round's isolated `control` jar), every minted secret of the round
 * blanked, so an anonymous and an authenticated replay of one source send the same bytes and neither re-plants a canary.
 */
export async function sendWitnessReplay(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  source: WitnessReplay,
): Promise<WitnessReplayOutcome> {
  if (persona === ANONYMOUS_PERSONA && (await antiForgeryUnarmed(core, state, source)))
    return { kind: 'refused', reason: 'anti_forgery_unarmed' }
  const url = `${source.origin}${source.pathAndQuery}`
  const body = blankSecretsExcept(source.requestBody, state, [])
  const headers = scriptAnonReplayHeaders(core, source.actorPersona, source.requestHeaders)
  const sent = await hostPreProbeArmDispatch(
    core,
    state,
    'round',
    ROUND_DIAL,
  )({
    code: 'missing_auth_witness',
    placement: 'post_probe',
    persona,
    role: null,
    request: {
      method: source.method,
      url,
      headers,
      ...(body === undefined ? {} : { body }),
    },
    demandKey: `${persona}\0${source.method}\0${url}`,
  })
  // No answer ends the broker's whole step list (`dischargers.ts` `hostSends`).
  const exchange = unwrapOrThrow(sent, noAnswerError)
  if (persona === ANONYMOUS_PERSONA && refusesGuest(exchange))
    await sendCookieFreeTwin(core, state, source, { headers, body })
  return { kind: 'sent', exchange }
}

/** A refusal of the guest itself: a `401` or a login redirect. A `403` may still be a token refusal. */
function refusesGuest(ex: RecordedProveExchange): boolean {
  const denial = wireAuthDenialOf(ex)
  return denial.kind === 'denied' && denial.outcome.kind !== 'forbidden'
}

/**
 * A write refused to a guest that holds its own anti-forgery pair needs a sign-in, whatever its token. The kernel credits
 * only a request without any cookie as anonymous, and that pair may ride one, so the same write is sent once more on a
 * jar no page ever touched. Without the guest's refusal before it, a token refusal would pass for a guarded route.
 */
async function sendCookieFreeTwin(
  core: ProveHostCore,
  state: RoundState,
  source: WitnessReplay,
  plane: AntiForgeryReplayPlane,
): Promise<void> {
  const dial = activeDialOf(state.fork)
  const surface = await csrfSurfaceOutcomeOf(state, source.origin, dial)
  if (surface === null || !holdsGuestToken(surface)) return
  const count = (name: string) => core.onCounter?.(name)
  const bare = await withoutForeignAntiForgery(state, source.origin, dial, plane, count)
  const request = {
    method: source.method,
    url: `${source.origin}${source.pathAndQuery}`,
    headers: bare.headers,
    ...(bare.body === undefined ? {} : { body: bare.body }),
  }
  unwrapOrThrow(await sendAnonControl(core, state, request, 'absent'), noAnswerError)
  count('coding_prove.anon_control.cookie_free_twin_sent')
}

/** Send the anonymous control of the round's `probe` after it for `call`, under the custody above. */
export async function sendCustodiedAnonControl(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
): Promise<AnonControlOutcome> {
  if (isAnonExchange(probe)) return refused('probe_is_anonymous')
  const plan = planOf(state, probe)
  if (!isReplaySafeReadMethod(probe.method)) {
    const miss = await unsafeReplayMiss(core, state, probe, plan)
    if (miss !== null) return refused(miss)
  }
  const before = new Set(state.exchanges)
  await armPlannedAnonReplay(core, state, call, probe, plan)
  return state.exchanges.some(e => !before.has(e) && e.roleTag === 'anon' && isAnsweredExchange(e))
    ? { kind: 'sent' }
    : refused('anon_control_not_sent')
}
