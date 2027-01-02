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
 */
import { unwrapOrThrow } from '../../../core/fx/result.ts'
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { isAnonExchange } from '../../../kernel/support/tenant-identity.ts'
import { presentsForeignAntiForgery, writeCanaryToSwap } from '../choreography/anon-control.ts'
import type { AnonControlCall } from '../choreography/arm-plan.ts'
import { armPlannedAnonReplay } from '../choreography/neg-controls.ts'
import { acquireSurfaceCsrfForControl } from '../choreography/csrf-surface-custody.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import type { AnonControlPlan } from '../choreography/control-arm-builders.ts'
import { scriptAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import { ROUND_DIAL } from '../prove-fork-universe.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { hostPreProbeArmDispatch } from '../prove-host-dispatch.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../prove-request-targets.ts'
import { isAnsweredExchange } from '../prove-stream-controls.ts'
import { noAnswerError } from '../prove-transport-error.ts'
import { blankSecretsExcept, type RoundState } from '../prove-round-state.ts'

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

/** `ex` presents another principal's anti-forgery custody and the `control` jar holds no anonymous pair to replace it. */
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
  const plane = { headers: asRawCallerHeaders(ex.requestHeaders), body: ex.requestBody }
  return surface?.kind !== 'acquired' && presentsForeignAntiForgery(state, plane)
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
      headers: scriptAnonReplayHeaders(core, source.actorPersona, source.requestHeaders),
      ...(body === undefined ? {} : { body }),
    },
    demandKey: `${persona}\0${source.method}\0${url}`,
  })
  // No answer ends the broker's whole step list (`dischargers.ts` `hostSends`).
  return { kind: 'sent', exchange: unwrapOrThrow(sent, noAnswerError) }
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
