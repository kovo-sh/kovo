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
import { asRawCallerHeaders } from '../../../core/http/header-planes.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { isAnonExchange } from '../../../kernel/support/tenant-identity.ts'
import { presentsForeignAntiForgery, writeCanaryToSwap } from '../auto-armer/anon-control.ts'
import { acquireSurfaceCsrfForControl } from '../auto-armer/csrf-surface.ts'
import type { AnonControlCall } from '../auto-armer/plan.ts'
import type { AnonControlPlan } from '../prove-arm-plan.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { armPlannedAnonReplay } from '../prove-neg-control-planner.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'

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
  const surface = await acquireSurfaceCsrfForControl(core, state, {
    persona: probe.actorPersona,
    method: probe.method,
    resolvedUrl: new URL(`${probe.origin}${probe.pathAndQuery}`),
    resolvedHeaders: probe.requestHeaders,
  })
  const plane = { headers: asRawCallerHeaders(probe.requestHeaders), body: probe.requestBody }
  return surface?.kind !== 'acquired' && presentsForeignAntiForgery(state, plane)
    ? 'anti_forgery_unarmed'
    : null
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
  return state.exchanges.some(e => !before.has(e) && e.roleTag === 'anon')
    ? { kind: 'sent' }
    : refused('anon_control_not_sent')
}
