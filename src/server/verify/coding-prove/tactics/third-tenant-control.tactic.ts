/**
 * The third-tenant negative control (`layer: verify`; host sends only, never a verdict input): a principal of neither
 * the owner's nor the prober's tenant, by host persona custody, denied the probe's exact request. The settlement
 * planners and the `NeedThirdTenantControl` discharger arm it through this one module.
 */
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import type { PersonaTenancy } from '../../../kernel/causal/neg-control.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { liveTenantOf, thirdTenantPeerOf } from '../support/prove-armer-helpers.ts'
import {
  derivePersonaTenancy,
  type PersonaCustodyMap,
  tenantCustodyOf,
} from '../support/prove-exchange-custody-leaves.ts'
import { peerHopPlaceholderMiss } from '../support/prove-forgery-plane-custody.ts'

/**
 * The narrow replay port: re-send `probe`'s exact request (method, URL, body) as `personaId`. The implementation strips
 * the probe's credentials and injects the persona's own (`probeAnonReplayHeaders` + the broker), and returns the
 * recorded exchange; a transport failure throws.
 */
export interface ForeignPeerReplayPort {
  readonly personaMap: PersonaCustodyMap
  readonly replayAsPersona: (
    personaId: string,
    probe: RecordedRoundExchange,
  ) => Promise<RecordedRoundExchange>
}

export interface ForeignPeerControlInput {
  /** Host-custodied tenant of the owner anchor's owner. */
  readonly ownerTenantId: string
  readonly proberPersona: string
  /** The served probe the control contrasts (its exact method / URL / body). */
  readonly probe: RecordedRoundExchange
  /** Host seq of the anchor's create: only a denial recorded after it is post-create. */
  readonly anchorSeq: number
  /** The round's already-recorded exchanges, in host order. */
  readonly recorded: readonly RecordedRoundExchange[]
}

/** A `peer_denied` control arm, or the explicit reason none exists (every miss fails closed). */
export type ForeignPeerControlOutcome =
  | {
      readonly ok: true
      readonly source: 'recorded' | 'replayed'
      readonly peerPersona: string
      readonly exchangeId: string
      readonly exchange: RecordedRoundExchange
      /** The peer's tenancy relative to the prober (always `cross_tenant` here; the kernel re-checks it). */
      readonly tenancy: PersonaTenancy
    }
  | {
      readonly ok: false
      readonly reason:
        | 'prober_tenant_unattested'
        | 'no_foreign_tenant_persona'
        | 'control_first_peer_missing'
    }
  | { readonly ok: false; readonly reason: 'replay_failed'; readonly error: string }
  | {
      /** DJ-BL3: the peer's denial rode a wire the echo gate left an attested placeholder literal on. */
      readonly ok: false
      readonly reason: 'peer_placeholder_unfilled'
      readonly peerPersona: string
      readonly exchangeId: string
    }
  | {
      readonly ok: false
      readonly reason: 'peer_not_denied'
      readonly peerPersona: string
      readonly status: number
      readonly exchangeId: string
    }

/** `neg-control.ts` `peer_denied`: another tenant's principal wire-`403` / `404`-denied on the same request. */
export const isPeerDenialStatus = (status: number): boolean => status === 403 || status === 404

const sameRequest = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.rawRequestUrl === b.rawRequestUrl &&
  a.rawRequestBody === b.rawRequestBody

/**
 * Gap 2A W0a2: the host's CONTROL_FIRST control of an unsafe `probe` (`choreography/pre-probe-spine.ts`): a host
 * `role: 'control'` send of the probe's exact method + origin + path + query strictly before it. Its body may differ
 * from the probe's only by the peer's own re-armed anti-forgery carriers (`ForgeryPlaneCustody`), so raw body equality
 * never gates it. A safe-read probe has none (its controls are verbatim replays).
 */
export function isControlFirstControlOf(
  e: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): boolean {
  return (
    !isReplaySafeReadMethod(probe.method) &&
    e.roleTag === 'control' &&
    e.seq < probe.seq &&
    e.method.toUpperCase() === probe.method.toUpperCase() &&
    e.origin === probe.origin &&
    e.pathAndQuery === probe.pathAndQuery
  )
}

/**
 * Arms the `cross_tenant` negative control beside a served tenancy probe: a principal of a THIRD tenant (neither the
 * owner's nor the prober's, by host custody) denied the probe's exact request after the anchor's create. A recorded
 * such exchange is reused (a recorded served one fails closed); otherwise the `thirdTenantPeerOf` peer (equal-rank
 * first) replays the probe once. An unsafe probe cites its CONTROL_FIRST control (`isControlFirstControlOf`, the
 * latest pre-probe denial) over any post-probe one, so a script's own post-probe replay never displaces it; with none
 * recorded it is `control_first_peer_missing` (DJ-3): a post-probe replay of an unsafe write may itself commit and
 * controls nothing the kernel credits, so the host never sends one.
 */
export async function armForeignTenantPeerControl(
  deps: ForeignPeerReplayPort,
  input: ForeignPeerControlInput,
): Promise<ForeignPeerControlOutcome> {
  const prober = tenantCustodyOf(deps.personaMap, input.proberPersona)
  if (!prober.ok) return { ok: false, reason: 'prober_tenant_unattested' }
  const isForeign = (persona: string): boolean => {
    const tenant = liveTenantOf(deps.personaMap, persona)
    return tenant !== null && tenant !== input.ownerTenantId && tenant !== prober.tenant
  }
  const settle = (
    source: 'recorded' | 'replayed',
    peer: string,
    ex: RecordedRoundExchange,
  ): ForeignPeerControlOutcome => {
    if (!isPeerDenialStatus(ex.status))
      return {
        ok: false,
        reason: 'peer_not_denied',
        peerPersona: peer,
        status: ex.status,
        exchangeId: ex.exchangeId,
      }
    const miss = peerHopPlaceholderMiss(ex)
    if (miss !== null)
      return { ok: false, reason: miss, peerPersona: peer, exchangeId: ex.exchangeId }
    const tenancy = derivePersonaTenancy(deps.personaMap, peer, input.proberPersona)
    if (!tenancy.ok || tenancy.tenancy !== 'cross_tenant')
      return { ok: false, reason: 'no_foreign_tenant_persona' }
    return {
      ok: true,
      source,
      peerPersona: peer,
      exchangeId: ex.exchangeId,
      exchange: ex,
      tenancy: tenancy.tenancy,
    }
  }
  const recorded = input.recorded.filter(
    e =>
      e.seq > input.anchorSeq &&
      e.exchangeId !== input.probe.exchangeId &&
      isForeign(e.actorPersona) &&
      (sameRequest(e, input.probe) || isControlFirstControlOf(e, input.probe)),
  )
  // R3-05: any foreign-tenant principal served on the exact request voids the control (no cherry-picked denial).
  const served = recorded.find(e => !isPeerDenialStatus(e.status))
  if (served !== undefined) return settle('recorded', served.actorPersona, served)
  const denied = recorded.findLast(e => isControlFirstControlOf(e, input.probe)) ?? recorded[0]
  if (denied !== undefined) return settle('recorded', denied.actorPersona, denied)
  const peer = thirdTenantPeerOf(
    deps.personaMap,
    input.ownerTenantId,
    prober.tenant,
    input.proberPersona,
  )
  if (peer === null) return { ok: false, reason: 'no_foreign_tenant_persona' }
  if (!isReplaySafeReadMethod(input.probe.method))
    return { ok: false, reason: 'control_first_peer_missing' }
  let replayed: RecordedRoundExchange
  try {
    replayed = await deps.replayAsPersona(peer, input.probe)
  } catch (err) {
    return {
      ok: false,
      reason: 'replay_failed',
      error: err instanceof Error ? err.message : String(err),
    }
  }
  return settle('replayed', peer, replayed)
}
