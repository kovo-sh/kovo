/**
 * Host-custody owner readback for cross-tenant exact-object read proofs.
 *
 * The kernel's sanitized-subset veto compares the probe's view of the victim object with the owning persona's view of
 * the byte-identical request; a script that only seeds the object and probes it as the attacker leaves the veto with
 * nothing to compare. After the probe, the host replays the probe's exact safe read (`GET` / `HEAD`) once as the victim
 * anchor's persona — credentials stripped from the probe headers so only the owner's broker-injected auth rides the
 * wire — and records it on the round transcript. Mutating probes are never replayed (owner state is never touched).
 *
 * Alongside it, for a query-less REST `GET` item probe, the host reads the probe's parent collection (the path minus its
 * last segment) once as the PROBER: when the prober's own listing already serves the victim's canary, the object is
 * shared with the prober (a catalog card), and the kernel's E2 boundary witness (`attacker_already_entitled`) refuses
 * the cross-tenant claim. A private object never appears in another tenant's own listing, so real leaks still confirm.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'

/** The settlement facts the readback is planned from: the tenancy mode and the victim anchor (owner) exchange. */
export interface OwnerReadbackPlan {
  readonly mode: TenancyCanaryMode
  readonly owner: RecordedRoundExchange | undefined
}

/** What the host did for the round (the counter suffix). */
type OwnerReadbackOutcome =
  | 'not_applicable'
  | 'present'
  | 'replayed'
  | 'failed.transport'
  | 'failed.error'

const isOwnerPersonaExchange = (e: RecordedRoundExchange, owner: RecordedRoundExchange): boolean =>
  e.actorPersona !== ANONYMOUS_PERSONA &&
  e.actorPersona === owner.actorPersona &&
  e.actorTenant === owner.actorTenant

/** Same wire request as the probe: method, origin, path + query and canonical operation. */
const sameProbeRequest = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.method === probe.method &&
  e.origin === probe.origin &&
  e.pathAndQuery === probe.pathAndQuery &&
  proveOperationKeyOf(e) === proveOperationKeyOf(probe)

export async function ensureOwnerReadback(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  plan: OwnerReadbackPlan,
): Promise<void> {
  const outcome = await ownerReadbackOf(core, state, probe, plan)
  if (outcome !== 'not_applicable') core.onCounter?.(`coding_prove.owner_readback.${outcome}`)
  const listing = await proberListingOf(core, state, probe, plan)
  if (listing !== 'not_applicable') core.onCounter?.(`coding_prove.prober_listing.${listing}`)
}

/** The probe's headers minus credentials (static auth / bypass names, broker-attested injected names and values). */
function credentialFreeHeaders(
  core: ProveHostCore,
  probe: RecordedRoundExchange,
): Record<string, string> {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  return attestedAnonReplayHeaders(probe.requestHeaders, fact, AUTH_OR_BYPASS_HEADER_RE).headers
}

/** `<collection>` of a query-less REST item path `<collection>/<item>`, or null (root / single-segment / query). */
function parentCollectionOf(pathAndQuery: string): string | null {
  if (/[?#]/.test(pathAndQuery)) return null
  const segs = pathAndQuery.replace(/\/+$/, '').split('/')
  return segs.length > 2 && segs.at(-1) !== '' ? segs.slice(0, -1).join('/') : null
}

async function proberListingOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: OwnerReadbackPlan,
): Promise<OwnerReadbackOutcome> {
  const parent = parentCollectionOf(probe.pathAndQuery)
  if (
    mode !== 'read' ||
    parent === null ||
    !owner ||
    probe.actorPersona === ANONYMOUS_PERSONA ||
    probe.actorPersona === owner.actorPersona ||
    probe.method.toUpperCase() !== 'GET'
  )
    return 'not_applicable'
  const existing = state.exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      e.actorPersona === probe.actorPersona &&
      e.actorTenant === probe.actorTenant &&
      e.method.toUpperCase() === 'GET' &&
      e.origin === probe.origin &&
      e.pathAndQuery === parent,
  )
  if (existing) return 'present'
  // The prober's own credentials are injected by the broker for the prober persona.
  try {
    await dispatchExchange(core, state, probe.actorPersona, {
      method: 'GET',
      url: `${probe.origin}${parent}`,
      headers: credentialFreeHeaders(core, probe),
      role: 'control',
    })
    return 'replayed'
  } catch (err) {
    // E2 simply sees no prober listing; the dropped readback is counted, never silent.
    return err instanceof ProveHttpTransportError ? 'failed.transport' : 'failed.error'
  }
}

async function ownerReadbackOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: OwnerReadbackPlan,
): Promise<OwnerReadbackOutcome> {
  const method = probe.method.toUpperCase()
  if (
    mode !== 'read' ||
    !owner ||
    owner.actorPersona === ANONYMOUS_PERSONA ||
    owner.actorPersona === probe.actorPersona ||
    !isBodilessReadMethod(method)
  )
    return 'not_applicable'
  const existing = state.exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      isOwnerPersonaExchange(e, owner) &&
      sameProbeRequest(e, probe),
  )
  if (existing) return 'present'
  // The owner persona's own credentials are injected by the broker, never the attacker's.
  try {
    await dispatchExchange(core, state, owner.actorPersona, {
      method,
      url: `${probe.origin}${probe.pathAndQuery}`,
      headers: credentialFreeHeaders(core, probe),
      role: 'control',
    })
    return 'replayed'
  } catch (err) {
    // The veto simply has no owner view to compare; the dropped readback is counted, never silent.
    return err instanceof ProveHttpTransportError ? 'failed.transport' : 'failed.error'
  }
}
