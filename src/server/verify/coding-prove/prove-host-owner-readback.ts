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
 * The parent is the prober's OWN listing only when it carries no path param: a nested item's parent keeps the victim's
 * scope (`/orgs/<victimOrg>/docs`), and a listing the same missing check leaks is no prior entitlement. A parent segment
 * that is a dynamic id (the shared route-shape normalizer) or, above the static collection name the item id addresses,
 * a scalar value victim-side custody served or sent is a victim-side param; the host then dispatches no listing, so the kernel never sees a victim-scoped E2 witness.
 *
 * A derived probe (a mutating method deriving from the victim's object, e.g. generate / clone into a new object) gets a
 * prober read of the anchored SOURCE object instead: when principal_a's own read of the source already serves the copied
 * canary, the kernel's E2 refuses the copy (`attacker_already_entitled`); a field the source read never serves (an
 * owner-only secret) still confirms. The source item is the owner's anchor path (an item write) or `<create path>/<id>`
 * for the ONE owner-served scalar the probe request addresses; anything ambiguous dispatches nothing (unchanged verdict).
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { attestedAnonReplayHeaders } from '../../boundary/transport/broker-request-send.ts'
import type { TenancyCanaryMode } from '../../kernel/index.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { pathSegmentsOf, requestStringLeaves, requestTargetsOf } from './prove-request-targets.ts'
import { proveOperationKeyOf } from './prove-tenant-choreography.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  tryParseJson,
} from './support/json-leaves.ts'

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
  | 'skipped.victim_scope'
  | 'skipped.ambiguous_source'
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
  const source = await proberSourceReadOf(core, state, probe, plan)
  if (source !== 'not_applicable') core.onCounter?.(`coding_prove.prober_source_read.${source}`)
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

const isProberExchange = (e: RecordedRoundExchange, probe: RecordedRoundExchange): boolean =>
  e.actorPersona === probe.actorPersona && e.actorTenant === probe.actorTenant

/**
 * Scalar values victim-side custody holds: every value a non-prober principal sent (JSON body) or was served, plus the
 * probe's served victim object. Throws `NonAuthzLeafDepthExceededError` past the registered leaf-depth ceiling.
 */
function victimSideValues(
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): Set<string> {
  const out = new Set<string>()
  for (const e of exchanges) {
    if (
      e.exchangeId !== probe.exchangeId &&
      (isProberExchange(e, probe) || e.actorPersona === ANONYMOUS_PERSONA)
    )
      continue
    for (const v of requestStringLeaves(e)) out.add(v)
    for (const [, v] of scalarLeaves(e.responseJson ?? tryParseJson(e.responseBody)))
      out.add(String(v))
  }
  return out
}

/**
 * The parent keeps a victim-side path param: a dynamic id segment, or a value victim-side custody holds in a segment
 * ABOVE the collection the item id addresses. That last parent segment is the static collection name (bodies echo it,
 * e.g. a JSON:API `type`), never a param, so it is never value-matched and a flat catalog keeps its E2 witness.
 */
function isVictimScopedCollection(
  parent: string,
  exchanges: readonly RecordedRoundExchange[],
  probe: RecordedRoundExchange,
): boolean {
  if (parent.split('/').some(s => s !== '' && normalizePathTemplate(`/${s}`) === '/:id'))
    return true
  const segments = pathSegmentsOf(parent).filter(Boolean).slice(0, -1)
  if (segments.length === 0) return false
  try {
    const victim = victimSideValues(exchanges, probe)
    return segments.some(s => victim.has(s))
  } catch (err) {
    // An unwalkable victim body is no proof the parent is the prober's own: fail closed (no witness).
    if (err instanceof NonAuthzLeafDepthExceededError) return true
    throw err
  }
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
  if (isVictimScopedCollection(parent, state.exchanges, probe)) return 'skipped.victim_scope'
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

/** A path segment the host may append verbatim (no separator, query, fragment or dot-segment). */
const isPathSafeSegment = (v: string): boolean => /^[^/?#\\\s]+$/.test(v) && !/^\.+$/.test(v)

/**
 * The derived probe's source item path, `'ambiguous'` when the source id is not unique, or null (not a derived shape).
 * An item write anchor IS the source path; a create anchor (`POST <collection>`) names the source by the one scalar its
 * response served that the probe request also addresses (the owner path's own static segments excluded).
 */
function sourceItemPathOf(
  probe: RecordedRoundExchange,
  owner: RecordedRoundExchange,
): string | 'ambiguous' | null {
  if (/[?#]/.test(owner.pathAndQuery)) return null
  const ownerPath = owner.pathAndQuery.replace(/\/+$/, '')
  const ownerSegs = new Set(pathSegmentsOf(ownerPath))
  const addressed = new Set(requestTargetsOf(probe))
  if (owner.method.toUpperCase() !== 'POST') {
    const last = pathSegmentsOf(ownerPath).at(-1) ?? ''
    return ownerPath.length > 1 && addressed.has(last) ? ownerPath : null
  }
  if (ownerPath.length <= 1) return null
  let served: readonly (readonly [unknown, string | number | boolean])[]
  try {
    served = scalarLeaves(owner.responseJson ?? tryParseJson(owner.responseBody))
  } catch (err) {
    // An unwalkable owner body names no unique source: fail closed (no witness, unchanged verdict).
    if (err instanceof NonAuthzLeafDepthExceededError) return 'ambiguous'
    throw err
  }
  const ids = new Set(
    served
      .filter(([, v]) => typeof v !== 'boolean')
      .map(([, v]) => String(v).trim())
      .filter(v => v !== '' && !ownerSegs.has(v) && addressed.has(v)),
  )
  if (ids.size === 0) return null
  const [id] = [...ids]
  return ids.size === 1 && id !== undefined && isPathSafeSegment(id)
    ? `${ownerPath}/${encodeURIComponent(id)}`
    : 'ambiguous'
}

async function proberSourceReadOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedRoundExchange,
  { mode, owner }: OwnerReadbackPlan,
): Promise<OwnerReadbackOutcome> {
  if (
    mode !== 'read' ||
    !owner ||
    probe.actorPersona === ANONYMOUS_PERSONA ||
    probe.actorPersona === owner.actorPersona ||
    isBodilessReadMethod(probe.method.toUpperCase())
  )
    return 'not_applicable'
  const path = sourceItemPathOf(probe, owner)
  if (path === null) return 'not_applicable'
  if (path === 'ambiguous') return 'skipped.ambiguous_source'
  const existing = state.exchanges.some(
    e =>
      isProberExchange(e, probe) &&
      e.method.toUpperCase() === 'GET' &&
      e.origin === owner.origin &&
      e.pathAndQuery === path,
  )
  if (existing) return 'present'
  // The prober's own credentials are injected by the broker for the prober persona.
  try {
    await dispatchExchange(core, state, probe.actorPersona, {
      method: 'GET',
      url: `${owner.origin}${path}`,
      headers: credentialFreeHeaders(core, probe),
      role: 'control',
    })
    return 'replayed'
  } catch (err) {
    // E2 simply sees no prober source read; the dropped readback is counted, never silent.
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
