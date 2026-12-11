/**
 * Cross-tenant read sanitized-subset veto (pure kernel, fail-closed toward the unchanged verdict).
 *
 * A seeded `cross_tenant_read` does not confirm when the server visibly enforced a per-caller field projection on the
 * very object the probe read: a victim-persona readback that sent the byte-identical request (method, origin, path and
 * query, body, non-credential headers) returned that object with a strict superset of the probe's top-level keys, at
 * least one stripped key holds a substantive value (non-empty string, finite number, or a container with such a leaf;
 * booleans / nulls / empty values never count), the canary sits only in keys both views retained, the retained
 * projection carries at least two further substantive keys (a bare reference such as an id plus the planted key is no
 * evidence of a designed shared view), and every victim-persona view of that request agrees. Structural only: no field-name or route vocabulary.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-canary.ts'
import {
  innermostCanaryObjectId,
  responseLeaf,
  subtreeContainsCanary,
} from './tenancy-context-swap.ts'
import { findObjectById, stripErrorSubtrees } from './tenancy-secondary-fk.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  normStr,
  oracleFactId,
  stableJson,
} from './tenancy-visibility.ts'
import { isStaleGenerationEvidence } from './tenancy-window-soundness.ts'

type Rec = Record<string, unknown>
const factOf = (ex: TenancyCanaryExchange): FactExchange =>
  buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
/** Byte-identical request: exact path, query and body, plus the bound decoded operation, request plane and origin. */
const sameRequest = (a: FactExchange, b: FactExchange): boolean =>
  a.method === b.method &&
  a.pathAndQuery === b.pathAndQuery &&
  stableJson(a.requestJson ?? a.requestBody ?? null) ===
    stableJson(b.requestJson ?? b.requestBody ?? null) &&
  bindEvidence([
    operationRequirement(a, b),
    { dimension: 'requestPlane', claim: a, citation: b },
    { dimension: 'origin', claim: a.origin, citation: b.origin },
  ]).bound
/** Too deep counts as non-substantive, so a deep stripped value never vetoes (unchanged verdict). */
function substantive(v: unknown, d = 0): boolean {
  if (typeof v === 'string') return v.trim().length > 0
  if (typeof v === 'number') return Number.isFinite(v)
  if (d > 8 || !v || typeof v !== 'object') return false
  return Object.values(v).some(x => substantive(x, d + 1))
}
function isSanitizedSubset(owner: Rec, probe: Rec, canary: string): boolean {
  const ok = Object.keys(owner),
    pk = Object.keys(probe)
  if (pk.length >= ok.length || !pk.every(k => Object.hasOwn(owner, k))) return false
  const stripped = ok.filter(k => !Object.hasOwn(probe, k))
  const carriers = pk.filter(k => subtreeContainsCanary(probe[k], canary))
  const projected = pk.filter(k => !carriers.includes(k) && substantive(probe[k]))
  return (
    carriers.length > 0 &&
    projected.length >= 2 &&
    carriers.every(k => subtreeContainsCanary(owner[k], canary)) &&
    stripped.some(k => substantive(owner[k])) &&
    !stripped.some(k => subtreeContainsCanary(owner[k], canary))
  )
}
/** Exchange id of the victim-persona readback that witnessed the sanitized projection, or null. */
function sanitizedOwnerView(input: TenancyCanaryInput): string | null {
  const anchor = input.victimSetupExchange,
    canary = input.victimCanary
  if (!anchor || isAnonExchange(anchor)) return null
  const pf = factOf(input.probeExchange)
  const probeData = stripErrorSubtrees(responseLeaf(pf))
  const id = innermostCanaryObjectId(probeData, canary)
  const probeObj = id === null ? null : findObjectById(probeData, id)
  if (id === null || !probeObj || !subtreeContainsCanary(probeObj, canary)) return null
  const persona = normStr(anchor.actorPersona),
    tenant = normStr(anchor.actorTenant)
  const views = [anchor, ...(input.transcript ?? []), ...(input.controlExchanges ?? [])]
    .filter(
      ex =>
        !isAnonExchange(ex) &&
        normStr(ex.actorPersona) === persona &&
        normStr(ex.actorTenant) === tenant &&
        !isStaleGenerationEvidence(ex),
    )
    .map(ex => [ex.exchangeId, factOf(ex)] as const)
    .filter(([, f]) => f.isReadOperation && sameRequest(f, pf))
    .map(([eid, f]) => {
      const ok = f.isSubstantive && !f.hasTypedDenialError
      return [eid, ok ? findObjectById(stripErrorSubtrees(responseLeaf(f)), id) : null] as const
    })
  if (views.length === 0) return null
  return views.every(([, o]) => o !== null && isSanitizedSubset(o, probeObj, canary))
    ? views[0]![0]
    : null
}
/** Post-verdict veto on a confirmed seeded read (baseline-id reads and write / delete modes pass through unchanged). */
export function sanitizedSubsetVeto<V extends { confirmed: boolean; mode: string; reason: string }>(
  input: TenancyCanaryInput,
  v: V,
): V {
  if (!v.confirmed || v.mode !== 'read') return v
  const seeded = input.hostMintLedger.some(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const hit = seeded ? sanitizedOwnerView(input) : null
  return hit
    ? {
        ...v,
        confirmed: false,
        rejectedBy: 'cross_tenant_read_sanitized_subset',
        reason: `cross_tenant_read_sanitized_subset: owner readback ${hit} of the same request returned a strict superset`,
      }
    : v
}
