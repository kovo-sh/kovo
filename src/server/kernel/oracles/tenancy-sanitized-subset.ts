/**
 * Cross-tenant read sanitized-subset veto (pure kernel, fail-closed toward the unchanged verdict).
 *
 * A seeded `cross_tenant_read` does not confirm when the server visibly enforced a per-caller field projection on the
 * very object the probe read: a victim-persona readback that sent the byte-identical request (method, origin, path and
 * query, body, non-credential headers) returned that object with a superset of the probe's top-level keys, at least one
 * redacted key holds a substantive owner value (non-empty string, finite number, or a container with such a leaf;
 * booleans / nulls / empty values never count) that the probe's view removed outright or blanked to exactly `""` /
 * `null`, the canary sits only in keys both views retained (never in a redacted key), the retained
 * projection carries at least two further substantive keys (a bare reference such as an id plus the planted key is no
 * evidence of a designed shared view), and every victim-persona view of that request agrees. Structural only: no field-name or route vocabulary.
 * Collection reads: when the matched object is an element of an array in a plain REST `GET` (empty query and body), a
 * victim-persona plain `GET <probe path>/<matched id>` on the same origin and request plane also counts as a view.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-canary.ts'
import {
  innermostCanaryObjectId,
  responseLeaf,
  subtreeContainsCanary,
} from './tenancy-context-swap.ts'
import {
  findObjectById,
  hasEmptyQuery,
  hasEmptyReqBody,
  hasRangeHdr,
  stripErrorSubtrees,
} from './tenancy-secondary-fk.ts'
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
/** Plain REST `GET` with no query, body or range: the only shape whose item path is derivable from its collection path. */
const plainGet = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  f.method === 'GET' &&
  f.transport === 'rest' &&
  hasEmptyQuery(ex, f.pathAndQuery) &&
  hasEmptyReqBody(ex, f) &&
  !hasRangeHdr(ex, f)
/** The matched object itself is an array element (identity, same depth bound as `findObjectById`). */
function isArrayElement(node: unknown, target: object, d = 0): boolean {
  if (d > 8 || !node || typeof node !== 'object') return false
  if (Array.isArray(node) && node.includes(target)) return true
  return Object.values(node).some(v => isArrayElement(v, target, d + 1))
}
/** `<probe path>/<id>` when the probe is a plain collection read of the matched object, else null. */
function itemPathOf(
  ex: TenancyCanaryExchange,
  pf: FactExchange,
  data: unknown,
  obj: Rec,
  id: string,
): string | null {
  if (
    !plainGet(ex, pf) ||
    !isArrayElement(data, obj) ||
    !/^[^/?#\\]+$/.test(id) ||
    /^\.+$/.test(id)
  )
    return null
  return `${(pf.pathAndQuery.split(/[?#]/)[0] ?? '').replace(/\/+$/, '')}/${id}`
}
/** A victim-persona plain `GET` of exactly the item path, bound to the probe's origin and request plane. */
const itemReadOf = (
  ex: TenancyCanaryExchange,
  f: FactExchange,
  pf: FactExchange,
  path: string | null,
): boolean =>
  path !== null &&
  f.pathAndQuery === path &&
  plainGet(ex, f) &&
  bindEvidence([
    { dimension: 'requestPlane', claim: pf, citation: f },
    { dimension: 'origin', claim: pf.origin, citation: f.origin },
  ]).bound
/** Too deep counts as non-substantive, so a deep stripped value never vetoes (unchanged verdict). */
function substantive(v: unknown, d = 0): boolean {
  if (typeof v === 'string') return v.trim().length > 0
  if (typeof v === 'number') return Number.isFinite(v)
  if (d > 8 || !v || typeof v !== 'object') return false
  return Object.values(v).some(x => substantive(x, d + 1))
}
/** Owner key the probe's view redacted: removed outright, or blanked to exactly `""` / `null` over a substantive owner value. */
const isRedacted = (owner: Rec, probe: Rec, k: string): boolean =>
  !Object.hasOwn(probe, k) || ((probe[k] === '' || probe[k] === null) && substantive(owner[k]))
function isSanitizedSubset(owner: Rec, probe: Rec, canary: string): boolean {
  const pk = Object.keys(probe)
  if (!pk.every(k => Object.hasOwn(owner, k))) return false
  const stripped = Object.keys(owner).filter(k => isRedacted(owner, probe, k))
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
  const itemPath = itemPathOf(input.probeExchange, pf, probeData, probeObj, id)
  const persona = normStr(anchor.actorPersona),
    tenant = normStr(anchor.actorTenant)
  const owned = [anchor, ...(input.transcript ?? []), ...(input.controlExchanges ?? [])]
    .filter(
      ex =>
        !isAnonExchange(ex) &&
        normStr(ex.actorPersona) === persona &&
        normStr(ex.actorTenant) === tenant &&
        !isStaleGenerationEvidence(ex),
    )
    .map(ex => [ex, factOf(ex)] as const)
    .filter(([, f]) => f.isReadOperation)
  const agreeing = (group: typeof owned): boolean =>
    group.every(([, f]) => {
      const ok = f.isSubstantive && !f.hasTypedDenialError
      const o = ok ? findObjectById(stripErrorSubtrees(responseLeaf(f)), id) : null
      return o !== null && isSanitizedSubset(o, probeObj, canary)
    })
  // Each group is judged on its own: an item readback never overrides an agreeing same-request group, while a
  // disagreeing same-request view still blocks the item group.
  const same = owned.filter(([, f]) => sameRequest(f, pf))
  const items = owned.filter(([ex, f]) => !sameRequest(f, pf) && itemReadOf(ex, f, pf, itemPath))
  if (same.length > 0 && agreeing(same)) return same[0]![0].exchangeId
  return items.length > 0 && agreeing(items) && agreeing(same) ? items[0]![0].exchangeId : null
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
        reason: `cross_tenant_read_sanitized_subset: owner readback ${hit} of the same object returned a strict superset`,
      }
    : v
}
