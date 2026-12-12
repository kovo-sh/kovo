/**
 * COHORT-B-N3-HTML-PEER (a) R3-05: the owner-exclusive denial witness for a same-tenant peer `read` bound through a
 * server-rendered PRG created object (`tenancy-created-id.ts` `prgHtmlReadBinding`). A team-visible HTML view legitimately
 * shows a teammate's record (C62 / R3-05), so the PRG binding stays closed to peers unless the SAME round proves the
 * canonical owner page itself is owner-exclusive: the owner's own canary readback of that page (the PRG binding's own
 * floor), the prober's clean credentialed read of that exact page answered with a strict `401` / `403`, and the probe a
 * DIFFERENT surface. Every later `tenancy_canary` peer gate (E1 / E2, peer baseline, peer isolation) still runs.
 */
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { exchangeMentions } from './tenancy-location-id.ts'
import {
  boundedContains,
  normStr,
  oracleFactId,
  type OracleExchangeLike,
} from './tenancy-visibility.ts'

/** Non-empty path segments of a request target (query / fragment dropped). */
export const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
export const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
/** Same principal: persona + tenant. */
export const sameOwner = (a: FactExchange, b: FactExchange): boolean =>
  normStr(a.actorPersona) === normStr(b.actorPersona) && normStr(a.tenant) === normStr(b.tenant)

/**
 * The owner-exclusive denial witnesses (the prober's denied reads of the canonical owner page), else null (fail closed):
 *   - the canonical owner path `o.segments` ENDS at the id (`o.index`): a readback of an owner-only sub-view
 *     (`/requests/42/edit`) never proves the record page itself owner-exclusive, so its denial never admits a probe of a
 *     sibling view of the same id (R3-05 review);
 *   - the probe is not the canonical owner path on the owner readback's origin;
 *   - the owner (persona + tenant of `o.at`) was never answered a `401` / `403` on that path (a page closed to every
 *     principal, e.g. a locked record, is not owner-exclusive);
 *   - no principal other than the owner (persona + tenant of the readback `o.at`), anonymous included, was ever served a
 *     2xx on that path (a team-visible view, or a later grant, is never owner-exclusive);
 *   - >= 1 witness among `between` (the caller's host-ordered exchanges after the create and before the probe): a read
 *     of exactly that path (no query, escape or fragment) bound to the owner readback's decoded operation and origin, by
 *     the prober (persona + tenant of the probe) on the probe's own broker credential fingerprint, answered with a strict
 *     HTTP `401` / `403` whose response names neither the canary nor the id. An anonymous denial, another persona's
 *     denial, or a denial on any other URL never stands in for it.
 * The witnesses are returned so the caller's foreign-sighting veto skips their request-plane id mention (a denied read
 * never showed the prober the object).
 */
export function ownerExclusiveDenials(
  between: readonly FactExchange[],
  all: readonly FactExchange[],
  probe: FactExchange,
  o: {
    readonly id: string
    readonly segments: readonly string[]
    readonly index: number
    readonly at: FactExchange
  },
  w: {
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
    readonly transcript?: readonly OracleExchangeLike[]
  },
): ReadonlySet<FactExchange> | null {
  const fp = normStr(w.probeExchange.credentialFingerprint)
  const fps = new Map(
    (w.transcript ?? []).map(x => [oracleFactId(x), normStr(x.credentialFingerprint)]),
  )
  const canon = (e: FactExchange): boolean =>
    e.origin === o.at.origin && sameSegments(pathSegments(e.pathAndQuery), o.segments)
  if (
    !fp ||
    o.index !== o.segments.length - 1 ||
    canon(probe) ||
    all.some(
      e => canon(e) && (sameOwner(e, o.at) ? isHttpAuthDenied(e.status) : isHttp2xx(e.status)),
    )
  )
    return null
  const witnesses = between.filter(
    e =>
      canon(e) &&
      sameOwner(e, probe) &&
      e.isReadOperation &&
      isHttpAuthDenied(e.status) &&
      !/[?%#]/.test(e.pathAndQuery) &&
      bindEvidence([
        operationRequirement(o.at, e),
        { dimension: 'origin', claim: o.at.origin, citation: e.origin },
      ]).bound &&
      fps.get(e.exchangeId) === fp &&
      !exchangeMentions(e, w.victimCanary, 'response') &&
      !exchangeMentions(e, o.id, 'response', boundedContains),
  )
  return witnesses.length > 0 ? new Set(witnesses) : null
}
