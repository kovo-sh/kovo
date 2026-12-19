/**
 * COHORT-B-N3-HTML-PEER (a) R3-05: the owner-exclusive denial witness for a same-tenant peer `read` bound through a
 * server-rendered PRG created object (`tenancy-created-id.ts` `prgHtmlReadBinding`). A team-visible HTML view legitimately
 * shows a teammate's record (C62 / R3-05), so the PRG binding stays closed to peers unless the SAME round proves the
 * canonical owner page itself is owner-exclusive: the owner's own canary readback of that page (the PRG binding's own
 * floor), the prober's clean credentialed read of that exact page answered with a strict `401` / `403` (or N3-302 a
 * {@link forbiddenRedirectFollow}), and the probe a DIFFERENT surface. Every later `tenancy_canary` peer gate (E1 / E2,
 * peer baseline, peer isolation) still runs.
 */
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { exchangeMentions } from './tenancy-location-id.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { normStr } from '../support/tenant-identity.ts'
import { oracleFactId, type OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'

/** Non-empty path segments of a request target (query / fragment dropped). */
export const pathSegments = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
export const sameSegments = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
/** Same principal: persona + tenant. */
export const sameOwner = (a: FactExchange, b: FactExchange): boolean =>
  normStr(a.actorPersona) === normStr(b.actorPersona) && normStr(a.tenant) === normStr(b.tenant)

/**
 * N3-302: the target path segments of a `3xx` shaped like an authorization-denial redirect, else null. Path vocabulary never
 * decides it (the shared auth-redirect classifier folds login and forbidden pages alike): the redirect carries ONE `Location`
 * (no commas, whitespace, control characters or backslashes) resolving on the exchange's own http(s) origin with no query,
 * fragment or escape (a `?next=` return-to is a login bounce), off the denied object path, and sets no cookie (a session
 * reset / logout). The shape alone never admits a witness ({@link forbiddenRedirectFollow}); it alone vetoes the owner.
 */
function denialRedirectTarget(
  e: FactExchange,
  o: { readonly segments: readonly string[] },
): readonly string[] | null {
  const named = Object.entries(e.responseHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const loc = named.length === 1 ? named[0]![1].trim() : '',
    base = URL.parse(e.pathAndQuery, e.origin),
    t = loc && base ? URL.parse(loc, base) : null
  if (
    !t ||
    !base ||
    foldStatus(e.status).kind !== 'redirect' ||
    /[,\s\\\u0000-\u001f\u007f]/.test(loc) ||
    (base.protocol !== 'http:' && base.protocol !== 'https:') ||
    t.origin !== base.origin ||
    t.search !== '' ||
    t.hash !== '' ||
    t.pathname.includes('%') ||
    sameSegments(pathSegments(t.pathname), o.segments) ||
    Object.keys(e.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')
  )
    return null
  return pathSegments(t.pathname)
}

/**
 * N3-302: the follow of a {@link denialRedirectTarget} `3xx`, else null. The SAME session (credential fingerprint) read
 * exactly that target in `pool` (the caller's host-ordered exchanges after the redirect), and EVERY such read is the same
 * principal's on the origin, answered a strict `403` (`forbidden`: an authenticated principal refused; a `401`, a `2xx`
 * login form or home page never is) naming neither the canary nor the id.
 */
function forbiddenRedirectFollow(
  e: FactExchange,
  pool: readonly FactExchange[],
  fps: ReadonlyMap<string, string>,
  o: { readonly id: string; readonly segments: readonly string[] },
  canary: string,
): FactExchange | null {
  const target = denialRedirectTarget(e, o),
    fp = fps.get(e.exchangeId)
  if (!target || !fp) return null
  const reads = pool.filter(
    x =>
      x !== e && fps.get(x.exchangeId) === fp && sameSegments(pathSegments(x.pathAndQuery), target),
  )
  return reads.length > 0 &&
    reads.every(
      f =>
        f.origin === e.origin &&
        sameOwner(f, e) &&
        f.isReadOperation &&
        foldStatus(f.status).kind === 'forbidden' &&
        !/[?%#]/.test(f.pathAndQuery) &&
        !exchangeMentions(f, canary, 'response') &&
        !exchangeMentions(f, o.id, 'response', boundedContains),
    )
    ? reads[0]!
    : null
}

/**
 * The owner-exclusive denial witnesses (the prober's denied reads of the canonical owner page), else null (fail closed):
 *   - the canonical owner path `o.segments` ENDS at the id (`o.index`): a readback of an owner-only sub-view
 *     (`/requests/42/edit`) never proves the record page itself owner-exclusive, so its denial never admits a probe of a
 *     sibling view of the same id (R3-05 review);
 *   - the probe is not the canonical owner path on the owner readback's origin;
 *   - the owner (persona + tenant of `o.at`) was never denied that path (`401` / `403`, or a {@link denialRedirectTarget}
 *     redirect, followed or not: R3-05 review): a page closed to every principal, e.g. a locked record, is not owner-exclusive;
 *   - no principal other than the owner (persona + tenant of the readback `o.at`), anonymous included, was ever served a
 *     2xx on that path (a team-visible view, or a later grant, is never owner-exclusive);
 *   - >= 1 witness among `between` (the caller's host-ordered exchanges after the create and before the probe): a read
 *     of exactly that path (no query, escape or fragment) bound to the owner readback's decoded operation and origin, by
 *     the prober (persona + tenant of the probe) on the probe's own broker credential fingerprint, answered with a strict
 *     HTTP `401` / `403`, or (N3-302) a redirect whose {@link forbiddenRedirectFollow} lies in `between`, whose response
 *     names neither the canary nor the id. An anonymous denial, another persona's denial, a login bounce, or a denial on
 *     any other URL never stands in for it.
 * `later(e)`: the caller's host-ordered exchanges recorded after `e` (host-window ordering stays private to the seal).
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
  later: (e: FactExchange) => readonly FactExchange[],
): ReadonlySet<FactExchange> | null {
  const fp = normStr(w.probeExchange.credentialFingerprint)
  const fps = new Map(
    (w.transcript ?? []).map(x => [oracleFactId(x), normStr(x.credentialFingerprint)]),
  )
  const canon = (e: FactExchange): boolean =>
    e.origin === o.at.origin && sameSegments(pathSegments(e.pathAndQuery), o.segments)
  const denied = (e: FactExchange): boolean =>
    isHttpAuthDenied(e.status) ||
    forbiddenRedirectFollow(
      e,
      later(e).filter(x => between.includes(x)),
      fps,
      o,
      w.victimCanary,
    ) !== null
  if (
    !fp ||
    o.index !== o.segments.length - 1 ||
    canon(probe) ||
    all.some(
      e =>
        canon(e) &&
        (sameOwner(e, o.at)
          ? isHttpAuthDenied(e.status) || denialRedirectTarget(e, o) !== null
          : isHttp2xx(e.status)),
    )
  )
    return null
  const witnesses = between.filter(
    e =>
      canon(e) &&
      sameOwner(e, probe) &&
      e.isReadOperation &&
      denied(e) &&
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
