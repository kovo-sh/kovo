/**
 * DJ6-S2 split of `object-binding-prg-arms.ts`: the COHORT-B-N3-HTML-PEER owner-exclusive denial witness of a
 * same-tenant probe of the k2 Post-Redirect-Get leg (`peerDenials`, legacy `ownerExclusiveDenials`), incl. the N3-302
 * denial-shaped redirect (`redirectTarget`) and its forbidden follow (`forbiddenFollow`). Its one reader is the leg
 * (`object-binding-prg-legs.ts`).
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { requestPathSegments } from './object-address.ts'
import {
  isRead,
  pathOf,
  responseMentions,
  sameOperation,
  samePrincipal,
  sameSegments,
} from './object-binding-prg-arms.ts'
import type { PrgCreated, PrgSealedCase } from './object-binding-prg-arms.ts'
import { isSuccess, statusOf, surelyBefore } from './object-binding-types.ts'
import type { BindingExchange } from './object-binding-types.ts'
import { foldStatus, outcomeIsAuthDenial } from './typed-outcome.ts'

/** The probe target carries no query, escape or fragment (one literal page). */
const plainTarget = (x: BindingExchange): boolean =>
  ![...x.request.target].some(ch => ch === '?' || ch === '%' || ch === '#')

/** A `Location` spelling two readers may resolve apart: a comma, whitespace, backslash or control character. */
const foldedLocation = (loc: string): boolean =>
  [...loc].some(ch => {
    const code = ch.charCodeAt(0)
    return ch === ',' || ch === '\\' || ch.trim() === '' || code <= 0x1f || code === 0x7f
  })

/**
 * N3-302 (legacy `denialRedirectTarget`): the target path segments of a redirect shaped like an authorization-denial
 * bounce: ONE `Location` resolving on the exchange's own http(s) origin with no query, fragment or escape, off the
 * canonical page, and no cookie set (a session reset). `unobservable`: a header plane custody did not keep.
 */
function redirectTarget(
  c: PrgSealedCase,
  e: BindingExchange,
  page: readonly string[],
): readonly string[] | 'unobservable' | null {
  if (foldStatus(statusOf(c.view, e)).kind !== 'redirect') return null
  const lines = c.view.wireHeaders(e.ref, 'response', 'location')
  const cookies = c.view.wireHeaders(e.ref, 'response', 'set-cookie')
  if ('kind' in lines || 'kind' in cookies) return 'unobservable'
  const loc = lines.length === 1 ? c.view.read(lines[0]!).trim() : ''
  const base = URL.parse(e.request.target, e.origin)
  const t = loc !== '' && base !== null ? URL.parse(loc, base) : null
  if (
    t === null ||
    base === null ||
    foldedLocation(loc) ||
    (base.protocol !== 'http:' && base.protocol !== 'https:') ||
    t.origin !== base.origin ||
    t.search !== '' ||
    t.hash !== '' ||
    t.pathname.includes('%') ||
    cookies.length > 0
  )
    return null
  const segs = requestPathSegments(t.pathname)
  return segs === null || sameSegments(segs, page) ? null : segs
}

/**
 * N3-302 (legacy `forbiddenRedirectFollow`): the same session (credential fingerprint) read exactly the bounce target
 * among `pool`, and EVERY such read is the same principal's on the origin, a strict `403` naming neither the canary
 * nor the node (a `401`, a `2xx` login form or home page never is).
 */
function forbiddenFollow(
  c: PrgSealedCase,
  o: PrgCreated,
  e: BindingExchange,
  pool: readonly BindingExchange[],
): boolean {
  const target = redirectTarget(c, e, o.page.segments)
  const fp = e.credentialFingerprint
  if (target === null || target === 'unobservable' || fp === null) return false
  const reads = pool.filter(x => {
    const segs = pathOf(x)
    return (
      x.ref !== e.ref &&
      x.credentialFingerprint === fp &&
      segs !== null &&
      sameSegments(segs, target)
    )
  })
  return (
    reads.length > 0 &&
    reads.every(
      f =>
        f.origin === e.origin &&
        samePrincipal(f, e) &&
        isRead(f) &&
        foldStatus(statusOf(c.view, f)).kind === 'forbidden' &&
        plainTarget(f) &&
        !responseMentions(c, f, c.canary) &&
        !responseMentions(c, f, o.id),
    )
  )
}

/**
 * COHORT-B-N3-HTML-PEER (legacy `ownerExclusiveDenials`): the owner-exclusive denial witnesses of a same-tenant probe,
 * else `null` (fail closed):
 *   - the canonical page ENDS at the node (an owner-only sub-view never proves the record page owner-exclusive), and
 *     the probe is not that page on the readback's origin;
 *   - the owner was never refused that page (`401` / `403`, or a denial-shaped redirect, followed or not), and no other
 *     principal, anonymous included, was ever served it a 2xx;
 *   - >= 1 witness surely after the create and before the probe: the prober's read of exactly that page bound to the
 *     owner readback's operation and origin, on the probe's own credential fingerprint, answered a strict `401` / `403`
 *     or an N3-302 redirect whose forbidden follow lies in that window, naming neither the canary nor the node.
 * The witnesses are returned so the foreign-sighting veto skips their request-plane mention (a denial showed nothing).
 */
export function peerDenials(c: PrgSealedCase, o: PrgCreated): ReadonlySet<BindingExchange> | null {
  const fp = c.probe.credentialFingerprint
  const page = o.page.segments
  const canon = (e: BindingExchange): boolean => {
    const segs = pathOf(e)
    return e.origin === o.at.origin && segs !== null && sameSegments(segs, page)
  }
  const authDenied = (e: BindingExchange) => outcomeIsAuthDenial(foldStatus(statusOf(c.view, e)))
  const ownerRefused = (e: BindingExchange) => authDenied(e) || redirectTarget(c, e, page) !== null
  if (
    fp === null ||
    o.page.index !== page.length - 1 ||
    canon(c.probe) ||
    c.ledger.some(
      e => canon(e) && (samePrincipal(e, o.at) ? ownerRefused(e) : isSuccess(statusOf(c.view, e))),
    )
  )
    return null
  const between = c.ledger.filter(
    e => surelyBefore(c.view, o.mint, e) && surelyBefore(c.view, e, c.probe),
  )
  const denied = (e: BindingExchange): boolean =>
    authDenied(e) ||
    forbiddenFollow(
      c,
      o,
      e,
      between.filter(x => surelyBefore(c.view, e, x)),
    )
  const witnesses = between.filter(
    e =>
      canon(e) &&
      samePrincipal(e, c.probe) &&
      isRead(e) &&
      plainTarget(e) &&
      e.credentialFingerprint === fp &&
      sameOperation(o.at, e, true) &&
      denied(e) &&
      !responseMentions(c, e, c.canary) &&
      !responseMentions(c, e, o.id),
  )
  return witnesses.length > 0 ? new Set(witnesses) : null
}
