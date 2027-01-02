/**
 * KIS codec of the one redirect a cross-site round left open (`layer: verify/replay`, pure): the signed-out arm of a
 * framed-click or SSO redemption round was answered a same-site `3xx` whose target no wire fact classifies, and every other
 * gate of the round's kernel held. The plane cites recorded exchanges alone. The `Location` is read off the cited fact, so
 * it is persisted once, under the capsule's own header redaction, and never as a second raw copy.
 *
 * Decoding is fail closed: an unknown member, a claim of another oracle, a probe other than the one the plane names, or an
 * exchange the capsule did not record in that part refuses the whole capsule. An absent plane stays absent.
 */
import { isDeepStrictEqual } from 'node:util'
import { headerCI } from '../../core/http/header-read.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { isRec, isStr } from './kis-capsule-arms.ts'

/** The signed-out request that was answered a `3xx`. */
export interface RedirectedExchange {
  readonly exchangeId: string
  readonly status: number
}

/** How the relying party's callback reached the other site. */
export type CallbackDelivery = 'post_message' | 'navigation'

export interface FramedLoadRedirect {
  readonly oracle: 'browser_clickjacking'
  /** The target document the signed-in browser loaded in the other site's frame: the capsule's probe. */
  readonly framed: string
  /** The same load by the browser without credentials. */
  readonly redirected: RedirectedExchange
  /** The page that browser then loaded from the `Location`; `null`: the capsule holds no row of it. */
  readonly landing: string | null
}

export interface RedemptionRedirect {
  readonly oracle: 'browser_sso'
  readonly callback: { readonly senderOrigin: string; readonly delivery: CallbackDelivery }
  /** The redemption request sent without the delivered value. */
  readonly redirected: RedirectedExchange
  /** The request that presented the delivered value. */
  readonly redeem: string
  /** The read its answer's credential opened, and that read without it; `null`: the redemption itself disclosed the data. */
  readonly derived: { readonly baselineRead: string; readonly followUpRead: string } | null
  readonly landing: string | null
}

export type CrossSiteRedirect = FramedLoadRedirect | RedemptionRedirect

/** The plane as a capsule or a capture's metadata holds it. */
export interface KisCrossSiteRedirectPlane {
  readonly crossSiteRedirect?: CrossSiteRedirect
}

/** What of a capsule the plane is resolved against. Its facts may not have passed their own gate yet. */
interface RedirectHolder {
  readonly oracle: string
  readonly reasonCode: string | null
  readonly claims: { readonly probe: string }
  readonly facts: readonly unknown[]
}

export type KisCrossSiteRedirectRead =
  | { readonly kind: 'absent' | 'malformed' }
  | {
      readonly kind: 'recorded'
      readonly redirect: CrossSiteRedirect
      /** The `Location` of the redirected exchange, resolved against its request. */
      readonly location: string
    }

const MALFORMED = { kind: 'malformed' } as const

/** The exchange whose answer or load the claim rests on. */
export function crossSiteRedirectProbeOf(redirect: CrossSiteRedirect): string {
  if (redirect.oracle === 'browser_clickjacking') return redirect.framed
  return redirect.derived === null ? redirect.redeem : redirect.derived.followUpRead
}

/** Every exchange the plane cites. */
export function crossSiteRedirectExchangesOf(redirect: CrossSiteRedirect): readonly string[] {
  const { redirected, landing } = redirect
  const own =
    redirect.oracle === 'browser_clickjacking'
      ? [redirect.framed]
      : [redirect.redeem, ...Object.values(redirect.derived ?? {})]
  return [redirected.exchangeId, ...own, ...(landing === null ? [] : [landing])]
}

const isId = (v: unknown): v is string => isStr(v) && v.trim() !== ''
const isOrigin = (v: unknown): v is string => isStr(v) && URL.parse(v)?.origin === v
const isStatusIn = (status: unknown, from: number): status is number =>
  Number.isInteger(status) && Number(status) >= from && Number(status) < from + 100

/** The plane rebuilt member by member; `null`: a member is missing or of another shape. */
function rebuiltOf(raw: Readonly<Record<string, unknown>>): CrossSiteRedirect | null {
  const { oracle, redirected, landing } = raw
  if (!isRec(redirected) || !(landing === null || isId(landing))) return null
  const { exchangeId, status } = redirected
  if (!isId(exchangeId) || !isStatusIn(status, 300)) return null
  const shared = { redirected: { exchangeId, status }, landing }
  if (oracle === 'browser_clickjacking')
    return isId(raw.framed) ? { oracle, framed: raw.framed, ...shared } : null
  if (oracle !== 'browser_sso') return null
  const { callback, redeem, derived } = raw
  if (!isRec(callback) || !isId(redeem)) return null
  const { senderOrigin, delivery } = callback
  if (!isOrigin(senderOrigin)) return null
  if (delivery !== 'post_message' && delivery !== 'navigation') return null
  const reads =
    isRec(derived) && isId(derived.baselineRead) && isId(derived.followUpRead)
      ? { baselineRead: derived.baselineRead, followUpRead: derived.followUpRead }
      : null
  if (derived !== null && reads === null) return null
  return {
    ...{ oracle, callback: { senderOrigin, delivery }, redeem, derived: reads },
    ...shared,
  }
}

/** Where the redirected exchange sent its caller (`null`: the recorded row names no address). */
function locationOf(fact: Readonly<Record<string, unknown>>): string | null {
  const { origin, path, responseHeaders } = fact
  if (!isStr(origin) || !isStr(path) || !isRec(responseHeaders)) return null
  const raw = headerCI(responseHeaders as Readonly<Record<string, string>>, 'location')
  const base = URL.parse(path, origin)
  const target = raw === '' || base === null ? null : URL.parse(raw, base)
  return target?.protocol === 'http:' || target?.protocol === 'https:' ? target.href : null
}

/** The plane of a capsule whose claims already passed their own gate, every cited exchange resolved among its facts. */
export function decodeKisCrossSiteRedirect(
  capsule: RedirectHolder & { readonly crossSiteRedirect?: unknown },
): KisCrossSiteRedirectRead {
  const raw = capsule.crossSiteRedirect
  if (raw === undefined) return { kind: 'absent' }
  const redirect = isRec(raw) ? rebuiltOf(raw) : null
  // Rebuilt from its known members alone, so any further one makes the two differ.
  if (redirect === null || !isDeepStrictEqual(redirect, raw)) return MALFORMED
  if (redirect.oracle !== capsule.oracle || capsule.reasonCode !== EFFECT_POLICY_OPEN)
    return MALFORMED
  if (crossSiteRedirectProbeOf(redirect) !== capsule.claims.probe) return MALFORMED
  const ids = crossSiteRedirectExchangesOf(redirect)
  const cited = new Map(
    capsule.facts.flatMap(f =>
      isRec(f) && isStr(f.exchangeId) && ids.includes(f.exchangeId)
        ? [[f.exchangeId, f] as const]
        : [],
    ),
  )
  // As many facts as citations: each one resolves, and no exchange plays two parts.
  if (cited.size !== ids.length) return MALFORMED
  const { redirected, landing } = redirect
  const turned = cited.get(redirected.exchangeId)!
  const probe = cited.get(capsule.claims.probe)!
  if (turned.status !== redirected.status || !isStatusIn(probe.status, 200)) return MALFORMED
  if (landing !== null) {
    const page = cited.get(landing)!
    const isSameCaller = page.actorPersona === turned.actorPersona
    if (page.method !== 'GET' || isStatusIn(page.status, 300) || !isSameCaller) return MALFORMED
  }
  const location = locationOf(turned)
  return location === null ? MALFORMED : { kind: 'recorded', redirect, location }
}

/**
 * A captured capsule with the redirect its own claim left open; a capsule of another claim, and a round with none, keep
 * their exact bytes. Throws on a plane the reader would refuse, so the live tap reports the loss.
 */
export function withCrossSiteRedirect<S extends RedirectHolder & KisCrossSiteRedirectPlane>(
  capsule: S,
  { crossSiteRedirect }: KisCrossSiteRedirectPlane,
): S {
  if (crossSiteRedirect === undefined || crossSiteRedirect.oracle !== capsule.oracle) return capsule
  const read = decodeKisCrossSiteRedirect({ ...capsule, crossSiteRedirect })
  if (read.kind !== 'recorded') throw new TypeError('KIS capture: cross_site_redirect_unresolved')
  return { ...capsule, crossSiteRedirect: read.redirect }
}
