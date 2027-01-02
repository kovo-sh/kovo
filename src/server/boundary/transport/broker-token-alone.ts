/**
 * What of a persona's login a hop carries when Chromium would not send every cookie with it: its token and never a cookie
 * (`BrokerHttpRequest.hostTokenAlone`), or the cookies that ride a cross-site request (`hostCrossSite`). The one place
 * that decides it, on the very headers the hop was about to send, whichever login they are of and however new.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { assertNever } from '../../../shared/run-status.ts'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { ridesAt } from '../auth/credential-place.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import { attachedSameSite } from '../custody/session-snapshot-codec.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { cookieHeaderPairs, selectEligibleJarCookies } from './broker-hop-cookies.ts'
import { loginCookieScopes, type VaultCookieCredential } from './broker-hop-cookie-merge.ts'
import { parseSetCookieHeaderEntries } from './broker-jar-cookies.ts'
import type { JarCookieEntry } from './broker-jar-types.ts'
import type { ForkRide } from './persona-session-sentinel.ts'
import {
  type BrokerHttpRequest,
  stageOutboundHeaders,
  type StagedOutboundHeaders,
} from './broker-types.ts'

type HostCookieFields = Pick<BrokerHttpRequest, 'hostTokenAlone' | 'hostCrossSite'>

/**
 * `held` without its cookies. `undefined` when no credential is left among them: a routing selector or another
 * request-shaping header signs nobody in, so the hop then speaks for nobody. The header a `header` persona declares as
 * its credential signs it in whatever its name.
 */
export function tokenAloneHeaders(
  held: HeaderBag,
  persona: Pick<ResolvedPersona, 'routingHeaders' | 'authKind' | 'headerName'> | undefined,
): StagedOutboundHeaders | undefined {
  const left = Object.entries(held ?? {}).filter(([name]) => ridesAt('token', name))
  const routing = new Set(Object.keys(persona?.routingHeaders ?? {}).map(n => n.toLowerCase()))
  const own = new Set(left.map(([name]) => name.toLowerCase()).filter(name => !routing.has(name)))
  const declared = persona?.authKind === 'header' ? persona.headerName?.toLowerCase() : undefined
  const signsIn = [...own].some(name => name === declared || isPrincipalCredentialHeader(name, own))
  return signsIn ? stageOutboundHeaders(Object.fromEntries(left)) : undefined
}

/**
 * How long Chromium sends a cookie without a `SameSite` attribute with a form another site posts to a window, counted from
 * when the cookie got its value: "Lax-allow-unsafe" (RFC 6265bis §5.6.7.2), which sign-in providers' callbacks rely on.
 */
const LAX_ALLOW_UNSAFE_MAX_AGE_MS = 120_000

/**
 * Whether Chromium sends `cookie` with a cross-site request. Without an attribute it counts as `Lax`; one whose attribute
 * nobody recorded might be `Strict`, and a partitioned one belongs to another page's partition: neither rides.
 * `heldSince`: when the cookie got its value (`null`: before anybody watched, at the sign-in).
 */
function ridesCrossSite(
  { sameSite, partition }: Pick<CustodyCookie, 'sameSite' | 'partition'>,
  heldSince: number | null,
  reach: NonNullable<BrokerHttpRequest['hostCrossSite']>,
): boolean {
  if (sameSite.kind === 'unknown') return false
  const level = attachedSameSite({ sameSite }) ?? 'Lax'
  switch (reach) {
    case 'navigation':
      return level !== 'Strict'
    case 'post_navigation':
      if (attachedSameSite({ sameSite }) === undefined && heldSince !== null)
        return Date.now() - heldSince <= LAX_ALLOW_UNSAFE_MAX_AGE_MS
      return level === 'None' && partition.kind === 'none'
    case 'subresource':
      return level === 'None' && partition.kind === 'none'
    default:
      return assertNever(reach, 'BrokerHttpRequest.hostCrossSite')
  }
}

/** The headers of `login` that `req` carries. `undefined`: it presents nothing of it. */
export function carriedLoginHeaders(
  req: HostCookieFields,
  headers: HeaderBag,
  persona: ResolvedPersona | undefined,
  login: VaultCookieCredential['login'],
): StagedOutboundHeaders | undefined {
  if (req.hostTokenAlone) return tokenAloneHeaders(headers, persona)
  const { hostCrossSite: reach } = req
  if (!headers) return undefined
  if (reach === undefined) return stageOutboundHeaders(headers)
  const riding = loginCookieScopes(persona, login).filter(cookie =>
    ridesCrossSite(cookie, null, reach),
  )
  const cookies = Object.entries(headers)
    .filter(([name]) => name.toLowerCase() === 'cookie')
    .flatMap(([, value]) => cookieHeaderPairs(value))
    .filter(([name, value]) => riding.some(held => held.name === name && held.value === value))
  if (cookies.length === 0) return tokenAloneHeaders(headers, persona)
  const rest = Object.entries(headers).filter(([name]) => name.toLowerCase() !== 'cookie')
  const cookie = cookies.map(pair => pair.join('=')).join('; ')
  return stageOutboundHeaders(Object.fromEntries([...rest, ['Cookie', cookie]]))
}

/** The jar cookies `req` may carry. */
export function carriedJarCookies(
  req: HostCookieFields,
  held: readonly JarCookieEntry[],
): readonly JarCookieEntry[] {
  const { hostCrossSite: reach } = req
  if (reach === undefined) return held
  return held.filter(({ cookie, heldSince }) => ridesCrossSite(cookie, heldSince, reach))
}

/** How many of the jar's cookies `req` presents at `url`, and whether it leaves out any that belong there. */
export function carriedJarCookieCount(
  req: HostCookieFields & Pick<BrokerHttpRequest, 'method'>,
  held: Iterable<JarCookieEntry> | undefined,
  url: URL,
): { readonly carried: number; readonly leavesOut: boolean } {
  const jarred = [...(held ?? [])]
  if (req.hostCrossSite === undefined) return { carried: jarred.length, leavesOut: false }
  const countOf = (cookies: readonly JarCookieEntry[], isCrossSiteHop: boolean) =>
    selectEligibleJarCookies({ cookies, url, isCrossSiteHop, activeMethod: req.method }).size
  const carried = countOf(carriedJarCookies(req, jarred), true)
  return { carried, leavesOut: carried < countOf(jarred, false) }
}

/**
 * How much of its login a hop carried: all of it, its token without every cookie, or some cookies alone. Only the last
 * may have left out what signs the persona in, so its refusal says nothing about the session.
 */
export type LoginRide = 'whole' | 'token' | 'cookies_in_part'

/** Whether a hop that carries the cookies of `login` alone leaves out another header the host would have added. */
function leavesHeadersOut(login: HeaderBag, persona: ResolvedPersona | undefined): boolean {
  if (headerCI(login ?? {}, 'cookie') === '') return false // it rides whole (`carriesCookiesAlone`)
  const companions = Object.keys(persona?.session?.headerCustody?.companions ?? {})
  return Object.keys(login ?? {}).length > 1 || companions.length > 0
}

/** `login`: the headers of the whole login; `carried`: those of them the hop presents. */
export function loginRideOf(
  req: HostCookieFields & Pick<BrokerHttpRequest, 'hostCookiesAlone'>,
  login: HeaderBag,
  carried: HeaderBag,
  persona: ResolvedPersona | undefined,
  jarLeavesOut: boolean,
): LoginRide {
  if (req.hostTokenAlone) return 'token'
  if (req.hostCookiesAlone && leavesHeadersOut(login, persona)) return 'cookies_in_part'
  if (req.hostCrossSite === undefined) return 'whole'
  const cookiesOf = (headers: HeaderBag) =>
    cookieHeaderPairs(headerCI(headers ?? {}, 'cookie')).length
  if (!jarLeavesOut && cookiesOf(carried) === cookiesOf(login)) return 'whole'
  return tokenAloneHeaders(carried, persona) === undefined ? 'cookies_in_part' : 'token'
}

/** Whether the answer to a cross-site request sets `None` cookies only. A window's navigation is no subresource's. */
function setsNoneAlone(crossSite: BrokerHttpRequest['hostCrossSite'] | null): boolean {
  switch (crossSite) {
    case undefined:
    case null:
    case 'navigation':
    case 'post_navigation':
      return false
    case 'subresource':
      return true
    default:
      return assertNever(crossSite, 'BrokerHttpRequest.hostCrossSite')
  }
}

/** The `Set-Cookie` lines of `headers` by whether Chromium stores them, each as headers of their own. */
export function splitResponseCookies(
  crossSite: BrokerHttpRequest['hostCrossSite'] | null,
  headers: IncomingHttpHeaders,
  url: URL,
): { readonly stored: IncomingHttpHeaders; readonly refused: IncomingHttpHeaders } {
  const lines = headers['set-cookie']
  if (!setsNoneAlone(crossSite) || lines === undefined) return { stored: headers, refused: {} }
  const isNone = (line: string) =>
    parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url).some(
      ({ entry }) => attachedSameSite(entry.cookie) === 'None',
    )
  return {
    stored: { ...headers, 'set-cookie': lines.filter(isNone) },
    refused: { 'set-cookie': lines.filter(line => !isNone(line)) },
  }
}

/** What a hop of `req` presents of the shared session's copy on a fork. */
export function forkRideOf(
  req: Pick<BrokerHttpRequest, 'authMutation'>,
  isolatedKey: string | null,
  ride: LoginRide,
): ForkRide {
  if (isolatedKey !== null || req.authMutation) return 'own'
  return ride === 'whole' ? 'shared' : 'part'
}
