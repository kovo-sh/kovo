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
import type { HeaderBag } from '../../core/http/header-read.ts'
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

/** How many of the jar's cookies `req` presents at `url`. */
export function carriedJarCookieCount(
  req: HostCookieFields & Pick<BrokerHttpRequest, 'method'>,
  held: Iterable<JarCookieEntry> | undefined,
  url: URL,
): number {
  const jarred = [...(held ?? [])]
  if (req.hostCrossSite === undefined) return jarred.length
  const cookies = carriedJarCookies(req, jarred)
  const at = { url, isCrossSiteHop: true, activeMethod: req.method }
  return selectEligibleJarCookies({ cookies, ...at }).size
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

/** `headers` with the `Set-Cookie` lines Chromium stores. */
export function storedResponseHeaders(
  crossSite: BrokerHttpRequest['hostCrossSite'] | null,
  headers: IncomingHttpHeaders,
  url: URL,
): IncomingHttpHeaders {
  const lines = headers['set-cookie']
  if (!setsNoneAlone(crossSite) || lines === undefined) return headers
  const stored = lines.filter(line =>
    parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url).some(
      ({ entry }) => attachedSameSite(entry.cookie) === 'None',
    ),
  )
  return { ...headers, 'set-cookie': stored }
}

/** What a hop of `req` presents of the shared session's copy on a fork. */
export function forkRideOf(
  req: HostCookieFields & Pick<BrokerHttpRequest, 'authMutation'>,
  isolatedKey: string | null,
): ForkRide {
  if (isolatedKey !== null || req.authMutation) return 'own'
  return req.hostTokenAlone || req.hostCrossSite ? 'part' : 'shared'
}
