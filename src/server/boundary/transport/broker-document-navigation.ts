/**
 * What a browser itself can send when it loads a document (a page or a frame): its cookies, never an `Authorization`,
 * API key or tenant header. Those only ride requests the page's own script makes. The broker adds a persona's headers to
 * page traffic, so on a document it adds the cookies alone. A page that opens only with a header then stays closed, as it
 * does for a real visitor. A header the browser sent by itself is no persona header and is forwarded as it came.
 */
import { headerCI } from '../../core/http/header-read.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

/** Whether the hop is a browser's own load of a document, as the wire tap saw it. */
const isDocumentNavigation = ({ egress }: Pick<BrokerHttpRequest, 'egress'>): boolean =>
  egress.plane === 'page_http' && egress.load === 'document'

type LoginHop = Pick<BrokerHttpRequest, 'egress' | 'hostCookiesAlone'>

/**
 * Whether the hop leaves out every header of `login` but its cookies: a document load, and the cross-site request of a
 * proof (`BrokerHttpRequest.hostCookiesAlone`) by a user who has a sign-in cookie.
 */
export const carriesCookiesAlone = (
  req: LoginHop,
  login: Record<string, string> | undefined,
): boolean =>
  isDocumentNavigation(req) ||
  (req.hostCookiesAlone === true && headerCI(login ?? {}, 'cookie') !== '')

/** The persona headers the hop may carry: the `Cookie` alone ({@link carriesCookiesAlone}), or all of them. */
export function hopPersonaHeaders<H extends Record<string, string> | undefined>(
  req: LoginHop,
  headers: H,
): H | Record<string, string> {
  if (headers === undefined || !carriesCookiesAlone(req, headers)) return headers
  return Object.fromEntries(
    Object.entries(headers).filter(([name]) => name.toLowerCase() === 'cookie'),
  )
}

/**
 * The held persona headers a document load left out when it carries no persona credential at all; empty on any other hop.
 * Its answer then says nothing about the persona's session, whatever cookies the jar added.
 */
export function withheldPersonaHeaders(
  req: LoginHop,
  held: Record<string, string> | undefined,
): readonly string[] {
  if (Object.keys(hopPersonaHeaders(req, held) ?? {}).length > 0) return []
  return Object.keys(held ?? {}).map(name => name.toLowerCase())
}

/**
 * Whether the hop speaks for its persona. A document that lost its only persona header still does when the persona's
 * session jar holds a cookie, so the vetoes on that account's own writes keep judging it. With neither it is a
 * signed-out load, and its refusal never asks for a new sign-in.
 */
export function hopSpeaksForPersona(
  held: Record<string, string> | undefined,
  carried: Record<string, string> | undefined,
  jarCookies: number,
): boolean {
  if (Object.keys(carried ?? {}).length > 0) return true
  return Object.keys(held ?? {}).length > 0 && jarCookies > 0
}
