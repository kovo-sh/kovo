import type { IncomingMessage, ServerResponse } from 'node:http'
import { bootstrapParam } from './serve-local-session.ts'
import {
  isAllowedSecFetchSite,
  rejectSession,
  runOfPath,
  type SignedOutPage,
} from './serve-http-guards.ts'

/**
 * Content-Security-Policy of the hop page: no scripts, styles, subresources, forms, frames or `<base>`.
 * The page only carries a `<meta http-equiv="refresh">` (not governed by CSP) and a plain fallback link.
 */
const bootstrapHopCsp =
  "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const escapeAttribute = (text: string): string =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')

/**
 * Same-origin post-handshake target: the requested path and query with every bootstrap param removed. Leading slash
 * runs collapse to one so the target can never read as a scheme-relative `//host` URL.
 */
function bootstrapHandoffPath(requested: URL): string {
  const target = new URL(requested.href)
  target.searchParams.delete(bootstrapParam)
  return `/${target.pathname.replace(/^\/+/, '')}${target.search}`
}

/** Minimal Kovo document whose refresh starts a fresh, same-origin navigation to `origin + path`. */
function bootstrapHopPage(origin: string, path: string): string {
  const href = escapeAttribute(`${origin}${path}`)
  return (
    '<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">' +
    `<meta http-equiv="refresh" content="0;url=${href}"><title>Opening Kovo</title></head>` +
    `<body><p><a href="${href}">Open Kovo</a></p></body></html>`
  )
}

/**
 * Answer a GET whose single-use bootstrap/pairing token was just accepted: set the session cookie, then hand the
 * browser to the token-free target.
 *
 * A token link opened from another site (a local `file://` launcher page, another loopback host) gets the hop page, so
 * its target loads as a same-origin request. Direct opens (`none`, `same-origin`, or no header) keep the plain 303.
 */
export function sendBootstrapHandoff(
  req: IncomingMessage,
  res: ServerResponse,
  requested: URL,
  origin: string,
  cookie: string,
): void {
  res.setHeader('set-cookie', cookie)
  if (isAllowedSecFetchSite(req.headers['sec-fetch-site'], true))
    return openWithoutToken(res, requested)
  sendSameOriginHop(res, requested, origin)
}

/**
 * Answer a page load that came from another site with a tiny Kovo document that refreshes to the same page. Browsers
 * compute `Sec-Fetch-Site` and SameSite cookie eligibility over the whole redirect chain, so a 303 would still count as
 * cross-site; a refresh starts in a Kovo page, so it carries `Sec-Fetch-Site: same-origin` and SameSite=Strict cookies.
 */
export function sendSameOriginHop(res: ServerResponse, requested: URL, origin: string): void {
  sendHopPage(res, 200, origin, bootstrapHandoffPath(requested))
}

/** Send the browser to what a token link asks for, without its token. */
export function openWithoutToken(res: ServerResponse, requested: URL): void {
  res.writeHead(303, { location: bootstrapHandoffPath(requested) }).end()
}

/**
 * Answer a token link that is used or too old, in a request without a session or from another site.
 *
 * The server does not act on the session of a token link opened from another site (a chat in the browser). The hop page
 * asks again from Kovo's own page: a browser with a session gets the page, any other the sign-in page. It leads only
 * to a run or the start page, and without the query: another site must not reach any other address this way.
 */
export function refuseSpentLink(
  req: IncomingMessage,
  res: ServerResponse,
  requested: URL,
  origin: string,
  page: Omit<SignedOutPage, 'runId'>,
): void {
  const runId = runOfPath(requested.pathname)
  const target = runId !== null ? `/runs/${runId}` : requested.pathname === '/' ? '/' : null
  if (target === null || isAllowedSecFetchSite(req.headers['sec-fetch-site'], true))
    return rejectSession(res, { ...page, runId })
  sendHopPage(res, 401, origin, target)
}

function sendHopPage(res: ServerResponse, status: 200 | 401, origin: string, path: string): void {
  const body = bootstrapHopPage(origin, path)
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'content-security-policy': bootstrapHopCsp,
    'referrer-policy': 'no-referrer',
    'cache-control': 'no-store',
  })
  res.end(body)
}
