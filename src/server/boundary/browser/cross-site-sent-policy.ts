/**
 * The policy a lab page of a Mode 2 session is handed, and the one its record keeps (`layer: boundary`).
 *
 * A plain-HTTP lab page is handed its `Content-Security-Policy` without `upgrade-insecure-requests`
 * (`loadLabPagesOverHttp`), but a Mode 2 record is read back from Chromium, which only ever saw that shortened copy. So the
 * session's proxy sends what it replaced along with the same response, on one header line of its own
 * ({@link handLabPagesOverHttp}), and every host reader of the response puts it back ({@link responseHeadersAsSent}). The
 * original rides on its own response, so nothing pairs a response with its original by URL or order.
 *
 * Only the host writes that line: its name is random per process, and the proxy replaces one that a plain-HTTP target
 * echoes back.
 */
import { randomBytes } from 'node:crypto'
import type {
  CrossSiteHeaderLine,
  CrossSiteRecordedHeaders,
} from '../../core/ports/browser-witness.ts'
import { loadLabPagesOverHttp } from '../auth/lab-secure-cookie.ts'
import type { LoopbackProxyPolicy } from '../egress/gateway.ts'
import type { ScopedLiveResponse } from './scoped-browser-live-page-types.ts'

const CSP = 'content-security-policy'
const SENT_PREFIX = 'x-kovo-sent-policy-'
/** Rides only the hop from the loopback proxy to Chromium, like the `Proxy-*` lines of a request. */
const SENT_HEADER = `${SENT_PREFIX}${randomBytes(16).toString('hex')}`
const REPLACED: readonly string[] = [CSP, SENT_HEADER]

/** The proxy hook: a page of a lab origin (`isLabOrigin`) loads over plain HTTP, and its response says what was replaced. */
export function handLabPagesOverHttp(
  isLabOrigin: (origin: string) => boolean,
): NonNullable<LoopbackProxyPolicy['transformResponseHeaders']> {
  const loadOverHttp = loadLabPagesOverHttp(isLabOrigin)
  return (url, headers) => {
    const handed = loadOverHttp(url, headers)
    if (handed[CSP] === headers[CSP] && headers[SENT_HEADER] === undefined) return headers
    const sent = REPLACED.flatMap(name => {
      const value = headers[name]
      return typeof value === 'string' ? [{ name, value }] : []
    })
    return { ...handed, [SENT_HEADER]: Buffer.from(JSON.stringify(sent)).toString('base64url') }
  }
}

/** The lines the proxy replaced (`null`: `value` is not one it wrote). */
function replacedLines(value: string): readonly CrossSiteHeaderLine[] | null {
  try {
    const lines: unknown = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    const whole =
      Array.isArray(lines) &&
      lines.every(l => REPLACED.includes(l?.name) && typeof l.value === 'string')
    return whole ? (lines as CrossSiteHeaderLine[]) : null
  } catch {
    return null
  }
}

/**
 * The response headers the target sent, from the ones Chromium received. `truncated` when the proxy's line is there but
 * cannot be read: the policy beside it is then known to be shortened, and no record may pass it off as whole.
 */
export function responseHeadersAsSent(
  received: CrossSiteRecordedHeaders,
): CrossSiteRecordedHeaders {
  if (received.kind === 'truncated') return received
  const [carrier, ...more] = received.lines.filter(l =>
    l.name.toLowerCase().startsWith(SENT_PREFIX),
  )
  if (carrier === undefined) return received
  const sent =
    more.length === 0 && carrier.name.toLowerCase() === SENT_HEADER
      ? replacedLines(carrier.value)
      : null
  if (sent === null) return { kind: 'truncated' }
  const untouched = received.lines.filter(l => !REPLACED.includes(l.name.toLowerCase()))
  return { kind: 'lossless', lines: [...untouched, ...sent] }
}

/**
 * `received` as a script of the test reads it: with the headers the target sent, like the wire record. `headers()` throws
 * when they cannot be read whole.
 */
export function liveResponseAsSent(received: ScopedLiveResponse): ScopedLiveResponse {
  const headers = (): Record<string, string> => {
    const lines = Object.entries(received.headers()).map(([name, value]) => ({ name, value }))
    const sent = responseHeadersAsSent({ kind: 'lossless', lines })
    if (sent.kind === 'truncated') throw new Error('cross_site_response_headers_unproven')
    return Object.fromEntries(sent.lines.map(l => [l.name, l.value]))
  }
  return Object.freeze({ ...received, headers })
}
