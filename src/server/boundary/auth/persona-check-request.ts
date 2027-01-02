/**
 * The one request of a persona sign-in check (`persona-auth-probe.ts`), on the wire and in its verdict: signed in and signed
 * out Kovo sends the identical method, body and headers, so the two answers differ by the session alone.
 */
import { createHash } from 'node:crypto'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { PersonaCheckRequest } from '../custody/persona-sign-in-check.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import type { CapturedResponseBody } from '../transport/broker-response-custody.ts'
import { namedValues, namesRecord, readRecord } from '../transport/persona-self-principal.ts'
import { normalizeVerifyPath } from './session-liveness.ts'

/** What the caller named: a path to open, or a request to send; `undefined` when it named neither. */
export function namedCheckRequest(input: {
  readonly path?: string | undefined
  readonly request?: PersonaCheckRequest | undefined
}): PersonaCheckRequest | undefined {
  if (input.request !== undefined)
    return { ...input.request, path: normalizeVerifyPath(input.request.path) }
  return input.path === undefined
    ? undefined
    : { method: 'GET', path: normalizeVerifyPath(input.path) }
}

/** Where a redirect of `origin` leads on `origin` itself; null when it leaves it. */
export function resolveSameOriginRedirectPath(
  origin: CanonicalOrigin,
  location: string,
): string | null {
  try {
    const resolved = new URL(location, origin)
    if (resolved.origin !== origin) return null
    return `${resolved.pathname}${resolved.search}`
  } catch {
    return null
  }
}

/** The broker's method, path, headers and body of a check on `app`; a `POST` carries what a page's own `fetch` would. */
export function checkWire(
  request: PersonaCheckRequest,
  app: URL,
  companions: Readonly<Record<string, string>>,
) {
  return request.method === 'GET'
    ? { method: request.method, pathAndQuery: request.path, headers: { ...companions } }
    : {
        method: request.method,
        pathAndQuery: request.path,
        headers: { ...companions, 'content-type': 'application/json', origin: app.origin },
        body: request.body,
      }
}

/** Every scalar value anywhere in a JSON body, as text. */
function bodyValues(json: unknown): string[] {
  if (json === null) return []
  return typeof json === 'object' ? Object.values(json).flatMap(bodyValues) : [String(json)]
}

/**
 * Digests of who a check signed in as: the credential the broker sent, and the top-level `id` of the JSON record the
 * check was answered (read pre-redaction, so a scrubbed value never makes two users look alike). The id only compares
 * between accounts checked with the same request, where one id is one user; an id the request itself names (a workspace's
 * page, an `id` in the body) is the resource asked for, never who asked.
 */
export function accountKeysOf(
  app: URL,
  request: PersonaCheckRequest,
  exchange: BrokerExchangeResult,
  body: CapturedResponseBody | null,
): string[] {
  const credential = exchange.principalCredentialFingerprint
  const record = body?.kind === 'complete' ? readRecord(body.text, exchange.mediaType) : null
  const { pathname, search } = new URL(request.path, app)
  const named = namedValues(`${pathname}${search}`)
  if (request.method === 'POST')
    for (const value of bodyValues(JSON.parse(request.body))) named.add(value)
  const page = `${app.origin}${request.path}`
  const asked = request.method === 'GET' ? page : `POST ${page}\0${request.body}`
  return [
    ...(credential !== undefined && credential !== 'anon' ? [`credential:${credential}`] : []),
    ...(record !== null && !namesRecord(named, record)
      ? [`user:${createHash('sha256').update(`${asked}\0${record.id}`).digest('hex')}`]
      : []),
  ]
}
