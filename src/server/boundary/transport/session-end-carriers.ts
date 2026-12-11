/**
 * Whole-request host-custody judge of the isolated-session exemption: a run-isolated persona session (its own minted
 * login) may end ITSELF without bricking the shared persona, but only when no carrier of the request can address any
 * other session or principal. Every carrier is judged, by value, against host custody:
 *
 *  - path ROUTE segments (before the session segment): fail closed on a dynamic id shape (`path-shape.ts`, the shared
 *    route-shape primitive) or a host-custody value, unless the value is the session's own minted credential value;
 *  - path MEMBER segments (after the session segment) and `;param` values, every query value, every body value (decoded
 *    by its declared wire codec) and every caller header outside the RFC transport framing set: default-deny, admitted
 *    ONLY when the value is the isolated session's own minted credential value (or, for a header, exactly the value the
 *    isolated session itself sends under that name);
 *  - the whole request (path, query, body, every caller header): fail closed when it carries any OTHER host-custody
 *    credential value (a shared persona's or a sibling isolated session's token / cookie).
 *
 * A principal id is never admitted as a member, even the persona's own: the isolated session shares its principal with
 * the shared persona session, so a principal-addressed end can reach the shared session too.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import { HOP_BY_HOP_HEADERS } from '../../core/http/hop-by-hop.ts'
import { extractIsolatedSessionSecrets } from '../../broker-session-isolation.ts'
import type { NamedSecret } from '../../redact.ts'
import { sessionEndPathCarriers } from './session-destructive-vocabulary.ts'

/**
 * Which session a persona request rides, as the session-end shield sees it:
 *  - `shared`: the shared persona session (never exempt);
 *  - `isolated_declared`: admission saw a DECLARED isolated session whose minted custody is not resolved yet, so only
 *    the path shape is judged there; the exchange stage, before every wire hop, re-judges with the minted custody;
 *  - `isolated_minted`: the EFFECTIVE isolated session with its own minted credential values and the run's other
 *    host-custody credential values.
 */
export type SessionEndCustody =
  | { readonly kind: 'shared' }
  | { readonly kind: 'isolated_declared' }
  | {
      readonly kind: 'isolated_minted'
      /** The isolated session's own minted credential values (`extractIsolatedSessionSecrets`). */
      readonly ownValues: ReadonlySet<string>
      /** The isolated session's own minted headers by lowercase name (what it sends itself). */
      readonly ownHeaders: ReadonlyMap<string, string>
      /** Every other host-custody credential value of the run (shared personas, sibling isolated sessions). */
      readonly foreignValues: readonly string[]
    }

export const SHARED_SESSION_END_CUSTODY: SessionEndCustody = { kind: 'shared' }
export const DECLARED_ISOLATED_SESSION_END_CUSTODY: SessionEndCustody = {
  kind: 'isolated_declared',
}

/**
 * Minted custody of the effective isolated session: its own values from its minted headers, and every host-custody
 * value (`hostCustody`: vault personas, registered run secrets, principal custody, exchange-minted secrets) that is
 * not its own.
 */
export function mintedSessionEndCustody(input: {
  readonly personaHandle: string
  readonly sessionHeaders: Readonly<Record<string, string>>
  readonly hostCustody: readonly NamedSecret[]
}): SessionEndCustody {
  const own = extractIsolatedSessionSecrets(input.personaHandle, { ...input.sessionHeaders })
  const ownValues = new Set(own.map(secret => secret.value))
  const foreign = new Set<string>()
  for (const { value } of input.hostCustody) {
    const trimmed = value.trim()
    if (trimmed.length > 0 && !ownValues.has(trimmed)) foreign.add(trimmed)
  }
  const ownHeaders = new Map(
    Object.entries(input.sessionHeaders).map(([name, value]) => [name.toLowerCase(), value.trim()]),
  )
  return { kind: 'isolated_minted', ownValues, ownHeaders, foreignValues: [...foreign] }
}

/** A request body as the exemption judges it: absent, text under a decodable wire codec, or opaque (never proven). */
export type SessionEndBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string }
  | { readonly kind: 'form'; readonly text: string }
  | { readonly kind: 'opaque'; readonly text: string }

export const NO_SESSION_END_BODY: SessionEndBody = { kind: 'none' }

function headerValue(headers: Readonly<Record<string, string>>, name: string): string | undefined {
  return Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1]
}

/**
 * The body the request actually carries, by its declared wire codec: JSON (`application/json`, `+json`, or no
 * content type, the broker's JSON-document default), `application/x-www-form-urlencoded`, else opaque. A non-identity
 * `content-encoding` or structured multipart parts are opaque. An empty body is none.
 */
export function sessionEndBodyOf(
  body: string | Buffer | undefined,
  headers: Readonly<Record<string, string>>,
  hasMultipartParts: boolean,
): SessionEndBody {
  const text = typeof body === 'string' ? body : (body?.toString('latin1') ?? '')
  if (hasMultipartParts) return { kind: 'opaque', text }
  if (text.length === 0) return NO_SESSION_END_BODY
  const encoding = headerValue(headers, 'content-encoding')?.trim().toLowerCase()
  if (encoding && encoding !== 'identity') return { kind: 'opaque', text }
  const mediaType = headerValue(headers, 'content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (mediaType === undefined || mediaType === 'application/json' || mediaType.endsWith('+json'))
    return { kind: 'json', text }
  if (mediaType === 'application/x-www-form-urlencoded') return { kind: 'form', text }
  return { kind: 'opaque', text }
}

/** One session-end request as the exemption judges it: every carrier the caller controls. */
export interface SessionEndRequest {
  readonly pathAndQuery: string
  readonly body: SessionEndBody
  /** Caller-supplied headers (never the host-injected persona credential headers). */
  readonly callerHeaders: Readonly<Record<string, string>>
}

/**
 * RFC transport framing a caller header may carry without naming a target: hop-by-hop framing, representation /
 * negotiation metadata, request provenance and anti-forgery replay (the shared wire vocabularies). Every other caller
 * header is a potential session / principal selector and is default-deny.
 */
// @syntactic-regex: wire-grammar
const TRANSPORT_FRAMING_HEADERS: ReadonlySet<string> = new Set([
  ...HOP_BY_HOP_HEADERS,
  ...ANTI_FORGERY_HEADER_NAMES,
  'accept',
  'accept-language',
  'content-type',
  'user-agent',
  'origin',
  'referer',
  'cache-control',
  'pragma',
  'x-requested-with',
])

/** Every urlencoded value of `text` (keys are field names); no pairs = no values. */
function formValues(text: string): string[] {
  return [...new URLSearchParams(text)].map(([, value]) => value)
}

/**
 * Every leaf of a JSON document, `null` when it cannot be proven: undecodable JSON, a non-string leaf (number,
 * boolean, null) or a nested empty container. An empty top-level object / array carries no value. Iterative walk,
 * linear in the already-bounded request body.
 */
function jsonStringLeaves(text: string): string[] | null {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return null // an undecodable body is never proven to carry only the session's own id
  }
  const children = (value: object): unknown[] =>
    Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)
  if (doc !== null && typeof doc === 'object' && children(doc).length === 0) return []
  const leaves: string[] = []
  const pending: unknown[] = [doc]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string') leaves.push(value)
    else if (value === null || typeof value !== 'object') return null
    else {
      const nested = children(value)
      if (nested.length === 0) return null
      pending.push(...nested)
    }
  }
  return leaves
}

/** Every value the body carries (`null` = an opaque or undecodable body, never proven). */
function bodyValues(body: SessionEndBody): string[] | null {
  switch (body.kind) {
    case 'none':
      return []
    case 'json':
      return jsonStringLeaves(body.text)
    case 'form':
      return formValues(body.text)
    case 'opaque':
      return null
    default:
      return assertNever(body, 'SessionEndBody')
  }
}

/** Every raw text the request carries, for the foreign host-custody value sweep. */
function carriedTexts(request: SessionEndRequest): string[] {
  const texts = [request.pathAndQuery, ...Object.values(request.callerHeaders)]
  try {
    texts.push(decodeURIComponent(request.pathAndQuery))
  } catch {
    // Malformed percent-encoding: the raw target was already collected above.
  }
  if (request.body.kind !== 'none') texts.push(request.body.text)
  return texts
}

/** A dynamic id shape (UUID / numeric / long hex) per the shared route-shape normalizer. */
function isDynamicIdShape(segment: string): boolean {
  return normalizePathTemplate(`/${segment}`) === '/:id'
}

/**
 * True when every carrier of a structurally single-session end (`isSessionScopedEndRequest`) is proven to address
 * ONLY the minted isolated session (module doc). `custody` must be the EFFECTIVE minted isolated session.
 */
export function sessionEndCarriersAreOwn(
  request: SessionEndRequest,
  custody: Extract<SessionEndCustody, { kind: 'isolated_minted' }>,
): boolean {
  const isOwn = (value: string): boolean => value.length > 0 && custody.ownValues.has(value)
  const texts = carriedTexts(request)
  if (custody.foreignValues.some(value => texts.some(text => text.includes(value)))) return false
  for (const { position, value } of sessionEndPathCarriers(request.pathAndQuery)) {
    if (isOwn(value)) continue
    if (position === 'member' || isDynamicIdShape(value)) return false
  }
  const query = request.pathAndQuery.split('#', 1)[0] ?? ''
  const queryAt = query.indexOf('?')
  if (queryAt >= 0 && !formValues(query.slice(queryAt + 1)).every(isOwn)) return false
  const values = bodyValues(request.body)
  if (values === null || !values.every(isOwn)) return false
  return Object.entries(request.callerHeaders).every(([rawName, rawValue]) => {
    const name = rawName.trim().toLowerCase()
    const value = rawValue.trim()
    return (
      TRANSPORT_FRAMING_HEADERS.has(name) || custody.ownHeaders.get(name) === value || isOwn(value)
    )
  })
}
