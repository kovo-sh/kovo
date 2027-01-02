/**
 * Lossless request reading of the prove-host `csrf_bypass` custody (`layer: verify`): the request body as the target
 * received it, its header / query / body carriers, the token identity values compare by, and the operation framing two
 * hops are matched on. Reads recorded wire facts only; it never labels a token (`prove-csrf-token-carrier.ts`).
 */
import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
} from '../../boundary/transport/broker-csrf-attestation.ts'
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { orderedJsonReading, type WireJsonNode } from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { requestPayloadOf, type RequestPayload } from '../../protocol/wire-payload.ts'
import { assertNever } from '../../run-status.ts'
import { requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'
import { foldWirePairs } from '../wire-key-fold.ts'
import { queryPairsOf, queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'

export const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

export const isObjectNode = (
  v: WireJsonNode,
): v is Extract<WireJsonNode, { readonly members: unknown }> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Every member occurrence of a JSON payload; a bare number / boolean / `null` document is not JSON to the host. */
export function jsonPayloadNodeOf(payload: RequestPayload): WireJsonNode | undefined {
  if (payload.kind === 'not_json') return undefined
  const node = orderedJsonReading(payload.wire)
  return typeof node === 'string' || (typeof node === 'object' && node !== null) ? node : undefined
}

/** A host-encoded JSON value (no wire text to read) as a node: a JS object cannot hold a repeated key. */
export function jsonNodeOf(v: unknown): WireJsonNode {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v
  if (Array.isArray(v)) return v.map(jsonNodeOf)
  if (isPlainRecord(v)) return { members: Object.entries(v).map(([k, x]) => [k, jsonNodeOf(x)]) }
  return null
}

/**
 * The request body as the target received it: the raw wire text decoded losslessly (every repeated JSON key, form
 * field or named `multipart/form-data` part of a header-declared boundary kept, in order; file parts keep their raw
 * text), the host-encoded `requestJson` only when the wire text has no JSON reading (no wire bytes, or WebSocket frames
 * the host encoded). A form grammar applies only under its declared media type. A byte-transport body is read from its
 * structured wire parts, never its recorded transcript ({@link wireBodyViewOf}).
 *   - `empty`: the request sent no body;
 *   - `decoded`: every field is readable;
 *   - `opaque_binary`: the host holds the sent content, but no field grammar reads it (raw bytes, a file part, an
 *     unparseable envelope, undeclared text): any unread leaf may be a token, and no partial field set is ever returned;
 *   - `unobserved`: a body was sent, but the record holds none of its content (only a digest, or only its framing headers).
 */
export type RequestBodyReading =
  | { readonly kind: 'empty' }
  | { readonly kind: 'decoded'; readonly body: DecodedRequestBody }
  | { readonly kind: 'opaque_binary' }
  | { readonly kind: 'unobserved' }

type DecodedRequestBody =
  | { readonly format: 'json'; readonly node: WireJsonNode; readonly folded: unknown }
  | {
      readonly format: 'form'
      readonly pairs: readonly (readonly [string, string])[]
      readonly folded: Record<string, string | string[]>
    }

const formReading = (pairs: readonly (readonly [string, string])[]): RequestBodyReading => ({
  kind: 'decoded',
  body: { format: 'form', pairs, folded: foldWirePairs(pairs) },
})

/** What two readable bodies are compared by; `null`: the body was not read, so it shows nothing about its fields. */
export function bodyFormatOf(reading: RequestBodyReading): 'empty' | 'json' | 'form' | null {
  switch (reading.kind) {
    case 'empty':
      return 'empty'
    case 'decoded':
      return reading.body.format
    case 'opaque_binary':
    case 'unobserved':
      return null
    default:
      return assertNever(reading, 'RequestBodyReading')
  }
}

type BodyExchange = Pick<
  RecordedRoundExchange,
  'requestJson' | 'requestBody' | 'requestHeaders' | 'wireRequestBody'
>

const headerOf = (ex: Pick<BodyExchange, 'requestHeaders'>, name: string): string | undefined =>
  Object.entries(ex.requestHeaders).find(([k]) => k.toLowerCase() === name)?.[1]

/** The request's own framing headers declare a body (RFC 9112 §6), whatever the record kept of it. */
const declaresBody = (ex: BodyExchange): boolean =>
  Number(headerOf(ex, 'content-length') ?? 0) > 0 || headerOf(ex, 'transfer-encoding') !== undefined

/**
 * A byte-transport body as sent: `multipart` parts that are all plain text fields are the form, in order. One binary or
 * file part (its bytes / filename are unread and may hold a token), or a raw byte body, makes the whole body opaque.
 */
function wireBodyViewOf({ multipartParts }: ProveWireBody): RequestBodyReading {
  const pairs: (readonly [string, string])[] = []
  for (const p of multipartParts ?? []) {
    if (p.value === undefined || p.contentBase64 !== undefined || p.filename !== undefined)
      return { kind: 'opaque_binary' }
    pairs.push([p.name, p.value])
  }
  return multipartParts === undefined ? { kind: 'opaque_binary' } : formReading(pairs)
}

export function requestBodyViewOf(ex: BodyExchange): RequestBodyReading {
  const sent = replayProveWireBody(ex)
  if (sent.multipartParts !== undefined || sent.bodyBase64 !== undefined)
    return wireBodyViewOf(sent)
  const wire = ex.requestBody
  const payload = requestPayloadOf(wire ?? '')
  if (payload.kind !== 'not_json') {
    const node = jsonPayloadNodeOf(payload)
    const folded = payload.kind === 'json_unique' ? payload.wire.value : payload.wire.lastWins
    if (node !== undefined) return { kind: 'decoded', body: { format: 'json', node, folded } }
  }
  const host = ex.requestJson
  if (host !== undefined)
    return { kind: 'decoded', body: { format: 'json', node: jsonNodeOf(host), folded: host } }
  if (typeof wire !== 'string' || wire.length === 0)
    return { kind: declaresBody(ex) ? 'unobserved' : 'empty' }
  const media = requestMediaTypeOf(ex.requestHeaders)
  if (media === 'application/x-www-form-urlencoded')
    return formReading(queryPairsOf(new URLSearchParams(wire)))
  const envelope =
    media === 'multipart/form-data'
      ? decodeMultipartEnvelope(headerOf(ex, 'content-type'), wire)
      : null
  if (envelope === null || envelope.boundarySource !== 'header')
    return { kind: observedCustodyText(wire) === null ? 'unobserved' : 'opaque_binary' }
  return formReading(
    envelope.parts.flatMap(p => (p.name === null ? [] : [[p.name, p.rawBody] as const])),
  )
}

/**
 * The request body as one JSON value (the legacy single-reading projection protocol-state settlement reads): the
 * parsed JSON, else a decoded `application/x-www-form-urlencoded` body or the named parts of a header-declared
 * `multipart/form-data` envelope (a field sent more than once keeps every value, in order), else `undefined`. A reader
 * that words or decides on an unread body reads {@link requestBodyViewOf}, which tells the three other cases apart.
 */
export function requestJsonOf(ex: BodyExchange): unknown {
  const reading = requestBodyViewOf(ex)
  return reading.kind === 'decoded' ? reading.body.folded : undefined
}

/**
 * Every non-empty string leaf of a lossless node with its key path (array indices elided), in document order (every
 * repeated key's value kept). Explicit stack: the target chooses how deep the document nests.
 */
export function nodeLeaves(root: WireJsonNode, rootPath: string): (readonly [string, string])[] {
  const out: (readonly [string, string])[] = []
  const stack: (readonly [WireJsonNode, string])[] = [[root, rootPath]]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [v, path] = top
    if (typeof v === 'string') {
      if (v.length > 0) out.push([v, path])
    } else if (Array.isArray(v)) {
      for (const x of v.toReversed()) stack.push([x, `${path}[]`])
    } else if (isObjectNode(v)) {
      for (const [k, x] of v.members.toReversed()) stack.push([x, `${path}.${JSON.stringify(k)}`])
    }
  }
  return out
}

/** Every non-empty string leaf a request body presents (none for an empty or unread one: {@link bodyFormatOf}). */
export function bodyLeaves(reading: RequestBodyReading): string[] {
  if (reading.kind !== 'decoded') return []
  const { body } = reading
  return body.format === 'json'
    ? nodeLeaves(body.node, '$').map(([v]) => v)
    : body.pairs.map(([, v]) => v).filter(v => v.length > 0)
}

/**
 * Token identity: the SHA-256 of a value, where a broker CSRF-token redaction placeholder stands for the value whose digest
 * it attests (`broker-csrf-attestation.ts`). A live token a request presents therefore matches the scrubbed copy the
 * target issued it in, and no plaintext secret is ever needed in a transcript.
 */
export const tokenIdOf = (v: string): string => attestedCsrfDigestOf(v) ?? csrfTokenDigest(v)

/** Request framing, never a token carrier: `Origin` / `Referer` / `Sec-Fetch-*` (where it came from) and the media type. */
export const FRAMING_HEADERS: Readonly<Record<string, true>> = {
  origin: true,
  referer: true,
  'sec-fetch-site': true,
  'sec-fetch-mode': true,
  'sec-fetch-dest': true,
  'sec-fetch-user': true,
  'content-type': true,
}

export interface Carrier {
  readonly value: string
  /** The carrier is a string scalar (a nested body object / number is never a token carrier). */
  readonly scalar: boolean
}

/** Every carrier occurrence by carrier key: a repeated query key / form field / JSON key keeps EVERY value, in order. */
export type Carriers = ReadonlyMap<string, readonly Carrier[]>

/**
 * Header / query / top-level body carriers of a request, read losslessly off the wire query and body (never a
 * last-wins folded query record or `JSON.parse` object): the ambient `Cookie` jar, `Origin` / `Referer` /
 * `Sec-Fetch-*` (the cross-origin dimension) and `Content-Type` (body framing; the decoded body keys are the carriers) are excluded.
 * Credential-plane headers stay carriers here: only issuance attestation skips them ({@link credentialPlaneKeys}).
 */
export function requestCarriers(ex: RecordedRoundExchange): Carriers {
  const out = new Map<string, Carrier[]>()
  const add = (key: string, c: Carrier): void => {
    const list = out.get(key)
    if (list) list.push(c)
    else out.set(key, [c])
  }
  for (const [k, v] of Object.entries(ex.requestHeaders)) {
    const name = k.toLowerCase()
    if (name === 'cookie' || Object.hasOwn(FRAMING_HEADERS, name)) continue
    add(`h:${name}`, { value: v, scalar: true })
  }
  for (const [k, v] of queryPairsOfPathAndQuery(ex.pathAndQuery))
    add(`q:${k}`, { value: v, scalar: true })
  const reading = requestBodyViewOf(ex)
  if (reading.kind !== 'decoded') return out
  const { body } = reading
  if (body.format === 'form')
    for (const [k, v] of body.pairs) add(`b:${k}`, { value: v, scalar: true })
  if (body.format === 'json' && isObjectNode(body.node))
    for (const [k, v] of body.node.members)
      add(
        `b:${k}`,
        typeof v === 'string'
          ? { value: v, scalar: true }
          : { value: JSON.stringify(v), scalar: false },
      )
  return out
}

/**
 * The broker attests it put no anti-forgery token on this hop: no bind was requested (`not_bound`, `csrf: 'omit'`) or
 * the requested bind put none (`bind_no_token`). `host_bound`, `bind_unattested` and an unattested hop may carry one.
 */
export function brokerAddedNoToken(ex: RecordedRoundExchange): boolean {
  const csrf = ex.wireRequest?.csrf
  switch (csrf) {
    case 'not_bound':
    case 'bind_no_token':
      return true
    case 'host_bound':
    case 'bind_unattested':
    case undefined:
      return false
    default:
      return assertNever(csrf, 'RuntimeWireRequestAttestation.csrf')
  }
}

/** A framing header as compared: `Content-Type` by media essence (a multipart boundary is random per hop), else exact. */
const framingOf = (ex: RecordedRoundExchange, name: string): string | undefined =>
  name === 'content-type' ? requestMediaTypeOf(ex.requestHeaders) : headerOf(ex, name)

/** Same operation on the same origin and framing (`Origin` / `Referer` / `Sec-Fetch-*` / media type), whoever sends it. */
export const sameOperationFrame = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery.split('?')[0] === b.pathAndQuery.split('?')[0] &&
  Object.keys(FRAMING_HEADERS).every(h => framingOf(a, h) === framingOf(b, h))

/** Order-free carrier identity of a request (every key, scalar-ness and token identity), the `omit` keys dropped. */
export const carrierIdentity = (c: Carriers, omit: readonly string[]): string =>
  [...c]
    .filter(([k]) => !omit.includes(k))
    .flatMap(([k, list]) => list.map(x => JSON.stringify([k, x.scalar, tokenIdOf(x.value)])))
    .sort()
    .join('\n')
