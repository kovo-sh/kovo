/**
 * Value-flow sign-in observer: which captured exchange signed the persona in, decided ONLY by following the operator's
 * vault secret through the wire — never by login-path tables, field-name wordlists, or CSRF-name lists.
 *
 * `deriveSignInOperation(transcript, vaultSecret)`:
 * 1. a candidate is an exchange whose request body (form field, multipart text part or JSON leaf) carries the vault secret by
 *    exact value equality;
 * 2. it signed in only if its own response minted a credential the app later sent (`traceCredentialProvenance`);
 * 3. every other credential-shaped body slot of the sign-in request must trace to an earlier response (a `<form>`
 *    input, `Set-Cookie`, response header, or JSON leaf) so a replay could re-read it; else `unrefreshable`.
 *
 * Fail-closed refusals: no candidate signed in (`no_match`, or `unread_body` when a minting request's body was not readable), more than one exchange or slot did (`ambiguous`), or a
 * per-load value cannot be re-read (`unrefreshable`). The custody manifest needs no merge step: rule 2 makes the
 * target a traced minter, which `captureCustodyManifest` already records as a refresh tuple.
 */
import {
  htmlFormScopes,
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
} from '../../core/http/html-wire-codec.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { normalizeScopeOrigin } from '../../core/scope/policy.ts'
import type { AuthCustodyRoute } from '../../core/http/auth-custody-facts.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  credentialShape,
  exchangeCredentialMints,
  traceCredentialProvenance,
  type CapturedExchange,
  type CapturedRequestBody,
} from './credential-provenance.ts'

/** One value slot of a request body: a form field (urlencoded or multipart) or a JSON leaf (RFC 6901 pointer). */
type RequestSlot =
  | { readonly kind: 'form_field'; readonly name: string }
  | { readonly kind: 'json_pointer'; readonly pointer: string }

/** `opaque`: the whole body was read, but it is neither a form nor JSON, so it has no addressable slot. */
type RequestBodyReading =
  | { readonly kind: 'empty' }
  | { readonly kind: 'decoded'; readonly slots: ReadonlyArray<readonly [RequestSlot, string]> }
  | { readonly kind: 'opaque'; readonly mediaType: string }
  | Extract<CapturedRequestBody, { kind: 'unobserved' }>

export type SignInRefusal = 'no_match' | 'unread_body' | 'ambiguous' | 'unrefreshable'

export type SignInOperationResult =
  | { readonly kind: 'ok'; readonly target: AuthCustodyRoute }
  | { readonly kind: 'refused'; readonly reason: SignInRefusal }

const escapePointerToken = (token: string): string =>
  token.replaceAll('~', '~0').replaceAll('/', '~1')

function jsonLeafSlots(value: unknown, pointer: string, out: Array<[RequestSlot, string]>): void {
  if (typeof value === 'string') out.push([{ kind: 'json_pointer', pointer }, value])
  else if (Array.isArray(value)) value.forEach((v, i) => jsonLeafSlots(v, `${pointer}/${i}`, out))
  else if (value !== null && typeof value === 'object') {
    for (const [key, v] of Object.entries(value))
      jsonLeafSlots(v, `${pointer}/${escapePointerToken(key)}`, out)
  }
}

const formSlots = (fields: Iterable<readonly [string, string]>): Array<[RequestSlot, string]> =>
  [...fields].map(([name, value]) => [{ kind: 'form_field', name }, value])

function readBodyText(
  text: string,
  headers: CapturedExchange['requestHeaders'],
): RequestBodyReading {
  if (hasMediaType(headers, 'application/x-www-form-urlencoded'))
    return { kind: 'decoded', slots: formSlots(new URLSearchParams(text)) }
  const contentType = headerCI(headers, 'content-type')
  const opaque = { kind: 'opaque', mediaType: contentType.split(';')[0]!.trim() } as const
  if (hasMediaType(headers, 'multipart/form-data')) {
    const envelope = decodeMultipartEnvelope(contentType, text)
    if (envelope?.boundarySource !== 'header') return opaque
    const fields = envelope.parts.flatMap(({ name, filename, rawBody }) =>
      name === null || filename !== undefined ? [] : [[name, rawBody] as const],
    )
    return { kind: 'decoded', slots: formSlots(fields) }
  }
  const trimmed = text.trimStart()
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return opaque
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return opaque // neither form nor JSON: no addressable slot, so no secret can be located (fail closed)
  }
  const slots: Array<[RequestSlot, string]> = []
  jsonLeafSlots(parsed, '', slots)
  return { kind: 'decoded', slots }
}

/** The request body's string value slots (form fields, multipart text parts, JSON string leaves), or why it has none. */
function readRequestBodySlots({
  requestBody,
  requestHeaders,
}: Pick<CapturedExchange, 'requestBody' | 'requestHeaders'>): RequestBodyReading {
  switch (requestBody.kind) {
    case 'empty':
    case 'unobserved':
      return requestBody
    case 'text':
      return readBodyText(requestBody.text, requestHeaders)
    default:
      return assertNever(requestBody, 'CapturedRequestBody')
  }
}

/**
 * The slots of a decoded body alone, for callers that only ask whether a typed value was seen leaving: an unobserved or
 * opaque body has none, which never means the value was not sent.
 */
export function requestBodySlots(
  exchange: Pick<CapturedExchange, 'requestBody' | 'requestHeaders'>,
): ReadonlyArray<readonly [RequestSlot, string]> {
  const reading = readRequestBodySlots(exchange)
  return reading.kind === 'decoded' ? reading.slots : []
}

/** The response declared `text/html` (first `content-type` value; parameters and case ignored). */
function isHtmlResponse(exchange: CapturedExchange): boolean {
  const entry = Object.entries(exchange.responseHeaders).find(
    ([name]) => name.toLowerCase() === 'content-type',
  )
  const value = typeof entry?.[1] === 'string' ? entry[1] : entry?.[1]?.[0]
  return hasMediaType(value === undefined ? {} : { 'content-type': value }, 'text/html')
}

/** Some earlier response handed the browser `value` (a credential mint or a rendered `<form>` input). */
function hasEarlierSource(
  transcript: readonly CapturedExchange[],
  beforeIndex: number,
  value: string,
): boolean {
  for (let i = beforeIndex - 1; i >= 0; i--) {
    const exchange = transcript[i]!
    if (exchangeCredentialMints(exchange).mints.some(m => m.value === value)) return true
    if (!exchange.responseBody || !isHtmlResponse(exchange)) continue
    for (const scope of htmlFormScopes(exchange.responseBody)) {
      for (const token of scope.contents) {
        if (token.name !== 'input') continue
        const raw = htmlAttributeOf(token, 'value')
        if (
          htmlAttributeOf(token, 'name') &&
          raw !== undefined &&
          decodeHtmlWireCharRefs(raw) === value
        )
          return true
      }
    }
  }
  return false
}

function routeOf(exchange: CapturedExchange): AuthCustodyRoute | null {
  if (!URL.canParse(exchange.url)) return null
  const url = new URL(exchange.url)
  const origin = normalizeScopeOrigin(url.origin)
  if (!origin || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  return { origin, method: (exchange.method || 'GET').toUpperCase(), path: url.pathname }
}

/** Derive the sign-in target from one login capture by following `vaultSecret` (see module doc). */
export function deriveSignInOperation(
  transcript: readonly CapturedExchange[],
  vaultSecret: string,
): SignInOperationResult {
  if (!vaultSecret) return { kind: 'refused', reason: 'no_match' }
  const trace = traceCredentialProvenance(transcript)
  const signIns: Array<{ index: number; slots: RequestSlot[] }> = []
  let isMinterUnread = false
  transcript.forEach((exchange, index) => {
    if (!trace.links.some(link => link.minter.exchangeIndex === index)) return
    const reading = readRequestBodySlots(exchange)
    if (reading.kind === 'unobserved' || reading.kind === 'opaque') isMinterUnread = true
    if (reading.kind !== 'decoded') return
    const slots = reading.slots.flatMap(([slot, value]) => (value === vaultSecret ? [slot] : []))
    if (slots.length > 0) signIns.push({ index, slots })
  })
  if (signIns.length === 0)
    return { kind: 'refused', reason: isMinterUnread ? 'unread_body' : 'no_match' }
  const [signIn] = signIns
  if (signIns.length > 1 || !signIn || signIn.slots.length > 1)
    return { kind: 'refused', reason: 'ambiguous' }
  const template = transcript[signIn.index]!
  const target = routeOf(template)
  if (!target) return { kind: 'refused', reason: 'no_match' }
  for (const [, value] of requestBodySlots(template)) {
    if (value === vaultSecret || credentialShape(value) === null) continue
    if (!hasEarlierSource(transcript, signIn.index, value))
      return { kind: 'refused', reason: 'unrefreshable' }
  }
  return { kind: 'ok', target }
}
