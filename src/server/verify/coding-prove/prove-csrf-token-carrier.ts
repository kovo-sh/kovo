/**
 * Prove-host `csrf_bypass` token-carrier custody (`layer: verify`): labels the cross-origin probe's CSRF token state
 * ONLY from the host-attested token carriers of the accepted control. Fail closed: when no carrier is attested, or the
 * probe keeps some of several candidates, the label is the custody gap (`null`) and the untouched kernel cannot
 * confirm. A value is a token candidate only when the target issued it to the control's own persona, it is not data the
 * target returns for the written resource, it carries no canary, and the control presents it unchanged in exactly one
 * carrier (a header, a query value, or a JSON / url-encoded / `multipart/form-data` body field). Issuance slots: an
 * earlier JSON string leaf, a `Set-Cookie` value, a quoted markup tag attribute (HTML-entity-decoded, as a browser
 * submits it), an inline `<script>` string literal or JSON data block, or a response header the control echoes back
 * under the SAME request header name (a custom-header token). Hardcoded values and LLM-supplied settlement args never
 * attest. Values compare by token identity ({@link tokenIdOf}): a token the broker scrubbed from a recorded body as its
 * digest-attested registry placeholder still attests the live value it stood for. Wire facts outrank the script's
 * plan: a probe hop the broker CSRF-bound (or that no broker attested) may have carried the persona's token the script
 * never wrote, so it is always `valid`. Behavioral omission pinning ({@link omissionDenials}) is the second
 * attestation source, independent of any carrier's name: a control carrier is a candidate when a same-origin,
 * same-credential hop otherwise identical to the succeeding control but omitting exactly that carrier was denied.
 */
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'

import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
} from '../../boundary/transport/broker-csrf-attestation.ts'
import { decodeHtmlAndNumericEntities } from '../../kernel/support/wire-carrier-primitives.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  type TypedOutcome,
} from '../../kernel/support/typed-outcome.ts'
import {
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
  setCookieAttributes,
  setCookieLines,
  setCookiePairs,
  type HtmlToken,
} from '../../core/http/html-wire-codec.ts'
import { orderedJsonReading, type WireJsonNode } from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { requestPayloadOf, type RequestPayload } from '../../protocol/wire-payload.ts'
import { assertNever } from '../../run-status.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'
import { foldWirePairs } from '../wire-key-fold.ts'
import { queryPairsOf, queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'

export type CsrfTokenState = 'valid' | 'missing' | 'mismatched'

export const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const isObjectNode = (v: WireJsonNode): v is Extract<WireJsonNode, { readonly members: unknown }> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Every member occurrence of a JSON payload; a bare number / boolean / `null` document is not JSON to the host. */
function jsonPayloadNodeOf(payload: RequestPayload): WireJsonNode | undefined {
  if (payload.kind === 'not_json') return undefined
  const node = orderedJsonReading(payload.wire)
  return typeof node === 'string' || (typeof node === 'object' && node !== null) ? node : undefined
}

/** A host-encoded JSON value (no wire text to read) as a node: a JS object cannot hold a repeated key. */
function jsonNodeOf(v: unknown): WireJsonNode {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v
  if (Array.isArray(v)) return v.map(jsonNodeOf)
  if (isPlainRecord(v)) return { members: Object.entries(v).map(([k, x]) => [k, jsonNodeOf(x)]) }
  return null
}

/**
 * The request body as the target received it: the raw wire text decoded losslessly (every repeated JSON key, form
 * field or named `multipart/form-data` part of a header-declared boundary kept, in order; file parts keep their raw
 * text), the host-encoded `requestJson` only when the wire text has no JSON reading (no wire bytes, or WebSocket frames
 * the host encoded), else `opaque` (non-empty, undecoded: any unread leaf may be a token; an unparseable multipart
 * envelope stays opaque, never a partial field set) / `absent`. A form grammar applies only under its declared media type.
 * A byte-transport body is read from its structured wire parts, never its recorded transcript ({@link wireBodyViewOf}).
 */
type RequestBodyView =
  | { readonly kind: 'json'; readonly node: WireJsonNode; readonly folded: unknown }
  | {
      readonly kind: 'form'
      readonly pairs: readonly (readonly [string, string])[]
      readonly folded: Record<string, string | string[]>
    }
  | { readonly kind: 'opaque' }
  | { readonly kind: 'absent' }

type BodyExchange = Pick<
  RecordedRoundExchange,
  'requestJson' | 'requestBody' | 'requestHeaders' | 'wireRequestBody'
>

const headerOf = (ex: Pick<BodyExchange, 'requestHeaders'>, name: string): string | undefined =>
  Object.entries(ex.requestHeaders).find(([k]) => k.toLowerCase() === name)?.[1]

/**
 * A byte-transport body as sent: `multipart` parts that are all plain text fields are the form, in order. One binary or
 * file part (its bytes / filename are unread and may hold a token), or a raw byte body, makes the whole body opaque.
 */
function wireBodyViewOf({ multipartParts }: ProveWireBody): RequestBodyView {
  const pairs: (readonly [string, string])[] = []
  for (const p of multipartParts ?? []) {
    if (p.value === undefined || p.contentBase64 !== undefined || p.filename !== undefined)
      return { kind: 'opaque' }
    pairs.push([p.name, p.value])
  }
  return multipartParts === undefined
    ? { kind: 'opaque' }
    : { kind: 'form', pairs, folded: foldWirePairs(pairs) }
}

export function requestBodyViewOf(ex: BodyExchange): RequestBodyView {
  const sent = replayProveWireBody(ex)
  if (sent.multipartParts !== undefined || sent.bodyBase64 !== undefined)
    return wireBodyViewOf(sent)
  const wire = ex.requestBody
  const payload = requestPayloadOf(wire ?? '')
  if (payload.kind !== 'not_json') {
    const node = jsonPayloadNodeOf(payload)
    const folded = payload.kind === 'json_unique' ? payload.wire.value : payload.wire.lastWins
    if (node !== undefined) return { kind: 'json', node, folded }
  }
  const host = ex.requestJson
  if (host !== undefined) return { kind: 'json', node: jsonNodeOf(host), folded: host }
  if (typeof wire !== 'string' || wire.length === 0) return { kind: 'absent' }
  const media = requestMediaTypeOf(ex.requestHeaders)
  if (media === 'application/x-www-form-urlencoded') {
    const pairs = queryPairsOf(new URLSearchParams(wire))
    return { kind: 'form', pairs, folded: foldWirePairs(pairs) }
  }
  const envelope =
    media === 'multipart/form-data'
      ? decodeMultipartEnvelope(headerOf(ex, 'content-type'), wire)
      : null
  if (envelope === null || envelope.boundarySource !== 'header') return { kind: 'opaque' }
  const pairs = envelope.parts.flatMap(p => (p.name === null ? [] : [[p.name, p.rawBody] as const]))
  return { kind: 'form', pairs, folded: foldWirePairs(pairs) }
}

/**
 * The request body as one JSON value (the legacy single-reading projection protocol-state settlement reads): the
 * parsed JSON, else a decoded `application/x-www-form-urlencoded` body or the named parts of a header-declared
 * `multipart/form-data` envelope (a field sent more than once keeps every value, in order), else `undefined`. Carrier
 * custody never reads it: it reads {@link requestBodyViewOf} losslessly.
 */
export function requestJsonOf(ex: BodyExchange): unknown {
  const view = requestBodyViewOf(ex)
  return view.kind === 'json' || view.kind === 'form' ? view.folded : undefined
}

/** Every non-empty string leaf of a JSON value, in document order (duplicates kept). */
function stringLeaves(v: unknown, out: string[]): string[] {
  if (typeof v === 'string') {
    if (v.length > 0) out.push(v)
  } else if (Array.isArray(v)) for (const x of v) stringLeaves(x, out)
  else if (isPlainRecord(v)) for (const x of Object.values(v)) stringLeaves(x, out)
  return out
}

/**
 * Every non-empty string leaf of a lossless node with its key path (array indices elided), in document order (every
 * repeated key's value kept). Explicit stack: the target chooses how deep the document nests.
 */
function nodeLeaves(root: WireJsonNode, rootPath: string): (readonly [string, string])[] {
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

/** Every non-empty string leaf a request body presents (none for an opaque or absent body). */
function bodyLeaves(view: RequestBodyView): string[] {
  if (view.kind === 'json') return nodeLeaves(view.node, '$').map(([v]) => v)
  if (view.kind === 'form') return view.pairs.map(([, v]) => v).filter(v => v.length > 0)
  return []
}

/**
 * Token identity: the SHA-256 of a value, where a broker CSRF-token redaction placeholder stands for the value whose digest
 * it attests (`broker-csrf-attestation.ts`). A live token a request presents therefore matches the scrubbed copy the
 * target issued it in, and no plaintext secret is ever needed in a transcript.
 */
const tokenIdOf = (v: string): string => attestedCsrfDigestOf(v) ?? csrfTokenDigest(v)

/**
 * DJ-BL3: the header / body carrier keys where the broker's same-jar echo gate left the control's attested placeholder
 * LITERAL on the wire (`wireRequest.literalPlaceholderCarriers`): the target saw the placeholder there, never the live
 * token its digest names, so such a carrier never attests issuance.
 */
function literalPlaceholderKeysOf(ex: RecordedRoundExchange): ReadonlySet<string> {
  const names = ex.wireRequest?.literalPlaceholderCarriers ?? []
  return new Set(names.flatMap(n => [`h:${n.toLowerCase()}`, `b:${n}`]))
}

/**
 * Issued token identity -> its issuance slots: the structural position the target issued it in (`j:` JSON key path with array
 * indices elided, `c:` `Set-Cookie` name, `m:` markup tag + attribute + the tag's other quoted attributes). A rotated
 * token is re-issued in the same slot; an unrelated value (a submit-button value, a form method) never shares it.
 */
type Issued = Map<string, Set<string>>

const issue = (out: Issued, value: string, slot: string): void => {
  if (value.length === 0) return
  const id = tokenIdOf(value)
  const slots = out.get(id) ?? new Set<string>()
  slots.add(slot)
  out.set(id, slots)
}

/** Every non-empty JSON string leaf with its key path (array indices elided). */
function jsonIssued(v: WireJsonNode, path: string, out: Issued): void {
  for (const [value, at] of nodeLeaves(v, path)) issue(out, value, `j:${at}`)
}

/**
 * Attribute values of start tags (a hidden input / meta tag the target rendered), entity-decoded too, through the shared
 * WHATWG codec: comments, raw-text / RCDATA element bodies (`<textarea>`, `<noscript>`, ...) and inert `<template>`
 * content never issue; inline `<script>` bodies are read by {@link scriptIssued}.
 */
function markupIssued(body: string, out: Issued): void {
  const tokens = htmlTokens(body)
  for (const tag of tokens) {
    if (tag.kind !== 'tag' || tag.inTemplate) continue
    const attrs = tag.attributes.map(a => [a.name, a.value] as const)
    attrs.forEach(([attr, value], i) => {
      const siblings = attrs.filter((_, j) => j !== i).map(a => JSON.stringify(a))
      const slot = `m:${tag.name}|${attr}|${siblings.sort().join(',')}`
      issue(out, value, slot)
      // A browser submits the decoded attribute value (`&amp;` / `&#x2B;` / `&quot;`), not its markup spelling.
      const decoded = decodeHtmlAndNumericEntities(value)
      if (decoded !== value) issue(out, decoded, slot)
    })
  }
  formFieldsIssued(body, out)
  scriptIssued(tokens, out)
}

/**
 * Form submission slots (`f:<form action>|<field name>`): the `value` a named field of a `<form>` (WHATWG form element
 * pointer, {@link htmlFormScopes}) submits, decoded as a browser submits it. Additive only: every such value is also
 * issued in its `m:` tag slot, so a field re-rendered with different sibling attributes still shares its rotation slot.
 */
function formFieldsIssued(body: string, out: Issued): void {
  for (const { form, contents } of htmlFormScopes(body)) {
    const action = JSON.stringify(htmlAttributeOf(form, 'action') ?? '')
    for (const field of contents) {
      const [name, value] = [htmlAttributeOf(field, 'name'), htmlAttributeOf(field, 'value')]
      if (field.kind !== 'tag' || name === undefined || value === undefined) continue
      const slot = `f:${action}|${JSON.stringify(decodeHtmlAndNumericEntities(name))}`
      issue(out, value, slot)
      issue(out, decodeHtmlAndNumericEntities(value), slot)
    }
  }
}

/**
 * Every quoted string literal of script text (TypeScript scanner: comment, template and identifier text are never
 * literals), with the property name / identifier it is assigned to when one immediately precedes it (`key: "v"`,
 * `"key": "v"`, `name = "v"`): the literal's issuance slot. A literal that is itself followed by `:` / `=` is that
 * key, not an issued value. Yields the raw literal text and its escape-resolved value.
 */
function scriptLiterals(
  text: string,
  visit: (key: string, raw: string, value: string) => void,
): void {
  const ts = compiler()
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, text)
  let pending: { key: string; raw: string; value: string } | null = null
  let keyCandidate = ''
  let key = ''
  for (let k = scanner.scan(); ; k = scanner.scan()) {
    const assigns = k === ts.SyntaxKind.ColonToken || k === ts.SyntaxKind.EqualsToken
    if (pending !== null && !assigns) visit(pending.key, pending.raw, pending.value)
    pending = null
    if (k === ts.SyntaxKind.EndOfFileToken) return
    if (k === ts.SyntaxKind.StringLiteral) {
      const value = scanner.getTokenValue()
      if (!scanner.isUnterminated())
        pending = { key, raw: scanner.getTokenText().slice(1, -1), value }
      keyCandidate = value
      key = ''
    } else if (assigns) {
      key = keyCandidate
      keyCandidate = ''
    } else {
      keyCandidate =
        k === ts.SyntaxKind.Identifier ||
        (k >= ts.SyntaxKind.FirstKeyword && k <= ts.SyntaxKind.LastKeyword)
          ? scanner.getTokenText()
          : ''
      key = ''
    }
  }
}

/**
 * Inline `<script>` issuance: a JSON data block (`type` `application/json` or `*+json`) issues its string leaves by
 * key path; any other script issues its quoted string literals in the slot of the name they are assigned to (a page
 * bootstrapping its anti-forgery token into a script variable or config object).
 */
function scriptIssued(tokens: readonly HtmlToken[], out: Issued): void {
  for (const script of tokens) {
    if (script.kind !== 'rawText' || script.name !== 'script' || script.inTemplate) continue
    const type = (htmlAttributeOf(script, 'type') ?? '').trim().toLowerCase()
    if (type === 'application/json' || type.endsWith('+json')) {
      // Decoded losslessly: a repeated key's earlier value was issued on the wire too. Undecodable text issues nothing.
      const data = jsonPayloadNodeOf(requestPayloadOf(script.text))
      if (data !== undefined) jsonIssued(data, 's$', out)
      continue
    }
    scriptLiterals(script.text, (key, raw, value) => {
      issue(out, raw, `s:${key}`)
      if (value !== raw) issue(out, value, `s:${key}`)
    })
  }
}

/**
 * Values the target issued to `persona` in a response recorded BEFORE `at`, with their issuance slots: JSON string
 * leaves, `Set-Cookie` cookie values, quoted markup tag attributes, inline script literals, and response header values
 * (`r:<name>`, a token only when presented under the same request header name: {@link issuanceAttests}).
 * Strictly persona-scoped: another persona's (or the anonymous jar's) responses never attest.
 */
function issuedTo(state: RoundState, at: RecordedRoundExchange, persona: string): Issued {
  const out: Issued = new Map()
  for (const ex of state.exchanges) {
    if (ex.seq >= at.seq || ex.actorPersona !== persona) continue
    jsonIssued(jsonNodeOf(ex.responseJson), '$', out)
    for (const [k, v] of Object.entries(ex.responseHeaders)) {
      if (k.toLowerCase() !== 'set-cookie') {
        issue(out, v.trim(), `r:${k.toLowerCase()}`)
        continue
      }
      for (const [name, value] of setCookiePairs(v)) issue(out, value, `c:${name}`)
    }
    markupIssued(ex.responseBody, out)
  }
  return out
}

const FRAMING_HEADERS: Readonly<Record<string, true>> = {
  origin: true,
  referer: true,
  'content-type': true,
}

interface Carrier {
  readonly value: string
  /** The carrier is a string scalar (a nested body object / number is never a token carrier). */
  readonly scalar: boolean
}

/** Every carrier occurrence by carrier key: a repeated query key / form field / JSON key keeps EVERY value, in order. */
type Carriers = ReadonlyMap<string, readonly Carrier[]>

/**
 * Header / query / top-level body carriers of a request, read losslessly off the wire query and body (never a
 * last-wins folded query record or `JSON.parse` object): the ambient `Cookie` jar, `Origin` / `Referer` (the
 * cross-origin dimension) and `Content-Type` (body framing; the decoded body keys are the carriers) are excluded.
 * Credential-plane headers stay carriers here: only issuance attestation skips them ({@link credentialPlaneKeys}).
 */
function requestCarriers(ex: RecordedRoundExchange): Carriers {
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
  const body = requestBodyViewOf(ex)
  if (body.kind === 'form')
    for (const [k, v] of body.pairs) add(`b:${k}`, { value: v, scalar: true })
  if (body.kind === 'json' && isObjectNode(body.node))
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
 * C74 M5: the control's credential-plane header carriers (never an issuance-attested token), by custody and behavior,
 * never by name. A header is credential-plane when (a) the kernel credential predicate accepts it under the control's
 * broker-attested custody names ({@link exchangeAuthHeaderPredicate}), (b) its value is byte-identical (token
 * identity) to a jar- or vault-custody credential value ({@link custodyCredentialIds}), or (c) omitting that single
 * carrier drew an auth denial (`authDenied`, {@link omissionDenials}). An app-issued anti-forgery header (any name,
 * e.g. `X-Session-Csrf` / `X-Signature`) stays a token carrier; a script-carried copy of the session stays excluded.
 */
function credentialPlaneKeys(
  state: RoundState,
  control: RecordedRoundExchange,
  want: Carriers,
  authDenied: ReadonlySet<string>,
): ReadonlySet<string> {
  const isAuth = exchangeAuthHeaderPredicate({
    attestedAuthHeaders: control.wireRequest?.hostAddedHeaders ?? [],
  })
  const custody = custodyCredentialIds(state, control, isAuth)
  const out = new Set<string>()
  for (const [k, list] of want)
    if (
      k.startsWith('h:') &&
      (isAuth(k.slice(2)) || authDenied.has(k) || list.some(c => custody.has(tokenIdOf(c.value))))
    )
      out.add(k)
  return out
}

/**
 * Token identities of the credential values in custody for the control: every value the control presents in a
 * credential header (a `Cookie` header aside; whole value, and the `auth-scheme` credentials after it) and every
 * `HttpOnly` cookie the target issued to the control's persona before it (RFC 6265: jar-only custody, never readable
 * by a page script, so never a double-submit token).
 */
function custodyCredentialIds(
  state: RoundState,
  control: RecordedRoundExchange,
  isAuth: (name: string) => boolean,
): ReadonlySet<string> {
  const ids = new Set<string>()
  const add = (v: string): void => {
    if (v.length > 0) ids.add(tokenIdOf(v))
  }
  for (const [k, raw] of Object.entries(control.requestHeaders)) {
    if (k.toLowerCase() === 'cookie' || !isAuth(k)) continue
    const value = raw.trim()
    const sp = value.indexOf(' ')
    add(value)
    if (sp > 0) add(value.slice(sp + 1).trim())
  }
  for (const ex of state.exchanges) {
    if (ex.seq >= control.seq || ex.actorPersona !== control.actorPersona) continue
    for (const [k, v] of Object.entries(ex.responseHeaders))
      if (k.toLowerCase() === 'set-cookie') httpOnlyCookieValues(v).forEach(add)
  }
  return ids
}

/**
 * Values of the `HttpOnly` cookies a folded `Set-Cookie` header sets: entries split by the shared RFC 6265 codec (a
 * comma inside `Expires=Wed, 21 Oct 2026 07:28:00 GMT` never splits), the flag judged by presence alone (§5.2.6).
 */
const httpOnlyCookieValues = (header: string): string[] =>
  setCookieLines(header).flatMap(line => {
    const cookie = setCookieAttributes(line)
    return cookie?.attributes.has('httponly') ? [cookie.value] : []
  })

/**
 * Every value a request presents in its carriers: header / query values plus every (nested) body string leaf, the
 * `skip` carriers (the control's credential plane) aside; an empty `skip` reads every carrier (a pinned carrier's scope).
 */
function presentedLeaves(ex: RecordedRoundExchange, skip: ReadonlySet<string>): string[] {
  const out: string[] = []
  for (const [k, list] of requestCarriers(ex))
    if (!k.startsWith('b:') && !skip.has(k)) out.push(...list.map(c => c.value))
  return [...out, ...bodyLeaves(requestBodyViewOf(ex))]
}

export const CSRF_CARRIER_GAP =
  'the control slot must present host-attested CSRF token carriers: values the target issued to the ' +
  "control's persona in an earlier recorded response (JSON field, Set-Cookie value, markup attribute, inline script " +
  'literal, or a response header echoed under the same request header name), each presented once, unchanged, outside ' +
  'the canary field and the written resource data; fetch them inside the script (hardcoded values and settlement ' +
  'args never attest), or present none and let the host ' +
  "bind the persona's token on the control (default csrf:'auto'; it attests only when the broker put a jar token on " +
  'the wire: a token-less app has no valid-token control, so it is not a token bypass); ' +
  "the probe always sends csrf:'omit' and, when " +
  'the control presents several attested candidates (e.g. a token field and a form nonce), drops every one of them'

/**
 * The broker attests it put no anti-forgery token on this hop: no bind was requested (`not_bound`, `csrf: 'omit'`) or
 * the requested bind put none (`bind_no_token`). `host_bound`, `bind_unattested` and an unattested hop may carry one.
 */
function brokerAddedNoToken(ex: RecordedRoundExchange): boolean {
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

/**
 * Whether the broker may have put the persona's anti-forgery token on this hop's wire: it attests it did (`host_bound`),
 * or a bind was requested without a broker binding record (`bind_unattested`), or no broker attested the wire request
 * at all (unattested fails closed). Only a hop the broker attests token-free ({@link brokerAddedNoToken}) carries just
 * its plan.
 */
const hostMayCarryToken = (ex: RecordedRoundExchange): boolean => !brokerAddedNoToken(ex)

/**
 * EXP-UNIVERSAL-S8 / c111 W0-A: a control carries a host-bound token only when the broker attests its binder put the
 * persona jar's token on the wire (`host_bound`: header, form / multipart field or JSON key, a double-submit cookie
 * value mirrored into the header included). A bind on a token-less app (an empty jar) attests `bind_no_token`, and an
 * unattested bind (`bind_unattested`) is never a valid-token control (fail closed).
 */
const hostBoundToken = (ex: RecordedRoundExchange): boolean => ex.wireRequest?.csrf === 'host_bound'

/**
 * Every value the probe presents: each header beyond `Origin` / `Referer` / `Content-Type` and the ambient `Cookie`,
 * every query value and every decoded body string leaf. Credential-plane headers (`Authorization`, `X-Session-*`, ...)
 * are read here: a probe may move a token into one. `undefined` = an undecoded body (multipart, XML, text) whose
 * unread leaves may hold the token.
 */
function probePresentedLeaves(probe: RecordedRoundExchange): readonly string[] | undefined {
  const body = requestBodyViewOf(probe)
  if (body.kind === 'opaque') return undefined
  const headers = Object.entries(probe.requestHeaders).filter(
    ([k]) => !Object.hasOwn(FRAMING_HEADERS, k.toLowerCase()) && k.toLowerCase() !== 'cookie',
  )
  return [
    ...headers.map(([, v]) => v),
    ...queryPairsOfPathAndQuery(probe.pathAndQuery).map(([, v]) => v),
    ...bodyLeaves(body),
  ]
}

/**
 * The probe's token state against a control whose only carrier is the host-bound jar token (the script presented
 * none the host attests): the token is unknown, so the probe is `missing` only when every value it writes carries the
 * canary ({@link probePresentedLeaves}); any other value may be a token (a hardcoded, explore-harvested or echoed
 * one), so it is `valid`.
 */
function hostCarrierProbeState(probe: RecordedRoundExchange, canary: string): CsrfTokenState {
  const leaves = probePresentedLeaves(probe)
  if (canary.length === 0 || leaves === undefined) return 'valid'
  return leaves.every(v => v.includes(canary)) ? 'missing' : 'valid'
}

/**
 * CSRF token state of the cross-origin probe, per attested token carrier of the control. Against one carrier the probe is
 * `valid` when it still presents the control's token anywhere in its carriers, or presents a token issued to its
 * persona before it in a slot that issued the control's token (a rotated token) in ANY header / query / body
 * carrier (an app may read several carriers), or any value issued to it in the control's carrier; `missing` when it drops the carrier; else `mismatched`.
 * Several carriers (a token set) combine in {@link combineCandidateStates}: `missing` only when the probe presents
 * none of them. `null` = custody gap: anonymous control, zero candidate carriers after excluding canary-carrying
 * fields, values the control presents more than once, and data leaves the target returns for the written resource
 * (`resourceData`: the control's own response and the round's readbacks). Zero candidates on a control the broker
 * CSRF-bound make the host-bound jar token its carrier ({@link hostCarrierProbeState}). A probe the broker may have
 * CSRF-bound ({@link hostMayCarryToken}), or whose body is undecoded (an unread leaf may hold the token), is `valid`.
 */
export function csrfTokenStateOf(input: {
  readonly state: RoundState
  readonly control: RecordedRoundExchange
  readonly probe: RecordedRoundExchange
  readonly canary: string
  readonly resourceData: readonly (RecordedRoundExchange | undefined)[]
}): CsrfTokenState | null {
  const { state, control, probe, canary } = input
  if (canonicalPersonaId(control.actorPersona) === ANONYMOUS_PERSONA) return null
  if (hostMayCarryToken(probe)) return 'valid'
  const issued = issuedTo(state, control, control.actorPersona)
  const data = new Set(
    [control, ...input.resourceData].flatMap(ex =>
      ex ? stringLeaves(ex.responseJson, []).map(tokenIdOf) : [],
    ),
  )
  const [want, got] = [requestCarriers(control), requestCarriers(probe)]
  const { pinned, authDenied } = omissionDenials(state, control, want)
  const credential = credentialPlaneKeys(state, control, want, authDenied)
  const presented = presentedLeaves(control, credential).map(tokenIdOf)
  const onWire = presentedLeaves(control, new Set()).map(tokenIdOf)
  const once = (id: string, among: readonly string[]): boolean =>
    among.filter(x => x === id).length === 1
  const carriesCanary = (k: string): boolean =>
    canary.length > 0 &&
    [...(want.get(k) ?? []), ...(got.get(k) ?? [])].some(c => c.value.includes(canary))
  const literal = literalPlaceholderKeysOf(control)
  const issuedAttests = (k: string, c: Carrier): boolean => {
    const id = tokenIdOf(c.value)
    return (
      !literal.has(k) &&
      !credential.has(k) &&
      issued.has(id) &&
      issuanceAttests(state, control, issued.get(id)!, k, id) &&
      once(id, presented)
    )
  }
  const pinnedAttests = (k: string, c: Carrier): boolean =>
    pinned.has(k) && want.get(k)!.length === 1 && once(tokenIdOf(c.value), onWire)
  const candidates = [...want]
    .flatMap(([k, list]) => list.map(c => [k, c, issuedAttests(k, c)] as const))
    .filter(
      ([k, c, attested]) =>
        c.scalar &&
        !carriesCanary(k) &&
        !data.has(tokenIdOf(c.value)) &&
        (attested || pinnedAttests(k, c)),
    )
  if (candidates.length === 0 && hostBoundToken(control))
    return hostCarrierProbeState(probe, canary)
  if (candidates.length === 0) return null
  const reissued = issuedTo(state, probe, probe.actorPersona)
  const probeLeaves = probePresentedLeaves(probe)
  if (probeLeaves === undefined) return 'valid'
  // Values beyond the candidates (each candidate settles its own state; a partly kept set is the combined gap).
  const candidateIds = new Set(candidates.map(([, c]) => tokenIdOf(c.value)))
  const unread = (v: string): boolean =>
    data.has(tokenIdOf(v)) ||
    (canary.length > 0 && v.includes(canary)) ||
    candidateIds.has(tokenIdOf(v))
  const controlIds = new Set(
    presentedLeaves(control, credential)
      .filter(v => !unread(v))
      .map(tokenIdOf),
  )
  const keepsControlValue = probeLeaves.some(v => !unread(v) && controlIds.has(tokenIdOf(v)))
  const states = candidates.map(([key, { value: token }, issuedAttested]) =>
    candidateProbeState({
      issuedAttested,
      probeLeaves,
      keepsControlValue,
      issued,
      reissued,
      data,
      canary,
      key,
      token,
      got,
    }),
  )
  if (states.length === 1) return states[0]!
  return combineCandidateStates(states)
}

/**
 * Whether a value's issuance lets the control's `carrierKey` attest it. A value issued ONLY in response headers attests
 * solely when the control echoes it under the same request header name (`r:x` -> `h:x`) and the target issued it there
 * to this persona: an earlier hop received it without sending it itself (a reflected correlation id is the client's
 * own value), and no other persona ever received it (`Cache-Control: no-cache` is a constant, not a token).
 */
function issuanceAttests(
  state: RoundState,
  control: RecordedRoundExchange,
  slots: ReadonlySet<string>,
  carrierKey: string,
  id: string,
): boolean {
  if (![...slots].every(slot => slot.startsWith('r:'))) return true
  const name = carrierKey.slice(2)
  if (!carrierKey.startsWith('h:') || !slots.has(`r:${name}`)) return false
  const holds = (headers: Readonly<Record<string, string>>): boolean =>
    Object.entries(headers).some(([k, v]) => k.toLowerCase() === name && tokenIdOf(v.trim()) === id)
  const received = state.exchanges.filter(ex => holds(ex.responseHeaders))
  const persona = canonicalPersonaId(control.actorPersona)
  return (
    received.every(ex => canonicalPersonaId(ex.actorPersona) === persona) &&
    received.some(ex => ex.seq < control.seq && !holds(ex.requestHeaders))
  )
}

/**
 * The probe's state against ONE attested control carrier `key` presenting `token` (the single-carrier label). A
 * dropped (`missing`) or changed (`mismatched`) carrier counts only when the probe keeps no other control value
 * (`keepsControlValue`, canary-bearing and written-resource values aside; an undecoded probe body never gets here):
 * a kept unattested value (an inline-script token beside an attested form nonce) may be the token the target checks.
 * A carrier pinned only behaviorally (`issuedAttested` false) is never `mismatched`: its omission was what the target
 * denied, so another value under it may be valid data, not a corrupted token (`valid`, fail closed).
 */
function candidateProbeState(input: {
  readonly issuedAttested: boolean
  readonly probeLeaves: readonly string[]
  readonly keepsControlValue: boolean
  readonly issued: Issued
  readonly reissued: Issued
  readonly data: ReadonlySet<string>
  readonly canary: string
  readonly key: string
  readonly token: string
  readonly got: Carriers
}): CsrfTokenState {
  const { probeLeaves, issued, reissued, data, canary, token } = input
  const tokenId = tokenIdOf(token)
  if (probeLeaves.some(v => tokenIdOf(v) === tokenId)) return 'valid'
  const tokenSlots = issued.get(tokenId) ?? new Set<string>()
  const rotated = (v: string): boolean =>
    [...(reissued.get(tokenIdOf(v)) ?? [])].some(slot => tokenSlots.has(slot)) &&
    !data.has(tokenIdOf(v)) &&
    !(canary.length > 0 && v.includes(canary))
  if (probeLeaves.some(rotated)) return 'valid'
  const sent = input.got.get(input.key)
  if (input.keepsControlValue) return 'valid'
  if (sent === undefined) return 'missing'
  if (!input.issuedAttested) return 'valid'
  return sent.some(c => c.scalar && reissued.has(tokenIdOf(c.value))) ? 'valid' : 'mismatched'
}

/**
 * Multi-carrier token set (e.g. a session token field AND a single-use form nonce): the probe drops the anti-forgery
 * protection only when it presents NONE of the attested candidates. Every candidate dropped is `missing`; none
 * presented but one corrupted is `mismatched`; every candidate presented is `valid`. A probe that keeps some
 * candidates and drops others is the custody gap (`null`): any kept candidate may be the token the target checks,
 * so it never confirms, and the gap tells the script to drop every candidate.
 */
function combineCandidateStates(states: readonly CsrfTokenState[]): CsrfTokenState | null {
  if (states.every(s => s === 'valid')) return 'valid'
  if (states.some(s => s === 'valid')) return null
  return states.every(s => s === 'missing') ? 'missing' : 'mismatched'
}

/** A rejection an omitted carrier can cause: an auth denial, a validation refusal, or an untyped `4xx` (e.g. `419`). */
const omissionDenied = (o: TypedOutcome): boolean =>
  outcomeIsAuthDenial(o) ||
  (o.kind === 'refused' && o.refusal === 'validation') ||
  (o.kind === 'ambiguous' && o.band === 'client')

/** A framing header as compared: `Content-Type` by media essence (a multipart boundary is random per hop), else exact. */
const framingOf = (ex: RecordedRoundExchange, name: string): string | undefined =>
  name === 'content-type' ? requestMediaTypeOf(ex.requestHeaders) : headerOf(ex, name)

/** Same operation on the same origin, framing (`Origin` / `Referer` / media type) and host-attested credential. */
const sameOriginFrame = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery.split('?')[0] === b.pathAndQuery.split('?')[0] &&
  canonicalPersonaId(a.actorPersona) === canonicalPersonaId(b.actorPersona) &&
  a.credentialFingerprint !== null &&
  a.credentialFingerprint === b.credentialFingerprint &&
  Object.keys(FRAMING_HEADERS).every(h => framingOf(a, h) === framingOf(b, h))

/** Order-free carrier identity of a request (every key, scalar-ness and token identity), `omit` dropped. */
const carrierIdentity = (c: Carriers, omit: string | null): string =>
  [...c]
    .filter(([k]) => k !== omit)
    .flatMap(([k, list]) => list.map(x => JSON.stringify([k, x.scalar, tokenIdOf(x.value)])))
    .sort()
    .join('\n')

/**
 * Behavioral omission pinning (C71-SIGNOFF c): the control carriers `C` whose omission the target denied. `C` is
 * pinned when the control succeeds (`2xx`, or the kernel's own Post/Redirect/Get) and a broker-attested `not_bound` hop (the broker added no token) of the same
 * operation, origin framing and host-attested persona credential presents every other control carrier unchanged,
 * omits exactly `C`, and is denied ({@link omissionDenied}). Names never decide: an opaque header or field is pinned by
 * the differential alone. An undecoded body on either side, a second difference, or an unattested credential pins
 * nothing (fail closed). `authDenied` (C74 M5 behavioral custody) keeps the pinned carriers whose omission drew an
 * auth denial ({@link outcomeIsAuthDenial}).
 */
function omissionDenials(
  state: RoundState,
  control: RecordedRoundExchange,
  want: Carriers,
): { readonly pinned: ReadonlySet<string>; readonly authDenied: ReadonlySet<string> } {
  const [pinned, authDenied] = [new Set<string>(), new Set<string>()]
  const bodyKind = requestBodyViewOf(control).kind
  const accepted = outcomeIsOk(foldOutcome(control)) || exchangeIsPostRedirectGet(control)
  if (!accepted || bodyKind === 'opaque') return { pinned, authDenied }
  for (const ex of state.exchanges) {
    if (ex.seq === control.seq || !brokerAddedNoToken(ex)) continue
    if (!sameOriginFrame(control, ex) || requestBodyViewOf(ex).kind !== bodyKind) continue
    const got = requestCarriers(ex)
    const omitted = [...want.keys()].filter(k => !got.has(k))
    if (omitted.length !== 1 || [...got.keys()].some(k => !want.has(k))) continue
    if (carrierIdentity(got, null) !== carrierIdentity(want, omitted[0]!)) continue
    const outcome = foldOutcome(ex)
    if (omissionDenied(outcome)) pinned.add(omitted[0]!)
    if (outcomeIsAuthDenial(outcome)) authDenied.add(omitted[0]!)
  }
  return { pinned, authDenied }
}
