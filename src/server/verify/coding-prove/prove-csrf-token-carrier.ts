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
import { assertNever } from '../../../shared/run-status.ts'
import type { BoundFieldTarget } from './prove-form-carriers.ts'
import { compiler } from './ts-compiler.ts'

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
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { WireJsonNode } from '../../core/json/wire-json.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import {
  otherPersonaReplayPersisted,
  type CsrfArmReader,
} from './prove-csrf-cross-persona-replay.ts'
import {
  bodyFormatOf,
  bodyLeaves,
  brokerAddedNoToken,
  carrierIdentity,
  FRAMING_HEADERS,
  isPlainRecord,
  jsonNodeOf,
  jsonPayloadNodeOf,
  nodeLeaves,
  requestBodyViewOf,
  requestCarriers,
  sameOperationFrame,
  tokenIdOf,
  type Carrier,
  type Carriers,
} from './prove-csrf-request-view.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

export type CsrfTokenState = 'valid' | 'missing' | 'mismatched'

/** Every non-empty string leaf of a JSON value, in document order (duplicates kept). */
function stringLeaves(v: unknown, out: string[]): string[] {
  if (typeof v === 'string') {
    if (v.length > 0) out.push(v)
  } else if (Array.isArray(v)) for (const x of v) stringLeaves(x, out)
  else if (isPlainRecord(v)) for (const x of Object.values(v)) stringLeaves(x, out)
  return out
}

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
 * Whether a token a declared `csrf` binding wrote to `target` reached the target as the host's placeholder text. The
 * broker fills a masked token only in the carrier it binds itself, so any other named carrier keeps the placeholder.
 */
export function boundTokenStayedLiteral(
  ex: RecordedRoundExchange,
  target: BoundFieldTarget,
): boolean {
  const literal = literalPlaceholderKeysOf(ex)
  switch (target.kind) {
    case 'header':
      return literal.has(`h:${target.name.toLowerCase()}`)
    case 'body_field':
      return literal.has(`b:${target.name}`)
    case 'query':
      return false // `bindCsrfRequest` never sends a masked token there
    default:
      return assertNever(target, 'BoundFieldTarget')
  }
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
function issuedTo(
  state: Pick<RoundState, 'exchanges'>,
  at: RecordedRoundExchange,
  persona: string,
): Issued {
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

/**
 * Whether `write` sends an anti-forgery token its own persona's `reads` (recorded right before it) fetched: every read is
 * replay-safe, and either each read issued a value the write presents, or the broker bound the persona's
 * jar token on the write itself (`host_bound`). Decides only that the reads are the write's token preparation; it
 * attests nothing about the token.
 */
export function carriesFetchedToken(
  write: RecordedRoundExchange,
  reads: readonly RecordedRoundExchange[],
): boolean {
  if (isReplaySafeReadMethod(write.method)) return false
  if (!reads.every(r => isReplaySafeReadMethod(r.method))) return false
  if (hostBoundToken(write)) return true
  const sent = new Set(presentedLeaves(write, new Set()).map(tokenIdOf))
  return reads.every(read =>
    [...issuedTo({ exchanges: [read] }, write, write.actorPersona).keys()].some(id => sent.has(id)),
  )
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

/** Rendered on the kernel's `probe_token_not_bypassed`: how a round shows a value the probe must keep is no token. */
export const CSRF_KEPT_VALUE_GAP =
  'A control value the probe keeps outside the canary field may be the token itself: drop it. If the route requires it ' +
  '(a constant action or mode field), show in kovo.setup that it is not a token: as another user, send the exact ' +
  "control request (same values, same token, csrf:'omit') between two GETs of that user's own JSON resource, the " +
  "second newly showing the written value (a fresh kovo.mint('victimCanary'): the script runs twice)"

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
  if (bodyFormatOf(body) === null) return undefined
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
  /** Reads a recorded exchange as its kernel arm (host-attested credential carrier, jar cookies, wall-clock span). */
  readonly armOf: CsrfArmReader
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
  // A kept value is a possible token unless another persona's replay of the control proves it is bound to nobody.
  const keepsControlValue =
    probeLeaves.some(v => !unread(v) && controlIds.has(tokenIdOf(v))) &&
    !otherPersonaReplayPersisted({
      state,
      armOf: input.armOf,
      control,
      candidateKeys: new Set(candidates.map(([k]) => k)),
      credentialKeys: credential,
      writtenKeys: [...want.keys()].filter(carriesCanary),
    })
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
 * a kept unattested value (an inline-script token beside an attested form nonce) may be the token the target checks,
 * unless another persona's persisted replay shows it is a constant ({@link otherPersonaReplayPersisted}).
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

/** The same persona on the same host-attested credential. */
const sameCredential = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  canonicalPersonaId(a.actorPersona) === canonicalPersonaId(b.actorPersona) &&
  a.credentialFingerprint !== null &&
  a.credentialFingerprint === b.credentialFingerprint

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
  const format = bodyFormatOf(requestBodyViewOf(control))
  const accepted = outcomeIsOk(foldOutcome(control)) || exchangeIsPostRedirectGet(control)
  if (!accepted || format === null) return { pinned, authDenied }
  for (const ex of state.exchanges) {
    if (ex.seq === control.seq || !brokerAddedNoToken(ex)) continue
    if (!sameCredential(control, ex) || !sameOperationFrame(control, ex)) continue
    if (bodyFormatOf(requestBodyViewOf(ex)) !== format) continue
    const got = requestCarriers(ex)
    const omitted = [...want.keys()].filter(k => !got.has(k))
    if (omitted.length !== 1 || [...got.keys()].some(k => !want.has(k))) continue
    if (carrierIdentity(got, []) !== carrierIdentity(want, omitted)) continue
    const outcome = foldOutcome(ex)
    if (omissionDenied(outcome)) pinned.add(omitted[0]!)
    if (outcomeIsAuthDenial(outcome)) authDenied.add(omitted[0]!)
  }
  return { pinned, authDenied }
}
