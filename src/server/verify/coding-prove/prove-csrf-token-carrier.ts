/**
 * Prove-host `csrf_bypass` token-carrier custody (`layer: verify`): labels the cross-origin probe's CSRF token state
 * ONLY from the host-attested token carriers of the accepted control. Fail closed: when no carrier is attested, or the
 * probe keeps some of several candidates, the label is the custody gap (`null`) and the untouched kernel cannot
 * confirm. A value is a token candidate only when the target issued it (earlier JSON string leaf, `Set-Cookie` value,
 * or quoted markup tag attribute) to the control's own persona, it is not data the target returns for the written
 * resource, it carries no canary, and the control presents it unchanged in exactly one carrier. Headers, inline scripts, hardcoded values and
 * LLM-supplied settlement args never attest. Values compare by token identity ({@link tokenIdOf}): a token the broker
 * scrubbed from a recorded body as its digest-attested registry placeholder still attests the live value it stood for.
 * Wire facts outrank the script's plan: a probe hop the broker CSRF-bound (or that no broker attested) may have carried the persona's token the script never wrote, so it is always `valid`.
 */
import {
  attestedCsrfDigestOf,
  csrfTokenDigest,
} from '../../boundary/transport/broker-csrf-attestation.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { decodeFormBody, requestMediaTypeOf } from '../inline/race-twin-request-identity.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

export type CsrfTokenState = 'valid' | 'missing' | 'mismatched'

export const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/**
 * The request body as JSON: the host-parsed JSON, else a decoded `application/x-www-form-urlencoded` body (a field
 * sent more than once keeps every value, in order), else `undefined`.
 */
export function requestJsonOf(ex: RecordedRoundExchange): unknown {
  if (ex.requestJson !== undefined) return ex.requestJson
  const body = ex.requestBody
  return typeof body === 'string' &&
    requestMediaTypeOf(ex.requestHeaders) === 'application/x-www-form-urlencoded'
    ? decodeFormBody(body)
    : undefined
}

/** Every non-empty string leaf of a JSON value, in document order (duplicates kept). */
function stringLeaves(v: unknown, out: string[]): string[] {
  if (typeof v === 'string') {
    if (v.length > 0) out.push(v)
  } else if (Array.isArray(v)) for (const x of v) stringLeaves(x, out)
  else if (isPlainRecord(v)) for (const x of Object.values(v)) stringLeaves(x, out)
  return out
}

/** Raw-text element bodies and comments: never markup attributes (an inline-script literal is not attested). */
const RAW_TEXT_RE = /<(script|style|textarea)\b[^>]*>[\s\S]*?<\/\1\s*>|<!--[\s\S]*?-->/gi
const START_TAG_RE = /<([A-Za-z][^\s/>]*)(?:\s[^>]*)?>/g
const QUOTED_ATTRIBUTE_RE = /\s([^\s"'<>/=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g

/**
 * Token identity: the SHA-256 of a value, where a broker CSRF-token redaction placeholder stands for the value whose digest
 * it attests (`broker-csrf-attestation.ts`). A live token a request presents therefore matches the scrubbed copy the
 * target issued it in, and no plaintext secret is ever needed in a transcript.
 */
const tokenIdOf = (v: string): string => attestedCsrfDigestOf(v) ?? csrfTokenDigest(v)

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
function jsonIssued(v: unknown, path: string, out: Issued): void {
  if (typeof v === 'string') issue(out, v, `j:${path}`)
  else if (Array.isArray(v)) for (const x of v) jsonIssued(x, `${path}[]`, out)
  else if (isPlainRecord(v))
    for (const [k, x] of Object.entries(v)) jsonIssued(x, `${path}.${JSON.stringify(k)}`, out)
}

/** Quoted attribute values of start tags only (a hidden input / meta tag the target rendered). */
function markupIssued(body: string, out: Issued): void {
  for (const tag of body.replace(RAW_TEXT_RE, '').matchAll(START_TAG_RE)) {
    const attrs = [...tag[0].matchAll(QUOTED_ATTRIBUTE_RE)].map(
      m => [m[1]!.toLowerCase(), m[2] ?? m[3] ?? ''] as const,
    )
    const name = tag[1]!.toLowerCase()
    attrs.forEach(([attr, value], i) => {
      const siblings = attrs.filter((_, j) => j !== i).map(a => JSON.stringify(a))
      issue(out, value, `m:${name}|${attr}|${siblings.sort().join(',')}`)
    })
  }
}

/**
 * Values the target issued to `persona` in a response recorded BEFORE `at`, with their issuance slots: JSON string
 * leaves, `Set-Cookie` cookie values, quoted markup tag attributes. Strictly persona-scoped: another persona's (or the
 * anonymous jar's) responses never attest. Generic response headers are not tokens.
 */
function issuedTo(state: RoundState, at: RecordedRoundExchange, persona: string): Issued {
  const out: Issued = new Map()
  for (const ex of state.exchanges) {
    if (ex.seq >= at.seq || ex.actorPersona !== persona) continue
    jsonIssued(ex.responseJson, '$', out)
    for (const [k, v] of Object.entries(ex.responseHeaders)) {
      if (k.toLowerCase() !== 'set-cookie') continue
      for (const line of v.split(/\n|,(?=\s*[^;,=\s]+=)/)) {
        const pair = line.split(';')[0] ?? ''
        const eq = pair.indexOf('=')
        if (eq > 0) issue(out, pair.slice(eq + 1).trim(), `c:${pair.slice(0, eq).trim()}`)
      }
    }
    markupIssued(ex.responseBody, out)
  }
  return out
}

const FRAMING_HEADERS: ReadonlySet<string> = new Set(['origin', 'referer', 'content-type'])

interface Carrier {
  readonly value: string
  /** The carrier is a string scalar (a nested body object / number is never a token carrier). */
  readonly scalar: boolean
}

/**
 * Non-credential header / query / top-level body carriers of a request: `Origin` / `Referer` (the cross-origin
 * dimension) and `Content-Type` (body framing; the decoded body keys are the carriers) are excluded.
 */
function requestCarriers(ex: RecordedRoundExchange): Map<string, Carrier> {
  const out = new Map<string, Carrier>()
  for (const [k, v] of Object.entries(ex.requestHeaders)) {
    const name = k.toLowerCase()
    if (AUTH_OR_BYPASS_HEADER_RE.test(name) || FRAMING_HEADERS.has(name)) continue
    out.set(`h:${name}`, { value: v, scalar: true })
  }
  for (const [k, v] of Object.entries(ex.query)) out.set(`q:${k}`, { value: v, scalar: true })
  const json = requestJsonOf(ex)
  if (isPlainRecord(json))
    for (const [k, v] of Object.entries(json))
      out.set(
        `b:${k}`,
        typeof v === 'string'
          ? { value: v, scalar: true }
          : { value: JSON.stringify(v), scalar: false },
      )
  return out
}

/** Every value a request presents in its carriers: header / query values plus every (nested) body string leaf. */
function presentedLeaves(ex: RecordedRoundExchange): string[] {
  const out: string[] = []
  for (const [k, c] of requestCarriers(ex)) if (!k.startsWith('b:')) out.push(c.value)
  return stringLeaves(requestJsonOf(ex), out)
}

export const CSRF_CARRIER_GAP =
  "role:'control' must present host-attested CSRF token carriers: values the target issued to the " +
  "control's persona in an earlier recorded response (JSON field, Set-Cookie value, markup attribute), each presented " +
  'once, unchanged, outside the canary field and the written resource data; fetch them inside the script ' +
  '(headers, inline scripts, hardcoded values and settlement args never attest), or present none and let the host ' +
  "bind the persona's token on the control (default csrf:'auto'); the probe always sends csrf:'omit' and, when " +
  'the control presents several attested candidates (e.g. a token field and a form nonce), drops every one of them'

/**
 * Whether the broker may have put the persona's anti-forgery token on this hop's wire: the broker was told to
 * CSRF-bind it (`host_bound`: header and/or body field whenever the jar holds a token), or no broker attested the wire
 * request at all (unattested fails closed). Only an attested `not_bound` hop (`csrf: 'omit'`) carries just its plan.
 */
const hostMayCarryToken = (ex: RecordedRoundExchange): boolean =>
  ex.wireRequest?.csrf !== 'not_bound'

/**
 * The probe's token state against a control whose only carrier is the host-bound jar token (the script presented
 * none the host attests): the token is unknown, so the probe is `missing` only when every value it writes carries the
 * canary (no header beyond `Origin` / `Referer` / `Content-Type` / `Cookie`, no other query or decoded body string
 * leaf); any other value may be a token (a hardcoded, explore-harvested or echoed one), so it is `valid`.
 */
function hostCarrierProbeState(probe: RecordedRoundExchange, canary: string): CsrfTokenState {
  // An undecoded body (multipart, XML, text) has unread leaves: any of them may be the token.
  const opaqueBody = (probe.requestBody ?? '').length > 0 && requestJsonOf(probe) === undefined
  if (canary.length === 0 || opaqueBody) return 'valid'
  const headers = Object.entries(probe.requestHeaders).filter(
    ([k]) => !FRAMING_HEADERS.has(k.toLowerCase()) && k.toLowerCase() !== 'cookie',
  )
  const leaves = [
    ...headers.map(([, v]) => v),
    ...Object.values(probe.query),
    ...stringLeaves(requestJsonOf(probe), []),
  ]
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
 * CSRF-bound ({@link hostMayCarryToken}) is `valid` before any carrier read.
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
  const presented = presentedLeaves(control).map(tokenIdOf)
  const once = (id: string): boolean => presented.filter(x => x === id).length === 1
  const [want, got] = [requestCarriers(control), requestCarriers(probe)]
  const carriesCanary = (k: string): boolean =>
    canary.length > 0 &&
    [want.get(k)?.value, got.get(k)?.value].some(v => v !== undefined && v.includes(canary))
  const candidates = [...want].filter(([k, c]) => {
    const id = tokenIdOf(c.value)
    return c.scalar && !carriesCanary(k) && issued.has(id) && !data.has(id) && once(id)
  })
  if (candidates.length === 0 && control.wireRequest?.csrf === 'host_bound')
    return hostCarrierProbeState(probe, canary)
  if (candidates.length === 0) return null
  const reissued = issuedTo(state, probe, probe.actorPersona)
  const states = candidates.map(([key, { value: token }]) =>
    candidateProbeState({ probe, issued, reissued, data, canary, key, token, got }),
  )
  if (states.length === 1) return states[0]!
  return combineCandidateStates(states)
}

/** The probe's state against ONE attested control carrier `key` presenting `token` (the single-carrier label). */
function candidateProbeState(input: {
  readonly probe: RecordedRoundExchange
  readonly issued: Issued
  readonly reissued: Issued
  readonly data: ReadonlySet<string>
  readonly canary: string
  readonly key: string
  readonly token: string
  readonly got: ReadonlyMap<string, Carrier>
}): CsrfTokenState {
  const { issued, reissued, data, canary, token } = input
  const probeLeaves = presentedLeaves(input.probe)
  const tokenId = tokenIdOf(token)
  if (probeLeaves.some(v => tokenIdOf(v) === tokenId)) return 'valid'
  const tokenSlots = issued.get(tokenId) ?? new Set<string>()
  const rotated = (v: string): boolean =>
    [...(reissued.get(tokenIdOf(v)) ?? [])].some(slot => tokenSlots.has(slot)) &&
    !data.has(tokenIdOf(v)) &&
    !(canary.length > 0 && v.includes(canary))
  if (probeLeaves.some(rotated)) return 'valid'
  const sent = input.got.get(input.key)
  if (sent === undefined) return 'missing'
  return sent.scalar && reissued.has(tokenIdOf(sent.value)) ? 'valid' : 'mismatched'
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
