/**
 * Same-jar CSRF echo gate (DJ-BL3): the egress side of `broker-csrf-attestation.ts`, run by the shared H1/H2 carrier
 * binder (`bindCsrfCarrier`) on every hop.
 *
 * The broker scrubs every anti-forgery token it takes into jar custody to its digest-attested registry placeholder
 * (`[redacted:csrf:<session>:<name>#sha256-<hex>]`) before the script sees the response, so a script that copies a
 * rendered token into its own write echoes that placeholder. An echoed placeholder in one of the binder's OWN carrier
 * slots (its anti-forgery header, its form carrier field, its JSON carrier key) is that carrier left for the binder:
 * the slot carries THIS hop's jar token, exactly what this principal's browser submits. The fill value is always the
 * binder's own carrier token, never a digest lookup: a placeholder is a custody handle, never a credential, and one
 * principal's jar never fills another principal's placeholder elsewhere in the request. (Which of ITS OWN per-form
 * tokens the binder carries may follow the script's echo, `formActionCsrfOf`; another jar's digest never matches there.)
 *
 * Every other placeholder (any other header, field, part, JSON leaf or body text; or any slot of a hop the binder does
 * not bind) stays verbatim on the wire, never stripped, and its carrier name is recorded in
 * `WireCsrfBinding.literalPlaceholderCarriers` (fail closed: the target saw a literal, not a live token).
 */
import { attestedCsrfDigestOf } from './broker-csrf-attestation.ts'
import { reencodeMultipartBody } from './broker-helpers.ts'
import type { BrokerMultipartPart } from './broker-types.ts'
import type { CsrfCarrierHop } from './broker-jar-csrf.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'

/** An exact digest-attested custody placeholder (the whole value, never a substring). */
export const isEchoedPlaceholder = (v: string): boolean => attestedCsrfDigestOf(v) !== null

/** One binder carrier slot and the jar token value it carries. */
export interface CsrfCarrierSlot {
  readonly name: string
  readonly value: string
}

/** The binder's own carrier slots on one hop (`null` = the binder binds no such slot on this hop). */
export interface CsrfCarrierSlots {
  /** Lower-cased anti-forgery header the binder writes. */
  readonly header: string | null
  /** Form carrier field of a urlencoded / structured multipart body the binder binds. */
  readonly formField: CsrfCarrierSlot | null
  /** Top-level JSON carrier key of a JSON body the binder binds. */
  readonly jsonKey: CsrfCarrierSlot | null
}

export const NO_CARRIER_SLOTS: CsrfCarrierSlots = { header: null, formField: null, jsonKey: null }

/** The hop as the gate reads it (`outboundHeaders` is rewritten in place; the caller's bag is copied, never mutated). */
export type CsrfEchoGateHop = Pick<
  CsrfCarrierHop,
  'callerHeaders' | 'outboundHeaders' | 'body' | 'multipartParts'
>

/** The hop after the gate: body / parts / caller headers (same references when unchanged) and the literal carriers. */
export interface CsrfEchoGateResult {
  readonly body: string | Buffer | undefined
  readonly multipartParts: readonly BrokerMultipartPart[] | undefined
  readonly callerHeaders: HeaderBag
  /** Sorted, unique carrier names whose placeholder stayed literal on the wire. */
  readonly literalPlaceholderCarriers: readonly string[]
}

const PLACEHOLDER_OPEN = '[redacted:csrf:'
const DIGEST_MARK = '#sha256-'

/** The carrier name a placeholder label records (`csrf:<session>:<name>#sha256-<hex>`). */
function labelCarrierOf(placeholder: string): string {
  const label = placeholder.slice(PLACEHOLDER_OPEN.length, placeholder.lastIndexOf(DIGEST_MARK))
  return label.slice(label.lastIndexOf(':') + 1)
}

/** Every attested placeholder embedded anywhere in `text` (each validated by `attestedCsrfDigestOf`). */
function embeddedPlaceholders(text: string): string[] {
  const out: string[] = []
  for (let at = text.indexOf(PLACEHOLDER_OPEN); at >= 0;) {
    const close = text.indexOf(']', at)
    if (close < 0) break
    const candidate = text.slice(at, close + 1)
    if (isEchoedPlaceholder(candidate)) out.push(candidate)
    at = text.indexOf(PLACEHOLDER_OPEN, close + 1)
  }
  return out
}

const hasEmbedded = (text: string): boolean => embeddedPlaceholders(text).length > 0

/** Every string leaf of a parsed JSON value. */
function jsonStringLeaves(v: unknown, out: string[]): string[] {
  if (typeof v === 'string') out.push(v)
  else if (Array.isArray(v)) for (const x of v) jsonStringLeaves(x, out)
  else if (v && typeof v === 'object') for (const x of Object.values(v)) jsonStringLeaves(x, out)
  return out
}

/** Header gate: the binder's own header slot is cleared of an echoed placeholder (the binder then injects its token). */
function gateHeaders(hop: CsrfEchoGateHop, slot: string | null, literal: Set<string>): HeaderBag {
  let caller: Record<string, string> | null = null
  for (const [name, value] of Object.entries(hop.callerHeaders ?? {})) {
    if (!isEchoedPlaceholder(value)) {
      if (hasEmbedded(value)) literal.add(name.toLowerCase())
      continue
    }
    if (name.toLowerCase() !== slot) {
      literal.add(name.toLowerCase())
      continue
    }
    caller ??= { ...hop.callerHeaders }
    delete caller[name]
  }
  for (const [name, value] of Object.entries(hop.outboundHeaders)) {
    if (!isEchoedPlaceholder(value)) {
      if (hasEmbedded(value)) literal.add(name.toLowerCase())
      continue
    }
    if (name.toLowerCase() === slot) delete hop.outboundHeaders[name]
    else literal.add(name.toLowerCase())
  }
  return caller ?? hop.callerHeaders
}

/** `value` of form field `name`: the slot's token for an echoed placeholder in the slot, else `null` (verbatim). */
function fieldFill(
  slot: CsrfCarrierSlot | null,
  name: string,
  value: string,
  literal: Set<string>,
): string | null {
  if (!isEchoedPlaceholder(value)) return null
  if (slot !== null && name === slot.name) return slot.value
  literal.add(name)
  return null
}

/** JSON body: the top-level carrier key's exact placeholder (one occurrence) is re-serialized as the slot token. */
function gateJson(body: string, slot: CsrfCarrierSlot | null, literal: Set<string>): string {
  const parsed = safeJsonParse<unknown>(body, null)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    for (const p of embeddedPlaceholders(body)) literal.add(labelCarrierOf(p))
    return body
  }
  let out = body
  for (const [key, v] of Object.entries(parsed)) {
    if (typeof v === 'string' && slot !== null && key === slot.name && isEchoedPlaceholder(v)) {
      const quoted = JSON.stringify(v)
      const at = out.indexOf(quoted)
      if (at >= 0 && out.indexOf(quoted, at + 1) < 0) {
        out = out.slice(0, at) + JSON.stringify(slot.value) + out.slice(at + quoted.length)
        continue
      }
    }
    if (jsonStringLeaves(v, []).some(isEchoedPlaceholder)) literal.add(key)
  }
  return out
}

/**
 * Run the echo gate on one hop (module doc). `outboundHeaders` is rewritten in place (a cleared header slot, a
 * re-encoded multipart `content-type`); the body, parts and caller headers are returned.
 */
export function gateCsrfEchoes(hop: CsrfEchoGateHop, slots: CsrfCarrierSlots): CsrfEchoGateResult {
  const literal = new Set<string>()
  const callerHeaders = gateHeaders(hop, slots.header, literal)
  const ct = (
    headerCI(hop.outboundHeaders, 'content-type') || headerCI(hop.callerHeaders, 'content-type')
  ).toLowerCase()
  let { body, multipartParts } = hop
  if (multipartParts?.length && ct.includes('multipart/form-data')) {
    let changed = false
    const parts = multipartParts.map((part): BrokerMultipartPart => {
      if (part.filename !== undefined || part.content === undefined) return part
      const live = fieldFill(slots.formField, part.name, part.content, literal)
      if (live === null) {
        if (hasEmbedded(part.content)) literal.add(part.name)
        return part
      }
      changed = true
      return { ...part, content: live }
    })
    if (changed) {
      multipartParts = parts
      body = reencodeMultipartBody(hop, parts)
    }
  } else if (typeof body === 'string' && ct.includes('application/x-www-form-urlencoded')) {
    let changed = false
    const pairs = [...new URLSearchParams(body)].map(([name, value]): [string, string] => {
      const live = fieldFill(slots.formField, name, value, literal)
      if (live === null) {
        if (hasEmbedded(value)) literal.add(name)
        return [name, value]
      }
      changed = true
      return [name, live]
    })
    if (changed) body = new URLSearchParams(pairs).toString()
  } else if (typeof body === 'string' && ct.includes('application/json'))
    body = gateJson(body, slots.jsonKey, literal)
  else if (body !== undefined) {
    const text = Buffer.isBuffer(body) ? body.toString('latin1') : body
    for (const p of embeddedPlaceholders(text)) literal.add(labelCarrierOf(p))
  }
  return { body, multipartParts, callerHeaders, literalPlaceholderCarriers: [...literal].sort() }
}
