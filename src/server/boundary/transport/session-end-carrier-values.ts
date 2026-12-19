/**
 * Exact-value carrier decomposition of a session-end request (`layer: boundary`): every value the request's carriers
 * hold, decoded by each carrier's own wire grammar, so host custody is matched by EXACT value equality, never by
 * substring containment (a short credential value contained in an unrelated id is not that credential).
 *
 * Carriers and their grammar:
 *  - path: every segment (raw + percent-decoded) and every `;param` (whole + value);
 *  - query / `application/x-www-form-urlencoded` body: every key and value (`URLSearchParams`);
 *  - JSON body: every object key and every scalar leaf (strings verbatim, numbers / booleans by their JSON spelling);
 *  - caller headers: the whole value plus every RFC 9110 list member (`,`) and parameter (`;`) with its `name=value`
 *    value, which covers `Cookie` pairs.
 * Each value also contributes its RFC 9110 auth-scheme bare forms (`Bearer <t>` -> `<t>`) and, when it parses as an
 * absolute http(s) URL (`Referer`, a redirect param), that URL's path and query values. An opaque or undecodable body
 * is `opaque`: it cannot be proven free of any value, so every custody check fails closed on it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { credentialBareForms } from '../../core/http/auth-credentials.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'

/** A request body as the session-end judges decode it (`sessionEndBodyOf`). */
export type CarrierBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string }
  | { readonly kind: 'form'; readonly text: string }
  | { readonly kind: 'opaque'; readonly text: string }

/** Every carrier a session-end request exposes to the caller. */
export interface CarrierRequest {
  readonly pathAndQuery: string
  readonly body: CarrierBody
  readonly callerHeaders: HeaderBag
}

/** The exact values a request carries, or `opaque` when a carrier cannot be decoded (never proven value-free). */
export type CarriedValues =
  | { readonly kind: 'decoded'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'opaque' }

const OPAQUE: CarriedValues = Object.freeze({ kind: 'opaque' })

function decodeSafe(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value // malformed percent-encoding: the raw spelling is already a carrier value
  }
}

/** Path segments (raw + decoded, `;param` whole + value) and query keys / values of a request target. */
function addTarget(out: Set<string>, pathAndQuery: string): void {
  const target = pathAndQuery.split('#', 1)[0] ?? ''
  const queryAt = target.indexOf('?')
  const path = queryAt >= 0 ? target.slice(0, queryAt) : target
  for (const raw of path.split('/')) {
    for (const spelling of new Set([raw, decodeSafe(raw)])) {
      for (const part of spelling.split(';')) {
        out.add(part)
        const eq = part.indexOf('=')
        if (eq >= 0) out.add(part.slice(eq + 1))
      }
    }
  }
  if (queryAt >= 0) addPairs(out, target.slice(queryAt + 1))
}

function addPairs(out: Set<string>, text: string): void {
  for (const [key, value] of new URLSearchParams(text)) out.add(key).add(value)
}

/** Every key and scalar leaf of a JSON document; `false` when it does not decode. Iterative, linear in the body. */
function addJson(out: Set<string>, text: string): boolean {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return false // an undecodable body is never proven free of any value
  }
  const pending: unknown[] = [doc]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string') out.add(value)
    else if (typeof value === 'number' || typeof value === 'boolean') out.add(JSON.stringify(value))
    else if (Array.isArray(value)) pending.push(...value)
    else if (value !== null && typeof value === 'object')
      for (const [key, nested] of Object.entries(value)) {
        out.add(key)
        pending.push(nested)
      }
  }
  return true
}

/** A header value, its RFC 9110 list members (`,`) and parameters (`;`), each with its `name=value` value. */
function addHeaderValue(out: Set<string>, raw: string): void {
  out.add(raw)
  for (const member of raw.split(','))
    for (const param of member.split(';')) {
      const part = param.trim()
      out.add(part)
      const eq = part.indexOf('=')
      if (eq >= 0) out.add(part.slice(eq + 1).trim())
    }
}

/** One expansion step of every collected value: auth bare forms and an absolute http(s) URL's path + query values. */
function expand(values: Set<string>): Set<string> {
  const out = new Set<string>()
  for (const value of values) {
    const trimmed = value.trim()
    if (trimmed.length === 0) continue
    out.add(trimmed)
    for (const bare of credentialBareForms(trimmed)) out.add(bare.trim())
    if (!URL.canParse(trimmed)) continue
    const url = new URL(trimmed)
    if (url.protocol === 'http:' || url.protocol === 'https:') {
      const nested = new Set<string>()
      addTarget(nested, `${url.pathname}${url.search}`)
      for (const v of nested) if (v.trim().length > 0) out.add(v.trim())
    }
  }
  return out
}

/** Every exact value `request` carries ({@link CarriedValues}). */
export function carriedValues(request: CarrierRequest): CarriedValues {
  const raw = new Set<string>()
  addTarget(raw, request.pathAndQuery)
  for (const value of Object.values(request.callerHeaders ?? {})) addHeaderValue(raw, value)
  const { body } = request
  switch (body.kind) {
    case 'none':
      break
    case 'json':
      if (!addJson(raw, body.text)) return OPAQUE
      break
    case 'form':
      addPairs(raw, body.text)
      break
    case 'opaque':
      return OPAQUE
    default:
      return assertNever(body, 'CarrierBody')
  }
  return { kind: 'decoded', values: expand(raw) }
}

/**
 * True when the request carries any of `needles` by exact (trimmed) value; an `opaque` request may carry any of them
 * (fail closed), so it holds one whenever a non-blank needle exists.
 */
export function carriesAnyValue(carried: CarriedValues, needles: Iterable<string>): boolean {
  for (const needle of needles) {
    const value = needle.trim()
    if (value.length === 0) continue
    switch (carried.kind) {
      case 'opaque':
        return true
      case 'decoded':
        if (carried.values.has(value)) return true
        break
      default:
        return assertNever(carried, 'CarriedValues')
    }
  }
  return false
}
