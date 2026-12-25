/**
 * Durable-lease body walk (Deep Audit R2 L01 P0-1).
 *
 * Bounded strict walk over a request body that returns a discriminated result. Only `safe` is
 * lease-eligible: `destructive` (the caller's key visitor flagged a key/value), `ambiguous`
 * (strict-JSON rejection such as duplicate or unicode-escaped keys) and `unscannable` (size /
 * depth / walk budget exhausted, or a body that is in no format read here) all fail closed and escalate to the
 * Safety Judge / human operator.
 */
import {
  decodeMultipartEnvelope,
  multipartBoundaryOf,
  type MultipartPart,
} from '../../protocol/codecs/multipart-envelope.ts'
import { parseWireJsonText } from '../json/wire-json.ts'
import { parseStrictJson } from './policy-strict-json.ts'

// Physical OOM/DoS ceilings for the walk, registered through the `run-safety-budgets.ts` facade
// re-export. They live in this leaf so `approval-pattern.ts` keeps a pure runtime closure (arch-p1).
// A body past any ceiling is `unscannable` and fails closed, so a bound can never become a soundness counterexample.
export const LEASE_BODY_SCAN_MAX_CHARS = 64 * 1024 // kovo-cap: physical:LEASE_BODY_SCAN_MAX_CHARS (lease body chars scanned)
export const LEASE_BODY_SCAN_MAX_DEPTH = 16 // kovo-cap: physical:LEASE_BODY_SCAN_MAX_DEPTH (JSON recursion depth for the lease body walk)
export const LEASE_BODY_SCAN_MAX_STEPS = 512 // kovo-cap: physical:LEASE_BODY_SCAN_MAX_STEPS (JSON node visits for the lease body walk)

export type LeaseBodyScanResult =
  | { readonly kind: 'safe' }
  | { readonly kind: 'destructive'; readonly reason: string }
  | { readonly kind: 'ambiguous'; readonly reason: string }
  | { readonly kind: 'unscannable'; readonly reason: string }

/** Returns a `destructive` reason for one body key/value pair, or `null` when the pair is benign. */
export type LeaseBodyKeyVisitor = (key: string, value: unknown) => string | null

const SAFE: LeaseBodyScanResult = { kind: 'safe' }

function visit(
  visitor: LeaseBodyKeyVisitor,
  key: string,
  value: unknown,
): LeaseBodyScanResult | null {
  const reason = visitor(key, value)
  return reason === null ? null : { kind: 'destructive', reason }
}

function walkJson(
  value: unknown,
  depth: number,
  budget: { steps: number },
  visitor: LeaseBodyKeyVisitor,
): LeaseBodyScanResult {
  if (value === null || value === undefined || typeof value !== 'object') return SAFE
  if (depth > LEASE_BODY_SCAN_MAX_DEPTH) {
    return {
      kind: 'unscannable',
      reason: `JSON nesting exceeds LEASE_BODY_SCAN_MAX_DEPTH (${LEASE_BODY_SCAN_MAX_DEPTH})`,
    }
  }
  budget.steps += 1
  if (budget.steps > LEASE_BODY_SCAN_MAX_STEPS) {
    return {
      kind: 'unscannable',
      reason: `JSON walk exceeds LEASE_BODY_SCAN_MAX_STEPS (${LEASE_BODY_SCAN_MAX_STEPS})`,
    }
  }
  const children: Array<[string | null, unknown]> = Array.isArray(value)
    ? value.map(item => [null, item])
    : Object.entries(value as Record<string, unknown>)
  for (const [key, child] of children) {
    if (key !== null) {
      const hit = visit(visitor, key, child)
      if (hit) return hit
    }
    const nested = walkJson(child, depth + 1, budget, visitor)
    if (nested.kind !== 'safe') return nested
  }
  return SAFE
}

function scanJsonBody(trimmed: string, visitor: LeaseBodyKeyVisitor): LeaseBodyScanResult {
  // Object AND array roots go through the strict validator: `JSON.parse` keeps the last duplicate key,
  // so `[{"k":"destructive","k":"benign"}]` would otherwise hide the destructive value from the visitor.
  const parsed = parseStrictJson(trimmed)
  if (parsed === undefined) {
    return {
      kind: 'ambiguous',
      reason: 'strict JSON parse rejected (duplicate/escaped keys or malformed JSON)',
    }
  }
  return walkJson(parsed, 0, { steps: 0 }, visitor)
}

function scanFormBody(trimmed: string, visitor: LeaseBodyKeyVisitor): LeaseBodyScanResult {
  let params: URLSearchParams
  try {
    params = new URLSearchParams(trimmed)
  } catch (err) {
    return {
      kind: 'unscannable',
      reason: `form body parse failed: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  for (const [rawKey, rawVal] of params.entries()) {
    const hit = visit(visitor, rawKey, rawVal)
    if (hit) return hit
  }
  return SAFE
}

/**
 * Multipart reading of a lease body through the shared RFC 2046 decoder. `declared: false` = framing inferred from a
 * body whose `Content-Type` is not multipart: a server may still read the raw text, so callers judge both readings.
 */
export type LeaseMultipartReading =
  | { readonly kind: 'none' }
  | { readonly kind: 'malformed' }
  | {
      readonly kind: 'parts'
      readonly declared: boolean
      readonly parts: readonly MultipartPart[]
    }

export function readLeaseMultipart(
  body: string | null | undefined,
  contentType: string,
): LeaseMultipartReading {
  const text = body ?? ''
  const declared = contentType.trim().toLowerCase().startsWith('multipart/')
  if (declared) {
    if (multipartBoundaryOf(contentType, undefined) === null) return { kind: 'malformed' }
    if (!text.trim()) return { kind: 'parts', declared, parts: [] }
  }
  const envelope = decodeMultipartEnvelope(declared ? contentType : undefined, text)
  if (envelope !== null) return { kind: 'parts', declared, parts: envelope.parts }
  // An undeclared body that opens on a delimiter line but does not decode is a cut or ambiguous envelope: fail closed.
  const opensOnDelimiter =
    text.trimStart().startsWith('--') && multipartBoundaryOf(undefined, text) !== null
  return { kind: declared || opensOnDelimiter ? 'malformed' : 'none' }
}

/** Every named field is one key/value pair; a JSON-shaped non-file field is walked like a JSON body. */
function scanMultipartParts(
  parts: readonly MultipartPart[],
  visitor: LeaseBodyKeyVisitor,
): LeaseBodyScanResult {
  for (const { name, rawBody, filename } of parts) {
    // A nameless part (`multipart/mixed` batch: an embedded request) is no form field, so nothing here can judge it.
    if (name === null)
      return { kind: 'unscannable', reason: 'multipart part declares no field name' }
    const hit = visit(visitor, name, rawBody)
    if (hit) return hit
    const value = rawBody.trim()
    if (filename !== undefined || (value[0] !== '{' && value[0] !== '[')) continue
    const nested = scanJsonBody(value, visitor)
    if (nested.kind !== 'safe') return nested
  }
  return SAFE
}

/**
 * A form is declared by its media type. Without any `Content-Type`, key=value text counts only when it is already a
 * valid URL query (the URL parser changes nothing), so markup and prose that merely contain `=` are not a form.
 */
function isFormBody(trimmed: string, contentType: string): boolean {
  if (contentType.toLowerCase().includes('application/x-www-form-urlencoded')) return true
  if (contentType.trim() !== '' || !trimmed.includes('=')) return false
  return new URL(`form:/?${trimmed}`).search === `?${trimmed}`
}

/** A declared JSON scalar (`true`, `"text"`) is fully read and carries no key for the visitor. */
function isJsonScalar(trimmed: string, contentType: string): boolean {
  return contentType.toLowerCase().includes('json') && parseWireJsonText(trimmed).kind === 'unique'
}

/** Classify a request body for durable approval-lease eligibility; only `safe` may be lease-authorized. */
export function scanLeaseBody(
  body: string | null | undefined,
  contentType: string,
  visitor: LeaseBodyKeyVisitor,
): LeaseBodyScanResult {
  const trimmed = (body ?? '').trim()
  if (!trimmed) return SAFE
  if (trimmed.length > LEASE_BODY_SCAN_MAX_CHARS) {
    return {
      kind: 'unscannable',
      reason: `body exceeds LEASE_BODY_SCAN_MAX_CHARS (${LEASE_BODY_SCAN_MAX_CHARS})`,
    }
  }
  const multipart = readLeaseMultipart(body, contentType)
  if (multipart.kind === 'malformed') {
    return { kind: 'unscannable', reason: 'multipart envelope is malformed or ambiguous' }
  }
  if (multipart.kind === 'parts') {
    const fields = scanMultipartParts(multipart.parts, visitor)
    if (multipart.declared || fields.kind !== 'safe') return fields
  }
  if (trimmed[0] === '{' || trimmed[0] === '[') return scanJsonBody(trimmed, visitor)
  // An inferred multipart body is judged under its raw form reading too.
  if (multipart.kind === 'parts' || isFormBody(trimmed, contentType)) {
    return scanFormBody(trimmed, visitor)
  }
  if (isJsonScalar(trimmed, contentType)) return SAFE
  // A raw GraphQL document is the `query` field of the JSON envelope; the GraphQL carrier classifier judges its operations.
  if (contentType.split(';', 1)[0]!.trim().toLowerCase() === 'application/graphql') {
    return visit(visitor, 'query', trimmed) ?? SAFE
  }
  return {
    kind: 'unscannable',
    reason: 'body is not JSON, multipart, a urlencoded form or a GraphQL document',
  }
}
