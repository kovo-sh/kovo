/**
 * Durable-lease body walk (Deep Audit R2 L01 P0-1).
 *
 * Bounded strict walk over a request body that returns a discriminated result. Only `safe` is
 * lease-eligible: `destructive` (the caller's key visitor flagged a key/value), `ambiguous`
 * (strict-JSON rejection such as duplicate or unicode-escaped keys) and `unscannable` (size /
 * depth / walk budget exhausted, unparseable form body) all fail closed and escalate to the
 * Safety Judge / human operator.
 */
import { parseStrictJsonObject } from './policy.ts'

// Physical OOM/DoS ceilings for the walk, registered through the `run-safety-budgets.ts` facade
// re-export. They live in this leaf so `approval-pattern.ts` keeps a pure runtime closure (arch-p1).
// A body past any ceiling is `unscannable` and fails closed, so a bound can never become a bypass.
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
  let parsed: unknown
  if (trimmed[0] === '{') {
    parsed = parseStrictJsonObject(trimmed)
    if (parsed === undefined) {
      return {
        kind: 'ambiguous',
        reason: 'strict JSON object parse rejected (duplicate/escaped keys or malformed JSON)',
      }
    }
  } else {
    try {
      parsed = JSON.parse(trimmed) as unknown
    } catch (err) {
      return {
        kind: 'ambiguous',
        reason: `JSON array parse failed: ${err instanceof Error ? err.message : String(err)}`,
      }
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
  if (trimmed[0] === '{' || trimmed[0] === '[') return scanJsonBody(trimmed, visitor)
  if (
    contentType.toLowerCase().includes('application/x-www-form-urlencoded') ||
    trimmed.includes('=')
  ) {
    return scanFormBody(trimmed, visitor)
  }
  return SAFE
}
