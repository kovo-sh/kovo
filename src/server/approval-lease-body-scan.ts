/**
 * Durable-lease body scan (Deep Audit R2 L01 P0-1).
 *
 * Classifies a request body for durable approval-lease eligibility as a discriminated result.
 * Only `safe` is lease-eligible: `destructive`, `ambiguous` (strict-JSON rejection such as duplicate
 * or unicode-escaped keys) and `unscannable` (size / depth / walk budget exhausted, unparseable
 * form body) all fail closed and escalate to the Safety Judge / human operator.
 */
import { parseStrictJsonObject } from './core/scope/policy.ts'
import {
  LEASE_BODY_SCAN_MAX_CHARS,
  LEASE_BODY_SCAN_MAX_DEPTH,
  LEASE_BODY_SCAN_MAX_STEPS,
} from './run-safety-budgets.ts'

export type LeaseBodyScanResult =
  | { readonly kind: 'safe' }
  | { readonly kind: 'destructive'; readonly reason: string }
  | { readonly kind: 'ambiguous'; readonly reason: string }
  | { readonly kind: 'unscannable'; readonly reason: string }

const LEASE_DESTRUCTIVE_BODY_ACTION_KEYS = new Set([
  'action',
  'op',
  'operation',
  'command',
  'cmd',
  'method',
  'type',
  'intent',
  'event',
  'task',
  'mutation',
])

const LEASE_HIGH_RISK_BODY_KEYS = new Set([
  'isadmin',
  'is_admin',
  'superadmin',
  'role',
  'roles',
  'permission',
  'permissions',
  'privilege',
  'privileges',
  'grantrole',
  'grant_role',
  'setrole',
  'set_role',
  'refundamount',
  'refund_amount',
  'payoutamount',
  'payout_amount',
  'wiretransfer',
  'wire_transfer',
  'deleteaccount',
  'delete_account',
  'closeaccount',
  'close_account',
  'cancelsubscription',
  'cancel_subscription',
  'revoketoken',
  'revoke_token',
  'rotatekey',
  'rotate_key',
  'webhookurl',
  'webhook_url',
])

const LEASE_DESTRUCTIVE_ACTION_TOKENS = new Set([
  'delete',
  'destroy',
  'drop',
  'purge',
  'wipe',
  'truncate',
  'terminate',
  'deactivate',
  'unregister',
  'unsubscribe',
  'remove',
  'cancel',
  'close',
  'reset',
  'revoke',
  'rotate',
  'reissue',
  'regenerate',
  'refund',
  'charge',
  'payout',
  'transfer',
  'withdraw',
  'wire',
  'impersonate',
  'escalate',
  'broadcast',
  'exec',
  'eval',
  'shell',
  'deploy',
  'nuke',
  'kill',
  'shutdown',
])

const SAFE: LeaseBodyScanResult = { kind: 'safe' }

function splitIdentifierTokens(value: string): string[] {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

function classifyKeyValue(rawKey: string, rawVal: unknown): LeaseBodyScanResult | null {
  const keyNorm = rawKey.trim().toLowerCase()
  if (LEASE_HIGH_RISK_BODY_KEYS.has(keyNorm)) {
    return { kind: 'destructive', reason: `high-risk body key "${keyNorm}"` }
  }
  if (LEASE_DESTRUCTIVE_BODY_ACTION_KEYS.has(keyNorm) && typeof rawVal === 'string') {
    if (splitIdentifierTokens(rawVal).some(t => LEASE_DESTRUCTIVE_ACTION_TOKENS.has(t))) {
      return { kind: 'destructive', reason: `destructive action value under "${keyNorm}"` }
    }
  }
  return null
}

function walkJson(value: unknown, depth: number, budget: { steps: number }): LeaseBodyScanResult {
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
      const hit = classifyKeyValue(key, child)
      if (hit) return hit
    }
    const nested = walkJson(child, depth + 1, budget)
    if (nested.kind !== 'safe') return nested
  }
  return SAFE
}

function scanJsonBody(trimmed: string): LeaseBodyScanResult {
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
  return walkJson(parsed, 0, { steps: 0 })
}

function scanFormBody(trimmed: string): LeaseBodyScanResult {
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
    const hit = classifyKeyValue(rawKey, rawVal)
    if (hit) return hit
  }
  return SAFE
}

/** Classify a request body for durable approval-lease eligibility; only `safe` may be lease-authorized. */
export function scanLeaseBodyForDestructiveMutation(
  body: string | null | undefined,
  contentType: string,
): LeaseBodyScanResult {
  const trimmed = (body ?? '').trim()
  if (!trimmed) return SAFE
  if (trimmed.length > LEASE_BODY_SCAN_MAX_CHARS) {
    return {
      kind: 'unscannable',
      reason: `body exceeds LEASE_BODY_SCAN_MAX_CHARS (${LEASE_BODY_SCAN_MAX_CHARS})`,
    }
  }
  if (trimmed[0] === '{' || trimmed[0] === '[') return scanJsonBody(trimmed)
  if (
    contentType.toLowerCase().includes('application/x-www-form-urlencoded') ||
    trimmed.includes('=')
  ) {
    return scanFormBody(trimmed)
  }
  return SAFE
}
