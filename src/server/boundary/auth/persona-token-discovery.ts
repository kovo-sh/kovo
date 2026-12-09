/**
 * Framework-agnostic login-token discovery: walk any JSON login response for credential-shaped values
 * (JWT-shaped or high-entropy opaque strings) instead of probing a fixed list of field names, then decide
 * between ambiguous candidates by replaying each as a bearer against an allowlisted probe and comparing it
 * with an anonymous request and a same-shape decoy bearer.
 */
import { randomBytes } from 'node:crypto'
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { decodeJwtPayloadObject, isJwtTokenCharCode } from './persona-auth-tokens.ts'
import { classifyStorageToken } from './session-liveness.ts'
import type { StorageTokenKind } from './session-liveness.ts'

export interface LoginTokenCandidate {
  /** Dot path accepted by `getJsonPath` (array indexes as numeric segments). */
  path: string
  value: string
  shape: 'jwt' | 'opaque'
  kind: StorageTokenKind
}

export interface LoginTokenDiscovery {
  candidates: LoginTokenCandidate[]
  /** The walk hit `PERSONA_TOKEN_DISCOVERY_BUDGET.maxDepth` / `maxNodes`. */
  truncated: boolean
}

/**
 * Replays one request against the allowlisted probe target with an optional bearer and, when
 * `withCookieSession`, the login cookies that apply to that target; `null` = no evidence.
 */
export type TokenReplayProbe = (
  bearer: string | null,
  withCookieSession: boolean,
) => Promise<{ status: number; body: string } | null>

export type LoginTokenSelection =
  | { verdict: 'confirmed' | 'unambiguous'; token: LoginTokenCandidate }
  | { verdict: 'none' | 'ambiguous' | 'refuted'; token: null; reason: string }

const OPAQUE_TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,8192}$/
const KIND_RANK: Record<StorageTokenKind, number> = { access: 0, unknown: 1, id: 2 }

function isJwtShaped(value: string): boolean {
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0]!.length < 8 || parts[1]!.length < 8 || value.length > 8192)
    return false
  for (let index = 0; index < value.length; index += 1) {
    if (!isJwtTokenCharCode(value.charCodeAt(index))) return false
  }
  return decodeJwtPayloadObject(value) !== null
}

/** Shannon entropy (bits/char) plus mixed letter/digit classes: random tokens, not words, paths, or numbers. */
function isHighEntropyOpaque(value: string): boolean {
  if (!OPAQUE_TOKEN_RE.test(value) || value.startsWith('/') || value.includes('//')) return false
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) return false
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let bits = 0
  for (const count of counts.values()) {
    const p = count / value.length
    bits -= p * Math.log2(p)
  }
  return bits >= 3
}

/** Recursive credential-shape walk over a parsed login body; `exclude` drops echoed secrets (password, refresh token). */
export function discoverLoginTokenCandidates(
  body: unknown,
  exclude: readonly string[] = [],
): LoginTokenDiscovery {
  const excluded = new Set(exclude.filter(Boolean))
  const byValue = new Map<string, LoginTokenCandidate>()
  let nodes = 0
  let truncated = false
  const visit = (value: unknown, path: readonly string[]): void => {
    if (value === null || value === undefined) return
    if (
      path.length > PERSONA_TOKEN_DISCOVERY_BUDGET.maxDepth ||
      nodes >= PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes
    ) {
      truncated = true
      return
    }
    nodes += 1
    if (Array.isArray(value))
      return value.forEach((item, index) => visit(item, [...path, String(index)]))
    if (typeof value === 'object') {
      for (const [key, nested] of Object.entries(value as Record<string, unknown>))
        visit(nested, [...path, key])
      return
    }
    if (typeof value !== 'string' || !path.length) return
    const trimmed = value.trim()
    if (excluded.has(trimmed) || byValue.has(trimmed)) return
    const shape = isJwtShaped(trimmed) ? 'jwt' : isHighEntropyOpaque(trimmed) ? 'opaque' : null
    if (!shape) return
    const dotted = path.join('.')
    byValue.set(trimmed, {
      path: dotted,
      value: trimmed,
      shape,
      kind: classifyStorageToken(dotted, trimmed),
    })
  }
  visit(body, [])
  const candidates = [...byValue.values()].sort(
    (a, b) =>
      Number(a.shape === 'opaque') - Number(b.shape === 'opaque') ||
      KIND_RANK[a.kind] - KIND_RANK[b.kind],
  )
  return { candidates, truncated }
}

/**
 * Shape alone decides only when unambiguous: one non-ID JWT, or one candidate overall. A lone opaque value
 * beside a cookie session is still kept unless replay refutes it (the cookie session answers non-error but
 * adding the candidate bearer turns it into an error). Otherwise each candidate is replayed as a bearer; it
 * is confirmed only when the anonymous and decoy-bearer responses agree (a stable baseline) and the
 * candidate answers non-error and differently from that baseline. Probe target binding (allowlist) and
 * cookie scoping to the probe target are the caller's responsibility.
 */
export async function selectLoginToken(
  discovery: LoginTokenDiscovery,
  options: { hasCookieSession: boolean; probe: TokenReplayProbe | null },
): Promise<LoginTokenSelection> {
  const { candidates } = discovery
  if (!candidates.length) {
    return {
      verdict: 'none',
      token: null,
      reason: discovery.truncated ? 'discovery truncated' : 'no credential-shaped value',
    }
  }
  const accessJwts = candidates.filter(c => c.shape === 'jwt' && c.kind !== 'id')
  const lone =
    accessJwts.length === 1 ? accessJwts[0]! : candidates.length === 1 ? candidates[0]! : null
  if (lone && !discovery.truncated) {
    if (lone.shape === 'opaque' && options.hasCookieSession && options.probe) {
      const session = await options.probe(null, true)
      const withBearer = await options.probe(lone.value, true)
      if (session && withBearer && session.status < 400 && withBearer.status >= 400) {
        return {
          verdict: 'refuted',
          token: null,
          reason: 'candidate bearer breaks the cookie session on replay',
        }
      }
    }
    return { verdict: 'unambiguous', token: lone }
  }
  const replayable = candidates.slice(0, PERSONA_TOKEN_DISCOVERY_BUDGET.maxReplayCandidates)
  const replayTruncated = replayable.length < candidates.length
  if (!options.probe)
    return { verdict: 'ambiguous', token: null, reason: 'no replay probe for ambiguous candidates' }
  const anon = await options.probe(null, false)
  const decoy = await options.probe(decoyLike(replayable[0]!.value), false)
  if (!anon || !decoy || anon.status !== decoy.status || anon.body !== decoy.body) {
    return {
      verdict: 'ambiguous',
      token: null,
      reason: 'replay baseline unstable (anonymous vs decoy)',
    }
  }
  for (const candidate of replayable) {
    const res = await options.probe(candidate.value, false)
    if (res && res.status < 400 && (res.status !== decoy.status || res.body !== decoy.body)) {
      return { verdict: 'confirmed', token: candidate }
    }
  }
  const reason =
    replayTruncated || discovery.truncated
      ? 'no candidate confirmed (discovery truncated)'
      : 'no candidate confirmed'
  return { verdict: 'ambiguous', token: null, reason }
}

function decoyLike(value: string): string {
  return randomBytes(Math.ceil(value.length * 0.75) + 3)
    .toString('base64url')
    .slice(0, value.length)
}
