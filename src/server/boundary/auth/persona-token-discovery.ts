/**
 * Framework-agnostic login-token discovery: walk any JSON login response for credential-shaped values
 * (JWT-shaped or high-entropy opaque strings) instead of probing a fixed list of field names, then confirm a
 * candidate (lone or not) only by replaying it as a bearer against an allowlisted probe, sandwiched in host
 * order between two fresh decoy bearers of that candidate's own shape that must match the baseline request in the respect
 * the candidate differs (its status, else its body without per-response nonces).
 */
import { randomBytes } from 'node:crypto'
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { LoginRequestPurpose } from '../../observability/run-timeline-tracer.ts'
import { isJwtShaped } from './auth-credential-codec.ts'
import { classifyStorageToken, KIND_RANK, OPAQUE_TOKEN_RE } from './session-wire-truth.ts'
import type { StorageTokenKind } from './session-wire-truth.ts'
import { stableAuthDocument } from './stable-auth-document.ts'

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

/** Which leg of the replay sandwich a request is. */
export type TokenReplayPurpose = Extract<
  LoginRequestPurpose,
  'token_baseline' | 'forged_token' | 'token_replay'
>

/**
 * Replays one request against the allowlisted probe target with an optional bearer and, when
 * `withCookieSession`, the login cookies that apply to that target; `null` = no evidence.
 */
export type TokenReplayProbe = (
  bearer: string | null,
  withCookieSession: boolean,
  purpose: TokenReplayPurpose,
) => Promise<{ status: number; body: string } | null>

export type LoginTokenSelection =
  | { verdict: 'confirmed'; token: LoginTokenCandidate }
  | { verdict: 'none' | 'ambiguous'; token: null; reason: string }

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

/** JWTs before opaque values, then best kind first; the sort is stable, so ties keep the body's own order. */
function byShapeAndKind(a: LoginTokenCandidate, b: LoginTokenCandidate): number {
  return (
    Number(a.shape === 'opaque') - Number(b.shape === 'opaque') ||
    KIND_RANK[a.kind] - KIND_RANK[b.kind]
  )
}

/** Recursive credential-shape walk over a parsed login body; `exclude` drops echoed secrets (password, refresh token). */
export function discoverLoginTokenCandidates(
  body: unknown,
  exclude: readonly string[] = [],
): LoginTokenDiscovery {
  const excluded = new Set(exclude.map(secret => secret.trim()).filter(Boolean))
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
  const candidates = [...byValue.values()].sort(byShapeAndKind)
  return { candidates, truncated }
}

/**
 * Who is replayed when there are more candidates than the budget. Ids of one format share one length, so opaque values
 * of equal kind take turns by length: the first of each length in body order, then the second of each, and so on. A long
 * id list then never uses up the budget, whether it comes before or after the bearer and is shorter or longer than it.
 */
function withinReplayBudget(candidates: readonly LoginTokenCandidate[]): LoginTokenCandidate[] {
  const taken = new Map<string, number>()
  return candidates
    .map(candidate => {
      if (candidate.shape === 'jwt') return { candidate, turn: 0 }
      const group = `${candidate.kind}:${candidate.value.length}`
      const turn = taken.get(group) ?? 0
      taken.set(group, turn + 1)
      return { candidate, turn }
    })
    .sort((a, b) => byShapeAndKind(a.candidate, b.candidate) || a.turn - b.turn)
    .slice(0, PERSONA_TOKEN_DISCOVERY_BUDGET.maxReplayCandidates)
    .map(({ candidate }) => candidate)
}

/**
 * Every candidate, a lone one included, must pass replay: shape alone never decides, so a lone trace id or UUID-like
 * string a login body echoes fails closed. Each candidate is replayed as a bearer between two fresh decoy bearers of
 * its own shape (`decoyLike`); it is confirmed only when it answers non-error and differently from the baseline, and both
 * decoys answer like the baseline in that respect (stable across the candidate's replay window): the same status when the
 * status differs (a request id in a `401` body may vary), else the same body too. The first pass is cookie-less
 * (baseline: the anonymous request). When it confirms nothing and the login also minted a cookie session, a second
 * pass sends that session on the baseline, both decoys, and the candidate, so a target that needs the cookie and the
 * bearer together can still confirm its bearer. A decoy that diverges from its baseline fails the whole selection
 * closed. Probe target binding (allowlist) and cookie scoping to the probe target are the caller's responsibility.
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
  const { probe } = options
  if (!probe) return { verdict: 'ambiguous', token: null, reason: 'no replay probe for candidates' }
  // A long opaque value may be plain data (an inline base64 image), so the short ones go first.
  const replayable = withinReplayBudget(candidates).sort(
    (a, b) => byShapeAndKind(a, b) || (a.shape === 'opaque' ? a.value.length - b.value.length : 0),
  )
  const cookieless = await replaySandwich(replayable, probe, false)
  const pass =
    cookieless.kind === 'unconfirmed' && options.hasCookieSession
      ? await replaySandwich(replayable, probe, true)
      : cookieless
  if (pass.kind === 'confirmed') return { verdict: 'confirmed', token: pass.token }
  if (pass.kind === 'unstable') return { verdict: 'ambiguous', token: null, reason: pass.reason }
  const reason =
    replayable.length < candidates.length || discovery.truncated
      ? 'no candidate confirmed (discovery truncated)'
      : 'no candidate confirmed'
  return { verdict: 'ambiguous', token: null, reason }
}

type SandwichOutcome =
  | { kind: 'confirmed'; token: LoginTokenCandidate }
  | { kind: 'unstable'; reason: string }
  | { kind: 'unconfirmed' }

/** One decoy-sandwiched replay pass over `replayable`, all with or all without the login cookie session. */
async function replaySandwich(
  replayable: readonly LoginTokenCandidate[],
  probe: TokenReplayProbe,
  withCookieSession: boolean,
): Promise<SandwichOutcome> {
  const label = withCookieSession ? 'cookie-session' : 'anonymous'
  const baseline = await probe(null, withCookieSession, 'token_baseline')
  if (!baseline) return { kind: 'unstable', reason: `${label} replay baseline unavailable` }
  for (const candidate of replayable) {
    const before = await probe(decoyLike(candidate), withCookieSession, 'forged_token')
    // RFC 6585 §5: the target refuses any bearer of this length, so this value cannot be its bearer.
    if (before?.status === 431) continue
    const unstable: SandwichOutcome = {
      kind: 'unstable',
      reason: `replay baseline unstable (${label} vs ${candidate.shape} decoy before ${candidate.path})`,
    }
    if (before?.status !== baseline.status) return unstable
    const res = await probe(candidate.value, withCookieSession, 'token_replay')
    if (!res || res.status >= 400) continue
    const byStatus = res.status !== baseline.status
    if (!byStatus) {
      if (!sameDocument(before, baseline)) return unstable
      if (sameDocument(res, baseline)) continue
    }
    const after = await probe(decoyLike(candidate), withCookieSession, 'forged_token')
    if (after?.status !== baseline.status || !(byStatus || sameDocument(after, baseline))) {
      return {
        kind: 'unstable',
        reason: `replay baseline drifted across ${candidate.path} (${label} vs ${candidate.shape} decoy after)`,
      }
    }
    return { kind: 'confirmed', token: candidate }
  }
  return { kind: 'unconfirmed' }
}

/** The same body once per-response nonces, anti-forgery tokens and opaque ids are left out. */
const sameDocument = (a: { readonly body: string }, b: { readonly body: string }): boolean =>
  stableAuthDocument(a.body, 'diff') === stableAuthDocument(b.body, 'diff')

function randomBase64Url(length: number): string {
  return randomBytes(Math.ceil(length * 0.75) + 3)
    .toString('base64url')
    .slice(0, length)
}

/**
 * Fresh negative-control bearer of the candidate's own shape: a JWT decoy keeps the (public) header and is
 * itself `isJwtShaped` with random claims and signature, so a server that answers any well-formed JWT cannot
 * confirm a candidate; an opaque decoy is random base64url of the same length.
 */
function decoyLike(candidate: LoginTokenCandidate): string {
  if (candidate.shape === 'opaque') return randomBase64Url(candidate.value.length)
  const [header = '', payload = '', signature = ''] = candidate.value.split('.')
  const fillerChars = Math.max(16, Math.floor((payload.length * 3) / 4) - 10)
  const claims = Buffer.from(
    JSON.stringify({
      jti: randomBytes(Math.ceil(fillerChars / 2))
        .toString('hex')
        .slice(0, fillerChars),
    }),
  ).toString('base64url')
  return `${header}.${claims}.${randomBase64Url(Math.max(16, signature.length))}`
}
