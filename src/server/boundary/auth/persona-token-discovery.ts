/**
 * Framework-agnostic login-token discovery: walk any JSON login response for credential-shaped values
 * (JWT-shaped or high-entropy opaque strings) instead of probing a fixed list of field names, then confirm a
 * candidate (lone or not) only by replaying it as a bearer against an allowlisted probe, sandwiched in host
 * order between two fresh decoy bearers of that candidate's own shape that the target must refuse, or answer like the
 * baseline request ({@link ReplayControlMatch}).
 */
import { PERSONA_TOKEN_DISCOVERY_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { LoginRequestPurpose } from '../../observability/run-timeline-tracer.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isJwtShaped } from './auth-credential-codec.ts'
import { bearerCredentialValue, cookieCredentialValue, isTokenLike } from './credential-values.ts'
import { madeUpAccountValue, madeUpLikeFitting } from './made-up-credential.ts'
import { classifyStorageToken, KIND_RANK } from './session-wire-truth.ts'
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

/** The credential shape of one scalar a bearer may carry; `null` for plain data. */
export function bearerCredentialShape(value: string): LoginTokenCandidate['shape'] | null {
  if (isJwtShaped(value)) return 'jwt'
  const bearer = bearerCredentialValue(value)
  return bearer !== null && isTokenLike(bearer) ? 'opaque' : null
}

/** The credential shape of one cookie value (RFC 6265 octets); `null` for plain data. */
export function cookieCredentialShape(value: string): LoginTokenCandidate['shape'] | null {
  if (isJwtShaped(value)) return 'jwt'
  const cookie = cookieCredentialValue(value)
  return cookie !== null && isTokenLike(cookie) ? 'opaque' : null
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
    const shape = bearerCredentialShape(trimmed)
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
 * its own shape (`madeUpAccountValue`, whose ids are nobody's; `madeUpLikeFitting` for both when the target answers the
 * longer one with 431); it is confirmed only when it answers non-error and differently from the baseline, and both
 * decoys were answered alike: refused, or (never over a refused baseline) like the baseline, where a candidate with another
 * status needs only the decoys' status to match, since a login redirect may vary its body per response. The first pass
 * is cookie-less (baseline: the anonymous request). When it confirms nothing and the login also minted a cookie session, a second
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

interface ReplayAnswer {
  readonly status: number
  readonly body: string
}

/**
 * How the target answered a decoy. The first two are a control any candidate can differ from; `same_status` (the
 * baseline's status, another body: a login redirect with a fresh `state`) only one a candidate's status can differ from.
 */
type ReplayControlMatch =
  | { readonly kind: 'refused_4xx'; readonly status: number }
  | { readonly kind: 'same_as_baseline' }
  | { readonly kind: 'same_status' }
  | { readonly kind: 'unstable'; readonly reason: string }

/** A `4xx` that refuses the credential: `429` and `431` (RFC 6585) say nothing about it. */
export const isRefusal = (status: number): boolean =>
  status >= 400 && status < 500 && status !== 429 && status !== 431

/**
 * Read a decoy's answer. A missing and an invalid bearer may be refused with different `4xx`, so a refused decoy need not
 * repeat the baseline's status; one that is not refused must have the baseline's status, and its body too
 * unless the candidate's status differs. A refused baseline never matches an accepted decoy, so a target that takes any
 * well-formed token confirms nothing.
 */
function replayControl(decoy: ReplayAnswer | null, baseline: ReplayAnswer): ReplayControlMatch {
  if (decoy === null) return { kind: 'unstable', reason: 'decoy unanswered' }
  if (isRefusal(decoy.status)) return { kind: 'refused_4xx', status: decoy.status }
  if (decoy.status !== baseline.status)
    return { kind: 'unstable', reason: `decoy answered ${decoy.status}` }
  return { kind: sameDocument(decoy, baseline) ? 'same_as_baseline' : 'same_status' }
}

/** Both decoys met the same control; `byStatus`: the candidate's status differs from the baseline's, so bodies may vary. */
function sameControl(
  before: ReplayControlMatch,
  after: ReplayControlMatch,
  byStatus: boolean,
): boolean {
  switch (before.kind) {
    case 'refused_4xx':
      return after.kind === 'refused_4xx' && after.status === before.status
    case 'same_as_baseline':
      return after.kind === 'same_as_baseline' || (byStatus && after.kind === 'same_status')
    case 'same_status':
      return byStatus && (after.kind === 'same_status' || after.kind === 'same_as_baseline')
    case 'unstable':
      return false
    default:
      return assertNever(before)
  }
}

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
    let madeUp = madeUpAccountValue
    let decoy = madeUp(candidate.value)
    let before = await probe(decoy, withCookieSession, 'forged_token')
    // Only the decoy's extra length may be too much: ask again with one that fits, and use that form after the candidate too.
    if (before?.status === 431 && decoy.length > candidate.value.length) {
      madeUp = madeUpLikeFitting
      decoy = madeUp(candidate.value)
      before = await probe(decoy, withCookieSession, 'forged_token')
    }
    // RFC 6585 §5: the target refuses any bearer of the decoy's length, so a value at least as long cannot be its bearer.
    if (before?.status === 431 && decoy.length <= candidate.value.length) continue
    const control = replayControl(before, baseline)
    const unstable = (reason: string): SandwichOutcome => ({
      kind: 'unstable',
      reason: `replay baseline unstable (${label} vs ${candidate.shape} decoy before ${candidate.path}: ${reason})`,
    })
    // An accepted decoy ends the pass before the candidate is ever sent.
    if (control.kind === 'unstable') return unstable(control.reason)
    const res = await probe(candidate.value, withCookieSession, 'token_replay')
    if (!res || res.status >= 400) continue
    const byStatus = res.status !== baseline.status
    if (!byStatus && control.kind === 'same_status') return unstable('decoy body differs')
    // Optional auth: a public answer the baseline also got proves nothing, whatever the target does with a forged bearer.
    if (!byStatus && sameDocument(res, baseline)) continue
    const after = await probe(madeUp(candidate.value), withCookieSession, 'forged_token')
    if (!sameControl(control, replayControl(after, baseline), byStatus)) {
      return {
        kind: 'unstable',
        reason: `replay baseline drifted across ${candidate.path} (${label} vs ${candidate.shape} decoy after)`,
      }
    }
    // A throttled or failing baseline is no refusal: another status than it says nothing about the bearer.
    if (baseline.status >= 400 && !isRefusal(baseline.status))
      return { kind: 'unstable', reason: `${label} replay baseline answered ${baseline.status}` }
    return { kind: 'confirmed', token: candidate }
  }
  return { kind: 'unconfirmed' }
}

/** The same body once per-response nonces, anti-forgery tokens and opaque ids are left out. */
export const sameDocument = (a: { readonly body: string }, b: { readonly body: string }): boolean =>
  stableAuthDocument(a.body, 'diff') === stableAuthDocument(b.body, 'diff')
