/**
 * C101-W0-HEADROOM-EXTRACT: SCC-free missing-authentication vocabulary and pure leaf helpers, moved verbatim from
 * `missing-authentication.ts` (imports no kernel-SCC module, so this leaf never joins the file cycle).
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { collectJsonLeavesBounded } from './bounded-json-walk.ts'
import type { AnonCarrierEntry, SealedBody } from './missing-authentication-anon-carriers.ts'

/** Exact taxonomy label (`finding-narrative.ts` `UNAUTHENTICATED_PROOF_VULN_CLASS`); no CWE-token sniffing. */
export const MISSING_AUTHENTICATION_LABEL = 'missing_authentication'
export const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
/**
 * C101 M3: RFC 9110 method semantics of an existing-entity mutation: replace / modify (`update`) or remove (`delete`).
 * A create or append (`POST`) is neither. Shared by this differential (which leaves them to the causal arm) and
 * `causal/anon-mutation-entitlement.ts` (rule a).
 */
export const ANON_MUTATION_METHODS: {
  readonly update: readonly string[]
  readonly delete: readonly string[]
} = Object.freeze({
  // @syntactic-regex: rfc (RFC 9110 §9.3.4 PUT / RFC 5789 PATCH method semantics, not a heuristic wordlist)
  update: Object.freeze(['PUT', 'PATCH']),
  // @syntactic-regex: rfc (RFC 9110 §9.3.5 DELETE method semantics)
  delete: Object.freeze(['DELETE']),
})
/** Credential material in an anonymous request body marks a credential-lifecycle exchange (login, MFA, token grant). */
export const CREDENTIAL_BODY_KEY_RE =
  /^(?:passw(?:or)?d|pass(?:code)?|pin|t?otp|(?:mfa|verification)[_-]?code|(?:client[_-]?)?secret)$/i
export const TOKEN_BODY_KEY_RE =
  /^(?:(?:access|refresh|id|auth|session|bearer)?[_-]?token|assertion|credentials?|(?:api|access)[_-]?key|apikey|auth(?:orization)?|jwt|sid|session[_-]?id)$/i
/** Session or credential material returned to the anonymous caller (the exchange minted a login). */
export const MINTED_CREDENTIAL_KEY_RE =
  /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|jwt|session|session[_-]?token|api[_-]?key|secret|bearer)$/i
export const VERSION_SEG_RE = /^v\d+$/i
/** W3C Trace Context value grammar: a transport header only while its value is a well-formed trace context. */
const TRACE_CONTEXT_VALUE_RE: ReadonlyMap<string, RegExp> = new Map([
  ['traceparent', /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/],
  [
    'tracestate',
    /^(?:[a-z0-9][a-z0-9_*/@-]{0,255}=[\x21-\x2b\x2d-\x3c\x3e-\x7e]{1,256}(?:\s*,\s*(?=.)|$)){1,32}$/,
  ],
])
/**
 * Account enrollment / sign-in / recovery (token prefix) and health (exact) segments: anonymous writes there are by
 * design (an email-only signup or reset request mints a fresh id).
 */
const ACCOUNT_ENTRY_TOKEN_RE =
  /^(?:sign[-_]?(?:up|in|on)|log[-_]?(?:in|on)|regist|enrol|join|forg[eo]t|passw|recover|magic|verif|otp|activat)/
const HEALTH_SEG_RE = /^(?:health(?:z|check)?|heartbeat|livez|readyz|ping)$/
/** Raw segment (extension stripped), whole or split on `-_.` and camelCase (`user-signup`, `registerUser`). */
export const isAnonymousByDesignSegment = (raw: string): boolean => {
  const seg = raw.replace(/\.[A-Za-z0-9]+$/, '')
  const tokens = [seg, ...seg.split(/[-_.]|(?<=[a-z0-9])(?=[A-Z])/)].map(t => t.toLowerCase())
  return tokens.some(t => ACCOUNT_ENTRY_TOKEN_RE.test(t) || HEALTH_SEG_RE.test(t))
}
export type MissingAuthenticationRejectCode =
  | 'missing_arms'
  | 'probe_denied'
  | 'probe_not_anonymous'
  | 'control_not_authenticated'
  | 'non_mutating_method'
  | 'operation_mismatch'
  | 'credential_lifecycle'
  | 'no_persisted_resource'
  | 'mutation_not_persisted'
  | 'missing_non_public_premise'
  | 'publicness'
  | 'existing_entity_mutation'

export interface MissingAuthenticationAssessment {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: MissingAuthenticationRejectCode | null
  readonly evidence: Record<string, unknown>
}

export const isMissingAuthenticationLabel = (label: string | null | undefined): boolean =>
  typeof label === 'string' && label.trim().toLowerCase() === MISSING_AUTHENTICATION_LABEL

export const pathOf = (raw: string | undefined): string =>
  (raw ?? '').split(/[?#]/, 1)[0]!.replace(/\/+$/, '').toLowerCase() || '/'
export const routeOf = (step: ImpactStep): string => pathOf(step.pathAndQuery ?? step.route)
export const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)
export const parentOf = (path: string): string =>
  path.slice(0, Math.max(0, path.lastIndexOf('/'))) || '/'

/**
 * QA-4C9322568 n10: `(keyPath, key, scalar)` leaves of a JSON value under an object key (lists included, booleans
 * dropped), or `null` when the registered bounded walk is exhausted: a veto reads `null` as present, a witness as absent.
 */
export function jsonLeaves(value: unknown): Array<[string, string, string]> | null {
  const walk = collectJsonLeavesBounded(value)
  if (walk.kind === 'exhausted') return null
  return walk.value.flatMap(l =>
    l.key === '' || typeof l.value === 'boolean' ? [] : [[l.path, l.key, String(l.value)]],
  )
}

/** `value` occurs in `text` as a whole token (not inside a longer identifier such as `doc_12` for `doc_1`). */
export function containsToken(text: string, value: string): boolean {
  const isIdChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_-]/.test(c)
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    if (!isIdChar(text[at - 1]) && !isIdChar(text[at + value.length])) return true
  }
  return false
}

/**
 * C70-W1C structural vetoes beside `isSoftDenied` (strictly additive). `fold`: the shared protocol fold reads the 2xx
 * as a non-success (`ok:false` / `success:false` / error envelope / code-table denial). `skeleton`: the probe's
 * collapsed response structure does not contain the control's (`structureContained`; a soft-200 login wall of any
 * locale). Evidence attribution only: every veto rejects as `probe_denied`.
 */
export type ProbeDeniedBy = 'status' | 'fold' | 'skeleton' | 'soft_denied_legacy'

/** Credential-bearing parts of a header value: the whole value, the token after an auth scheme, cookie pair values. */
export const credentialParts = (v: string): string[] =>
  [v, v.replace(/^\S+\s+/, ''), ...v.split(';').map(p => p.split('=').slice(1).join('=').trim())]
    .map(p => p.trim())
    .filter(p => p.length >= 8)

/** A trace-context header whose value breaks the W3C grammar is not transport (it may carry a credential). */
export const malformedTrace = ([k, v]: [string, string]): boolean =>
  TRACE_CONTEXT_VALUE_RE.get(k.trim().toLowerCase())?.test(String(v).trim()) === false
export const isCookie = (h: [string, string]): boolean => h[0].trim().toLowerCase() === 'cookie'

export const UNOBSERVED_BODY: SealedBody = Object.freeze({ kind: 'unobserved' })

export const operationOf = (e: AnonCarrierEntry) => ({
  origin: e.origin ?? e.step.origin ?? null,
  step: e.step,
})
export const pathKeyOf = (e: AnonCarrierEntry): string =>
  // @syntactic-regex: trailing URL path slashes
  (e.step.pathAndQuery ?? '').replace(/\/+$/, '')

export function reject(
  code: MissingAuthenticationRejectCode,
  reason: string,
  evidence: Record<string, unknown>,
): MissingAuthenticationAssessment {
  return {
    confirmed: false,
    rejectedBy: code,
    reason: `missing_authentication rejected (${code}): ${reason}`,
    evidence: { ...evidence, rejectedBy: code },
  }
}

/** No dot segment, `%`-escape or backslash: the server may resolve such a path outside the recorded namespace. */
export const isPlainPath = (p: string): boolean =>
  !p.includes('%') && !p.includes('\\') && !segmentsOf(p).some(s => s === '.' || s === '..')

/** Rotating transport headers that never select a handler (trace ids, nonces, body length). */
export const VOLATILE_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'traceparent',
  'tracestate',
  'x-kovo-trace-id',
  'x-kovo-verify-nonce',
])

export const HOST_PROVENANCE_KEYS = [
  'wireCredentialProvenance',
  'sessionId',
  'consumedCapabilityId',
  'consumedCapabilities',
  'origin',
] as const
export type HostProvenanceKey = (typeof HOST_PROVENANCE_KEYS)[number]

/** Boundary arm a confirmed auth-state differential reports (`BoundaryArm` in `oracle-invariants.ts`). */
export const AUTH_STATE_ARM = 'auth_state_differential'
