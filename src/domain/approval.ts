/** Capability tiers, approval policies/scopes, and browser-safe approval lease eligibility primitives. */
import { z } from 'zod'

export const capabilityTiers = [0, 1, 2, 3] as const
export type CapabilityTier = (typeof capabilityTiers)[number]

export const approvalPolicies = ['auto_review', 'yolo', 'strict'] as const
export type ApprovalPolicy = (typeof approvalPolicies)[number]

export const approvalScopes = ['once', 'route', 'prefix', 'host_nondestructive'] as const
export type ApprovalScope = (typeof approvalScopes)[number]

/** A denial covers its one card, or with `route` also the duplicate pending cards of that route. It never leases. */
export const denialScopes = ['once', 'route'] as const satisfies readonly ApprovalScope[]
export type DenialScope = (typeof denialScopes)[number]

/** The operator's answer to one card. An approval always names its scope, so no lease is ever implied. */
export type ApprovalChoice =
  | {
      decision: 'approved'
      scope: ApprovalScope
      expiresInMs?: number | undefined
      maxUses?: number | undefined
      crossPersona?: boolean | undefined
    }
  | { decision: 'denied'; scope?: DenialScope | undefined }

export const approvalLeaseScopes = ['route', 'prefix', 'host_nondestructive'] as const
export type ApprovalLeaseScope = (typeof approvalLeaseScopes)[number]

export const DEFAULT_APPROVAL_LEASE_TTL_MS = 30 * 60_000
export const MIN_APPROVAL_LEASE_TTL_MS = 60_000
export const MAX_APPROVAL_LEASE_TTL_MS = 24 * 60 * 60_000
export const DEFAULT_ROUTE_LEASE_MAX_USES = 25
export const DEFAULT_PREFIX_LEASE_MAX_USES = 50
export const DEFAULT_HOST_LEASE_MAX_USES = 50
export const MAX_APPROVAL_LEASE_USES = 500

export function defaultMaxUsesForLeaseScope(scope: ApprovalLeaseScope): number {
  if (scope === 'route') return DEFAULT_ROUTE_LEASE_MAX_USES
  if (scope === 'prefix') return DEFAULT_PREFIX_LEASE_MAX_USES
  return DEFAULT_HOST_LEASE_MAX_USES
}

export interface ApprovalBlastRadiusPreview {
  scope: ApprovalScope
  origin: string
  method: string
  pattern: string
  eligible: boolean
  ineligibleReason?: string | null
  matchingRouteCount: number
  sampleRoutes: string[]
  pendingApprovalCount: number
  defaultTtlMs: number | null
  defaultMaxUses: number | null
  personaHandle: string | null
  personaBoundByDefault: boolean
}

export const NON_DESTRUCTIVE_MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH'])
export const HOST_NONDESTRUCTIVE_LEASE_METHOD = 'NON_DESTRUCTIVE'
export const HOST_NONDESTRUCTIVE_LEASE_PATTERN = 'host:non_destructive'

export function isNonDestructiveMutationMethod(method: string): boolean {
  return NON_DESTRUCTIVE_MUTATION_METHODS.has(method.trim().toUpperCase())
}

export function isHostNonDestructiveLease(lease: {
  leaseScope?: ApprovalLeaseScope | null
  method: string
  routePattern: string
}): boolean {
  if (lease.leaseScope) return lease.leaseScope === 'host_nondestructive'
  return (
    lease.method.trim().toUpperCase() === HOST_NONDESTRUCTIVE_LEASE_METHOD &&
    lease.routePattern.trim() === HOST_NONDESTRUCTIVE_LEASE_PATTERN
  )
}

export function isPrefixApprovalPattern(pathPattern: string): boolean {
  const trimmed = pathPattern.trim()
  if (!trimmed.startsWith('/') || !trimmed.endsWith('/**')) return false
  const fixedSegs = trimmed.slice(0, -3).split('/').filter(Boolean)
  if (fixedSegs.length < 2) return false
  return fixedSegs.every(
    seg => seg !== '*' && seg !== '**' && !seg.includes('*') && !seg.includes('%2a'),
  )
}

const APPROVAL_UUID_SEG = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const APPROVAL_MONGO_ID_SEG = /^[0-9a-f]{24}$/i
const APPROVAL_NUMERIC_SEG = /^\d+$/
const APPROVAL_LONG_HEX_SEG = /^[0-9a-f]{16,}$/i
const APPROVAL_PREFIXED_ID_SEG = /^[a-z]{2,10}_[a-zA-Z0-9]{8,}$/
const APPROVAL_OPAQUE_TOKEN_SEG = /^(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}$/
const APPROVAL_ORIGIN_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

export function isConcreteApprovalIdSegment(segment: string): boolean {
  return (
    APPROVAL_UUID_SEG.test(segment) ||
    APPROVAL_MONGO_ID_SEG.test(segment) ||
    APPROVAL_NUMERIC_SEG.test(segment) ||
    APPROVAL_LONG_HEX_SEG.test(segment) ||
    APPROVAL_PREFIXED_ID_SEG.test(segment) ||
    APPROVAL_OPAQUE_TOKEN_SEG.test(segment)
  )
}

/**
 * Sole destructive-action verb set: lease body scans, lease/admission JSON-RPC method classification, and the
 * host/prefix lease path gate (`isHighRiskOrExternalMutationPath`) all judge verbs through `hasDestructiveActionToken`.
 */
const DESTRUCTIVE_ACTION_TOKENS: ReadonlySet<string> = new Set([
  'delete',
  'destroy',
  'drop',
  'purge',
  'wipe',
  'truncate',
  'terminate',
  'deactivate',
  'disable',
  'suspend',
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
  'execute',
  'eval',
  'shell',
  'deploy',
  'nuke',
  'kill',
  'shutdown',
])
const dropSilentE = (verb: string) => (verb.endsWith('e') ? verb.slice(0, -1) : verb)
/** Leading stems for single-case segments: verb and silent-e drop (`delet|ing`, `remov|al`). */
const DESTRUCTIVE_STEMS = [...DESTRUCTIVE_ACTION_TOKENS].flatMap(verb => [verb, dropSilentE(verb)])
const DESTRUCTIVE_VERB_ENDINGS = ['es', 'ed', 'ing', 'ion', 'ions', 'al']
/** Inflected whole tokens: verb, verb+s, stem / doubled-final + vowel ending (`deleted`, `dropped`, `removal`). */
const DESTRUCTIVE_VERB_FORMS: ReadonlySet<string> = new Set(
  [...DESTRUCTIVE_ACTION_TOKENS].flatMap(verb => [
    verb,
    `${verb}s`,
    ...[dropSilentE(verb), verb + verb.at(-1)].flatMap(stem =>
      DESTRUCTIVE_VERB_ENDINGS.map(end => stem + end),
    ),
  ]),
)

/** Case-sensitive camel/Pascal splits BEFORE lowercasing (`dropdownOptions` -> dropdown, options; `HTTPDelete`). */
function splitIdentifierTokens(value: string): string[] {
  return value
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
}

/**
 * Mixed-case segments match whole inflected camel tokens (`executeSql`; `dropdownOptions` stays benign); single-case
 * segments have no word boundaries (`deleteuser`, `DELETEUSER`), so any leading verb stem fails closed.
 */
export function hasDestructiveActionToken(value: string): boolean {
  return value
    .split(/[^A-Za-z0-9]+/)
    .some(segment =>
      segment === segment.toLowerCase() || segment === segment.toUpperCase()
        ? DESTRUCTIVE_STEMS.some(stem => segment.toLowerCase().startsWith(stem))
        : splitIdentifierTokens(segment).some(token => DESTRUCTIVE_VERB_FORMS.has(token)),
    )
}

/**
 * Non-verb route subjects a host-wide lease never covers, grouped by the risk they name. Route segments are judged
 * against every group; request-carrier keys only against the groups whose mere presence as a field changes authority
 * (`privilege`, `outbound_callback`): a `password` / `email` / file field is how ordinary sign-in and profile writes
 * carry their data, while a route named for it is the credential/comms/upload surface itself.
 */
const HIGH_RISK_SUBJECT_GROUPS = {
  financial: ['billing', 'payment', 'payments', 'checkout', 'stripe', 'invoice', 'invoices'],
  outbound_callback: ['webhook', 'webhooks'],
  external_comms: [
    'email',
    'emails',
    'mail',
    'sendgrid',
    'sms',
    'github',
    'gitlab',
    'bitbucket',
    'invite',
    'invites',
    'invitation',
    'invitations',
  ],
  privilege: [
    'admin',
    'superadmin',
    'iam',
    'rbac',
    'role',
    'roles',
    'permission',
    'permissions',
    'privilege',
    'privileges',
    'acl',
    'acls',
  ],
  credentials: [
    'apikey',
    'apikeys',
    'credential',
    'credentials',
    'secret',
    'secrets',
    'oauth',
    'password',
    'passwd',
    'mfa',
    '2fa',
    'sso',
  ],
  uploads: ['upload', 'uploads', 'import'],
} as const satisfies Readonly<Record<string, readonly string[]>>
const HIGH_RISK_PATH_SUBJECTS: ReadonlySet<string> = new Set(
  Object.values(HIGH_RISK_SUBJECT_GROUPS).flat(),
)
const HIGH_RISK_CARRIER_KEY_SUBJECTS: ReadonlySet<string> = new Set([
  ...HIGH_RISK_SUBJECT_GROUPS.privilege,
  ...HIGH_RISK_SUBJECT_GROUPS.outbound_callback,
])

function extractRawPathname(pathAndQuery: string): string {
  const trimmed = (pathAndQuery || '').trim()
  if (!trimmed) return '/'
  const withoutOrigin = APPROVAL_ORIGIN_PREFIX_RE.test(trimmed)
    ? trimmed.replace(APPROVAL_ORIGIN_PREFIX_RE, '')
    : trimmed
  const q = withoutOrigin.indexOf('?')
  const h = withoutOrigin.indexOf('#')
  const cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h
  const raw = (cut >= 0 ? withoutOrigin.slice(0, cut) : withoutOrigin) || '/'
  return raw.startsWith('/') ? raw : `/${raw}`
}

const UTF8 = new TextDecoder('utf-8', { ignoreBOM: true })

/**
 * The one percent-decoding the address checks judge by: every valid escape is decoded whatever stands beside it, a
 * malformed `%` stays as spelled and bytes that are no UTF-8 read as U+FFFD, so a bad escape never hides a good one.
 */
export function decodeValidEscapes(text: string): string {
  // @syntactic-regex: rfc RFC 3986 §2.1 percent-encoded octets
  return text.replace(/(?:%[0-9a-f]{2})+/gi, run =>
    UTF8.decode(Uint8Array.from(run.slice(1).split('%'), hex => parseInt(hex, 16))),
  )
}

/** The decoded path of a request; `null` when its encoding is malformed, so servers may disagree on what it names. */
function decodedPathname(pathAndQuery: string): string | null {
  const raw = extractRawPathname(pathAndQuery)
  const decoded = decodeValidEscapes(raw)
  // @syntactic-regex: rfc RFC 3986 §2.1 a `%` that starts no percent-encoded octet
  return /%(?![0-9a-f]{2})/i.test(raw) || decoded.includes('\uFFFD') ? null : decoded
}

/**
 * Browser-safe normalization mirroring `normalizeApprovalPathPattern(..., { source: 'card_path' })`:
 * collapses concrete ID segments to `*`, escapes worker `*`/`**` segments to `%2a`/`%2a%2a`, and
 * lowercases literal segments so Queue deduping and blast-radius previews match server leases 1:1.
 */
export function normalizeClientApprovalPath(pathAndQuery: string): string {
  let pathname = extractRawPathname(pathAndQuery)
  try {
    pathname = decodeURIComponent(pathname)
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1)
  }
  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''
    if (seg === '*' || seg === '**') return seg === '**' ? '%2a%2a' : '%2a'
    if (isConcreteApprovalIdSegment(seg)) return '*'
    return seg.toLowerCase()
  })
  return segments.join('/') || '/'
}

/** True when the route, as the app decodes it, or the query names a destructive action; a malformed path counts as one. */
export function routeNamesDestructiveAction(pathAndQuery: string): boolean {
  const pathname = decodedPathname(pathAndQuery)
  return (
    pathname === null ||
    hasDestructiveActionToken(pathname) ||
    hasDestructiveActionToken(pathAndQuery)
  )
}

/**
 * True when a request path targets a high-risk, destructive, financial, external-comms, admin,
 * credential, upload, or worker-glob route that a host-wide non-destructive lease MUST NEVER cover, or has a
 * malformed encoding.
 */
export function isHighRiskOrExternalMutationPath(pathAndQuery: string): boolean {
  const pathname = decodedPathname(pathAndQuery)
  if (pathname === null) return true
  for (const seg of pathname.split('/')) {
    if (!seg) continue
    if (seg.includes('*') || hasDestructiveActionToken(seg)) return true
    if (namesPathSubject(seg)) return true
  }
  return false
}

const isLowerOrDigit = (ch: string) => (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
const isUpper = (ch: string) => ch >= 'A' && ch <= 'Z'

/**
 * A key's lowercased letters with separators stripped, plus every word-boundary offset in that text: the ends,
 * each separator, and both camel splits (lower->Upper `webHooks`, ABBR+Pascal `XMLBilling`; `OAuth`, `APIKeys`).
 */
function carrierKeyWords(key: string): { text: string; boundaries: readonly number[] } {
  let text = ''
  const boundaries = new Set<number>([0])
  const chars = [...key]
  chars.forEach((ch, i) => {
    if (!isLowerOrDigit(ch) && !isUpper(ch)) {
      boundaries.add(text.length)
      return
    }
    const prev = chars[i - 1] ?? ''
    const next = chars[i + 1] ?? ''
    if (isUpper(ch) && (isLowerOrDigit(prev) || (isUpper(prev) && next >= 'a' && next <= 'z'))) {
      boundaries.add(text.length)
    }
    text += ch.toLowerCase()
  })
  boundaries.add(text.length)
  return { text, boundaries: [...boundaries] }
}

/**
 * A route segment names a high-risk subject when the subject spans whole consecutive words of the separator-stripped
 * text, so every spelling reaches it (`web-hooks`, `web_hooks`, `webHooks`, `apiKeys`, `XMLBilling`); a trailing
 * version number closes the span too (`oauth2`, `apikeys2`).
 */
function namesPathSubject(seg: string): boolean {
  const { text, boundaries } = carrierKeyWords(seg)
  const isDigit = (ch: string) => ch >= '0' && ch <= '9'
  const closesWord = (end: number) => {
    if (boundaries.includes(end)) return true
    const next = Math.min(...boundaries.filter(b => b > end))
    return [...text.slice(end, next)].every(isDigit)
  }
  return [...HIGH_RISK_PATH_SUBJECTS].some(subject =>
    boundaries.some(b => text.startsWith(subject, b) && closesWord(b + subject.length)),
  )
}

/** A subject starting or ending at a word boundary of the separator-stripped text (`isAdmin`, `adminpanel`). */
function anchorsSubject(
  text: string,
  boundaries: readonly number[],
  subjects: Iterable<string>,
): boolean {
  return [...subjects].some(subject =>
    boundaries.some(
      b =>
        text.startsWith(subject, b) ||
        (b >= subject.length && text.slice(b - subject.length, b) === subject),
    ),
  )
}

const PRIVILEGE_OR_CREDENTIAL_SUBJECTS: readonly string[] = [
  ...HIGH_RISK_SUBJECT_GROUPS.privilege,
  ...HIGH_RISK_SUBJECT_GROUPS.credentials,
]

function pathAnchorsSubject(pathAndQuery: string, subjects: readonly string[]): boolean {
  const pathname = decodedPathname(pathAndQuery)
  if (pathname === null) return true
  return pathname.split('/').some(seg => {
    if (!seg) return false
    if (seg.includes('*')) return true
    const { text, boundaries } = carrierKeyWords(seg)
    return anchorsSubject(text, boundaries, subjects)
  })
}

/**
 * True when any path segment anchors a privilege (`admin`, `roles`, `permissions`, ...) or credential (`password`,
 * `apikeys`, `mfa`, ...) subject from {@link HIGH_RISK_SUBJECT_GROUPS} at a word boundary (`adminUsers`,
 * `reset-password`, `userroles`), is a worker glob, or the path's encoding is malformed (fail closed). Account, role
 * and credential routes are never disposable local-lab writes.
 */
export const isPrivilegeOrCredentialPath = (pathAndQuery: string): boolean =>
  pathAnchorsSubject(pathAndQuery, PRIVILEGE_OR_CREDENTIAL_SUBJECTS)

/** {@link isPrivilegeOrCredentialPath} for the privilege subjects alone: a minted `access-token` is none. */
export const isPrivilegePath = (pathAndQuery: string): boolean =>
  pathAnchorsSubject(pathAndQuery, HIGH_RISK_SUBJECT_GROUPS.privilege)

/**
 * A request-carrier key (JSON body, form, or query; `order[action]`, `user.role`) that names a destructive verb or an
 * authority subject (`PATCH /users/7 {"role":...}` ~ `PATCH /users/7/role`), judged by the same verb set and the
 * carrier subset of the route subjects ({@link HIGH_RISK_SUBJECT_GROUPS}). The key is read as ONE lowercased,
 * separator-stripped text so no spelling splits a risk word out of reach (`webHookUrl`, `web_hook_url`, `payOutAmount`):
 * - a carrier subject anchored at a word boundary on either side fails closed (`isAdmin`, `isadmin`, `webhookurl`);
 * - a destructive stem starting at a boundary fails closed when a boundary falls strictly inside it (`pay|Out`); a stem
 *   that is only the prefix of one camel word (`dropdownOptions`) stays with {@link hasDestructiveActionToken}.
 */
export function isHighRiskCarrierKey(key: string): boolean {
  if (hasDestructiveActionToken(key)) return true
  const { text, boundaries } = carrierKeyWords(key)
  if (anchorsSubject(text, boundaries, HIGH_RISK_CARRIER_KEY_SUBJECTS)) return true
  return DESTRUCTIVE_STEMS.some(stem =>
    boundaries.some(
      start =>
        text.startsWith(stem, start) && boundaries.some(b => b > start && b < start + stem.length),
    ),
  )
}

/**
 * Derive a concrete operator-explicit prefix pattern (e.g. `/api/v1/**`, `/api/orders/**`,
 * `/_actions/courses/**`) from an already-normalized `card_path` pattern.
 *
 * R4-H-1 invariant: requires at least TWO fixed non-wildcard leading segments (rejecting bare `/**`
 * and single-segment `/api/**`), rejects worker glob metacharacters, and rejects high-risk prefix bases.
 */
export function deriveOperatorPrefixPatternFromNormalized(
  normalizedCardPath: string,
  hasGlobMetacharacters: boolean,
): string | null {
  if (hasGlobMetacharacters || !normalizedCardPath) return null
  const segs = normalizedCardPath.split('/').filter(Boolean)
  if (segs.length < 3) return null
  const prefixSegs: string[] = []
  for (let i = 0; i < 2; i += 1) {
    const seg = segs[i]!
    if (!seg || seg === '*' || seg === '**' || seg.includes('*') || seg.includes('%2a')) return null
    prefixSegs.push(seg)
  }
  const base = `/${prefixSegs.join('/')}`
  if (isHighRiskOrExternalMutationPath(base)) return null
  return `${base}/**`
}

/** Browser-safe operator prefix derivation for UI action buttons and blast-radius previews. */
export function deriveApprovalPrefixPattern(pathAndQuery: string): string | null {
  let pathname = extractRawPathname(pathAndQuery)
  try {
    pathname = decodeURIComponent(pathname)
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  const hasGlob = pathname.split('/').some(seg => seg.includes('*'))
  if (hasGlob) return null
  return deriveOperatorPrefixPatternFromNormalized(normalizeClientApprovalPath(pathAndQuery), false)
}

/** Stable dedupe key for collapsing duplicate pending approval cards for the exact same normalized route. */
export function approvalRouteDedupeKey(ap: {
  origin: string
  method: string
  pathAndQuery: string
}): string {
  const origin = ap.origin.trim().toLowerCase().replace(/\/+$/, '')
  const method = ap.method.trim().toUpperCase()
  const route = normalizeClientApprovalPath(ap.pathAndQuery)
  return `${origin}|${method}|${route}`
}

/** Default primary approval scope for a card: `once` on `high`-risk or `DELETE`, `route` otherwise. */
export function defaultPrimaryApprovalScope(ap: {
  method?: string | null
  riskLevel?: string | null
  environmentMode?: string | null
}): 'once' | 'route' {
  if (
    ap.environmentMode === 'prod_readonly' ||
    ap.riskLevel === 'high' ||
    (ap.method ?? '').trim().toUpperCase() === 'DELETE'
  )
    return 'once'
  return 'route'
}

export interface ApprovalScopeEligibility {
  eligible: boolean
  reason?: string
  prefixPattern?: string | null
}

/**
 * Shared browser-safe lease-eligibility predicate consumed by both the Queue UI and server-side
 * `evaluateLeaseEligibility` (`src/server/approval-pattern.ts`), keeping UI buttons/copy and
 * server lease enforcement on one interpretation (R4-H-1).
 */
export function evaluateClientApprovalLeaseEligibility(input: {
  scope: ApprovalLeaseScope
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
  routePattern?: string | null
}): ApprovalScopeEligibility {
  const method = input.method.trim().toUpperCase()
  if (input.environmentMode === 'prod_readonly') {
    return { eligible: false, reason: 'Read-only environments never permit approval leases.' }
  }
  if (!method) return { eligible: false, reason: 'HTTP method is required.' }
  if (input.scope === 'route') {
    const route = normalizeClientApprovalPath(input.pathAndQuery)
    return route && route !== '/**'
      ? { eligible: true }
      : { eligible: false, reason: 'Route path is invalid.' }
  }
  if (!isNonDestructiveMutationMethod(method)) {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases only apply to POST, PUT, and PATCH requests (never DELETE).'
          : 'Host non-destructive leases only apply to POST, PUT, and PATCH requests.',
    }
  }
  if (input.riskLevel === 'high') {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases cannot cover high-risk requests.'
          : 'Host non-destructive leases cannot cover high-risk requests.',
    }
  }
  if (isHighRiskOrExternalMutationPath(input.pathAndQuery)) {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases exclude high-risk, external-mutation, and glob paths.'
          : 'Host non-destructive leases exclude high-risk, external-mutation, and glob paths.',
    }
  }
  if (input.scope === 'prefix') {
    const pat = input.routePattern ?? deriveApprovalPrefixPattern(input.pathAndQuery)
    if (
      !pat ||
      !isPrefixApprovalPattern(pat) ||
      isHighRiskOrExternalMutationPath(pat.slice(0, -3))
    ) {
      return {
        eligible: false,
        prefixPattern: null,
        reason: 'Prefix leases require at least two concrete non-high-risk prefix segments.',
      }
    }
    return { eligible: true, prefixPattern: pat }
  }
  return { eligible: true }
}

/** Returns the concrete prefix pattern when a card is eligible for `prefix` approval, else `null`. */
export function eligibleApprovalPrefixPattern(ap: {
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
}): string | null {
  const res = evaluateClientApprovalLeaseEligibility({ scope: 'prefix', ...ap })
  return res.eligible ? (res.prefixPattern ?? null) : null
}

/** True when a card is eligible for `host_nondestructive` approval (`POST`/`PUT`/`PATCH`, non-`high`, non-high-risk path). */
export function isHostNonDestructiveEligibleCard(ap: {
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
}): boolean {
  return evaluateClientApprovalLeaseEligibility({ scope: 'host_nondestructive', ...ap }).eligible
}

/** Shared scope copy helper driven by the same lease-eligibility semantics (`R4-H-1`). */
export function formatApprovalScopeHint(
  scope: ApprovalScope,
  opts: {
    method: string
    originHost: string
    routePattern: string
    prefixPattern?: string | null
    tail?: string | null
  },
): string {
  const m = opts.method.trim().toUpperCase()
  if (scope === 'once')
    return `Approve once: ${m} ${opts.routePattern} · single request only (no lease)`
  if (scope === 'route')
    return `Approve route: ${m} ${opts.routePattern} · ${opts.tail ?? 'reuses lease on this route'}`
  if (scope === 'prefix')
    return `Approve prefix: ${m} ${opts.prefixPattern || opts.routePattern} · ${opts.tail ?? 'non-high-risk only (no high-risk/GraphQL/JSON-RPC)'}`
  return [
    `Approve host: POST/PUT/PATCH on ${opts.originHost} (no DELETE, high-risk, GraphQL/JSON-RPC)`,
    opts.tail,
  ]
    .filter(Boolean)
    .join(' · ')
}

export type ApprovalPathPatternSource = 'card_path' | 'operator_explicit'

export interface ApprovedEndpointPattern {
  origin: string
  method: string
  pathPattern: string
  source?: ApprovalPathPatternSource
  scopeRevision?: number
  createdAt?: number
}

export const approvedEndpointPatternSchema = z.object({
  origin: z.string().trim().min(1).max(253),
  method: z.string().trim().min(1).max(16),
  pathPattern: z.string().trim().min(1).max(512),
  source: z.enum(['card_path', 'operator_explicit']).optional(),
  scopeRevision: z.number().int().nonnegative().optional(),
  createdAt: z.number().int().nonnegative().optional(),
})

export const sandboxWriteAllowlistSchema = z
  .array(approvedEndpointPatternSchema)
  .max(100, 'A project can have at most 100 approved write rules.')

/** What an approved write rule allows; two entries with the same key are the same rule. */
export const sandboxWriteRuleKeySchema = approvedEndpointPatternSchema.pick({
  origin: true,
  method: true,
  pathPattern: true,
})
export type SandboxWriteRuleKey = z.output<typeof sandboxWriteRuleKeySchema>

export function isSameSandboxWriteRule(a: SandboxWriteRuleKey, b: SandboxWriteRuleKey): boolean {
  return a.origin === b.origin && a.method === b.method && a.pathPattern === b.pathPattern
}

/** One edit to a project's approved write rules, applied to the stored list (never a client's copy of it). */
export const sandboxWriteRuleChangeSchema = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('add'), rule: sandboxWriteRuleKeySchema }),
  z.object({
    kind: z.literal('change'),
    target: sandboxWriteRuleKeySchema,
    rule: sandboxWriteRuleKeySchema,
  }),
  z.object({ kind: z.literal('remove'), target: sandboxWriteRuleKeySchema }),
])
export type SandboxWriteRuleChange = z.output<typeof sandboxWriteRuleChangeSchema>
