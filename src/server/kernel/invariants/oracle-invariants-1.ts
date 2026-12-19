import { isReadOnlyGraphqlPayload } from '../../protocol/graphql-document-ops.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { stepBodyJson, UNREAD_BODY as UNREAD, type StepBody } from './impact-step-custody.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, outcomeIsOk } from '../support/typed-outcome.ts'
import { resolveDescriptorImpactClass } from '../../oracle-spec.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { statusFramesNoContent } from '../evidence-view/wire-completeness.ts'
import {
  assessPublicness as assessPublicnessKernel,
  type PublicnessAssessment,
} from '../../proof-kernel/publicness.ts'
import { type PrivilegeOrder, sharedAttestedTiers } from './oracle-invariants-role-premise.ts'
import type {
  ActorIdentity,
  ImpactStep,
  RegisteredCanaryMarker,
  RoleName,
} from '../ir/oracle-invariants-types.ts'

export type ImpactClass =
  | 'authorization'
  | 'bfla'
  | 'mass_assignment'
  | 'csrf'
  | 'business_logic'
  | 'markup'
  | 'disclosure'
  | 'injection'
  | 'other'
/** Orthogonal boundary class: what kind of gate must be demonstrated for a claim. */
export type BoundaryClass = 'auth' | 'mfa' | 'access' | 'other'

/** Tenant-scoped role hierarchy. Keep this the single source of truth. */
export const ROLE_RANK: Readonly<Record<RoleName, number>> = {
  viewer: 0,
  member: 1,
  admin: 2,
  owner: 3,
}

const ROLE_WORD_RE = /\b(owner|admin(?:istrator)?|member|viewer|guest|user|editor)\b/i,
  NO_AUTH_ROLE_RE =
    /^\s*(?:outsider|external|unauthenticated)(?:\s*(?:\([a-z0-9_.:-]{1,64}\)|@[a-z0-9_.:-]{1,64}))?\s*$/i,
  ELEVATED_ROLE_GUARD_RE =
    /(?:^|[^a-z])(?:owner|super\s*admin|superadmin|admin|administrator|manager|staff|operator|root|superuser)(?:$|[^a-z])/i
const ROLE_ALIASES: Readonly<Record<string, RoleName>> = {
  owner: 'owner',
  admin: 'admin',
  administrator: 'admin',
  member: 'member',
  viewer: 'viewer',
  guest: 'viewer',
  user: 'member',
  editor: 'member',
}

export function normalizeRole(value: string | null | undefined): RoleName | null {
  if (!value) return null
  const word = ROLE_WORD_RE.exec(value)?.[1]?.toLowerCase()
  return word
    ? (ROLE_ALIASES[word] ?? null)
    : NO_AUTH_ROLE_RE.test(value) && !ELEVATED_ROLE_GUARD_RE.test(value)
      ? 'viewer'
      : null
}

export function roleRank(role: string | null | undefined): number | null {
  const normalized = normalizeRole(role)
  return normalized === null ? null : ROLE_RANK[normalized]
}

/**
 * Single privilege comparator (ORACLE-SHAPE-10): a shared host-attested ladder wins; any attested rank that does not
 * share a valid ladder with its peer is incomparable; otherwise the builtin `ROLE_RANK` ladder. Never infers a custom
 * label's rank from its spelling.
 */
export function comparePrivilege(a: ActorIdentity, b: ActorIdentity): PrivilegeOrder {
  const shared = sharedAttestedTiers(a, b)
  const order = (x: number, y: number): PrivilegeOrder =>
    x < y ? 'below' : x > y ? 'above' : 'equal'
  if (shared) return order(shared[0], shared[1])
  if (a.attestedTier || b.attestedTier) return 'incomparable'
  const [ra, rb] = [roleRank(a.role), roleRank(b.role)]
  return ra === null || rb === null ? 'incomparable' : order(ra, rb)
}

export interface RoleMembership {
  role: RoleName | null
  tenant: string | null
}

const AT_MEMBERSHIP_RE = /^([a-z0-9_.-]{1,40})@([a-z0-9_.:-]{1,64})$/i
const COLON_MEMBERSHIP_RE = /^([a-z0-9_.-]{1,40}):([a-z0-9_.-]{1,64})$/i
const MEMBERSHIPS_ATTR_RE = /\bmemberships\s*=\s*([^\];)]+)/i
const EMAIL_LIKE_PART_RE = /^[^\s@]{1,64}@[^\s@]{1,128}\.[a-z]{2,24}$/i

/** Parse `(role, tenant)` memberships from `role (tenant)`, `[..; memberships=..]`, `role@tenant`, or bare role/tenant (emails ignored). */
export function parseRoleMemberships(label: string | null | undefined): RoleMembership[] {
  if (!label) return []
  const out: RoleMembership[] = []
  const seen = new Set<string>()
  const push = (role: RoleName | null, tenant: string | null): void => {
    if (role === null && tenant === null) return
    const key = `${role ?? ''}|${tenant ?? ''}`
    if (seen.has(key)) return
    seen.add(key)
    out.push({ role, tenant })
  }

  // Extract explicit structured bracket metadata (`[...; memberships=admin:org_a,viewer:org_b]`)
  // before splitting the outer label on commas/semicolons.
  const membershipAttrs = [...label.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)]
    .map(m => m[1]!)
    .filter(Boolean)
  const stripped = label.replace(/\[[^\]]*\]/g, ' ').trim()
  const parts = stripped
    .split(/[,;]+/)
    .map(part => part.trim())
    .filter(Boolean)
  for (const part of parts) {
    const atMatch = AT_MEMBERSHIP_RE.exec(part)
    if (atMatch) {
      const lhs = atMatch[1]!
      const rhs = atMatch[2]!
      const lhsRole = normalizeRole(lhs)
      if (EMAIL_LIKE_PART_RE.test(part) && lhsRole === null) {
        continue
      }
      push(lhsRole, rhs.toLowerCase())
      continue
    }
    const role = normalizeRole(part)
    const parenthetical = /\(([^)]{1,64})\)/.exec(part)?.[1]?.trim().toLowerCase() ?? null
    const tenant =
      parenthetical ||
      (/^[a-z0-9_.:-]{1,64}$/i.test(part) && role === null ? part.toLowerCase() : null)
    push(role, tenant)
  }

  for (const attr of membershipAttrs) {
    for (const token of attr
      .split(',')
      .map(item => item.trim())
      .filter(Boolean)) {
      const atMatch = AT_MEMBERSHIP_RE.exec(token)
      if (atMatch) {
        push(normalizeRole(atMatch[1]!), atMatch[2]!.toLowerCase())
        continue
      }
      const colonMatch = COLON_MEMBERSHIP_RE.exec(token)
      if (colonMatch) {
        push(normalizeRole(colonMatch[1]!), colonMatch[2]!.toLowerCase())
      }
    }
  }
  return out
}

/** Return all distinct lowercase tenant identifiers carried by a persona role label. */
export function parseRoleTenants(label: string | null | undefined): string[] {
  const seen = new Set<string>()
  for (const membership of parseRoleMemberships(label)) {
    if (membership.tenant) seen.add(membership.tenant)
  }
  return [...seen]
}

/**
 * Persona labels carry the app role and tenant, e.g. `owner (acme)`, `owner@org_a`, `admin@org_a, viewer@org_b`, or a
 * bare `admin`. The verifier never guesses a role from a path it has not seen a role label for.
 */
export function parseRoleLabel(label: string | null | undefined): {
  role: RoleName | null
  tenant: string | null
} {
  if (!label) return { role: null, tenant: null }
  const memberships = parseRoleMemberships(label)
  const firstRole = memberships.find(m => m.role !== null)?.role ?? normalizeRole(label)
  const firstTenant = memberships.find(m => m.tenant !== null)?.tenant ?? null
  return { role: firstRole, tenant: firstTenant }
}

export interface PersonaIdentityInput {
  roleLabel?: string | null
  tenantRef?: string | null
  privilege?: RoleName | string | null
  handle?: string | null
}

export interface ResolvedPersonaIdentity {
  privilege: RoleName | null
  /** Alias for `privilege` for ergonomics alongside `parseRoleLabel` callers. */
  role: RoleName | null
  tenant: string | null
  tenants: readonly string[]
  source: 'typed' | 'label_fallback' | 'mixed' | 'empty'
  usedLabelFallback: boolean
}

/**
 * Instance-scoped label-fallback diagnostic port (W4-C1: replaces the former module-level counter so
 * independent runs/tests never share mutable kernel state). Callers own and inject the counter.
 */
export interface PersonaIdentityFallbackCounter {
  readonly count: number
  record(): void
}

/** `counter` / `onLabelFallback` fire once per resolution that derived a role or tenant from the legacy label. */
export interface ResolvePersonaIdentityOptions {
  readonly counter?: PersonaIdentityFallbackCounter
  readonly onLabelFallback?: () => void
}

/** Single authoritative persona identity resolver (R2-17 / cq-10): typed `tenantRef`/`privilege` win over `roleLabel`; label fallback sets `usedLabelFallback` + diagnostics; empty fails closed. */
export function resolvePersonaIdentity(
  input: PersonaIdentityInput | null | undefined,
  options: ResolvePersonaIdentityOptions = {},
): ResolvedPersonaIdentity {
  const typedPrivilege = normalizeRole(input?.privilege ?? null)
  const rawTypedTenant =
    typeof input?.tenantRef === 'string' ? input.tenantRef.trim().toLowerCase() : ''
  const typedTenant = rawTypedTenant.length > 0 ? rawTypedTenant : null

  const label = typeof input?.roleLabel === 'string' ? input.roleLabel : null
  const needLabelForPrivilege = typedPrivilege === null
  const needLabelForTenant = typedTenant === null
  const labelHasMultiMembership = Boolean(
    label && (MEMBERSHIPS_ATTR_RE.test(label) || (label.includes('@') && /[,;]/.test(label))),
  )

  if (!needLabelForPrivilege && !needLabelForTenant) {
    let tenants: string[] = [typedTenant!]
    if (labelHasMultiMembership) {
      const labelTenants = parseRoleTenants(label)
      if (labelTenants.length > 1 && labelTenants.includes(typedTenant!)) {
        tenants = [...new Set([typedTenant!, ...labelTenants])]
      }
    }
    return {
      privilege: typedPrivilege,
      role: typedPrivilege,
      tenant: typedTenant,
      tenants,
      source: 'typed',
      usedLabelFallback: false,
    }
  }

  const labelParsed = label ? parseRoleLabel(label) : { role: null, tenant: null }
  const labelTenants = label ? parseRoleTenants(label) : []

  const privilege = typedPrivilege ?? labelParsed.role
  const tenant = typedTenant ?? labelParsed.tenant
  const usedPrivilegeFallback = needLabelForPrivilege && labelParsed.role !== null
  const usedTenantFallback = needLabelForTenant && labelParsed.tenant !== null
  const usedLabelFallback = usedPrivilegeFallback || usedTenantFallback

  if (usedLabelFallback) {
    options.counter?.record()
    options.onLabelFallback?.()
  }

  const tenants =
    tenant === null
      ? []
      : typedTenant !== null && !labelHasMultiMembership
        ? [typedTenant]
        : [...new Set([tenant, ...labelTenants])]

  const hasTyped = typedPrivilege !== null || typedTenant !== null
  const source: ResolvedPersonaIdentity['source'] =
    privilege === null && tenant === null
      ? 'empty'
      : usedLabelFallback
        ? hasTyped
          ? 'mixed'
          : 'label_fallback'
        : 'typed'

  return {
    privilege,
    role: privilege,
    tenant,
    tenants,
    source,
    usedLabelFallback,
  }
}

/** All normalized lowercase tenant memberships declared for an actor. */
export function actorTenants(actor: Pick<ActorIdentity, 'tenant' | 'tenants'>): Set<string> {
  const out = new Set<string>()
  if (actor.tenant) out.add(actor.tenant.toLowerCase())
  for (const t of actor.tenants ?? []) {
    if (t) out.add(t.toLowerCase())
  }
  return out
}

/** True when both actors share at least one tenant membership. */
export function actorsShareTenant(
  a: Pick<ActorIdentity, 'tenant' | 'tenants'>,
  b: Pick<ActorIdentity, 'tenant' | 'tenants'>,
): boolean {
  const left = actorTenants(a)
  if (left.size === 0) return false
  const right = actorTenants(b)
  for (const t of left) {
    if (right.has(t)) return true
  }
  return false
}

/** True when both actors carry tenant metadata and have strictly disjoint tenant memberships. */
export function actorsAreCrossTenant(
  a: Pick<ActorIdentity, 'tenant' | 'tenants'>,
  b: Pick<ActorIdentity, 'tenant' | 'tenants'>,
): boolean {
  const left = actorTenants(a)
  const right = actorTenants(b)
  if (left.size === 0 || right.size === 0) return false
  for (const t of left) {
    if (right.has(t)) return false
  }
  return true
}

/**
 * Explicit host-declared business-logic invariant bound (`R4-C-4`).
 * Field names alone may classify, never satisfy; a repeated transition without a host-recorded
 * refusal/boundary control must cross an explicit host-declared bound (single-use, floor, or cap).
 */
export interface BusinessInvariantBound {
  /** Exact flattened JSON path or normalized leaf name (e.g. `balance`, `applied_coupons`, `refunded_cents`). */
  field: string
  /** Invariant kind: `single_use` (at most one effect), `floor` (must not drop below `min`), or `cap` (must not exceed `max`). */
  kind: 'single_use' | 'floor' | 'cap'
  /** Lower bound (required when `kind === 'floor'`). */
  min?: number
  /** Upper bound (required when `kind === 'cap'`). */
  max?: number
}

const MUTATING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export function isMutatingMethod(method: string | null | undefined): boolean {
  return MUTATING_METHODS.has((method ?? '').toUpperCase())
}

export function isReadMethod(method: string | null | undefined): boolean {
  return isReplaySafeReadMethod(method)
}

/** Read-only GraphQL `POST` (token parser SL2-04) does not mutate state. */
export function isReadOnlyGraphqlRequest(step: GraphqlStepView): boolean {
  const body = stepBodyJson(step)
  return (
    (step.method ?? '').toUpperCase() === 'POST' &&
    body !== UNREAD &&
    isReadOnlyGraphqlPayload(body)
  )
}
export type GraphqlStepView = Pick<ImpactStep, 'method'> & StepBody

/** True when this step changes target state (method mutates and it is not a read-only GraphQL query). */
export function stepMutatesState(step: GraphqlStepView): boolean {
  return isMutatingMethod(step.method) && !isReadOnlyGraphqlRequest(step)
}

/** True when this step reads target state (an explicit read verb or a read-only GraphQL query). */
export function stepReadsState(step: GraphqlStepView): boolean {
  return isReadMethod(step.method) || isReadOnlyGraphqlRequest(step)
}

export const isSuccess = (status: number | null): boolean => outcomeIsOk(foldStatus(status))
/** B3: the ONE denied-control predicate (TypedOutcome `unauthenticated|forbidden|not_found`, never gone) shared with the proof-receipt anon-control guard. */
export function isDeniedControlStatus(status: number | null): boolean {
  return outcomeIsDeniedOrNotFound(foldStatus(status))
}
export const isDenied = isDeniedControlStatus

/** B1: a derived (capability) credential with no server-bound tenant is an UNKNOWN principal — it supports no peer-denial or cross-tenant inference. */
export function isUnknownDerivedPrincipal(
  actor: Pick<ActorIdentity, 'handle' | 'tenant' | 'tenants'>,
): boolean {
  return Boolean(actor.handle?.startsWith('cap:')) && actorTenants(actor).size === 0
}

/** B3: denied control is tenant-compatible with probe (never cross-tenant isolation or unknown derived principal). */
export function deniedControlTenantCompatible(
  control: Pick<ImpactStep, 'status' | 'actor'>,
  probe: Pick<ImpactStep, 'actor'>,
): boolean {
  if (
    !isDeniedControlStatus(control.status) ||
    isUnknownDerivedPrincipal(control.actor) ||
    isUnknownDerivedPrincipal(probe.actor)
  )
    return false
  return (
    actorTenants(control.actor).size === 0 ||
    actorTenants(probe.actor).size === 0 ||
    actorsShareTenant(control.actor, probe.actor)
  )
}

export const sameRoute = (a: ImpactStep, b: ImpactStep): boolean =>
  (a.route ?? '') !== '' && a.route === b.route

/**
 * Thin delegation into `proof-kernel/publicness.ts::assessPublicness` binding the runtime canary registry (`R3-17`).
 */
export function assessPublicness(args: {
  steps: readonly ImpactStep[]
  probe: ImpactStep
  canaryMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null
}): PublicnessAssessment {
  return assessPublicnessKernel({ ...args, matchCanary: matchRegisteredCanary })
}

// --- Impact classification (title / category / CWE descriptors only) ---

const AUTHZ_CWE_RE = /^CWE-(?:269|284|285|362|566|639|862|863|1021|1220)$/i
const BUSINESS_LOGIC_CWE_RE = /^CWE-(?:840|841|472|1284)$/i
const MARKUP_CWE_RE = /^CWE-(?:79|80|83)$/i
// SQL injection has its own evidence model (control vs. boolean/error differentials), so it must not
// be collapsed into the "disclosure" bucket just because the impact narrative says the rows leak.
// Detection is by machine-readable label only: free-text "SQL injection" stays unmodelled ('other'),
// as it always has, so a narrative word cannot promote an unrelated claim into an ungated class.
const INJECTION_CWE_RE = /^CWE-(?:89|564|943)$/i
const INJECTION_CATEGORY_RE = /^(?:sqli|sql[-_ ]?injection|blind[-_ ]?sqli|injection[-_ ]input)$/i
const OPEN_REDIRECT_CWE_RE = /^CWE-601$/i
const DISCLOSURE_CWE_RE = /^CWE-(?:200|359|522|532)$/i
/** Active markup only (tag event handler or executable attribute scheme); escaped entities/inert tags are not XSS. */
export const ACTIVE_MARKUP_RE =
  /<script\b|<[a-z][^>]*\son\w+\s*=|(?:href|src)\s*=\s*["']?\s*javascript:/i

const TYPED_CWE_RE = /^CWE-[1-9]\d*$/i

function impactClassFromTypedVulnClass(vulnClass: string): ImpactClass | null {
  return resolveDescriptorImpactClass(vulnClass)
}

/** Strictly typed-first claim classifier (typed CWE, typed `vulnClass`, or machine-readable injection `category`; else `'other'`). */
export function classifyImpactDescriptor(parts: {
  cwe?: string | null
  vulnClass?: string | null
  category?: string | null
}): ImpactClass {
  const cwe = (parts.cwe ?? '').trim()
  const hasTypedCwe = TYPED_CWE_RE.test(cwe)
  const vulnClass = (parts.vulnClass ?? '').trim().toLowerCase()
  const hasTypedVulnClass =
    vulnClass.length > 0 && vulnClass !== 'other' && vulnClass !== 'unmatched_classless'
  const category = (parts.category ?? '').trim()

  if (hasTypedVulnClass) {
    const fromVulnClass = impactClassFromTypedVulnClass(vulnClass)
    if (fromVulnClass !== null && (fromVulnClass !== 'other' || !hasTypedCwe)) return fromVulnClass
  }
  if (hasTypedCwe) {
    const upperCwe = cwe.toUpperCase()
    if (upperCwe === 'CWE-352') return 'csrf'
    if (upperCwe === 'CWE-915') return 'mass_assignment'
    if (MARKUP_CWE_RE.test(cwe)) return 'markup'
    if (INJECTION_CWE_RE.test(cwe)) return 'injection'
    if (OPEN_REDIRECT_CWE_RE.test(cwe)) return 'other'
    if (/^CWE-(?:269|285|862|863)$/i.test(cwe)) return 'bfla'
    if (BUSINESS_LOGIC_CWE_RE.test(cwe)) return 'business_logic'
    if (AUTHZ_CWE_RE.test(cwe)) return 'authorization'
    if (DISCLOSURE_CWE_RE.test(cwe)) return 'disclosure'
  }
  // Generic input-validation / injection-family CWEs (e.g. CWE-20, CWE-78, CWE-1336) and unlabelled
  // claims may carry the explicit machine-readable injection category; never consult free-text prose.
  if ((hasTypedCwe || !hasTypedVulnClass) && INJECTION_CATEGORY_RE.test(category))
    return 'injection'
  return 'other'
}

// --- Field-level persistence ---

const PROTECTED_FIELD_RE =
  /^(?:[a-z0-9]+[_-])*(?:tenant(?:_?id)?|owner(?:_?id)?|role|roles|permissions?|privileges?|is_?admin|admin|is_?owner|price(?:_?cents)?|amount(?:_?cents)?|seat_?limit|seat_?count|seats?|seats_used|credits?|balance|plan(?:_?id)?|tier|visibility|private|shared|secret|api_?key|access_?token|email|password|hash|store|scope|acting(?:_?as)?|account(?:_?id)?|org(?:anization)?(?:_?id)?|identity|impersonat\w*)$/i
const PRICE_FIELD_RE =
  /^(?:[a-z0-9]+[_-])*(?:price(?:_?cents)?|amount(?:_?cents)?|cost(?:_?cents)?)$/i

function normalizeCanaryEntry(
  marker: string | RegisteredCanaryMarker,
): RegisteredCanaryMarker | null {
  if (typeof marker === 'string') {
    const value = marker.trim()
    return value ? { value, tenant: null } : null
  }
  const value = typeof marker.value === 'string' ? marker.value.trim() : ''
  if (!value) return null
  const tenant =
    typeof marker.tenant === 'string' && marker.tenant.trim()
      ? marker.tenant.trim().toLowerCase()
      : null
  return { value, tenant }
}

/** Match a value against the per-call runtime canary/secret markers carried on the impact input. */
export function matchRegisteredCanary(
  value: string,
  extraMarkers?: ReadonlyArray<string | RegisteredCanaryMarker> | null,
): RegisteredCanaryMarker | null {
  if (!value || !extraMarkers) return null
  for (const raw of extraMarkers) {
    const entry = normalizeCanaryEntry(raw)
    if (entry && value.includes(entry.value)) return entry
  }
  return null
}

const lowerLeaf = (path: string): string =>
  path
    .replace(/\[\d+\]/g, '')
    .split('.')
    .pop()
    ?.toLowerCase() ?? ''

export function isProtectedField(path: string): boolean {
  return PROTECTED_FIELD_RE.test(lowerLeaf(path))
}

export function isPriceField(path: string): boolean {
  return PRICE_FIELD_RE.test(lowerLeaf(path))
}

/** Volatile metadata leaves (`R3-C-2`: timestamps, versions, etags, trace ids, churn counters) excluded from `stateDelta`. */
const VOLATILE_METADATA_FIELD_RE =
  /^(?:(?:updated|modified|created|edited|touched|accessed|synced|refreshed|checked|seen|fetched|read|written|last_updated|last_modified|last_edited|last_accessed|last_seen|last_touched)_at|last_(?:modified|updated|edited|accessed|seen|synced|refreshed)(?:_time|_timestamp|_ms)?|(?:server_|client_|event_|record_|row_)?(?:timestamp|time_ms|epoch_ms|ts)|mtime|atime|ctime|(?:row_|lock_|optimistic_|entity_|record_|doc_|schema_|data_|object_)?(?:version|ver|rev|revision|generation)|e_?tag|__?v|__?rev|__?etag|__?ts|(?:request|req|trace|correlation|span|tx|transaction|audit|event|invocation|operation|call)_id|nonce|csrf_?token|xsrf_?token|seq(?:uence)?(?:_?(?:num|number|id|no))?|(?:update|edit|write|mutation|modify|access|view|hit|read|sync|monotonic)_(?:count|counter|num|number)|monotonic_?counter|checksum|digest)$/i

/** Business-logic invariant leaves (`R3-C-2`: ledger/balance/refund/quota/redemption/inventory fields). */
const BUSINESS_INVARIANT_FIELD_RE =
  /^(?:[a-z0-9]+_)*(?:cents|balance|credits?|debits?|refund(?:ed)?(?:_cents|_amount|_count)?|refunds?|discount(?:_cents|_amount)?|total(?:_cents|_amount)?|subtotal(?:_cents)?|paid(?:_cents|_amount)?|payout(?:_cents|_amount)?|withdraw(?:al|n)?(?:_cents|_amount)?|deposit(?:ed)?(?:_cents|_amount)?|bonus(?:_cents|_amount)?|reward(?:s|_points|_cents)?|points|wallet|funds|ledger|redeem(?:ed)?(?:_count|_coupons)?|redemptions?(?:_count)?|applied_coupons?|coupons?|vouchers?|uses(?:_remaining)?|remaining(?:_uses|_count|_balance|_credits|_quota|_stock|_quantity)?|used(?:_count)?|usage(?:_count)?|quota(?:_used|_remaining|_limit)?|limit|stock|inventory|quantity|qty|available(?:_qty|_stock|_count)?|reserved(?:_qty|_stock|_count)?|claimed(?:_count)?|claims?(?:_count)?|votes?(?:_count)?|grants?(?:_count)?|allocations?|consumed|spent|transfers?(?:_count)?)$/i

/** Normalize a flattened JSON field path's leaf to lowercase snake_case for field classification. */
export function normalizeFieldLeaf(path: string): string {
  const leaf =
    path
      .replace(/\[\d+\]/g, '')
      .split('.')
      .pop()
      ?.trim() ?? ''
  return leaf
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/-/g, '_')
    .toLowerCase()
}

/** True when a flattened JSON path ends in a volatile metadata leaf (`R3-C-2`). */
export function isVolatileMetadataField(path: string): boolean {
  const normalized = normalizeFieldLeaf(path)
  if (!normalized) return false
  if (VOLATILE_METADATA_FIELD_RE.test(normalized)) return true
  const stripped = normalized.replace(/^_+/, '')
  return stripped.length > 0 && stripped !== normalized && VOLATILE_METADATA_FIELD_RE.test(stripped)
}

/** True when a flattened JSON path names a protected or business-logic invariant leaf (never volatile). */
export function isBusinessInvariantField(
  path: string,
  hostInvariantFields?: ReadonlySet<string> | null,
): boolean {
  if (isVolatileMetadataField(path)) return false
  const normalized = normalizeFieldLeaf(path)
  if (hostInvariantFields && hostInvariantFields.size > 0) {
    if (hostInvariantFields.has(path) || hostInvariantFields.has(normalized)) return true
  }
  if (isProtectedField(path)) return true
  return BUSINESS_INVARIANT_FIELD_RE.test(normalized)
}

/** Flatten a JSON object into `path -> primitive string` pairs (bounded; no arrays of objects). */
export interface StateDelta {
  changed: string[]
  added: string[]
  removed: string[]
  /** True when the after-read failed/deleted, i.e. the resource disappeared. */
  deleted: boolean
}

export interface StateDeltaOptions {
  /** Restrict deltas to fields in this set (exact path or normalized leaf) plus invariant fields if enabled. */
  allowedFields?: ReadonlySet<string> | null
  /** Include business-invariant/protected fields even when not listed in `allowedFields`. */
  includeInvariantFields?: boolean
  /** Host-declared invariant fields (exact paths or normalized leaves). */
  hostInvariantFields?: ReadonlySet<string> | null
  /** Exclude volatile metadata leaves (default: `true`). */
  excludeVolatile?: boolean
}

export function stateDelta(
  before: unknown,
  after: unknown,
  afterStatus?: number | null,
  options?: StateDeltaOptions,
): StateDelta {
  const beforeFields = before === undefined ? null : flattenJson(before)
  const afterFields = after === undefined ? null : flattenJson(after)
  const deleted =
    afterFields === null &&
    (afterStatus === 404 || afterStatus === 410 || statusFramesNoContent(afterStatus ?? null))
  const excludeVolatile = options?.excludeVolatile !== false
  const allowedFields = options?.allowedFields ?? null
  const includeInvariantFields = options?.includeInvariantFields === true
  const hostInvariantFields = options?.hostInvariantFields ?? null
  const pathAllowed = (path: string): boolean => {
    if (excludeVolatile && isVolatileMetadataField(path)) return false
    if (!allowedFields) return true
    const leaf = normalizeFieldLeaf(path)
    if (allowedFields.has(path) || allowedFields.has(leaf)) return true
    if (includeInvariantFields && isBusinessInvariantField(path, hostInvariantFields)) return true
    return false
  }
  const changed: string[] = []
  const added: string[] = []
  const removed: string[] = []
  if (beforeFields && afterFields) {
    for (const [path, value] of afterFields) {
      if (!pathAllowed(path)) continue
      if (!beforeFields.has(path)) added.push(path)
      else if (beforeFields.get(path) !== value) changed.push(path)
    }
    for (const path of beforeFields.keys()) {
      if (!pathAllowed(path)) continue
      if (!afterFields.has(path)) removed.push(path)
    }
  }
  return { changed, added, removed, deleted }
}
