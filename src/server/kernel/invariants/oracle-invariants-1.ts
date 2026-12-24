import { isReadOnlyGraphqlPost } from '../../protocol/graphql-document-ops.ts'
import { decodeProtocolRequest, inspectGraphqlRequestSlots } from '../../protocol/operation-ir.ts'
import { toRequestView } from '../../protocol/operation-args.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { CRUD_MUTATION_METHODS } from '../../core/http/crud-methods.ts'
import {
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY as UNREAD,
  type StepBody,
} from './impact-step-custody.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, outcomeIsOk } from '../support/typed-outcome.ts'
import { isVolatileMetadataLeaf } from '../support/volatile-state-keys.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { statusFramesNoContent } from '../evidence-view/wire-completeness.ts'
import {
  assessPublicness as assessPublicnessKernel,
  isAnonymousActor,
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

/**
 * Audit 15 (A2): the label with its tenant qualifiers (`(tenant)` groups, `[...]` metadata) blanked. A tenant is a name,
 * never a role word: `auditor (admin-org)` carries no role, and renaming the tenant never changes the parsed role. An
 * unclosed group blanks to the end of the label.
 */
function withoutTenantQualifiers(label: string): string {
  let out = ''
  let close: ')' | ']' | null = null
  for (const ch of label) {
    if (close !== null) {
      if (ch === close) close = null
    } else if (ch === '(' || ch === '[') {
      close = ch === '(' ? ')' : ']'
      out += ' '
    } else out += ch
  }
  return out
}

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
    const role = normalizeRole(withoutTenantQualifiers(part))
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
  const firstRole =
    memberships.find(m => m.role !== null)?.role ?? normalizeRole(withoutTenantQualifiers(label))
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

export function isMutatingMethod(method: string | null | undefined): boolean {
  return CRUD_MUTATION_METHODS.has((method ?? '').toUpperCase())
}

export function isReadMethod(method: string | null | undefined): boolean {
  return isReplaySafeReadMethod(method)
}

/**
 * Read-only GraphQL `POST`: the shared protocol verdict over the whole wire request (`isReadOnlyGraphqlPost`: the codec
 * reads path + URL carriers + headers + body, AND the SL2-04 token parser holds the body). A read-only body beside a
 * conflicting URL `?query=` / `?extensions=` / `?operationName=` carrier is never a read (c60-79ae91156f). A body with
 * no single reading (`UNREAD_BODY`) never classifies.
 */
export function isReadOnlyGraphqlRequest(step: GraphqlStepView): boolean {
  if ((step.method ?? '').toUpperCase() !== 'POST' || stepBodyJson(step) === UNREAD) return false
  return isReadOnlyGraphqlPost({
    path: step.pathAndQuery ?? '/',
    ...(step.requestHeaders ? { headers: step.requestHeaders } : {}),
    body: stepBodyText(step),
  })
}
export type GraphqlStepView = Pick<ImpactStep, 'method' | 'pathAndQuery'> & StepBody

/** True when this step changes target state (method mutates and it is not a read-only GraphQL query). */
export function stepMutatesState(step: GraphqlStepView): boolean {
  return isMutatingMethod(step.method) && !isReadOnlyGraphqlRequest(step)
}

/**
 * A read verb whose URL carries a GraphQL document the codec decodes as a mutation / subscription (`GET
 * /graphql?query=mutation{...}`): servers that execute GET mutations change state, so it is no read (c60-c0c7d377c8).
 * `!stepReadsState` is positive WRITE evidence for some callers (the `state_transition_binding` fromHop), so only a
 * decoded, untruncated mutation / subscription slot counts. The codec's fail-closed `isReadOperation=false` for an
 * unknown / persisted / truncated / ambiguous slot is READ gating, never proof of a write (a686de082938). A repeated
 * URL key (`?query={read}&query=mutation{...}`) never decodes to one operation: the codec folds it last-wins while
 * first-wins servers run the read, so it is no write proof either. No recorded target means no URL carrier.
 */
function isUrlCarriedGraphqlWrite(step: GraphqlStepView): boolean {
  if (step.pathAndQuery === undefined) return false
  const req = {
    method: (step.method ?? '').toUpperCase(),
    path: step.pathAndQuery,
    ...(step.requestHeaders ? { headers: step.requestHeaders } : {}),
  }
  const decoded = decodeProtocolRequest(req)
  if (decoded.transport !== 'graphql' || decoded.isReadOperation) return false
  if (toRequestView(req).hasDuplicateQueryKey === true) return false
  return (inspectGraphqlRequestSlots(req) ?? []).some(
    slot => !slot.truncated && (slot.type === 'mutation' || slot.type === 'subscription'),
  )
}

/** True when this step reads target state (an explicit read verb or a read-only GraphQL query). */
export function stepReadsState(step: GraphqlStepView): boolean {
  if (isReadMethod(step.method)) return !isUrlCarriedGraphqlWrite(step)
  return isReadOnlyGraphqlRequest(step)
}

export const isSuccess = (status: number | null): boolean => outcomeIsOk(foldStatus(status))
/** B3: the ONE denied-control predicate (TypedOutcome `unauthenticated|forbidden|not_found`, never gone) shared with the proof-receipt anon-control guard. */
export function isDeniedControlStatus(status: number | null): boolean {
  return outcomeIsDeniedOrNotFound(foldStatus(status))
}
export const isDenied = isDeniedControlStatus
/**
 * C60-87266B: the ONE peer-denial control predicate. An `unauthenticated` (401) outcome for an identified (named or
 * tenanted) persona is the server authenticating nobody (expired session, unaccepted credential), never that peer's
 * authorization decision (same axis as `isBoundPeerDenial`). An anonymous 401 stays the login-wall baseline that the
 * callers' own anonymous-control rules already scope (an auth-bypass differential vs an anonymous probe).
 */
export function isPeerDenialControl(control: Pick<ImpactStep, 'status' | 'actor'>): boolean {
  if (!isDeniedControlStatus(control.status)) return false
  if (foldStatus(control.status).kind !== 'unauthenticated') return true
  return isAnonymousActor(control.actor) && actorTenants(control.actor).size === 0
}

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
  if (isVolatileMetadataLeaf(normalized)) return true
  const stripped = normalized.replace(/^_+/, '')
  return stripped.length > 0 && stripped !== normalized && isVolatileMetadataLeaf(stripped)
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
