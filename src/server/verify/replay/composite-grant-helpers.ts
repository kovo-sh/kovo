/**
 * Composite-verify grant helpers (Council #38 W0 leaf extract from `verify/script/agent-script-proof.ts`).
 *
 * Derives `CompositeVerifyOptions` persona lists from a run `Grant` and hosts the strict cross-tenant
 * owner/admin eligibility predicates they depend on. Consumed by live agent-script proofs, the oracle tool
 * handlers, the trace-proof compiler, and the remediation Gate-6 patch retest, so it lives beside the replay
 * verifier rather than inside the legacy script runner.
 */
import { createHash } from 'node:crypto'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { CompositeVerifyOptions } from '../../composite-receipt.ts'
import {
  isRealTenant,
  isUnauthenticatedPersonaId,
} from '../../core/auth/unauthenticated-persona.ts'
import { parsePersonaPrivilegeProfile } from '../../composite-terminal.ts'
import { parseRoleMemberships, resolvePersonaIdentity, ROLE_RANK } from '../../oracle-invariants.ts'
import { classifyPersonaMetadata, type PersonaMetadataInput } from '../../persona-privilege.ts'
import { resolveOracleRoute } from '../coding-prove/prove-oracle-routing.ts'
import {
  deriveAccountAliases,
  personaMembershipProfile,
} from './composite-grant-account-aliases.ts'

/**
 * Host-attested tenant topology of one grant persona: tenants its whole account (every alias session, per
 * {@link deriveAccountAliases}) declares through typed `tenantRef` / role-label memberships, and tenants declared by
 * grant personas of OTHER accounts — the only admissible cross-tenant targets. A claimed target that no other
 * account's persona declares is never a tenant (no noun tables), and an account spanning >= 2 tenants is never a
 * single-tenant owner (no handle-spelling tables).
 */
interface GrantTenantTopology {
  readonly accountTenants: ReadonlySet<string>
  readonly foreignTenants: ReadonlySet<string>
}

export interface CrossTenantOwnerCandidate {
  readonly handle: string
  readonly privilege?: string | null
  readonly role?: string | null
  readonly roleLabel?: string | null
  readonly tenantRef?: string | null
  readonly tenant?: string | null
  readonly tenants?: readonly string[] | null
  readonly multiTenant?: boolean
  readonly authState?: string | null
}

type GrantPersonaIdentity = {
  readonly privilege?: string | null | undefined
  readonly roleLabel?: string | null | undefined
  readonly tenantRef?: string | null | undefined
}

/** Grant persona -> cross-tenant candidate; absent identity fields stay absent (never written as `undefined`). */
function crossTenantCandidateOf(
  handle: string,
  persona: GrantPersonaIdentity,
): CrossTenantOwnerCandidate {
  const { privilege, roleLabel, tenantRef } = persona
  return {
    handle,
    ...(privilege !== undefined ? { privilege } : {}),
    ...(roleLabel !== undefined ? { roleLabel } : {}),
    ...(tenantRef !== undefined ? { tenantRef } : {}),
  }
}

/** Candidate -> persona-metadata classifier input under `handle`; absent fields stay absent. */
function personaMetadataOf(handle: string, c: CrossTenantOwnerCandidate): PersonaMetadataInput {
  const { role, roleLabel, privilege, tenant, tenantRef, tenants, authState } = c
  return {
    handle,
    ...(authState !== undefined ? { authState } : {}),
    ...(role !== undefined ? { role } : {}),
    ...(roleLabel !== undefined ? { roleLabel } : {}),
    ...(privilege !== undefined ? { privilege } : {}),
    ...(tenant !== undefined ? { tenant } : {}),
    ...(tenantRef !== undefined ? { tenantRef } : {}),
    ...(tenants !== undefined ? { tenants } : {}),
  }
}

function normalizeCrossTenantId(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null
  const norm = raw
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, '_')
  return isRealTenant(norm) ? norm : null
}

/**
 * Revocation through the authoritative classifier. Its typed tier ignores label revocation on an elevated
 * privilege (annotations must never lower a tier); as an eligibility veto the untyped annotations are also
 * classified on their own, so they can only ever remove eligibility, never confer it.
 */
function isRevokedPersona(handle: string, c: CrossTenantOwnerCandidate): boolean {
  if (classifyPersonaMetadata(personaMetadataOf(handle, c)).revokedStale) return true
  return [c.roleLabel ?? null, c.role ?? null].some(
    roleLabel => classifyPersonaMetadata({ handle, roleLabel }).revokedStale,
  )
}

/**
 * True only when the typed `privilege` field is itself exactly a tenant-scoped owner/admin `RoleName` (per
 * `resolvePersonaIdentity`). Any other typed spelling (super-/platform-/global admin, root, service, ...) and
 * every untyped persona fail closed: free-text labels and handle spelling never confer owner standing.
 */
function hasTypedTenantOwnerPrivilege(actor: CrossTenantOwnerCandidate): boolean {
  const typed = (actor.privilege ?? '').trim().toLowerCase()
  if (!typed) return false
  const { privilege } = resolvePersonaIdentity({ privilege: typed })
  return privilege !== null && privilege === typed && ROLE_RANK[privilege] >= ROLE_RANK.admin
}

const isTenancyRoute = (name: string | null | undefined): boolean =>
  resolveOracleRoute(name)?.settlement === 'tenancy'

/**
 * True ONLY when the class (and the oracle family, when given) is a member of a typed `tenancy` settlement route
 * (`resolveOracleRoute`): bfla / RBAC, ABAC, cache, export, presign and revocation classes never route there.
 */
export function isCrossTenantOwnerAuthzClass(
  vulnClass: string | null | undefined,
  oracleFamily?: string | null,
): boolean {
  if (oracleFamily?.trim() && !isTenancyRoute(oracleFamily)) return false
  return isTenancyRoute(vulnClass)
}

/**
 * Resolve a persona's single normalized tenant ID from typed tenant fields and role-label memberships only
 * (handle spelling never names a tenant). Returns `null` if unscoped, unresolved, or multi-tenant.
 */
export function resolvePersonaCrossTenant(actor: CrossTenantOwnerCandidate): string | null {
  const handle = (actor.handle ?? '').trim()
  if (isUnauthenticatedPersonaId(handle) || actor.multiTenant) return null
  const roleLabel = actor.roleLabel ?? actor.role ?? null
  const resolved = resolvePersonaIdentity({
    roleLabel,
    tenantRef: actor.tenantRef ?? actor.tenant ?? null,
    privilege: actor.privilege ?? null,
    handle,
  })
  const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, roleLabel)
  if (profile.isMixedDual || profile.allTenants.size > 1 || resolved.tenants.length > 1) return null
  const labelMemberships = roleLabel ? parseRoleMemberships(roleLabel) : []
  const tenants = new Set<string>()
  const add = (v?: string | null): void => {
    const n = normalizeCrossTenantId(v)
    if (n) tenants.add(n)
  }
  add(resolved.tenant)
  for (const t of resolved.tenants) add(t)
  add(actor.tenantRef)
  add(actor.tenant)
  for (const t of actor.tenants ?? []) add(t)
  for (const t of profile.allTenants) add(t)
  for (const m of labelMemberships) add(m.tenant)
  return tenants.size === 1 ? [...tenants][0]! : null
}

/**
 * Determine whether `actor` is a single-tenant, non-global, non-dual `owner`/`admin` persona with a known tenant.
 * Owner standing comes only from a typed elevated classification whose typed privilege is exactly a tenant-scoped
 * owner/admin role; untyped personas and any other typed authority (global/platform/service) are never owners.
 */
export function resolveSingleTenantOwner(actor: CrossTenantOwnerCandidate): {
  eligible: boolean
  tenant: string | null
} {
  const handle = (actor.handle ?? '').trim()
  if (isUnauthenticatedPersonaId(handle) || actor.multiTenant || isRevokedPersona(handle, actor)) {
    return { eligible: false, tenant: null }
  }
  const scopeFields = [
    handle,
    actor.privilege,
    actor.role,
    actor.roleLabel,
    actor.tenantRef,
    actor.tenant,
  ]
  if (scopeFields.some(v => typeof v === 'string' && v.includes('*'))) {
    return { eligible: false, tenant: null }
  }
  const roleLabel = actor.roleLabel ?? actor.role ?? null
  const labelMemberships = roleLabel ? parseRoleMemberships(roleLabel) : []
  if (
    labelMemberships.length >= 2 &&
    labelMemberships.some(
      m => (m.role === 'owner' || m.role === 'admin') && !normalizeCrossTenantId(m.tenant),
    )
  ) {
    return { eligible: false, tenant: null }
  }
  const resolved = resolvePersonaIdentity({
    roleLabel,
    tenantRef: actor.tenantRef ?? actor.tenant ?? null,
    privilege: actor.privilege ?? null,
    handle,
  })
  const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, roleLabel)
  if (profile.isMixedDual || profile.allTenants.size > 1 || resolved.tenants.length > 1) {
    return { eligible: false, tenant: null }
  }
  const cls = classifyPersonaMetadata(personaMetadataOf(handle, actor))
  if (cls.multiTenant || !cls.typed || !cls.elevated || !hasTypedTenantOwnerPrivilege(actor))
    return { eligible: false, tenant: null }
  const tenant = resolvePersonaCrossTenant(actor)
  return tenant ? { eligible: true, tenant } : { eligible: false, tenant: null }
}

/**
 * Strict fail-closed eligibility gate for a single-tenant owner/admin acting as a cross-tenant caller: the owner's
 * whole account spans exactly its one tenant, and the target is a different tenant another account declares.
 */
export function isCrossTenantOwnerEligible(params: {
  readonly actor: CrossTenantOwnerCandidate
  readonly vulnClass: string | null | undefined
  readonly oracleFamily?: string | null | undefined
  readonly targetTenant: string
  readonly topology: GrantTenantTopology
}): boolean {
  if (!isCrossTenantOwnerAuthzClass(params.vulnClass, params.oracleFamily)) return false
  const owner = resolveSingleTenantOwner(params.actor)
  if (!owner.eligible || !owner.tenant) return false
  const { accountTenants, foreignTenants } = params.topology
  if (accountTenants.size !== 1 || !accountTenants.has(owner.tenant)) return false
  const target = normalizeCrossTenantId(params.targetTenant)
  return target !== null && target !== owner.tenant && foreignTenants.has(target)
}

/** Normalized tenants one grant persona declares (typed `tenantRef` + the shared membership parser). */
function grantPersonaTenants(
  handle: string,
  persona: {
    readonly roleLabel?: string | null | undefined
    readonly tenantRef?: string | null | undefined
  },
): readonly string[] {
  return [persona.tenantRef, ...personaMembershipProfile(handle, persona.roleLabel).tenants]
    .map(normalizeCrossTenantId)
    .filter((t): t is string => t !== null)
}

function grantTenantTopology(
  personas: NonNullable<Grant['personas']>,
  accountAliases: Readonly<Record<string, string>> | undefined,
  handle: string,
): GrantTenantTopology {
  const accountOf = (h: string): string => accountAliases?.[h] ?? h
  const account = accountOf(handle)
  const accountTenants = new Set<string>(),
    foreignTenants = new Set<string>()
  for (const [h, persona] of personas.entries()) {
    const into = accountOf(h) === account ? accountTenants : foreignTenants
    for (const t of grantPersonaTenants(h, persona)) into.add(t)
  }
  return { accountTenants, foreignTenants }
}

/**
 * H-11 / R4-H-6: Derive `CompositeVerifyOptions` caller/forbidden-shortcut persona lists from
 * the run's `Grant` whenever the caller did not supply explicit options. Mixed-role / dual-
 * membership personas (admin in tenant A, low-priv in tenant B) stay in `forbiddenShortcutPersonas`
 * by default (never unconditionally in `attackerPersonas`) and are recorded in
 * `dualTenantAbacPersonas` + `personaRoleLabels` so `verifyAttackerProvenance` permits them ONLY
 * when acting in a host-bound non-admin tenant under an explicit `dual_tenant_abac` oracle.
 */
export function buildCompositeVerifyOptionsFromGrant(
  grant: Pick<Grant, 'personas'> & { origin?: string; secrets?: Grant['secrets'] },
  crossTenantContext?: {
    readonly vulnClass?: string | null
    readonly oracleFamily?: string | null
    readonly targetTenant?: string | null
  },
): Omit<CompositeVerifyOptions, 'signingKey'> | undefined {
  if (!grant.personas || grant.personas.size === 0) return undefined
  const attackerPersonas: string[] = [],
    forbiddenShortcutPersonas: string[] = [],
    dualTenantAbacPersonas: string[] = []
  const personaRoleLabels: Record<string, string> = {},
    personaOriginAllowlists: Record<string, readonly string[]> = {}
  const accountAliases = deriveAccountAliases(grant.personas)
  const resolvedTargetTenant = crossTenantContext
    ? normalizeCrossTenantId(crossTenantContext.targetTenant)
    : null
  const crossOwnerTarget =
    resolvedTargetTenant !== null &&
    isCrossTenantOwnerAuthzClass(crossTenantContext?.vulnClass, crossTenantContext?.oracleFamily)
      ? resolvedTargetTenant
      : null
  const grantSecretPrefixes = new Set<string>()
  const addSecretPrefix = (raw: unknown): void => {
    if (typeof raw !== 'string') return
    const s = raw.trim()
    if (s.length < 2) return
    grantSecretPrefixes.add(
      createHash('sha256')
        .update(s.length > 4096 ? s.slice(0, 4096) : s, 'utf8')
        .digest('hex')
        .slice(0, 12),
    )
  }
  const grantOrigin =
    typeof grant.origin === 'string' && grant.origin.trim() ? grant.origin.trim() : null
  for (const s of grant.secrets ?? []) addSecretPrefix(s?.value)
  for (const [handle, persona] of grant.personas.entries()) {
    if (persona.roleLabel?.trim()) personaRoleLabels[handle] = persona.roleLabel
    if (persona.originAllowlist !== undefined) {
      let loginOrigin: string | null = null
      if (persona.loginConfig?.loginUrl) {
        try {
          loginOrigin = new URL(persona.loginConfig.loginUrl).origin
        } catch {
          loginOrigin = null
        }
      }
      personaOriginAllowlists[handle] = [
        ...new Set([
          ...persona.originAllowlist,
          ...(grantOrigin ? [grantOrigin] : []),
          ...(persona.loginConfig?.verifyOrigin ? [persona.loginConfig.verifyOrigin] : []),
          ...(loginOrigin ? [loginOrigin] : []),
        ]),
      ]
    }
    addSecretPrefix(persona.secret)
    for (const h of persona.secretHistory ?? []) addSecretPrefix(h)
    const resolved = resolvePersonaIdentity(crossTenantCandidateOf(handle, persona))
    const profile = parsePersonaPrivilegeProfile(handle, resolved.privilege, persona.roleLabel)
    if (profile.alwaysForbidden) {
      if (
        crossOwnerTarget !== null &&
        isCrossTenantOwnerEligible({
          actor: crossTenantCandidateOf(handle, persona),
          vulnClass: crossTenantContext?.vulnClass,
          oracleFamily: crossTenantContext?.oracleFamily,
          targetTenant: crossOwnerTarget,
          topology: grantTenantTopology(grant.personas, accountAliases, handle),
        })
      ) {
        attackerPersonas.push(handle)
      } else {
        forbiddenShortcutPersonas.push(handle)
      }
    } else if (profile.isMixedDual) {
      forbiddenShortcutPersonas.push(handle)
      dualTenantAbacPersonas.push(handle)
    } else {
      attackerPersonas.push(handle)
    }
  }
  if (attackerPersonas.length === 0 && forbiddenShortcutPersonas.length === 0) return undefined
  return {
    ...(attackerPersonas.length ? { attackerPersonas } : {}),
    ...(forbiddenShortcutPersonas.length ? { forbiddenShortcutPersonas } : {}),
    ...(dualTenantAbacPersonas.length ? { dualTenantAbacPersonas } : {}),
    ...(Object.keys(personaRoleLabels).length ? { personaRoleLabels } : {}),
    ...(Object.keys(personaOriginAllowlists).length ? { personaOriginAllowlists } : {}),
    ...(grantSecretPrefixes.size ? { grantSecretPrefixes: [...grantSecretPrefixes] } : {}),
    ...(accountAliases ? { accountAliases } : {}),
  }
}
