/**
 * Host persona directory (pure host custody, zero kernel evaluation).
 *
 * DEL-LEGACY W2A-2: relocated from the retired live tenancy verifier (`verify/inline/live-tenancy-verifier-shared.ts`)
 * so the live seam's `host-tenancy-helpers.ts` keeps one authoritative persona-directory builder.
 */
import type { PersonaTenancyScope } from '../../../../domain/persona.ts'
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import { declaredPersonaRole, rankRole } from '../../../core/auth/persona-rank.ts'
import { isRealTenant } from '../../../core/auth/unauthenticated-persona.ts'
import { resolvePersonaIdentity } from '../../../kernel/invariants/oracle-invariants-1.ts'
import { personaTenancyScopeOf } from '../../../persona-privilege.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../persona-aliases.ts'
import { personaCredentialFingerprint } from '../../inline/role-denial-witness.ts'

export interface HostPersonaIdentity {
  readonly handle: string
  readonly tenant: string | null
  readonly role: string | null
  readonly roleRank: number
  readonly canaryMarkers: readonly string[]
  readonly email: string
  readonly credentialFingerprint: string
  /** Where `tenant` came from (`declared` tenantRef vs a role-label `label_fallback`). */
  readonly tenancyScope: PersonaTenancyScope
}
export { HOST_MARKER_RE } from '../../../../domain/seed-recipe.ts'
const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''

/**
 * Declared host role of one vault persona on the ONE host role order (`core/auth/persona-rank.ts`, kernel-parity
 * pinned): the canonical `superadmin` under vault-attested `platformScope`, else the typed vault `privilege`
 * (`declaredPersonaRole`), else its role-label membership; a handle spelling never confers one.
 */
function resolveHostRole(p: ResolvedPersona): { role: string | null; roleRank: number } {
  const typed =
    p.platformScope === true || p.privilege
      ? declaredPersonaRole({
          role: null,
          privilege: p.privilege ?? null,
          platformScope: p.platformScope === true,
        })
      : null
  if (typed !== null) return { role: typed, roleRank: rankRole(typed) }
  const { role } = resolvePersonaIdentity({
    roleLabel: p.roleLabel,
    tenantRef: p.tenantRef ?? null,
  })
  return role ? { role, roleRank: rankRole(role) } : { role: null, roleRank: -1 }
}

/**
 * Host identity per vault persona (keyed by grant key and handle). Every persona whose tenant rests on role-label text
 * rather than a typed `tenantRef` is reported once to `onLabelFallback`.
 */
export function buildPersonaDirectory(
  personas: ReadonlyMap<string, ResolvedPersona>,
  onLabelFallback: (handle: string) => void,
): Map<string, HostPersonaIdentity> {
  const map = new Map<string, HostPersonaIdentity>()
  for (const [key, p] of personas) {
    const tenancyScope = personaTenancyScopeOf(
      {
        handle: p.handle,
        roleLabel: p.roleLabel,
        privilege: p.privilege ?? null,
        tenantRef: p.tenantRef ?? null,
      },
      onLabelFallback,
    )
    const tenant =
      tenancyScope.kind !== 'unscoped' && isRealTenant(tenancyScope.tenant)
        ? tenancyScope.tenant
        : null
    const { role, roleRank } = resolveHostRole(p)
    const canaryMarkers = (p.canaryMarkers ?? []).map(c => c.trim()).filter(c => c.length > 0)
    const entry: HostPersonaIdentity = {
      handle: p.handle,
      tenant,
      role,
      roleRank,
      canaryMarkers,
      email: norm(p.loginConfig?.email),
      credentialFingerprint: personaCredentialFingerprint(p),
      tenancyScope,
    }
    map.set(norm(key), entry).set(norm(p.handle), entry)
  }
  return map
}

/** Preflight refusal: a `recon_only` and a `prove_lane` persona share one tenant (`PersonaCustodyPolicy`). */
export class PersonaCustodyTenantCollision extends Error {
  readonly code = 'PERSONA_CUSTODY_TENANT_COLLISION'
  readonly tenant: string
  readonly reconPersonas: readonly string[]
  readonly provePersonas: readonly string[]
  constructor(tenant: string, reconPersonas: readonly string[], provePersonas: readonly string[]) {
    super(
      `PERSONA_CUSTODY_TENANT_COLLISION: tenantRef ${JSON.stringify(tenant)} is shared by recon_only ` +
        `persona(s) ${reconPersonas.join(', ')} and prove_lane persona(s) ${provePersonas.join(', ')}; ` +
        'give the recon lane its own tenant.',
    )
    this.name = 'PersonaCustodyTenantCollision'
    this.tenant = tenant
    this.reconPersonas = reconPersonas
    this.provePersonas = provePersonas
  }
}

/**
 * The run's ONE credentialed persona roster: the grant's personas (the broker's credential authority) plus the seam's
 * credentialed principal ids, the anonymous persona (any alias) excluded, sorted. Fails closed with
 * `PERSONA_CUSTODY_TENANT_COLLISION` when a `recon_only` and a `prove_lane` grant persona declare the same tenantRef.
 */
export function rosterPersonasOf(
  grantPersonas: ReadonlyMap<string, ResolvedPersona> | undefined,
  principalIds: Iterable<string>,
): string[] {
  const recon = new Map<string, string[]>()
  const prove = new Map<string, string[]>()
  for (const [id, p] of grantPersonas ?? []) {
    const tenant = norm(p.tenantRef)
    if (!tenant) continue
    const lane = p.custody === 'recon_only' ? recon : p.custody === 'prove_lane' ? prove : null
    if (lane) lane.set(tenant, [...(lane.get(tenant) ?? []), id])
  }
  for (const [tenant, reconIds] of recon) {
    const proveIds = prove.get(tenant)
    if (proveIds) throw new PersonaCustodyTenantCollision(tenant, reconIds, proveIds)
  }
  const ids = new Set<string>([...(grantPersonas?.keys() ?? []), ...principalIds])
  return [...ids].filter(id => canonicalPersonaId(id) !== ANONYMOUS_PERSONA).sort()
}
