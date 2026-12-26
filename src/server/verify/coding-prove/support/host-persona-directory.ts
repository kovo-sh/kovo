/**
 * Host persona directory + attested caller-own scopes (pure host custody, zero kernel evaluation).
 *
 * DEL-LEGACY W2A-2: relocated from the retired live tenancy verifier (`verify/inline/live-tenancy-verifier-shared.ts`)
 * so the live seam's `host-tenancy-helpers.ts` keeps one authoritative persona-directory / own-scope builder.
 */
import type { PersonaTenancyScope } from '../../../../domain/persona.ts'
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import { declaredPersonaRole, rankRole } from '../../../core/auth/persona-rank.ts'
import { isRealTenant } from '../../../core/auth/unauthenticated-persona.ts'
import { CREDENTIAL_HEADERS } from '../../../core/http/credential-headers.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import { resolvePersonaIdentity } from '../../../kernel/invariants/oracle-invariants-1.ts'
import { personaTenancyScopeOf } from '../../../persona-privilege.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../persona-aliases.ts'
import type { BaselineOwnScopeOf } from '../../inline/live-tenancy-baseline-helpers.ts'
import { personaCredentialFingerprint } from '../../inline/live-dynamic-role-premises.ts'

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

type ScopeExchange = {
  readonly persona: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}
/** Exchanges per tenant that must repeat one header value before it is admitted as that tenant's own scope. */
const MIN_TENANT_VALUE_REPEATS = 2

/**
 * Attested caller-own scope per reading persona: the persona's vault tenant ref plus each tenant's own value of a
 * tenant-discriminating request header. Admission is structural, never a header-name list: credentials (the shared
 * `CREDENTIAL_HEADERS` vocabulary) never; a header whose value varies across one persona's exchanges (per-request
 * tracing / routing / nonces) never; a tenant's value only once repeated on >= 2 of its exchanges, and only when >= 2
 * tenants send distinct values. Feeds `isCleanEmptyQueryGet(ex, ownScope)` in the live exchange-time baseline harvest.
 */
function buildOwnScopes(
  personas: ReadonlyMap<string, ResolvedPersona>,
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  exchanges: readonly ScopeExchange[],
): BaselineOwnScopeOf {
  /** header -> tenant -> value -> exchange count */
  const perHdr = new Map<string, Map<string, Map<string, number>>>(),
    byTenant = new Map<string, Set<string>>()
  /** header -> persona -> first value seen; a second distinct value marks the header per-request varying. */
  const personaValue = new Map<string, Map<string, string>>(),
    varying = new Set<string>()
  for (const ex of exchanges) {
    const persona = norm(ex.persona)
    const t = dir.get(persona)?.tenant
    if (!t) continue
    for (const [k, raw] of Object.entries(ex.requestHeaders ?? {})) {
      const lc = norm(k),
        v = raw.trim()
      if (!v || CREDENTIAL_HEADERS.has(lc) || varying.has(lc)) continue
      const seen = personaValue.get(lc) ?? personaValue.set(lc, new Map()).get(lc)!
      if ((seen.get(persona) ?? v) !== v) {
        varying.add(lc)
        perHdr.delete(lc)
        continue
      }
      seen.set(persona, v)
      const tm = perHdr.get(lc) ?? perHdr.set(lc, new Map()).get(lc)!
      const counts = tm.get(t) ?? tm.set(t, new Map()).get(t)!
      counts.set(v, (counts.get(v) ?? 0) + 1)
    }
  }
  for (const tm of perHdr.values()) {
    const uniq = [...tm.values()].filter(vs => vs.size === 1).map(vs => [...vs.keys()][0]!)
    if (tm.size < 2 || new Set(uniq).size < 2) continue
    for (const [t, vs] of tm) {
      const own = [...vs].filter(
        ([v, n]) => n >= MIN_TENANT_VALUE_REPEATS && (vs.size === 1 || !uniq.includes(v)),
      )
      if (own.length === 1) (byTenant.get(t) ?? byTenant.set(t, new Set()).get(t)!).add(own[0]![0])
    }
  }
  const refs = new Map<string, string>()
  for (const [k, p] of personas)
    refs.set(norm(k), p.tenantRef?.trim() ?? '').set(norm(p.handle), p.tenantRef?.trim() ?? '')
  return persona => {
    const t = dir.get(norm(persona))?.tenant,
      ref = refs.get(norm(persona))
    if (!t) return undefined
    return new Set([...(ref ? [ref] : []), ...(byTenant.get(t) ?? [])])
  }
}

/** `buildOwnScopes` over recorded exchanges: the live exchange-time baseline harvest. */
export const ownScopeOfRecorded = (
  personas: ReadonlyMap<string, ResolvedPersona>,
  recorded: readonly Pick<RecordedRequestExchange, 'persona' | 'requestHeaders'>[],
): BaselineOwnScopeOf =>
  buildOwnScopes(
    personas,
    // Rebuilt per recorded exchange: the run counts label fallbacks once, on its grant seed ledger.
    buildPersonaDirectory(personas, () => {}),
    recorded.map(ex => ({
      persona: ex.persona ?? null,
      requestHeaders: ex.requestHeaders ?? null,
    })),
  )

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
