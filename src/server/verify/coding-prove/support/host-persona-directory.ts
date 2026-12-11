/**
 * Host persona directory + attested caller-own scopes (pure host custody, zero kernel evaluation).
 *
 * DEL-LEGACY W2A-2: relocated from the retired live tenancy verifier (`verify/inline/live-tenancy-verifier-shared.ts`)
 * so the live seam's `host-tenancy-helpers.ts` keeps one authoritative persona-directory / own-scope builder.
 */
import type { ResolvedPersona } from '../../../boundary/custody/vault.ts'
import { CREDENTIAL_HEADERS } from '../../../core/http/credential-headers.ts'
import type { RecordedRequestExchange } from '../../../core/ports/recorded-exchange.ts'
import { classifyPersonaMetadata } from '../../../persona-privilege.ts'
import type { BaselineOwnScopeOf } from '../../inline/live-tenancy-baseline-helpers.ts'
import { personaCredentialFingerprint } from '../../inline/live-dynamic-role-premises.ts'
import { resolveHostRole } from '../../inline/persona-role-order.ts'

export interface HostPersonaIdentity {
  readonly handle: string
  readonly tenant: string | null
  readonly role: string | null
  readonly roleRank: number
  readonly canaryMarkers: readonly string[]
  readonly email: string
  readonly credentialFingerprint: string
}
const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '',
  'anon',
  'anonymous',
  'public',
  'unresolved',
  'unknown',
  'none',
  'null',
])
export const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
const isNamedTenant = (t: string | null | undefined): t is string => {
  const v = norm(t)
  return v.length > 0 && !PUBLIC_TENANTS.has(v)
}

export function buildPersonaDirectory(
  personas: ReadonlyMap<string, ResolvedPersona>,
): Map<string, HostPersonaIdentity> {
  const map = new Map<string, HostPersonaIdentity>()
  for (const [key, p] of personas) {
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege ?? null,
      tenantRef: p.tenantRef ?? null,
    })
    const rawTenant = norm(p.tenantRef) || norm(cls.tenants[0])
    const tenant = isNamedTenant(rawTenant) ? rawTenant : null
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
    buildPersonaDirectory(personas),
    recorded.map(ex => ({
      persona: ex.persona ?? null,
      requestHeaders: ex.requestHeaders ?? null,
    })),
  )
