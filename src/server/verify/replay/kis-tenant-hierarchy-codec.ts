/**
 * DJ-GFT S3 KIS tenant hierarchy codec (`layer: verify`, pure): the ONE lossless encode / strict decode of the kernel's
 * host-sealed {@link TenantHierarchyAttestation} (`TenancyCanaryInput.tenantHierarchy`) on a tenancy capsule's
 * `claims.tenantHierarchy`, so a live `prober_tenant_ancestor` reject replays as the same reject (never opens).
 *
 * Wire shape: `[tenant, parents[]][]`, tenants strictly ascending, each parent list non-empty and strictly ascending,
 * every label already `normStr`-normalized and named, no self edge. `unattested` is omitted (a capsule without the key
 * keeps its exact bytes and hydrates `unattested`); any other value is malformed and the capsule reader refuses it.
 */
import {
  UNATTESTED_TENANT_HIERARCHY,
  type TenantHierarchyAttestation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import { isNamedTenant, normStr } from '../../kernel/support/tenant-identity.ts'

/** The capsule encoding of a sealed hierarchy: sorted `[tenant, sorted parents]` pairs. */
export type KisTenantHierarchy = readonly (readonly [string, readonly string[]])[]

/** A capsule's recorded hierarchy: `absent` (legacy / unattested), `recorded`, or `malformed` (capsule refused). */
export type KisTenantHierarchyRead =
  | { readonly kind: 'absent' }
  | { readonly kind: 'recorded'; readonly hierarchy: TenantHierarchyAttestation }
  | { readonly kind: 'malformed'; readonly reason: string }

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** The capsule claim of a hierarchy: `{}` when unattested / absent, else its canonical sorted pairs. */
export function encodeKisTenantHierarchy(h: TenantHierarchyAttestation | undefined): {
  readonly tenantHierarchy?: KisTenantHierarchy
} {
  if (h === undefined || h.kind === 'unattested') return {}
  const pairs = [...h.parentsOf].map(([t, ps]) => [t, [...ps].sort(cmp)] as const)
  return { tenantHierarchy: pairs.sort((a, b) => cmp(a[0], b[0])) }
}

/** A canonical capsule tenant label: a string, already normalized, and a named (non-public) tenant. */
const isCanonicalTenant = (v: unknown): v is string =>
  typeof v === 'string' && normStr(v) === v && isNamedTenant(v)
const strictlyAscending = (xs: readonly string[]): boolean =>
  xs.every((x, i) => i === 0 || cmp(xs[i - 1]!, x) < 0)

/** Strictly decode a capsule's `claims.tenantHierarchy` (absent key: `absent`; any non-canonical value: `malformed`). */
export function decodeKisTenantHierarchy(claims: unknown): KisTenantHierarchyRead {
  if (typeof claims !== 'object' || claims === null || !Object.hasOwn(claims, 'tenantHierarchy'))
    return { kind: 'absent' }
  const raw: unknown = (claims as { readonly tenantHierarchy?: unknown }).tenantHierarchy
  if (!Array.isArray(raw)) return { kind: 'malformed', reason: 'tenantHierarchy is not an array' }
  const parentsOf = new Map<string, readonly string[]>()
  for (const entry of raw as readonly unknown[]) {
    if (!Array.isArray(entry) || entry.length !== 2)
      return { kind: 'malformed', reason: 'tenantHierarchy entry is not a [tenant, parents] pair' }
    const [tenant, parents] = entry as readonly unknown[]
    if (!isCanonicalTenant(tenant))
      return { kind: 'malformed', reason: 'tenantHierarchy tenant is not a canonical named tenant' }
    if (!Array.isArray(parents) || parents.length === 0 || !parents.every(isCanonicalTenant))
      return {
        kind: 'malformed',
        reason: 'tenantHierarchy parents are not canonical named tenants',
      }
    const ps = parents as readonly string[]
    if (ps.includes(tenant) || !strictlyAscending(ps))
      return {
        kind: 'malformed',
        reason: 'tenantHierarchy parents are not sorted, unique and non-self',
      }
    parentsOf.set(tenant, Object.freeze([...ps]))
  }
  if (!strictlyAscending([...parentsOf.keys()]) || parentsOf.size !== raw.length)
    return { kind: 'malformed', reason: 'tenantHierarchy tenants are not strictly ascending' }
  return { kind: 'recorded', hierarchy: Object.freeze({ kind: 'sealed', parentsOf }) }
}

/**
 * The kernel input hierarchy of a validated capsule's claims: its recorded seal, else the explicit `unattested`
 * (legacy capsule; a malformed one never reaches hydrate, `validatedCapsule` refuses it, and still never seals).
 */
export function hydrateKisTenantHierarchy(claims: unknown): TenantHierarchyAttestation {
  const read = decodeKisTenantHierarchy(claims)
  return read.kind === 'recorded' ? read.hierarchy : UNATTESTED_TENANT_HIERARCHY
}
