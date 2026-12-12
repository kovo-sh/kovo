/**
 * BL-TENANT-NOUNS-EXACT-MERGE (R3-05) — single home for each piece of tenant-scope noun vocabulary that the
 * confirmation kernel and its host hydrators previously carried as byte-identical private copies.
 * Each regex lives in exactly one existing exporter, which also avoids import cycles:
 * - `TENANT_SCOPE_PATH_NOUN_RE` in `kernel/invariants/state-witness.ts`.
 * - `TENANT_SCOPE_KEY_RE` and `tenantRouteOwnerSegRe()` in `v8-oracle-hydrate.ts`.
 * This module holds the owner-tenant key list, its membership test and the one owner-field reader (BH92). It has zero
 * imports, so the hydrator and the composite terminal can share it without an import cycle.
 */

/** Ordered owner-tenant body keys, each snake_case key preceded by its underscore-free variant. */
export const OWNER_TENANT_KEYS: readonly string[] = Object.freeze([
  'ownertenantid',
  'owner_tenant_id',
  'ownerorgid',
  'owner_org_id',
  'destinationtenant',
  'destination_tenant',
  'desttenantid',
  'dest_tenant_id',
  'tenantid',
  'tenant_id',
  'tenant',
  'orgid',
  'org_id',
])

/** Case-insensitive exact membership in {@link OWNER_TENANT_KEYS}. */
export const isOwnerTenantKey = (key: string): boolean =>
  OWNER_TENANT_KEYS.includes(key.toLowerCase())

/**
 * BH92: the fingerprint of one node's owner-tenant fields (sorted lowercased `[key, value]` pairs as JSON), null without
 * a node. Every owner field of the node counts: a reader never picks one by key order.
 */
export const ownerTenantFp = (node: object | undefined): string | null =>
  node
    ? JSON.stringify(
        Object.entries(node)
          .flatMap(([k, v]) =>
            isOwnerTenantKey(k) && typeof v === 'string' && v.trim()
              ? [[k.toLowerCase(), v.trim().toLowerCase()]]
              : [],
          )
          .sort(),
      )
    : null

/**
 * BH92: an owner fingerprint's keys and the one tenant they name. Fields naming two tenants (an owner beside a pending
 * destination) name none (`''`); so do keys outside `within` (the later read's owner keys: another owner field never
 * stands in for the one an earlier read named).
 */
export function soleOwnerTenant(
  fp: string | null | undefined,
  within: readonly string[] | null,
): { keys: string[]; owner: string } {
  const pairs = (fp ? JSON.parse(fp) : []) as Array<[string, string]>,
    keys = pairs.map(p => p[0]),
    owners = new Set(pairs.map(p => p[1])),
    bound = within === null || keys.every(k => within.includes(k))
  return { keys, owner: owners.size === 1 && bound ? [...owners][0]! : '' }
}
