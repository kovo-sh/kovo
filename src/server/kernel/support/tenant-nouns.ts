/**
 * BL-TENANT-NOUNS-EXACT-MERGE (R3-05) — single home for each piece of tenant-scope noun vocabulary that the
 * confirmation kernel and its host hydrators previously carried as byte-identical private copies.
 * Each regex lives in exactly one existing exporter, which also avoids import cycles:
 * - `TENANT_SCOPE_PATH_NOUN_RE` in `kernel/invariants/state-witness.ts`.
 * - `TENANT_SCOPE_KEY_RE` and `tenantRouteOwnerSegRe()` in `v8-oracle-hydrate.ts`.
 * This module holds only the owner-tenant key list and its membership test. It has zero imports, so the
 * hydrator and the composite terminal can share it without an import cycle.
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
