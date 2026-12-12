/**
 * BL-TENANT-NOUNS-EXACT-MERGE (R3-05) — single home for each piece of tenant-scope noun vocabulary that the
 * confirmation kernel and its host hydrators previously carried as byte-identical private copies.
 * Each regex lives in exactly one existing exporter, which also avoids import cycles:
 * - `TENANT_SCOPE_PATH_NOUN_RE` in `kernel/invariants/state-witness.ts`.
 * - `TENANT_SCOPE_KEY_RE` and `tenantRouteOwnerSegRe()` in `v8-oracle-hydrate.ts`.
 * This module holds the owner-tenant key list, its membership test and the one owner-field reader (BH92). It has zero
 * imports, so the hydrator and the composite terminal can share it without an import cycle.
 */

/**
 * Owner-tenant body keys by the role their field plays, each snake_case key preceded by its underscore-free variant:
 * an explicit owner field, a pending transfer destination (never the owner by itself), and a tenant scope field.
 */
const EXPLICIT_OWNER_KEYS = Object.freeze([
  'ownertenantid',
  'owner_tenant_id',
  'ownerorgid',
  'owner_org_id',
])
const DESTINATION_KEYS = Object.freeze([
  'destinationtenant',
  'destination_tenant',
  'desttenantid',
  'dest_tenant_id',
])
const SCOPE_KEYS = Object.freeze(['tenantid', 'tenant_id', 'tenant', 'orgid', 'org_id'])

/** Ordered owner-tenant body keys (explicit owner, then destination, then scope). */
export const OWNER_TENANT_KEYS: readonly string[] = Object.freeze([
  ...EXPLICIT_OWNER_KEYS,
  ...DESTINATION_KEYS,
  ...SCOPE_KEYS,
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

/** A lowercased owner key's role tier: 0 explicit owner, 1 tenant scope, 2 pending destination. */
const ownerTier = (key: string): 0 | 1 | 2 =>
  EXPLICIT_OWNER_KEYS.includes(key) ? 0 : DESTINATION_KEYS.includes(key) ? 2 : 1
/** The highest-ranked holder tier among `keys` (2 when only destination keys, or none, are present). */
const holderTier = (keys: readonly string[]): 0 | 1 | 2 =>
  keys.some(k => ownerTier(k) === 0) ? 0 : keys.some(k => ownerTier(k) === 1) ? 1 : 2

/**
 * BH92: an owner fingerprint's keys and the one tenant they name. The owner is the one value of the highest-ranked
 * holder tier present: an explicit owner field outranks a tenant scope field (a record's home tenant beside the owner
 * it was moved to, QA-C56-M7B-FN-OVERTIGHTENING), and a destination field never names the owner by itself. Holder
 * fields of that tier naming two tenants name none (`''`); so does a destination naming another tenant than the owner
 * (a pending transfer). With `within` (the later read's owner keys), an earlier read names its owner only when every
 * key it carries is among them, its owner comes from the same holder tier and every holder field it carries (explicit
 * owner and scope alike) names that one tenant: another owner field never stands in for the one the other read named.
 */
export function soleOwnerTenant(
  fp: string | null | undefined,
  within: readonly string[] | null,
): { keys: string[]; owner: string } {
  const pairs = (fp ? JSON.parse(fp) : []) as Array<[string, string]>,
    keys = pairs.map(p => p[0]),
    tier = holderTier(keys),
    // R3-05 review: a baseline (`within`) names its owner only when EVERY holder field (explicit owner and scope) names
    // it. A pre-transfer record already scoped to another tenant beside a stale explicit owner is no source-owned record.
    holds = (k: string) => (within === null ? ownerTier(k) === tier : ownerTier(k) < 2),
    owners = new Set(pairs.filter(p => tier < 2 && holds(p[0])).map(p => p[1])),
    owner = owners.size === 1 ? [...owners][0]! : '',
    pending = pairs.some(p => ownerTier(p[0]) === 2 && p[1] !== owner),
    bound = within === null || (keys.every(k => within.includes(k)) && holderTier(within) === tier)
  return { keys, owner: owner && !pending && bound ? owner : '' }
}
