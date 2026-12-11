/**
 * BL-TENANT-NOUNS-EXACT-MERGE (R3-05) — the ONE home for the tenant-scope noun vocabulary that the
 * confirmation kernel and its host hydrators previously each carried as byte-identical private copies
 * (`composite-terminal.ts`, `v8-oracle-hydrate.ts`, `kernel/support/conversion-guards.ts`,
 * `kernel/invariants/state-witness.ts`). Exact-copy merge: every pattern and key list below is
 * semantically identical to the copies it replaced, so no verdict changes.
 *
 * Statefulness: the non-global regexes are safe for `.test()`. The global route-owner matcher is exposed
 * only as a factory returning a fresh literal, so no caller can observe another caller's `lastIndex`.
 *
 * Zero imports, synchronous, no module-level mutable state.
 */

/** Exact path segment naming a tenant-scope collection (`tenants`, `orgs`, `workspaces`, ...). */
export const TENANT_SCOPE_PATH_NOUN_RE =
  /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/

/** Case-insensitive substring test for a query/body key naming a tenant-scope dimension. */
export const TENANT_SCOPE_KEY_RE =
  /tenant|org|organi[sz]ation|workspace|account|merchant|compan(?:y|ies)|team|customer|realm|owner|group|partner|client|domain/i

/** Fresh global matcher for `<tenant-noun>/<owner-id>` route segments; capture group 1 is the owner id. */
export const tenantRouteOwnerSegRe = (): RegExp =>
  /(?:^|\/)(?:tenants?|orgs?|organizations?|workspaces?|accounts?|merchants?)\/([a-z0-9][a-z0-9._-]{1,63})(?:\/|$)/gi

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
