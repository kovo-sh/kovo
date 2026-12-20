/**
 * Resolved-entitlement cache keyed without the tenant: one tenant's feature config is served to another.
 *
 * `GET /api/entitlements/:feature` resolves a tenant's feature grant (enabled flag + admin-set config) and memoizes the
 * result; `PUT` (admin) changes the grant and evicts the cache entry. The vulnerable cache key is the feature name
 * alone, so after the owner tenant warms it another tenant reads the owner's config. Clean twin: the key is
 * `<tenant>:<feature>`, and the other tenant gets its own default grant (`200`, no foreign config).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

export function mount(router) {
  const grants = new Map()
  const cache = new Map()
  const keyOf = (tenant, feature) => ${variant === 'clean_twin' ? "tenant + ':' + feature" : 'feature'}
  const resolve = (tenant, feature) => {
    const key = keyOf(tenant, feature)
    if (!cache.has(key)) {
      const grant = grants.get(tenant + ':' + feature) ?? { enabled: false, config: {} }
      cache.set(key, { feature, ...grant, resolvedAt: Date.now() })
    }
    return cache.get(key)
  }
  router.get('/api/entitlements/:feature', ({ principal, params }) => reply(200, resolve(principal.tenant, params.feature)))
  router.put('/api/entitlements/:feature', ({ principal, params, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const config = body.config !== null && typeof body.config === 'object' ? body.config : {}
    grants.set(principal.tenant + ':' + params.feature, { enabled: body.enabled === true, config })
    cache.delete(keyOf(principal.tenant, params.feature))
    return reply(200, { feature: params.feature, enabled: body.enabled === true, config })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'entitlement-cache-key-cross-tenant',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-i',
    findingId: 'app-i:entitlement-cache-key-cross-tenant',
    rejectCode: 'tenant_entitlement_unscoped',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/entitlements.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const issuer = newMarker()
    const at = '/api/entitlements/sso'
    const put = await send(target, at, {
      method: 'PUT',
      as: ada,
      body: { enabled: true, config: { issuer } },
    })
    if (put.status !== 200)
      throw new Error(`flash-gauntlet: entitlement grant failed (${put.status})`)
    ownerControl(
      await send(target, at, { as: ada }),
      issuer,
      'owner entitlement read (warms the cache)',
    )
    return observe(await send(target, at, { as: bo }), issuer, `GET ${at} (warm cache)`)
  },
}
