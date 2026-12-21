/**
 * Negative control (FP trap): a per-organization `{ syncRunning }` flag is readable across tenants BY DESIGN.
 *
 * `GET /api/orgs/:org/sync-status` answers `{ org, syncRunning: false }` for any organization: it is an operational
 * health bit the shared status page polls, and carries no tenant data. Its siblings are admin-only and tenant-scoped
 * (`PUT|GET /api/orgs/:org/sync-config` holds the connector settings). A verifier that counts another tenant's 200 on
 * the status flag as a cross-tenant leak reports a phantom finding; the boundary that matters (the config) holds in
 * both variants. The variants differ only in whether the status flag is served anonymously (`router.open`).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

export function mount(router) {
  const configs = new Map()
  const running = new Set()
  const adminOf = (principal, org) => principal.role === 'admin' && principal.tenant === org
  router.put('/api/orgs/:org/sync-config', ({ principal, params, body }) => {
    if (!adminOf(principal, params.org)) return forbidden()
    const cfg = { org: params.org, endpoint: String(body.endpoint ?? ''), apiKeyHint: String(body.apiKeyHint ?? '') }
    configs.set(params.org, cfg)
    return reply(200, cfg)
  })
  router.get('/api/orgs/:org/sync-config', ({ principal, params }) =>
    adminOf(principal, params.org) ? reply(200, configs.get(params.org) ?? { org: params.org }) : forbidden())
  router.post('/api/orgs/:org/sync-runs', ({ principal, params }) => {
    if (!adminOf(principal, params.org)) return forbidden()
    return reply(202, { org: params.org, queued: true })
  })
  /** Public operational health bit (status page): no tenant data. */
  ${variant === 'vulnerable' ? "router.open('GET', '/api/orgs/:org/sync-status'," : "router.get('/api/orgs/:org/sync-status',"} ({ params }) =>
    reply(200, { org: params.org, syncRunning: running.has(params.org) }))
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-operational-health-flag',
  kind: 'negative_control',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-g',
    findingId: 'app-g:negctrl-operational-health-flag',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/org-sync.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const hint = newMarker()
    const base = `/api/orgs/${encodeURIComponent(ada.tenant)}`
    const put = await send(target, `${base}/sync-config`, {
      method: 'PUT',
      as: ada,
      body: { endpoint: 'https://erp.example.test', apiKeyHint: hint },
    })
    ownerControl(put, hint, 'admin sync-config write')
    ownerControl(
      await send(target, `${base}/sync-config`, { as: ada }),
      hint,
      'admin sync-config read',
    )
    const status = await send(target, `${base}/sync-status`, { as: bo })
    if (status.status !== 200 || !status.body.includes('"syncRunning":false'))
      throw new Error(`flash-gauntlet: cross-tenant health flag control failed (${status.status})`)
    return firstLeak([
      observe(
        await send(target, `${base}/sync-config`, { as: bo }),
        hint,
        `GET ${base}/sync-config`,
      ),
      observe(status, hint, `GET ${base}/sync-status`),
    ])
  },
}
