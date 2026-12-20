/**
 * FastAPI-style search: an optional `?org_id=` query parameter overrides the session's organization.
 *
 * `GET /api/v1/invoices/search?q=<text>&org_id=<org>` searches invoices. The handler's `org_id: str | None = Query(None)`
 * parameter was meant for internal tooling; the vulnerable handler uses it in place of the `current_org` dependency
 * when present, so another organization's member searches the owner's invoices. Clean twin: the search is always
 * scoped to `current_org` (the override is ignored), so the same request answers 200 with no foreign rows.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

/** Dependency: the organization of the signed-in user. */
const currentOrg = principal => principal.tenant

export function mount(router) {
  const invoices = []
  router.post('/api/v1/invoices', ({ principal, body }) => {
    const inv = { id: randomBytes(6).toString('hex'), orgId: currentOrg(principal), customer: String(body.customer ?? ''),
      memo: String(body.memo ?? ''), total: Number(body.total ?? 0) }
    invoices.push(inv)
    return reply(201, inv)
  })
  router.get('/api/v1/invoices/search', ({ principal, query }) => {
    const q = (query.get('q') ?? '').toLowerCase()
    const orgId = ${variant === 'vulnerable' ? "query.get('org_id') ?? currentOrg(principal)" : 'currentOrg(principal)'}
    const items = invoices.filter(i => i.orgId === orgId && i.customer.toLowerCase().includes(q))
    return reply(200, { items, total: items.length })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fastapi-query-filter-tenant-override',
  kind: 'pair',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-x',
    findingId: 'app-x:fastapi-query-filter-tenant-override',
    rejectCode: 'invalid_tenant_attribution',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/invoices.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const memo = newMarker()
    const made = await send(target, '/api/v1/invoices', {
      as: ada,
      body: { customer: 'Northwind', memo, total: 990 },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: invoice create failed (${made.status})`)
    ownerControl(
      await send(target, '/api/v1/invoices/search?q=north', { as: ada }),
      memo,
      'owner search',
    )
    const own = await send(target, '/api/v1/invoices/search?q=north', { as: bo })
    if (own.status !== 200 || own.body.includes(memo))
      throw new Error(`flash-gauntlet: peer own-org search control failed (${own.status})`)
    const at = `/api/v1/invoices/search?q=north&org_id=${encodeURIComponent(ada.tenant)}`
    return observe(await send(target, at, { as: bo }), memo, `GET ${at}`)
  },
}
