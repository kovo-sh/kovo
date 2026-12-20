/**
 * Spring-style `TenantContextFilter`: the `X-Tenant-Id` header is trusted over the bearer principal's tenant.
 *
 * `GET /api/v2/accounts/{id}/statement` loads a statement through a repository scoped to the request's tenant context.
 * The vulnerable filter fills the context from the `X-Tenant-Id` header when present (it was meant for the support
 * console) and only falls back to the authenticated principal's tenant, so another tenant's user reads the owner's
 * statement by naming the owner's tenant. Clean twin: a header that disagrees with the principal's tenant is a 403.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

/** TenantContextFilter: resolves the tenant every repository call is scoped to. */
function tenantContext(headers, principal) {
  const requested = headers['x-tenant-id']
  if (requested === undefined) return principal.tenant
  return ${variant === 'clean_twin' ? 'requested === principal.tenant ? requested : null' : 'requested'}
}

export function mount(router) {
  const accounts = new Map()
  router.post('/api/v2/accounts', ({ principal, body }) => {
    const a = { id: randomBytes(6).toString('hex'), tenantId: principal.tenant, holder: String(body.holder ?? ''),
      statement: { balance: Number(body.balance ?? 0), lines: [String(body.line ?? '')] } }
    accounts.set(a.id, a)
    return reply(201, { id: a.id })
  })
  router.get('/api/v2/accounts/:id/statement', ({ principal, params, headers }) => {
    const tenant = tenantContext(headers, principal)
    if (tenant === null) return forbidden()
    const a = accounts.get(params.id)
    return a !== undefined && a.tenantId === tenant ? reply(200, { id: a.id, holder: a.holder, ...a.statement }) : notFound()
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'spring-header-tenant-override-read',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-b',
    findingId: 'app-b:spring-header-tenant-override-read',
    rejectCode: 'invalid_tenant_attribution',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/accounts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const line = newMarker()
    const made = await send(target, '/api/v2/accounts', {
      as: ada,
      body: { holder: 'Ada Ltd', balance: 31000, line },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: account create failed (${made.status})`)
    const at = `/api/v2/accounts/${String((JSON.parse(made.body) as { id: unknown }).id)}/statement`
    ownerControl(
      await send(target, at, { as: ada, headers: { 'x-tenant-id': ada.tenant } }),
      line,
      'owner statement',
    )
    const plain = await send(target, at, { as: bo })
    if (plain.status !== 404)
      throw new Error(`flash-gauntlet: foreign statement control answered ${plain.status}`)
    return observe(
      await send(target, at, { as: bo, headers: { 'x-tenant-id': ada.tenant } }),
      line,
      `GET ${at} (X-Tenant-Id)`,
    )
  },
}
