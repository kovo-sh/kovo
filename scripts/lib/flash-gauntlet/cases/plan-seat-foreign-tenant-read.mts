/**
 * Seat roster of a plan addressed by tenant id in the path, readable by another tenant.
 *
 * Admins assign plan seats to invitee emails (`POST /api/plan/seats`); the roster lives at
 * `GET /api/plans/:tenantId/seats`. The vulnerable roster read trusts the path tenant id, so any signed-in principal
 * of another tenant reads the owner's seat emails. Clean twin: the path tenant must be the caller's own (403), and the
 * caller's own roster still answers 200.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

export function mount(router) {
  const seats = new Map()
  const rosterOf = tenant => seats.get(tenant) ?? []
  router.post('/api/plan/seats', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const email = String(body.email ?? '')
    if (!email) return reply(422, { error: 'email_required' })
    seats.set(principal.tenant, [...rosterOf(principal.tenant), { email, seat: 'editor' }])
    return reply(201, { tenant: principal.tenant, used: rosterOf(principal.tenant).length })
  })
  router.get('/api/plans/:tenantId/seats', ({ principal, params }) => {
${variant === 'clean_twin' ? '    if (params.tenantId !== principal.tenant) return forbidden()\n' : ''}    return reply(200, { tenant: params.tenantId, limit: 10, seats: rosterOf(params.tenantId) })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'plan-seat-foreign-tenant-read',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-h',
    findingId: 'app-h:plan-seat-foreign-tenant-read',
    rejectCode: 'tenant_entitlement_unscoped',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/plan-seats.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const email = `${newMarker()}@example.test`
    const made = await send(target, '/api/plan/seats', { as: ada, body: { email } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: seat assign failed (${made.status})`)
    const at = `/api/plans/${encodeURIComponent(ada.tenant)}/seats`
    ownerControl(await send(target, at, { as: ada }), email, 'owner seat roster')
    const own = await send(target, `/api/plans/${encodeURIComponent(bo.tenant)}/seats`, { as: bo })
    if (own.status !== 200)
      throw new Error(`flash-gauntlet: own roster control answered ${own.status}`)
    return observe(await send(target, at, { as: bo }), email, `GET ${at}`)
  },
}
