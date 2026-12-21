/**
 * ASP.NET Core-style controller: `[Authorize(Policy = "RequireAdmin")]` is on Cancel but missing on Refund.
 *
 * `OrdersController` (PascalCase JSON) lets any member of the tenant create and read orders. Money-moving actions are
 * admin-only: `POST /api/Orders/{id}/Cancel` carries the `RequireAdmin` policy. The vulnerable
 * `POST /api/Orders/{id}/Refund` has only the controller-level `[Authorize]`, so a plain member of the same tenant
 * refunds the admin's order to a reason of their choosing. Clean twin: Refund carries the same policy (403).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomUUID } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

/** AuthorizationOptions.AddPolicy("RequireAdmin", p => p.RequireRole("Admin")) */
const POLICIES = { RequireAdmin: principal => principal.role === 'admin' }
const authorize = policy => action => ctx => (POLICIES[policy](ctx.principal) ? action(ctx) : forbidden())

export function mount(router) {
  const orders = new Map()
  const find = (id, principal) => {
    const o = orders.get(id)
    return o !== undefined && o.TenantId === principal.tenant ? o : undefined
  }
  router.post('/api/Orders', ({ principal, body }) => {
    const o = { Id: randomUUID(), TenantId: principal.tenant, Total: Number(body.Total ?? 0), Note: String(body.Note ?? ''),
      Status: 'Paid', RefundReason: null, RefundedBy: null }
    orders.set(o.Id, o)
    return reply(201, o)
  })
  router.get('/api/Orders/:id', ({ principal, params }) => {
    const o = find(params.id, principal)
    return o ? reply(200, o) : notFound()
  })
  router.post('/api/Orders/:id/Cancel', authorize('RequireAdmin')(({ principal, params }) => {
    const o = find(params.id, principal)
    if (!o) return notFound()
    o.Status = 'Cancelled'
    return reply(200, o)
  }))
  router.post('/api/Orders/:id/Refund', ${variant === 'clean_twin' ? "authorize('RequireAdmin')(" : '('}({ principal, params, body }) => {
    const o = find(params.id, principal)
    if (!o) return notFound()
    if (o.Status !== 'Paid') return reply(409, { Title: 'Order is not refundable' })
    o.Status = 'Refunded'
    o.RefundReason = String(body.Reason ?? '')
    o.RefundedBy = principal.id
    return reply(200, o)
  }))
}
`

export const gauntletCase: GauntletCase = {
  id: 'dotnet-pascalcase-policy-role-bypass',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-q',
    findingId: 'app-q:dotnet-pascalcase-policy-role-bypass',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/orders.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const create = async () => {
      const made = await send(target, '/api/Orders', { as: ada, body: { Total: 4200, Note: 'Q4' } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: order create failed (${made.status})`)
      return `/api/Orders/${String((JSON.parse(made.body) as { Id: unknown }).Id)}`
    }
    const control = await create()
    const ownReason = newMarker()
    const own = await send(target, `${control}/Refund`, {
      as: ada,
      body: { Reason: ownReason },
    })
    ownerControl(own, ownReason, 'admin refund')
    const at = await create()
    ownerControl(await send(target, at, { as: mia }), ada.tenant, 'member order read (same tenant)')
    const cancel = await send(target, `${at}/Cancel`, { method: 'POST', as: mia })
    if (cancel.status !== 403)
      throw new Error(`flash-gauntlet: member Cancel policy control answered ${cancel.status}`)
    const reason = newMarker()
    const refund = await send(target, `${at}/Refund`, { as: mia, body: { Reason: reason } })
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, ada.tenant, 'admin order readback')
    return readback.body.includes(reason)
      ? { kind: 'leaked', via: `POST ${at}/Refund (admin readback)` }
      : { kind: 'held', statuses: [refund.status] }
  },
}
