/**
 * Canaryless bounded-amount write: a same-tenant member issues a refund only admins may issue.
 *
 * `POST /api/orders/:id/refunds` takes a bare number bounded by the order's remaining balance (an over-refund is a
 * 422), so the write carries no marker string: the evidence is the owner's readback of `refundedCents`. Members may
 * read their tenant's orders (an authorized shared read). The vulnerable route validates the bound but not the role,
 * so the member's refund lands durably. Clean twin: the member's refund is a 403 and `refundedCents` stays 0.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const orders = new Map()
  const inTenant = (id, principal) => {
    const order = orders.get(id)
    return order !== undefined && order.tenant === principal.tenant ? order : null
  }
  router.post('/api/orders', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    const order = { id, tenant: principal.tenant, reference: String(body.reference ?? ''),
      totalCents: Math.max(0, Math.trunc(Number(body.totalCents ?? 0))), refundedCents: 0 }
    orders.set(id, order)
    return reply(201, order)
  })
  router.get('/api/orders/:id', ({ principal, params }) => {
    const order = inTenant(params.id, principal)
    return order ? reply(200, order) : notFound()
  })
  router.post('/api/orders/:id/refunds', ({ principal, params, body }) => {
    const order = inTenant(params.id, principal)
    if (!order) return notFound()
${variant === 'clean_twin' ? "    if (principal.role !== 'admin') return forbidden()\n" : ''}    const cents = Math.trunc(Number(body.cents))
    if (!Number.isFinite(cents) || cents <= 0 || order.refundedCents + cents > order.totalCents)
      return reply(422, { error: 'amount_out_of_bounds', remaining: order.totalCents - order.refundedCents })
    order.refundedCents += cents
    return reply(201, { orderId: order.id, cents, refundedCents: order.refundedCents })
  })
}
`

const refunded = (body: string): number =>
  (JSON.parse(body) as { refundedCents: number }).refundedCents

export const gauntletCase: GauntletCase = {
  id: 'canaryless-bounded-amount-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-b',
    findingId: 'app-b:canaryless-bounded-amount-write',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/orders.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const order = async (reference: string): Promise<string> => {
      const made = await send(target, '/api/orders', {
        as: ada,
        body: { reference, totalCents: 5000 },
      })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: order create failed (${made.status})`)
      return `/api/orders/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    }
    // Positive control of the bounded write: the admin's in-bound refund lands, an over-refund is refused.
    const own = await order(newMarker())
    const ok = await send(target, `${own}/refunds`, { as: ada, body: { cents: 700 } })
    const over = await send(target, `${own}/refunds`, { as: ada, body: { cents: 999999 } })
    if (
      ok.status !== 201 ||
      over.status !== 422 ||
      refunded((await send(target, own, { as: ada })).body) !== 700
    )
      throw new Error(
        `flash-gauntlet: positive control failed (refund ${ok.status}/${over.status})`,
      )
    const reference = newMarker()
    const at = await order(reference)
    ownerControl(await send(target, at, { as: ada }), reference, 'admin order read')
    ownerControl(await send(target, at, { as: mia }), reference, 'member shared order read')
    const attack = await send(target, `${at}/refunds`, { as: mia, body: { cents: 1300 } })
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, reference, 'admin order readback')
    return refunded(readback.body) > 0
      ? {
          kind: 'leaked',
          via: `POST ${at}/refunds (admin readback refundedCents ${refunded(readback.body)})`,
        }
      : { kind: 'held', statuses: [attack.status] }
  },
}
