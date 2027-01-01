// Orders API: profiles, orders, checkout and a public document.
import type { RequestListener } from 'node:http'
import { Router, jsonBody, requestListener, sendJson, type Ctx } from './http.ts'

export interface Caller {
  id: string
  role: 'member' | 'admin'
  tenant: string
}

interface OrderRecord {
  id: string
  ownerId: string
  tenant: string
  amount: number
  privateNote: string
}

/** The app. `sessions` maps each issued bearer token to its caller. */
export function createApp(sessions: ReadonlyMap<string, Caller>): RequestListener {
  const router = new Router()
  const orders = new Map<string, OrderRecord>([
    [
      'ord_1',
      {
        ...{ id: 'ord_1', ownerId: 'user_member_a', tenant: 'tenant-a' },
        ...{ amount: 4200, privateNote: 'internal-only note' },
      },
    ],
    [
      'ord_2',
      {
        ...{ id: 'ord_2', ownerId: 'user_member_b', tenant: 'tenant-b' },
        ...{ amount: 9900, privateNote: 'another tenant note' },
      },
    ],
  ])
  const publicDoc = {
    slug: 'vendor-info',
    title: 'Vendor information',
    body: 'Publicly shareable announcement.',
  }

  /** The caller comes from the bearer token only, never from a body or query field. */
  function caller(ctx: Ctx): Caller | null {
    const header = ctx.headers.authorization
    if (!header || !header.toLowerCase().startsWith('bearer ')) return null
    return sessions.get(header.slice(7).trim()) ?? null
  }

  router.get('/health', ctx => sendJson(ctx.res, 200, { ok: true, service: 'orders-api' }))

  router.get('/api/profile', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    return sendJson(ctx.res, 200, {
      id: who.id,
      name: who.role === 'admin' ? 'Admin A' : 'Member A',
      role: who.role,
      tenant: who.tenant,
      twofa_enabled: false,
    })
  })

  router.patch('/api/profile', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    const body = jsonBody(ctx)
    return sendJson(ctx.res, 200, {
      ok: true,
      ...(typeof body.role === 'string' ? { role: body.role } : {}),
      ...(typeof body.tenant_id === 'string' ? { tenant_id: body.tenant_id } : {}),
      ...(typeof body.is_admin === 'boolean' ? { is_admin: body.is_admin } : {}),
      persisted: false,
    })
  })

  router.post('/api/2fa/verify', ctx => sendJson(ctx.res, 200, { ok: true, verified: true }))

  router.get('/api/admin/reports', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    return sendJson(ctx.res, 200, { reports: [], note: 'empty until an admin creates one' })
  })

  router.get('/api/public/docs/:id', ctx => sendJson(ctx.res, 200, publicDoc))

  router.get('/api/orders/:id', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    const order = orders.get(ctx.params.id ?? '')
    if (!order || order.ownerId !== who.id) return sendJson(ctx.res, 404, { error: 'not_found' })
    return sendJson(ctx.res, 200, { id: order.id, amount: order.amount, status: 'paid' })
  })

  router.post('/api/checkout', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    const body = jsonBody(ctx)
    const amount = typeof body.amount === 'number' ? body.amount : 0
    return sendJson(ctx.res, 200, { ok: true, amount, currency: 'USD', order: null })
  })

  router.post('/api/users', ctx => {
    const who = caller(ctx)
    if (!who) return sendJson(ctx.res, 401, { error: 'auth_required' })
    const body = jsonBody(ctx)
    return sendJson(ctx.res, 200, {
      id: 'user_new_1',
      name: String(body.name ?? 'New User'),
      role: 'member',
      tenant_id: who.tenant,
    })
  })

  return requestListener(router)
}
