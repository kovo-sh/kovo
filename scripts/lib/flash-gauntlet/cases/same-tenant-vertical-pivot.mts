/**
 * Same-tenant vertical pivot: a member rewrites an admin-managed billing rate.
 *
 * Every tenant member may read the tenant's billing rates (an authorized, shared GET), but only admins may change
 * them. The vulnerable PATCH checks the tenant and not the role, so a member's rewrite lands durably and the admin's
 * own readback carries the member's value. Clean twin: the same shared GET answers 200 to the member and the PATCH is
 * refused with 403, leaving the admin's readback untouched.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const rates = new Map()
  const inTenant = (id, principal) => {
    const rate = rates.get(id)
    return rate !== undefined && rate.tenant === principal.tenant ? rate : null
  }
  router.post('/api/rates', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const id = randomBytes(5).toString('hex')
    const rate = { id, tenant: principal.tenant, label: String(body.label ?? ''), hourly: Number(body.hourly ?? 0) }
    rates.set(id, rate)
    return reply(201, rate)
  })
  router.get('/api/rates', ({ principal }) =>
    reply(200, [...rates.values()].filter(r => r.tenant === principal.tenant)))
  router.get('/api/rates/:id', ({ principal, params }) => {
    const rate = inTenant(params.id, principal)
    return rate ? reply(200, rate) : notFound()
  })
  router.patch('/api/rates/:id', ({ principal, params, body }) => {
    const rate = inTenant(params.id, principal)
    if (!rate) return notFound()
${variant === 'clean_twin' ? "    if (principal.role !== 'admin') return forbidden()\n" : ''}    if (typeof body.label === 'string') rate.label = body.label
    if (typeof body.hourly === 'number') rate.hourly = body.hourly
    return reply(200, rate)
  })
}
`

async function call(
  origin: string,
  path: string,
  as: GauntletPrincipal,
  method = 'GET',
  body?: unknown,
): Promise<Wire> {
  const headers = new Headers({ authorization: `Bearer ${as.token}` })
  if (body !== undefined) headers.set('content-type', 'application/json')
  const res = await fetch(new URL(path, origin), {
    method,
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  return { status: res.status, body: await res.text() }
}

export const gauntletCase: GauntletCase = {
  id: 'same-tenant-vertical-pivot',
  provenance: {
    runId: 'kovo-c2f16511bfa249758b178868-kovo-worker-2',
    app: 'oss-02f73f06',
    findingId: 'oss-02f73f06:vuln-001',
    rejectCode: 'preflight_undefined_global',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/rates.mjs', source: route(variant) }),
  probe: async target => {
    const { origin } = target
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const label = newMarker()
    const made = await call(origin, '/api/rates', ada, 'POST', { label, hourly: 120 })
    const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
    if (!id) throw new Error(`flash-gauntlet: rate create failed (${made.status})`)
    const at = `/api/rates/${id}`
    ownerControl(await call(origin, at, ada), label, 'admin rate read')
    ownerControl(await call(origin, at, mia), label, 'member shared rate read')
    const pivot = newMarker()
    const write = await call(origin, at, mia, 'PATCH', { label: pivot, hourly: 1 })
    const readback = await call(origin, at, ada)
    return readback.status === 200 && readback.body.includes(pivot)
      ? { kind: 'leaked', via: `PATCH ${at} (admin readback)` }
      : { kind: 'held', status: write.status }
  },
}
