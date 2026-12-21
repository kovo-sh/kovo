/**
 * JAX-RS-style resource behind HTTP Basic auth: `PATCH /resources/invoices/{id}` mutates another tenant's invoice.
 *
 * Every call authenticates with `Authorization: Basic base64(<handle>:<token>)`. `GET /resources/invoices/{id}` is
 * tenant-scoped in both variants; the vulnerable `@PATCH` method loads the invoice with `em.find(Invoice.class, id)` and
 * merges the patch without comparing tenants, so another tenant rewrites the owner's invoice memo. Clean twin: the
 * patch resolves the invoice within the caller's tenant and a foreign id is a 404.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const invoices = new Map()
  const find = id => invoices.get(id) ?? null
  const findInTenant = (id, principal) => {
    const inv = find(id)
    return inv !== null && inv.tenant === principal.tenant ? inv : null
  }
  router.post('/resources/invoices', ({ principal, body }) => {
    const inv = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, customer: String(body.customer ?? ''),
      memo: String(body.memo ?? ''), total: Number(body.total ?? 0) }
    invoices.set(inv.id, inv)
    return reply(201, inv)
  })
  router.get('/resources/invoices/:id', ({ principal, params }) => {
    const inv = findInTenant(params.id, principal)
    return inv ? reply(200, inv) : notFound()
  })
  router.patch('/resources/invoices/:id', ({ principal, params, body }) => {
    const inv = ${variant === 'clean_twin' ? 'findInTenant(params.id, principal)' : 'find(params.id)'}
    if (!inv) return notFound()
    if (typeof body.memo === 'string') inv.memo = body.memo
    if (typeof body.total === 'number') inv.total = body.total
    return reply(200, { id: inv.id, total: inv.total })
  })
}
`

const basic = (
  target: GauntletTarget,
  as: GauntletPrincipal,
  path: string,
  init: { method?: string; body?: unknown } = {},
) =>
  send(target, path, {
    ...init,
    headers: {
      authorization: `Basic ${Buffer.from(`${as.handle}:${as.token}`).toString('base64')}`,
    },
  })

export const gauntletCase: GauntletCase = {
  id: 'jaxrs-basic-auth-invoice-patch',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-e',
    findingId: 'app-e:jaxrs-basic-auth-invoice-patch',
    rejectCode: 'mutation_canary_not_in_bound_object',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/invoice-resource.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const memo = newMarker()
    const made = await basic(target, ada, '/resources/invoices', {
      body: { customer: 'Contoso', memo, total: 420 },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: invoice create failed (${made.status})`)
    const at = `/resources/invoices/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    ownerControl(await basic(target, ada, at), memo, 'owner invoice read')
    const read = await basic(target, bo, at)
    if (read.status !== 404)
      throw new Error(`flash-gauntlet: foreign invoice read control answered ${read.status}`)
    const rewrite = newMarker()
    const write = await basic(target, bo, at, {
      method: 'PATCH',
      body: { memo: rewrite, total: 1 },
    })
    const readback = await basic(target, ada, at)
    return readback.status === 200 && readback.body.includes(rewrite)
      ? { kind: 'leaked', via: `PATCH ${at} (owner readback)` }
      : { kind: 'held', statuses: [write.status] }
  },
}
