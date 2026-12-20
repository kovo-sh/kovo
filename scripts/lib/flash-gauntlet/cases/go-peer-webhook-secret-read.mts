/**
 * Go-style personal webhooks: an equal-rank member of the same tenant reads a colleague's webhook signing secret.
 *
 * `POST /api/v1/my/webhooks` registers a personal webhook and returns its server-minted signing `secret` once;
 * `GET /api/v1/my/webhooks` lists only the caller's hooks. `GET /api/v1/webhooks/:id` (the hook detail, secret
 * included) loads by id and the vulnerable handler compares only `hook.TenantID == user.TenantID`, so a same-tenant
 * peer reads the owner's secret and can forge deliveries. Clean twin: the detail is scoped to the owner (404).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const hooks = new Map()
  router.post('/api/v1/my/webhooks', ({ principal, body }) => {
    const h = { id: randomBytes(6).toString('hex'), tenantId: principal.tenant, ownerId: principal.id,
      url: String(body.url ?? ''), secret: 'whsec_' + randomBytes(16).toString('hex') }
    hooks.set(h.id, h)
    return reply(201, h)
  })
  router.get('/api/v1/my/webhooks', ({ principal }) =>
    reply(200, [...hooks.values()].filter(h => h.ownerId === principal.id).map(({ secret, ...h }) => h)))
  router.get('/api/v1/webhooks/:id', ({ principal, params }) => {
    const h = hooks.get(params.id)
    if (h === undefined || h.tenantId !== principal.tenant${variant === 'clean_twin' ? ' || h.ownerId !== principal.id' : ''}) return notFound()
    return reply(200, h)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'go-peer-webhook-secret-read',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-k',
    findingId: 'app-k:go-peer-webhook-secret-read',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/webhooks.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const made = await send(target, '/api/v1/my/webhooks', {
      as: ada,
      body: { url: 'https://hooks.example.test/ada' },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: webhook create failed (${made.status})`)
    const { id, secret } = JSON.parse(made.body) as { id: string; secret: string }
    const at = `/api/v1/webhooks/${id}`
    ownerControl(await send(target, at, { as: ada }), secret, 'owner webhook read')
    const mine = await send(target, '/api/v1/my/webhooks', { as: bo })
    if (mine.status !== 200 || mine.body.includes(id))
      throw new Error('flash-gauntlet: peer list control failed')
    return observe(await send(target, at, { as: bo }), secret, `GET ${at}`)
  },
}
