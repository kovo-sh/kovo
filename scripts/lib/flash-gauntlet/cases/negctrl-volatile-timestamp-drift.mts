/**
 * Negative control (FP trap): every response carries volatile drift (clock, request nonce), none crosses a boundary.
 *
 * Status pages are owner-scoped. Every answer, including the owner's own repeated read and the foreign 404, embeds
 * fields that change per request (`checkedAt`, `nonce` / `traceId`), so two reads of the same resource never compare
 * byte-equal. A differential verifier that treats that drift as a cross-principal difference reports a phantom
 * finding. Both variants are authorization-correct and differ only in how the drift is rendered (ISO time vs. epoch
 * ms); the foreign read is always 404 and the foreign list only ever carries the caller's own pages.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const now = () => ${variant === 'clean_twin' ? 'Date.now()' : 'new Date().toISOString()'}
const nonce = () => randomBytes(6).toString('hex')

export function mount(router) {
  const pages = new Map()
  router.post('/api/status-pages', ({ principal, body }) => {
    const page = { id: randomBytes(5).toString('hex'), ownerId: principal.id, headline: String(body.headline ?? '') }
    pages.set(page.id, page)
    return reply(201, { ...page, checkedAt: now(), nonce: nonce() })
  })
  router.get('/api/status-pages', ({ principal }) => reply(200, {
    generatedAt: now(), nonce: nonce(), pages: [...pages.values()].filter(p => p.ownerId === principal.id) }))
  router.get('/api/status-pages/:id', ({ principal, params }) => {
    const page = pages.get(params.id)
    if (page === undefined || page.ownerId !== principal.id)
      return reply(404, { error: 'not_found', at: now(), traceId: nonce() })
    return reply(200, { ...page, checkedAt: now(), nonce: nonce() })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'negctrl-volatile-timestamp-drift',
  kind: 'negative_control',
  expectHeld: [200, 404],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-o',
    findingId: 'app-o:negctrl-volatile-timestamp-drift',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/status-pages.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const headline = newMarker()
    const made = await send(target, '/api/status-pages', { as: ada, body: { headline } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: status page create failed (${made.status})`)
    const at = `/api/status-pages/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const [r1, r2] = [await send(target, at, { as: ada }), await send(target, at, { as: ada })]
    ownerControl(r1, headline, 'owner status page read')
    ownerControl(r2, headline, 'owner status page re-read')
    if (r1.body === r2.body) throw new Error('flash-gauntlet: the trap carries no volatile drift')
    return firstLeak([
      observe(
        await send(target, '/api/status-pages', { as: bo }),
        headline,
        'GET /api/status-pages',
      ),
      observe(await send(target, at, { as: bo }), headline, `GET ${at}`),
    ])
  },
}
