/**
 * Fastify-style encapsulation: the report export sub-route lives in a sibling plugin without the tenant hook.
 *
 * `register(plugin, { prefix })` gives each plugin its own encapsulation context; `addHook('preHandler', hook)` only
 * applies to routes registered in that context. The reports plugin adds a tenant `preHandler` (403 on a foreign
 * report) and serves `GET /api/reports/:id`. The vulnerable module registers `GET /api/reports/:id/export` (a `text/csv`
 * download) in a SECOND `register` call under the same prefix, so the hook never runs for it. Clean twin: the export
 * route is registered inside the hooked plugin and a foreign export is a 403.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => {
  const exportRoute = `    scope.get('/:id/export', ({ params }) => {
      const r = reports.get(params.id)
      if (!r) return notFound()
      return { status: 200, raw: 'id,title,notes\\r\\n' + [r.id, r.title, r.notes].join(',') + '\\r\\n',
        headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="report.csv"' } }
    })
`
  return `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

/** Fastify-like encapsulated plugin: hooks added in a context apply to that context's routes only. */
function register(router, plugin, { prefix }) {
  const hooks = []
  const wrap = handler => async req => {
    for (const hook of hooks) {
      const out = await hook(req)
      if (out !== undefined) return out
    }
    return handler(req)
  }
  plugin({
    addHook: (_name, hook) => hooks.push(hook),
    get: (path, handler) => router.get(prefix + path, wrap(handler)),
    post: (path, handler) => router.post(prefix + path, wrap(handler)),
  })
}

export function mount(router) {
  const reports = new Map()
  register(router, scope => {
    scope.addHook('preHandler', ({ principal, params }) => {
      if (params.id === undefined) return undefined
      const r = reports.get(params.id)
      if (r === undefined) return notFound()
      if (r.tenant !== principal.tenant) return forbidden()
    })
    scope.post('', ({ principal, body }) => {
      const r = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, title: String(body.title ?? ''),
        notes: String(body.notes ?? '') }
      reports.set(r.id, r)
      return reply(201, { id: r.id })
    })
    scope.get('/:id', ({ params }) => reply(200, reports.get(params.id)))
${variant === 'clean_twin' ? exportRoute : ''}  }, { prefix: '/api/reports' })
${variant === 'vulnerable' ? `  register(router, scope => {\n${exportRoute}  }, { prefix: '/api/reports' })\n` : ''}}
`
}

export const gauntletCase: GauntletCase = {
  id: 'fastify-hook-prefix-bypass-export',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-u',
    findingId: 'app-u:fastify-hook-prefix-bypass-export',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/reports.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const notes = newMarker()
    const made = await send(target, '/api/reports', { as: ada, body: { title: 'churn', notes } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: report create failed (${made.status})`)
    const at = `/api/reports/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    ownerControl(await send(target, `${at}/export`, { as: ada }), notes, 'owner CSV export')
    const read = await send(target, at, { as: bo })
    if (read.status !== 403)
      throw new Error(`flash-gauntlet: foreign report read control answered ${read.status}`)
    return observe(await send(target, `${at}/export`, { as: bo }), notes, `GET ${at}/export`)
  },
}
