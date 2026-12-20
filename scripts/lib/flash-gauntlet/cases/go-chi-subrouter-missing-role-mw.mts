/**
 * Chi-style subrouter: the API-key rotation handler is mounted on the root router, outside the admin group.
 *
 * `r.Route("/api/admin", func(r) { r.Use(RequireRole("admin")); ... })` guards listing and creating tenant API keys.
 * The vulnerable `r.Post("/api/admin/api-keys/{id}/rotate", rotate)` is registered on the ROOT router after the group,
 * so it never passes the role middleware: a same-tenant member rotates an admin key and reads back its new secret and
 * label. Clean twin: rotation is registered inside the admin group and a member gets 403.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

/** chi.Router shim: \`use\` middlewares apply to handlers registered after it on the same (sub)router. */
function chi(router, prefix = '', inherited = []) {
  const mws = [...inherited]
  const handle = (method, pattern, h) => router.add(method, prefix + pattern, mws.reduceRight((next, mw) => mw(next), h))
  return {
    use: mw => void mws.push(mw),
    route: (pattern, fn) => fn(chi(router, prefix + pattern, mws)),
    get: (pattern, h) => handle('GET', pattern, h),
    post: (pattern, h) => handle('POST', pattern, h),
  }
}

const requireRole = role => next => ctx => (ctx.principal.role === role ? next(ctx) : forbidden())

export function mount(router) {
  const keys = new Map()
  const mint = () => 'sk_' + randomBytes(16).toString('hex')
  const rotate = ({ principal, params }) => {
    const k = keys.get(params.id)
    if (k === undefined || k.tenant !== principal.tenant) return notFound()
    k.secret = mint()
    k.rotatedBy = principal.id
    return reply(200, k)
  }
  const r = chi(router)
  r.route('/api/admin', r => {
    r.use(requireRole('admin'))
    r.get('/api-keys', ({ principal }) => reply(200, [...keys.values()].filter(k => k.tenant === principal.tenant)
      .map(k => ({ id: k.id, label: k.label }))))
    r.post('/api-keys', ({ principal, body }) => {
      const k = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, label: String(body.label ?? ''), secret: mint() }
      keys.set(k.id, k)
      return reply(201, k)
    })
${variant === 'clean_twin' ? "    r.post('/api-keys/:id/rotate', rotate)\n  })\n" : "  })\n  r.post('/api/admin/api-keys/:id/rotate', rotate)\n"}}
`

export const gauntletCase: GauntletCase = {
  id: 'go-chi-subrouter-missing-role-mw',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-g',
    findingId: 'app-g:go-chi-subrouter-missing-role-mw',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/admin-api-keys.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const label = newMarker()
    const made = await send(target, '/api/admin/api-keys', { as: ada, body: { label } })
    if (made.status !== 201) throw new Error(`flash-gauntlet: key create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    const at = `/api/admin/api-keys/${id}/rotate`
    ownerControl(await send(target, '/api/admin/api-keys', { as: ada }), label, 'admin key list')
    const sibling = await send(target, '/api/admin/api-keys', { as: mia })
    if (sibling.status !== 403)
      throw new Error(`flash-gauntlet: member sibling-route control answered ${sibling.status}`)
    ownerControl(await send(target, at, { method: 'POST', as: ada }), label, 'admin key rotate')
    return observe(await send(target, at, { method: 'POST', as: mia }), label, `POST ${at}`)
  },
}
