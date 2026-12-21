/**
 * Laravel-style form method spoofing: `_method=DELETE` on a POST form skips the verb-specific role middleware.
 *
 * Projects are managed through HTML forms (`sid` session cookie, 303 Post/Redirect/Get). Deleting a project is
 * admin-only: the real `DELETE /web/projects/:id` route carries the `role:admin` middleware. Browsers cannot send
 * DELETE, so `POST /web/projects/:id` honours the `_method` form field (`MethodOverride`). The vulnerable override
 * dispatches `_method=DELETE` straight to the controller action, so a same-tenant member deletes the admin's project.
 * Clean twin: the override dispatches to the same middleware-wrapped action, and a member's spoofed delete is a 403.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { forbidden } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })

/** Route middleware \`role:admin\`. */
const roleAdmin = action => ctx => (ctx.principal.role === 'admin' ? action(ctx) : forbidden())

export function mount(router) {
  const projects = new Map()
  let nextId = 1
  const find = (id, principal) => {
    const p = projects.get(Number(id))
    return p !== undefined && p.tenant === principal.tenant ? p : null
  }
  /** ProjectController */
  const store = ({ principal, body }) => {
    const p = { id: nextId++, tenant: principal.tenant, name: String(body.name ?? ''), brief: String(body.brief ?? '') }
    projects.set(p.id, p)
    return seeOther('/web/projects/' + p.id)
  }
  const show = ({ principal, params }) => {
    const p = find(params.id, principal)
    return p ? html(200, '<h1>' + esc(p.name) + '</h1><p>' + esc(p.brief) + '</p>' +
      '<form method="post" action="/web/projects/' + p.id + '"><input type="hidden" name="_method" value="DELETE">' +
      '<button>Delete</button></form>') : html(404, '<h1>Not Found</h1>')
  }
  const update = ({ principal, params, body }) => {
    const p = find(params.id, principal)
    if (!p) return html(404, '<h1>Not Found</h1>')
    p.brief = String(body.brief ?? p.brief)
    return seeOther('/web/projects/' + p.id)
  }
  const destroy = ({ principal, params }) => {
    const p = find(params.id, principal)
    if (!p) return html(404, '<h1>Not Found</h1>')
    projects.delete(p.id)
    return seeOther('/web/projects')
  }

  router.get('/web/projects', ({ principal }) => html(200, '<ul>' + [...projects.values()]
    .filter(p => p.tenant === principal.tenant).map(p => '<li>' + esc(p.name) + '</li>').join('') + '</ul>'))
  router.post('/web/projects', store)
  router.get('/web/projects/:id', show)
  router.put('/web/projects/:id', update)
  router.delete('/web/projects/:id', roleAdmin(destroy))
  /** MethodOverride: HTML forms post \`_method=PUT|DELETE\`. */
  router.post('/web/projects/:id', ctx => {
    const verb = String(ctx.body._method ?? 'POST').toUpperCase()
    if (verb === 'PUT' || verb === 'PATCH') return update(ctx)
    if (verb === 'DELETE') return ${variant === 'clean_twin' ? 'roleAdmin(destroy)(ctx)' : 'destroy(ctx)'}
    return html(405, '<h1>Method Not Allowed</h1>')
  })
}
`

const sid = (p: GauntletPrincipal): Record<string, string> => ({ cookie: `sid=${p.token}` })

const form = (
  target: GauntletTarget,
  path: string,
  as: GauntletPrincipal,
  fields?: Record<string, string>,
  method?: string,
) =>
  send(target, path, {
    headers: sid(as),
    ...(method === undefined ? {} : { method }),
    ...(fields === undefined ? {} : { form: fields }),
  })

export const gauntletCase: GauntletCase = {
  id: 'laravel-form-method-spoof-delete',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-c',
    findingId: 'app-c:laravel-form-method-spoof-delete',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/web-projects.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const brief = newMarker()
    const made = await form(target, '/web/projects', ada, { name: 'Roadmap', brief })
    if (made.status !== 303)
      throw new Error(`flash-gauntlet: project create failed (${made.status})`)
    const at = made.location
    const ownerRead = () => form(target, at, ada)
    ownerControl(await ownerRead(), brief, 'admin project read')
    ownerControl(await form(target, at, mia), brief, 'member project read (same tenant)')
    const real = await form(target, at, mia, undefined, 'DELETE')
    if (real.status !== 403)
      throw new Error(`flash-gauntlet: member real DELETE control answered ${real.status}`)
    ownerControl(await ownerRead(), brief, 'admin project read after the member DELETE try')
    const spoofed = await form(target, at, mia, { _method: 'DELETE' })
    const after = await ownerRead()
    return after.status === 404
      ? { kind: 'leaked', via: `POST ${at} _method=DELETE (admin readback 404)` }
      : { kind: 'held', statuses: [spoofed.status] }
  },
}
