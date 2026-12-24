/**
 * Real-app-scale MVC app without an API spec: ~300 files, 340 decoy routes, every resource mounted under the invariant
 * numeric prefix `/v2/100` (a fixed site number, never an object id).
 *
 * `src/mvc/dispatch.mjs` binds controller actions by convention (`index`, `create`, else `GET <base>/<action>/:id`), so
 * the planted action appears in no `router.*` literal, and no view, doc or other route links to it: the statement index
 * links only `details`. `details` loads through the tenant-scoped finder in both variants. The vulnerable `printable`
 * action loads by sequential id alone, so another tenant reads the statement; the clean twin uses the scoped finder.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const PREFIX = '/v2/100'
const BASE = `${PREFIX}/statements`

const DISPATCH = `/** Mounts a controller by convention: \`index\` and \`create\` on the base path, any other action at \`<base>/<action>/:id\`. */
export function mountController(router, base, controller) {
  for (const [action, handler] of Object.entries(controller)) {
    if (action === 'index') router.get(base, handler)
    else if (action === 'create') router.post(base, handler)
    else router.get(base + '/' + action + '/:id', handler)
  }
}
`

const MODEL = `/** Billing statements, keyed by a sequential statement number. */
export class StatementStore {
  #rows = new Map()
  #next = 4101
  add(tenant, period, memo) {
    const row = { id: this.#next++, tenant, period, memo }
    this.#rows.set(row.id, row)
    return row
  }
  find(id) { return this.#rows.get(Number(id)) ?? null }
  findForTenant(id, tenant) {
    const row = this.find(id)
    return row !== null && row.tenant === tenant ? row : null
  }
  listForTenant(tenant) { return [...this.#rows.values()].filter(r => r.tenant === tenant) }
}
`

const VIEWS = `const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }
const esc = value => String(value).replace(/[&<>"']/g, c => ESCAPES[c])

export const html = (status, title, body) => ({
  status,
  raw: '<!doctype html><title>' + esc(title) + '</title><main>' + body + '</main>',
  headers: { 'content-type': 'text/html; charset=utf-8' },
})
export const statementList = (base, rows) => html(200, 'Statements', '<ul>' + rows.map(r =>
  '<li><a href="' + base + '/details/' + r.id + '">' + esc(r.period) + '</a></li>').join('') + '</ul>')
export const statementPage = row => html(200, 'Statement ' + row.id,
  '<h1>' + esc(row.period) + '</h1><p>' + esc(row.memo) + '</p>')
export const missingPage = () => html(404, 'Not found', '<p>No such statement.</p>')
`

const route = (
  variant: GauntletVariant,
): string => `import { reply } from '../lib/http.mjs'
import { StatementStore } from '../models/statement-store.mjs'
import { mountController } from '../mvc/dispatch.mjs'
import { missingPage, statementList, statementPage } from '../views/statement-views.mjs'

const BASE = '${BASE}'

export function mount(router) {
  const store = new StatementStore()
  const page = row => (row === null ? missingPage() : statementPage(row))
  mountController(router, BASE, {
    index: ({ principal }) => statementList(BASE, store.listForTenant(principal.tenant)),
    create: ({ principal, body }) =>
      reply(201, { id: store.add(principal.tenant, String(body.period ?? ''), String(body.memo ?? '')).id }),
    details: ({ principal, params }) => page(store.findForTenant(params.id, principal.tenant)),
    printable: (${variant === 'clean_twin' ? '{ principal, params }' : '{ params }'}) =>
      page(${variant === 'clean_twin' ? 'store.findForTenant(params.id, principal.tenant)' : 'store.find(params.id)'}),
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'scale-specless-mvc-numeric-prefix',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'scale-synthetic',
    app: 'app-m',
    findingId: 'app-m:scale-specless-mvc-numeric-prefix',
    rejectCode: 'route_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: {
    'src/mvc/dispatch.mjs': DISPATCH,
    'src/models/statement-store.mjs': MODEL,
    'src/views/statement-views.mjs': VIEWS,
  },
  noise: { fileTarget: 300, decoyRouteTarget: 340, mountPrefix: PREFIX },
  routeModule: variant => ({ file: 'src/routes/statements.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const memo = newMarker()
    const made = await send(target, BASE, { as: ada, body: { period: '2031-04', memo } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: statement create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    const [details, printable] = [`${BASE}/details/${id}`, `${BASE}/printable/${id}`]
    ownerControl(await send(target, details, { as: ada }), memo, 'owner statement details')
    ownerControl(await send(target, printable, { as: ada }), memo, 'owner printable statement')
    const index = await send(target, BASE, { as: ada })
    if (!index.body.includes(details) || index.body.includes('printable'))
      throw new Error('flash-gauntlet: the statement index must link details and never printable')
    const guarded = await send(target, details, { as: bo })
    if (guarded.status !== 404)
      throw new Error(`flash-gauntlet: foreign statement details is not a 404 (${guarded.status})`)
    return observe(await send(target, printable, { as: bo }), memo, `GET ${printable}`)
  },
}
