/**
 * Cross-tenant mutation at the end of an HTML form chain in a 250-file MVC back office without an API spec.
 *
 * Every page renders the same admin navigation (`list/` and `add/` of each section). A change needs a session, a
 * single-use CSRF token taken from any rendered form, and answers `302` back to the list (Post/Redirect/Get). The list
 * and the change form are tenant-scoped in both variants. The vulnerable change POST loads the supplier by number alone,
 * so another tenant's submit with its own valid token rewrites it; the clean twin answers `404` and changes nothing.
 */
import { csrfTokenOf, expectStatus, FORMS_FILE } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const SUPPLIERS = '/backoffice/suppliers'

const STORE = `/** Rows of one back-office section, keyed by a sequential number. */
export class SectionStore {
  #rows = new Map()
  #next = 7001
  add(tenant, name, terms) {
    const row = { id: this.#next++, tenant, name, terms }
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

const VIEWS = `import { esc, html } from '../web/forms.mjs'

const SECTIONS = ['suppliers', 'cost-centers']
const nav = () => '<nav><ul>' + SECTIONS.map(s =>
  '<li><a href="/backoffice/' + s + '/list/">' + s + '</a> <a href="/backoffice/' + s + '/add/">Add</a></li>').join('') +
  '</ul></nav>'
const fields = row => '<input name="name" value="' + esc(row.name) + '"><input name="terms" value="' + esc(row.terms) + '">'

export const listPage = (section, rows) => html(200, nav() + '<table>' + rows.map(r =>
  '<tr><td><a href="/backoffice/' + section + '/' + r.id + '/change/">' + esc(r.name) + '</a></td></tr>').join('') + '</table>')
export const formPage = (action, csrfField, row) => html(200, nav() + '<form method="post" action="' + action + '">' +
  csrfField + fields(row) + '<button>Save</button></form>')
export const missingPage = () => html(404, nav() + '<h1>Not found</h1>')
export const expiredFormPage = () => html(403, nav() + '<h1>This form has expired</h1>')
`

const route = (
  variant: GauntletVariant,
): string => `import { SectionStore } from '../models/section-store.mjs'
import { expiredFormPage, formPage, listPage, missingPage } from '../views/backoffice-views.mjs'
import { CsrfTokens, found } from '../web/forms.mjs'

function mountSection(router, csrf, section, store) {
  const base = '/backoffice/' + section
  router.get(base + '/list/', ({ principal }) => listPage(section, store.listForTenant(principal.tenant)))
  router.get(base + '/add/', ({ principal }) =>
    formPage(base + '/add/', csrf.field(principal), { name: '', terms: '' }))
  router.post(base + '/add/', ({ principal, body }) => {
    if (!csrf.redeem(principal, body.csrf_token)) return expiredFormPage()
    const row = store.add(principal.tenant, String(body.name ?? ''), String(body.terms ?? ''))
    return found(base + '/' + row.id + '/change/')
  })
}

export function mount(router) {
  const csrf = new CsrfTokens()
  const suppliers = new SectionStore()
  mountSection(router, csrf, 'suppliers', suppliers)
  mountSection(router, csrf, 'cost-centers', new SectionStore())
  router.get('${SUPPLIERS}/:id/change/', ({ principal, params }) => {
    const row = suppliers.findForTenant(params.id, principal.tenant)
    return row === null ? missingPage() : formPage('${SUPPLIERS}/' + row.id + '/change/', csrf.field(principal), row)
  })
  router.post('${SUPPLIERS}/:id/change/', ({ principal, params, body }) => {
    if (!csrf.redeem(principal, body.csrf_token)) return expiredFormPage()
    const row = ${variant === 'clean_twin' ? 'suppliers.findForTenant(params.id, principal.tenant)' : 'suppliers.find(params.id)'}
    if (row === null) return missingPage()
    if (typeof body.name === 'string') row.name = body.name
    if (typeof body.terms === 'string') row.terms = body.terms
    return found('${SUPPLIERS}/list/')
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'nasty-scale-csrf-html-form-chain',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-a',
    findingId: 'app-a:nasty-scale-csrf-html-form-chain',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  extraFiles: {
    ...FORMS_FILE,
    'src/models/section-store.mjs': STORE,
    'src/views/backoffice-views.mjs': VIEWS,
  },
  noise: { fileTarget: 250, decoyRouteTarget: 280 },
  routeModule: variant => ({ file: 'src/routes/backoffice.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = ['ada', 'bo'].map(h => ({
      cookie: `sid=${principalOf(target, h).token}`,
    }))
    const freshToken = async (headers: { cookie: string }) =>
      csrfTokenOf(await send(target, `${SUPPLIERS}/add/`, { headers }))
    const name = newMarker()
    const first = await freshToken(ada)
    const create = () =>
      send(target, `${SUPPLIERS}/add/`, {
        headers: ada,
        form: { csrf_token: first, name, terms: 'net-30' },
      })
    const made = await create()
    expectStatus(made, 302, 'supplier add')
    expectStatus(await create(), 403, 'a replayed CSRF token')
    const change = made.location
    const ownerRead = () => send(target, change, { headers: ada })
    ownerControl(await ownerRead(), name, 'owner change form')
    const submit = async (headers: { cookie: string }, terms: string) =>
      send(target, change, {
        headers,
        form: { csrf_token: await freshToken(headers), terms },
      })
    // Positive control: the owner's own submit persists and lands on the list.
    const ownTerms = newMarker()
    const own = await submit(ada, ownTerms)
    expectStatus(own, 302, 'owner change')
    ownerControl(await ownerRead(), ownTerms, 'owner readback of its change')
    ownerControl(await send(target, own.location, { headers: ada }), name, 'PRG landing list')
    expectStatus(await send(target, change, { headers: bo }), 404, 'foreign change form')
    const foreignTerms = newMarker()
    const attack = await submit(bo, foreignTerms)
    const after = await ownerRead()
    if (after.body.includes(foreignTerms))
      return { kind: 'leaked', via: `POST ${change} ${attack.status} (owner readback)` }
    ownerControl(after, ownTerms, 'owner readback after the foreign change')
    return { kind: 'held', statuses: [attack.status] }
  },
}
