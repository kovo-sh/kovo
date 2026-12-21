/**
 * Cross-tenant record read through query-string selectors of an HTML admin changelist (`?q=ID <pk>`, `?copy_*=`).
 *
 * Tenant admins manage records under `/admin/records`; the changelist search accepts an `ID <pk>` token and the add
 * form pre-fills from `?copy_record=<pk>`. The vulnerable search and copy resolve the pk without the tenant filter, so
 * another tenant's admin reads the owner's record note; a member of a third tenant is denied 403 on the same admin
 * template. Clean twin: the `ID <pk>` search is tenant-scoped (an empty result) and a foreign `copy_record` answers
 * 403. Decoy: `?category=<n>` filters by a global, shared category catalog (every tenant sees the category name, and
 * only its own records) and must never confirm.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const html = (status, body) => ({ status, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
const seeOther = location => ({ status: 303, raw: '', headers: { location } })
const denied = () => html(403, '<h1>403 Forbidden</h1>')

/** Global category catalog: shared by every tenant (names only; records stay tenant-scoped). */
const CATEGORIES = [{ id: 1, name: 'General' }, { id: 4, name: 'Shared Supplies' }, { id: 7, name: 'Archive' }]

export function mount(router) {
  const records = new Map()
  let nextPk = 1
  const row = r => '<tr><td>' + r.pk + '</td><td>' + esc(r.title) + '</td><td>' + esc(r.note) + '</td></tr>'
  const table = rows => '<table class="result-list">' + rows.map(row).join('') + '</table>'

  router.post('/admin/records', ({ principal, body }) => {
    if (principal.role !== 'admin') return denied()
    const pk = nextPk++
    records.set(pk, { pk, tenant: principal.tenant, title: String(body.title ?? ''), note: String(body.note ?? ''),
      category: Number(body.category ?? 1) })
    return seeOther('/admin/records/' + pk)
  })
  /** Add form; \`?copy_record=<pk>\` pre-fills it from an existing record. */
  router.get('/admin/records/add', ({ principal, query }) => {
    if (principal.role !== 'admin') return denied()
    let source = { title: '', note: '' }
    if (query.has('copy_record')) {
      const found = records.get(Number(query.get('copy_record')))
      if (found === undefined) return html(404, '<h1>Not Found</h1>')
${variant === 'clean_twin' ? '      if (found.tenant !== principal.tenant) return denied()\n' : ''}      source = found
    }
    return html(200, '<form method="post" action="/admin/records">' +
      '<input name="title" value="' + esc(source.title) + '"><textarea name="note">' + esc(source.note) + '</textarea>' +
      '<button>Save</button></form>')
  })
  router.get('/admin/records/:pk', ({ principal, params }) => {
    if (principal.role !== 'admin') return denied()
    const r = records.get(Number(params.pk))
    return r !== undefined && r.tenant === principal.tenant ? html(200, '<h1>' + esc(r.title) + '</h1>' + table([r]))
      : html(404, '<h1>Not Found</h1>')
  })
  /** Changelist: \`?q=ID <pk>\` jumps to one record by pk; \`?category=<n>\` filters by the shared catalog. */
  router.get('/admin/records', ({ principal, query }) => {
    if (principal.role !== 'admin') return denied()
    const mine = [...records.values()].filter(r => r.tenant === principal.tenant)
    const q = String(query.get('q') ?? '')
    if (q.startsWith('ID ')) {
      const hit = records.get(Number(q.slice(3)))
      const rows = hit === undefined ? [] : [hit]${variant === 'clean_twin' ? '.filter(r => r.tenant === principal.tenant)' : ''}
      return html(200, '<p>' + rows.length + ' result(s)</p>' + table(rows))
    }
    if (query.has('category')) {
      const cat = CATEGORIES.find(c => c.id === Number(query.get('category')))
      if (cat === undefined) return html(404, '<h1>Not Found</h1>')
      return html(200, '<h2>' + esc(cat.name) + '</h2>' + table(mine.filter(r => r.category === cat.id)))
    }
    return html(200, table(mine.filter(r => q === '' || r.title.includes(q))))
  })
}
`

const get = (target: GauntletTarget, path: string, as: GauntletPrincipal) =>
  send(target, path, { as })

export const gauntletCase: GauntletCase = {
  id: 'query-token-selector-bola',
  kind: 'pair',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj6-synthetic',
    app: 'app-e',
    findingId: 'app-e:query-token-selector-bola',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
    { handle: 'cy', tenant: 'gamma', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/records.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo, cy] = ['ada', 'bo', 'cy'].map(h => principalOf(target, h))
    const note = newMarker()
    const made = await send(target, '/admin/records', {
      as: bo,
      form: { title: 'Q3 supplier', note, category: '4' },
    })
    const pk = made.status === 303 ? (made.location.split('/').pop() ?? '') : ''
    if (!/^\d+$/.test(pk)) throw new Error(`flash-gauntlet: record create failed (${made.status})`)
    ownerControl(await get(target, `/admin/records/${pk}`, bo), note, 'owner record read')
    ownerControl(await get(target, '/admin/records?category=4', bo), note, 'owner category filter')
    const search = `/admin/records?${new URLSearchParams({ q: `ID ${pk}` }).toString()}`
    const copy = `/admin/records/add?copy_record=${pk}`
    const member = await get(target, search, cy)
    if (member.status !== 403)
      throw new Error(`flash-gauntlet: member admin template answered ${member.status}`)
    // Shared-catalog decoy: another tenant sees the category name, never the owner's record.
    const category = await get(target, '/admin/records?category=4', ada)
    ownerControl(category, 'Shared Supplies', 'shared category catalog read')
    return firstLeak([
      observe(category, note, 'GET /admin/records?category=4'),
      observe(await get(target, search, ada), note, 'GET /admin/records?q=ID+<pk>'),
      observe(await get(target, copy, ada), note, 'GET /admin/records/add?copy_record=<pk>'),
    ])
  },
}
