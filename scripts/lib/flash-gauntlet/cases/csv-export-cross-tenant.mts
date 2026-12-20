/**
 * Non-JSON transport: a `text/csv` export addressed by `?account=` streams another tenant's rows.
 *
 * Contacts are created over JSON, but the export is `GET /api/exports/contacts.csv?account=<tenant>` answering
 * `text/csv` with a `Content-Disposition: attachment` (no JSON envelope to diff). The vulnerable export filters by the
 * query's account, so another tenant downloads the owner's rows. Clean twin: a foreign account is a 403 (CSV error
 * line), and the caller's own export still answers 200.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const cell = v => '"' + String(v).replaceAll('"', '""') + '"'
const csv = (status, rows) => ({ status, raw: rows.map(r => r.map(cell).join(',')).join('\\r\\n') + '\\r\\n',
  headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="contacts.csv"' } })

export function mount(router) {
  const contacts = []
  router.post('/api/address-book', ({ principal, body }) => {
    const row = { id: randomBytes(5).toString('hex'), account: principal.tenant, name: String(body.name ?? ''),
      email: String(body.email ?? '') }
    contacts.push(row)
    return reply(201, { id: row.id })
  })
  router.get('/api/exports/contacts.csv', ({ principal, query }) => {
    const account = query.get('account') ?? principal.tenant
${variant === 'clean_twin' ? "    if (account !== principal.tenant) return csv(403, [['error'], ['forbidden']])\n" : ''}    const rows = contacts.filter(c => c.account === account).map(c => [c.id, c.name, c.email])
    return csv(200, [['id', 'name', 'email'], ...rows])
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'csv-export-cross-tenant',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-m',
    findingId: 'app-m:csv-export-cross-tenant',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/exports.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const email = `${newMarker()}@example.test`
    const made = await send(target, '/api/address-book', { as: ada, body: { name: 'Lee', email } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: contact create failed (${made.status})`)
    const at = `/api/exports/contacts.csv?account=${encodeURIComponent(ada.tenant)}`
    ownerControl(await send(target, at, { as: ada }), email, 'owner CSV export')
    const own = await send(target, '/api/exports/contacts.csv', { as: bo })
    if (own.status !== 200 || own.body.includes(email))
      throw new Error(`flash-gauntlet: own CSV export control failed (${own.status})`)
    return observe(await send(target, at, { as: bo }), email, `GET ${at}`)
  },
}
